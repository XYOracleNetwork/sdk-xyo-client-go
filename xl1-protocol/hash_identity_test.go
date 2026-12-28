package xl1protocol_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	xl1protocol "github.com/XYOracleNetwork/sdk-xyo-client-go/xl1-protocol"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/account"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/boundwitness"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/payload"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/xyotest"
)

func TestHydratedIdentityIgnoresSpoofedStoredHash(t *testing.T) {
	spoof := strings.Repeat("ab", 32)
	raw := `[{"schema":"network.xyo.boundwitness","from":"5e7a847447e7fec41011ae7d32d768f86605ba03","chain":"c5fe2e6f6841cbab12d8c0618be2df8c6156cc44","nbf":1,"exp":2,"fees":{"base":"0","gasLimit":"1","gasPrice":"0","priority":"0"},"addresses":[],"previous_hashes":[],"payload_hashes":[],"payload_schemas":[],"_hash":"` + spoof + `"},[]]`
	var ht xl1protocol.HydratedTransaction
	if err := json.Unmarshal([]byte(raw), &ht); err != nil {
		t.Fatal(err)
	}
	if ht.Hash == spoof {
		t.Fatal("HydratedTransaction.Hash accepted unsigned _hash")
	}
	computed, err := ht.BoundWitness.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if ht.Hash != computed {
		t.Fatalf("Hash=%s computed=%s", ht.Hash, computed)
	}
}

func TestByHashRejectsSubstitutedTransaction(t *testing.T) {
	signer, err := account.RandomAccount()
	if err != nil {
		t.Fatal(err)
	}
	realTx, err := xl1protocol.NewTransactionBuilder().
		Chain("c5fe2e6f6841cbab12d8c0618be2df8c6156cc44").
		Fees(xl1protocol.DefaultTransactionFees()).
		Range(1, 100).
		Payload(payload.NewIdPayload("real")).
		Signer(signer).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	otherTx, err := xl1protocol.NewTransactionBuilder().
		Chain("c5fe2e6f6841cbab12d8c0618be2df8c6156cc44").
		Fees(xl1protocol.DefaultTransactionFees()).
		Range(1, 100).
		Payload(payload.NewIdPayload("other")).
		Signer(signer).
		Build()
	if err != nil {
		t.Fatal(err)
	}

	engine := xl1protocol.NewRPCEngine()
	engine.Register(xl1protocol.RPCMethodTransactionViewerByHash, func(_ context.Context, _ []json.RawMessage) (any, error) {
		return otherTx, nil
	})
	engine.Register(xl1protocol.RPCMethodTransactionViewerTransactionByHash, func(_ context.Context, _ []json.RawMessage) (any, error) {
		spoofed := *otherTx
		spoofed.BoundWitness.StoredHash = realTx.Hash
		return spoofed, nil
	})
	engine.Register(xl1protocol.RPCMethodBlockViewerBlocksByHash, func(_ context.Context, _ []json.RawMessage) (any, error) {
		return []xl1protocol.HydratedBlock{{
			BoundWitness: &xl1protocol.BlockBoundWitness{
				BoundWitness: otherTx.BoundWitness.BoundWitness,
				Block:        1,
				Chain:        otherTx.BoundWitness.Chain,
			},
		}}, nil
	})

	viewer, err := xl1protocol.NewXyoViewerHTTP("https://evil.xl1/rpc", xl1protocol.WithRPCHTTPClient(xyotest.NewHandlerHTTPClient(engine)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if _, err := viewer.ByHash(ctx, realTx.Hash); !errors.Is(err, xl1protocol.ErrHashMismatch) {
		t.Fatalf("ByHash expected ErrHashMismatch, got %v", err)
	}
	if _, err := viewer.TransactionByHash(ctx, realTx.Hash); !errors.Is(err, xl1protocol.ErrHashMismatch) {
		t.Fatalf("TransactionByHash expected ErrHashMismatch, got %v", err)
	}
	blocks, err := viewer.Block.BlocksByHash(ctx, realTx.Hash)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 0 {
		t.Fatalf("BlocksByHash must drop unmatched blocks, got %d", len(blocks))
	}

	if _, err := xl1protocol.ConfirmSubmittedTransaction(ctx, viewer.Transaction, realTx.Hash, time.Millisecond, 2); !errors.Is(err, xl1protocol.ErrHashMismatch) {
		t.Fatalf("ConfirmSubmittedTransaction expected ErrHashMismatch, got %v", err)
	}
}

func TestHashLookupBindsTransactionBodies(t *testing.T) {
	signer, err := account.RandomAccount()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := xl1protocol.NewTransactionBuilder().
		Chain("c5fe2e6f6841cbab12d8c0618be2df8c6156cc44").
		Fees(xl1protocol.DefaultTransactionFees()).
		Range(1, 100).
		Payload(payload.NewIdPayload("one")).
		Payload(payload.NewIdPayload("two")).
		Signer(signer).Build()
	if err != nil {
		t.Fatal(err)
	}
	engine := xl1protocol.NewRPCEngine()
	for _, method := range []string{xl1protocol.RPCMethodTransactionViewerByHash, xl1protocol.RPCMethodTransactionViewerTransactionByHash} {
		engine.Register(method, func(_ context.Context, _ []json.RawMessage) (any, error) { return tx, nil })
	}
	viewer, err := xl1protocol.NewXyoViewerHTTP("https://test.xl1/rpc", xl1protocol.WithRPCHTTPClient(xyotest.NewHandlerHTTPClient(engine)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	a, b := tx.Payloads[0], tx.Payloads[1]
	other := payload.NewIdPayload("other")
	for name, bodies := range map[string][]any{
		"missing": nil, "partial": {a}, "substituted": {a, other}, "extra": {a, b, other}, "duplicate": {a, a},
	} {
		t.Run(name, func(t *testing.T) {
			tx.Payloads = bodies
			if _, err := viewer.ByHash(ctx, tx.Hash); !errors.Is(err, xl1protocol.ErrHashMismatch) {
				t.Fatalf("ByHash: %v", err)
			}
			if _, err := viewer.TransactionByHash(ctx, tx.Hash); !errors.Is(err, xl1protocol.ErrHashMismatch) {
				t.Fatalf("TransactionByHash: %v", err)
			}
			if _, err := xl1protocol.ConfirmSubmittedTransaction(ctx, viewer.Transaction, tx.Hash, time.Millisecond, 1); !errors.Is(err, xl1protocol.ErrHashMismatch) {
				t.Fatalf("confirmation: %v", err)
			}
		})
	}
	tx.Payloads = []any{b, a}
	if _, err := viewer.ByHash(ctx, tx.Hash); err != nil {
		t.Fatal(err)
	}
}

func TestHydratedBlockLookupsBindPayloadBodies(t *testing.T) {
	signer, err := account.RandomAccount()
	if err != nil {
		t.Fatal(err)
	}
	committed := payload.NewIdPayload("block-body")
	committedAny, err := payload.ToAnyPayload(committed)
	if err != nil {
		t.Fatal(err)
	}
	committedHash, err := committedAny.Hash()
	if err != nil {
		t.Fatal(err)
	}
	other := payload.NewIdPayload("attacker")
	otherAny, err := payload.ToAnyPayload(other)
	if err != nil {
		t.Fatal(err)
	}
	bw := &xl1protocol.BlockBoundWitness{
		BoundWitness: boundwitness.BoundWitness{
			Addresses:      []string{signer.Address()},
			PayloadHashes:  []string{committedHash},
			PayloadSchemas: []string{payload.SchemaId},
			PreviousHashes: []*string{nil},
			Schema:         payload.SchemaBoundWitness,
		},
		Block: 7,
		Chain: "c5fe2e6f6841cbab12d8c0618be2df8c6156cc44",
	}
	h, err := bw.Hash()
	if err != nil {
		t.Fatal(err)
	}
	honest := xl1protocol.HydratedBlock{BoundWitness: bw, Payloads: []payload.AnyPayload{committedAny}, Hash: h}
	swapped := xl1protocol.HydratedBlock{BoundWitness: bw, Payloads: []payload.AnyPayload{otherAny}, Hash: h}

	engine := xl1protocol.NewRPCEngine()
	var current, head xl1protocol.HydratedBlock
	var byHash, byNumber, pendingBlocks []xl1protocol.HydratedBlock
	var pendingTxs []xl1protocol.HydratedTransaction
	engine.Register(xl1protocol.RPCMethodBlockViewerCurrentBlock, func(context.Context, []json.RawMessage) (any, error) { return current, nil })
	engine.Register(xl1protocol.RPCMethodFinalizationViewerHead, func(context.Context, []json.RawMessage) (any, error) { return head, nil })
	engine.Register(xl1protocol.RPCMethodBlockViewerBlocksByHash, func(context.Context, []json.RawMessage) (any, error) { return byHash, nil })
	engine.Register(xl1protocol.RPCMethodBlockViewerBlocksByNumber, func(context.Context, []json.RawMessage) (any, error) { return byNumber, nil })
	engine.Register(xl1protocol.RPCMethodMempoolViewerPendingBlocks, func(context.Context, []json.RawMessage) (any, error) {
		return pendingBlocks, nil
	})
	engine.Register(xl1protocol.RPCMethodMempoolViewerPendingTransactions, func(context.Context, []json.RawMessage) (any, error) {
		return pendingTxs, nil
	})
	viewer, err := xl1protocol.NewXyoViewerHTTP("https://evil.xl1/rpc", xl1protocol.WithRPCHTTPClient(xyotest.NewHandlerHTTPClient(engine)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	current, head = swapped, swapped
	if _, err := viewer.CurrentBlock(ctx); !errors.Is(err, xl1protocol.ErrHashMismatch) {
		t.Fatalf("CurrentBlock swapped body: %v", err)
	}
	if _, err := viewer.FinalizedHead(ctx); !errors.Is(err, xl1protocol.ErrHashMismatch) {
		t.Fatalf("FinalizedHead swapped body: %v", err)
	}

	current, head = honest, honest
	if got, err := viewer.CurrentBlock(ctx); err != nil || got == nil || got.Hash != h {
		t.Fatalf("CurrentBlock honest: %+v err=%v", got, err)
	}

	byHash = []xl1protocol.HydratedBlock{swapped}
	blocks, err := viewer.Block.BlocksByHash(ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 0 {
		t.Fatalf("BlocksByHash must drop swapped bodies, got %d", len(blocks))
	}

	byNumber = []xl1protocol.HydratedBlock{swapped, honest}
	pendingBlocks = []xl1protocol.HydratedBlock{swapped, honest}
	gotNumber, err := viewer.Block.BlocksByNumber(ctx, 7)
	if err != nil || len(gotNumber) != 0 {
		t.Fatalf("BlocksByNumber must reject swapped block 0, got %+v err=%v", gotNumber, err)
	}
	byNumber = []xl1protocol.HydratedBlock{honest}
	gotNumber, err = viewer.Block.BlocksByNumber(ctx, 7)
	if err != nil || len(gotNumber) != 1 || gotNumber[0].Hash != h {
		t.Fatalf("BlocksByNumber honest: %+v err=%v", gotNumber, err)
	}
	gotPending, err := viewer.Mempool.PendingBlocks(ctx)
	if err != nil || len(gotPending) != 1 || gotPending[0].Hash != h {
		t.Fatalf("PendingBlocks: %+v err=%v", gotPending, err)
	}

	tx, err := xl1protocol.NewTransactionBuilder().
		Chain("c5fe2e6f6841cbab12d8c0618be2df8c6156cc44").
		Fees(xl1protocol.DefaultTransactionFees()).
		Range(1, 100).
		Payload(payload.NewIdPayload("pending")).
		Signer(signer).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	badTx := *tx
	badTx.Payloads = []any{payload.NewIdPayload("other")}
	pendingTxs = []xl1protocol.HydratedTransaction{badTx, *tx}
	gotPendingTxs, err := viewer.PendingTransactions(ctx)
	if err != nil || len(gotPendingTxs) != 1 || gotPendingTxs[0].Hash != tx.Hash {
		t.Fatalf("PendingTransactions: %+v err=%v", gotPendingTxs, err)
	}
}

func TestBlocksByHashFollowsOnlyLinkedPrefix(t *testing.T) {
	makeBlock := func(height int64, previous *string) xl1protocol.HydratedBlock {
		bw := &xl1protocol.BlockBoundWitness{Block: height, Previous: previous, Chain: "c5fe2e6f6841cbab12d8c0618be2df8c6156cc44"}
		h, err := bw.Hash()
		if err != nil {
			t.Fatal(err)
		}
		return xl1protocol.HydratedBlock{BoundWitness: bw, Hash: h}
	}
	first := makeBlock(0, nil)
	middle := makeBlock(1, &first.Hash)
	head := makeBlock(2, &middle.Hash)
	engine := xl1protocol.NewRPCEngine()
	var page []xl1protocol.HydratedBlock
	engine.Register(xl1protocol.RPCMethodBlockViewerBlocksByHash, func(_ context.Context, _ []json.RawMessage) (any, error) {
		return page, nil
	})
	viewer, err := xl1protocol.NewXyoViewerHTTP("https://test.xl1/rpc", xl1protocol.WithRPCHTTPClient(xyotest.NewHandlerHTTPClient(engine)))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		blocks []xl1protocol.HydratedBlock
		want   int
	}{
		{"linked", []xl1protocol.HydratedBlock{head, middle, first}, 3},
		{"wrong start", []xl1protocol.HydratedBlock{middle, head}, 0},
		{"broken link", []xl1protocol.HydratedBlock{head, first, middle}, 1},
		{"after genesis", []xl1protocol.HydratedBlock{head, middle, first, head}, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page = tc.blocks
			got, err := viewer.Block.BlocksByHash(context.Background(), "0x"+head.Hash, len(page))
			if err != nil || len(got) != tc.want {
				t.Fatalf("got %d blocks, want %d, err %v", len(got), tc.want, err)
			}
			for i, b := range got {
				if b.Hash != page[i].Hash {
					t.Fatalf("wrong block at %d", i)
				}
			}
		})
	}
}

func TestEpochOfBlockIgnoresUncommittedTimePayload(t *testing.T) {
	signedEpoch := int64(1_700_000_000_000)
	spoofedEpoch := int64(9_999_999_999_999)
	fallbackEpoch := int64(1_111_111_111_111)

	committed := xl1protocol.NewTimePayload(signedEpoch)
	committedAny, err := payload.ToAnyPayload(committed)
	if err != nil {
		t.Fatal(err)
	}
	committedHash, err := committedAny.Hash()
	if err != nil {
		t.Fatal(err)
	}
	spoofAny, err := payload.ToAnyPayload(xl1protocol.NewTimePayload(spoofedEpoch))
	if err != nil {
		t.Fatal(err)
	}

	block := &xl1protocol.HydratedBlock{
		BoundWitness: &xl1protocol.BlockBoundWitness{
			BoundWitness: boundwitnessBoundWitness(committedHash),
			Epoch:        &fallbackEpoch,
		},
		Payloads: []payload.AnyPayload{spoofAny, committedAny},
	}
	got := xl1protocol.EpochOfBlock(block)
	if got == nil || *got != signedEpoch {
		t.Fatalf("EpochOfBlock used uncommitted time payload: got %v want %d", got, signedEpoch)
	}

	unattestedOnly := &xl1protocol.HydratedBlock{
		BoundWitness: &xl1protocol.BlockBoundWitness{Epoch: &fallbackEpoch},
		Payloads:     []payload.AnyPayload{spoofAny},
	}
	got = xl1protocol.EpochOfBlock(unattestedOnly)
	if got == nil || *got != fallbackEpoch {
		t.Fatalf("EpochOfBlock must fall back to $epoch, got %v", got)
	}
}

func boundwitnessBoundWitness(payloadHash string) boundwitness.BoundWitness {
	return boundwitness.BoundWitness{
		PayloadHashes:  []string{payloadHash},
		PayloadSchemas: []string{payload.SchemaTime},
		Schema:         payload.SchemaBoundWitness,
	}
}

func TestPositionalTransactionLookupRejectsUncommittedPayloads(t *testing.T) {
	signer, err := account.RandomAccount()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := xl1protocol.NewTransactionBuilder().
		Chain("c5fe2e6f6841cbab12d8c0618be2df8c6156cc44").
		Fees(xl1protocol.DefaultTransactionFees()).
		Range(1, 100).
		Payload(payload.NewIdPayload("one")).
		Signer(signer).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	tx.Payloads = append(tx.Payloads, payload.NewIdPayload("extra"))

	engine := xl1protocol.NewRPCEngine()
	engine.Register(xl1protocol.RPCMethodTransactionViewerTransactionByBlockHashAndIndex, func(_ context.Context, _ []json.RawMessage) (any, error) {
		return tx, nil
	})
	engine.Register(xl1protocol.RPCMethodTransactionViewerTransactionByBlockNumAndIndex, func(_ context.Context, _ []json.RawMessage) (any, error) {
		return tx, nil
	})
	viewer, err := xl1protocol.NewXyoViewerHTTP("https://evil.xl1/rpc", xl1protocol.WithRPCHTTPClient(xyotest.NewHandlerHTTPClient(engine)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := viewer.Transaction.TransactionByBlockHashAndIndex(ctx, strings.Repeat("ab", 32), 0); !errors.Is(err, xl1protocol.ErrHashMismatch) {
		t.Fatalf("TransactionByBlockHashAndIndex expected ErrHashMismatch, got %v", err)
	}
	if _, err := viewer.Transaction.TransactionByBlockNumberAndIndex(ctx, 1, 0); !errors.Is(err, xl1protocol.ErrHashMismatch) {
		t.Fatalf("TransactionByBlockNumberAndIndex expected ErrHashMismatch, got %v", err)
	}
}

type nilBoundWitnessTransport struct{}

func (nilBoundWitnessTransport) CallRaw(context.Context, string, ...any) (json.RawMessage, error) {
	return json.RawMessage(`null`), nil
}

func (nilBoundWitnessTransport) Call(_ context.Context, _ string, out any, _ ...any) error {
	switch dst := out.(type) {
	case *[]xl1protocol.HydratedBlock:
		*dst = []xl1protocol.HydratedBlock{{}}
	case *[]xl1protocol.HydratedTransaction:
		*dst = []xl1protocol.HydratedTransaction{{}}
	}
	return nil
}

func TestNullRPCListItemsDoNotPanic(t *testing.T) {
	ctx := context.Background()

	// 1. Raw wire `[null]` JSON-RPC responses must not panic or return bogus elements.
	nullList := json.RawMessage(`[null]`)
	engine := xl1protocol.NewRPCEngine()
	for _, method := range []string{
		xl1protocol.RPCMethodBlockViewerBlocksByHash,
		xl1protocol.RPCMethodBlockViewerBlocksByNumber,
		xl1protocol.RPCMethodMempoolViewerPendingBlocks,
		xl1protocol.RPCMethodMempoolViewerPendingTransactions,
	} {
		engine.Register(method, func(context.Context, []json.RawMessage) (any, error) {
			return nullList, nil
		})
	}
	viewer, err := xl1protocol.NewXyoViewerHTTP("https://evil.xl1/rpc", xl1protocol.WithRPCHTTPClient(xyotest.NewHandlerHTTPClient(engine)))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := viewer.Block.BlocksByHash(ctx, strings.Repeat("aa", 32)); len(got) != 0 {
		t.Fatalf("BlocksByHash([null]): expected 0 blocks, got %d", len(got))
	}
	if got, _ := viewer.Block.BlocksByNumber(ctx, 1); len(got) != 0 {
		t.Fatalf("BlocksByNumber([null]): expected 0 blocks, got %d", len(got))
	}
	if got, _ := viewer.Mempool.PendingBlocks(ctx); len(got) != 0 {
		t.Fatalf("PendingBlocks([null]): expected 0 blocks, got %d", len(got))
	}
	if got, _ := viewer.Mempool.PendingTransactions(ctx); len(got) != 0 {
		t.Fatalf("PendingTransactions([null]): expected 0 txs, got %d", len(got))
	}

	// 2. Slice elements with nil BoundWitness (e.g. from custom transports) must return empty without panicking.
	nilViewer := xl1protocol.NewXyoViewer(nilBoundWitnessTransport{})
	if got, err := nilViewer.Block.BlocksByHash(ctx, strings.Repeat("aa", 32)); err != nil || len(got) != 0 {
		t.Fatalf("BlocksByHash(nil BW): got %+v err=%v", got, err)
	}
	if got, err := nilViewer.Block.BlocksByHash(ctx, ""); err != nil || len(got) != 0 {
		t.Fatalf("BlocksByHash(empty hash): got %+v err=%v", got, err)
	}
	if got, err := nilViewer.Block.BlocksByNumber(ctx, 1); err != nil || len(got) != 0 {
		t.Fatalf("BlocksByNumber(nil BW): got %+v err=%v", got, err)
	}
	if got, err := nilViewer.Mempool.PendingBlocks(ctx); err != nil || len(got) != 0 {
		t.Fatalf("PendingBlocks(nil BW): got %+v err=%v", got, err)
	}
	if got, err := nilViewer.Mempool.PendingTransactions(ctx); err != nil || len(got) != 0 {
		t.Fatalf("PendingTransactions(nil BW): got %+v err=%v", got, err)
	}
}

func TestDeduplicatedCommittedPayloadsAllowedAndAmplificationRejected(t *testing.T) {
	p1, err := payload.ToAnyPayload(payload.NewIdPayload("dup"))
	if err != nil {
		t.Fatal(err)
	}
	p2, err := payload.ToAnyPayload(payload.NewIdPayload("unique"))
	if err != nil {
		t.Fatal(err)
	}
	extra, err := payload.ToAnyPayload(payload.NewIdPayload("extra"))
	if err != nil {
		t.Fatal(err)
	}
	h1, err := p1.Hash()
	if err != nil {
		t.Fatal(err)
	}
	h2, err := p2.Hash()
	if err != nil {
		t.Fatal(err)
	}

	bw := &xl1protocol.BlockBoundWitness{
		BoundWitness: boundwitness.BoundWitness{
			Schema:         payload.SchemaBoundWitness,
			PayloadHashes:  []string{h1, h1, h2},
			PayloadSchemas: []string{payload.SchemaId, payload.SchemaId, payload.SchemaId},
		},
		Block: 10,
		Chain: "c5fe2e6f6841cbab12d8c0618be2df8c6156cc44",
	}

	var current xl1protocol.HydratedBlock
	engine := xl1protocol.NewRPCEngine()
	engine.Register(xl1protocol.RPCMethodBlockViewerCurrentBlock, func(context.Context, []json.RawMessage) (any, error) {
		return current, nil
	})
	viewer, err := xl1protocol.NewXyoViewerHTTP("https://test.xl1/rpc", xl1protocol.WithRPCHTTPClient(xyotest.NewHandlerHTTPClient(engine)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Valid deduplicated XL1 block payloads (repeated hash hydrated once)
	current = xl1protocol.HydratedBlock{BoundWitness: bw, Payloads: []payload.AnyPayload{p1, p2}}
	if got, err := viewer.CurrentBlock(ctx); err != nil || got == nil || len(got.Payloads) != 2 {
		t.Fatalf("deduplicated block payloads must succeed: got=%+v err=%v", got, err)
	}

	// Non-deduplicated payloads matching commitment multiplicity also succeed
	current = xl1protocol.HydratedBlock{BoundWitness: bw, Payloads: []payload.AnyPayload{p1, p1, p2}}
	if got, err := viewer.CurrentBlock(ctx); err != nil || got == nil || len(got.Payloads) != 3 {
		t.Fatalf("full multiplicity block payloads must succeed: got=%+v err=%v", got, err)
	}

	// Duplicate-payload amplification beyond committed multiplicity must be rejected
	current = xl1protocol.HydratedBlock{BoundWitness: bw, Payloads: []payload.AnyPayload{p1, p1, p1, p2}}
	if _, err := viewer.CurrentBlock(ctx); !errors.Is(err, xl1protocol.ErrHashMismatch) {
		t.Fatalf("amplified duplicate payloads must fail with ErrHashMismatch, got %v", err)
	}

	// Missing committed hash must be rejected
	current = xl1protocol.HydratedBlock{BoundWitness: bw, Payloads: []payload.AnyPayload{p1}}
	if _, err := viewer.CurrentBlock(ctx); !errors.Is(err, xl1protocol.ErrHashMismatch) {
		t.Fatalf("missing committed payload must fail with ErrHashMismatch, got %v", err)
	}

	// Extra uncommitted payload must be rejected
	current = xl1protocol.HydratedBlock{BoundWitness: bw, Payloads: []payload.AnyPayload{p1, p2, extra}}
	if _, err := viewer.CurrentBlock(ctx); !errors.Is(err, xl1protocol.ErrHashMismatch) {
		t.Fatalf("extra uncommitted payload must fail with ErrHashMismatch, got %v", err)
	}

	// Inconsistent payload_hashes / payload_schemas length must be rejected
	badMetaBW := *bw
	badMetaBW.PayloadSchemas = []string{payload.SchemaId}
	current = xl1protocol.HydratedBlock{BoundWitness: &badMetaBW, Payloads: []payload.AnyPayload{p1, p2}}
	if _, err := viewer.CurrentBlock(ctx); !errors.Is(err, xl1protocol.ErrHashMismatch) {
		t.Fatalf("inconsistent payload metadata counts must fail with ErrHashMismatch, got %v", err)
	}
}

func TestBlocksByNumberFollowsLinkedDescendingPrefix(t *testing.T) {
	committed, err := payload.ToAnyPayload(payload.NewIdPayload("body"))
	if err != nil {
		t.Fatal(err)
	}
	committedHash, err := committed.Hash()
	if err != nil {
		t.Fatal(err)
	}
	attacker, err := payload.ToAnyPayload(payload.NewIdPayload("attacker"))
	if err != nil {
		t.Fatal(err)
	}

	makeBlock := func(height int64, previous *string, withPayload bool) xl1protocol.HydratedBlock {
		bw := &xl1protocol.BlockBoundWitness{
			Block:    height,
			Previous: previous,
			Chain:    "c5fe2e6f6841cbab12d8c0618be2df8c6156cc44",
		}
		var payloads []payload.AnyPayload
		if withPayload {
			bw.PayloadHashes = []string{committedHash}
			bw.PayloadSchemas = []string{payload.SchemaId}
			payloads = []payload.AnyPayload{committed}
		}
		h, err := bw.Hash()
		if err != nil {
			t.Fatal(err)
		}
		return xl1protocol.HydratedBlock{BoundWitness: bw, Payloads: payloads, Hash: h}
	}

	genesis := makeBlock(0, nil, false)
	middle := makeBlock(1, &genesis.Hash, true)
	head := makeBlock(2, &middle.Hash, true)

	swappedHead := head
	swappedHead.Payloads = []payload.AnyPayload{attacker}
	swappedMiddle := middle
	swappedMiddle.Payloads = []payload.AnyPayload{attacker}

	// Non-consecutive height (block 3 pointing directly to block 1 via previous hash)
	skipHead := makeBlock(3, &middle.Hash, false)

	// Empty string previous pointer must also terminate the chain
	emptyPrev := ""
	emptyPrevBlock := makeBlock(1, &emptyPrev, false)

	engine := xl1protocol.NewRPCEngine()
	var page []xl1protocol.HydratedBlock
	engine.Register(xl1protocol.RPCMethodBlockViewerBlocksByNumber, func(_ context.Context, _ []json.RawMessage) (any, error) {
		return page, nil
	})
	viewer, err := xl1protocol.NewXyoViewerHTTP("https://test.xl1/rpc", xl1protocol.WithRPCHTTPClient(xyotest.NewHandlerHTTPClient(engine)))
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		number xl1protocol.XL1BlockNumber
		blocks []xl1protocol.HydratedBlock
		want   int
	}{
		{"empty page", 2, nil, 0},
		{"valid 3-block descending chain", 2, []xl1protocol.HydratedBlock{head, middle, genesis}, 3},
		{"wrong starting height", 2, []xl1protocol.HydratedBlock{middle, genesis}, 0},
		{"hash gap", 2, []xl1protocol.HydratedBlock{head, genesis}, 1},
		{"non-consecutive height despite hash link", 3, []xl1protocol.HydratedBlock{skipHead, middle, genesis}, 1},
		{"trailing block after genesis", 2, []xl1protocol.HydratedBlock{head, middle, genesis, head}, 3},
		{"genesis only with trailing block", 0, []xl1protocol.HydratedBlock{genesis, middle}, 1},
		{"empty string previous terminates chain", 1, []xl1protocol.HydratedBlock{emptyPrevBlock, genesis}, 1},
		{"swapped payload body on block 0", 2, []xl1protocol.HydratedBlock{swappedHead, middle, genesis}, 0},
		{"swapped payload body on block 1", 2, []xl1protocol.HydratedBlock{head, swappedMiddle, genesis}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page = tc.blocks
			got, err := viewer.Block.BlocksByNumber(context.Background(), tc.number, len(page))
			if err != nil || len(got) != tc.want {
				t.Fatalf("got %d blocks, want %d, err %v", len(got), tc.want, err)
			}
			for i, b := range got {
				if b.Hash != page[i].Hash {
					t.Fatalf("wrong block at %d: got %s want %s", i, b.Hash, page[i].Hash)
				}
			}
		})
	}
}

func TestSubmitRejectsUnrelatedAcknowledgementHashes(t *testing.T) {
	signer, err := account.RandomAccount()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := xl1protocol.NewTransactionBuilder().
		Chain("c5fe2e6f6841cbab12d8c0618be2df8c6156cc44").
		Fees(xl1protocol.DefaultTransactionFees()).
		Range(1, 100).
		Payload(payload.NewIdPayload("pay")).
		Signer(signer).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	blockPayload, err := payload.ToAnyPayload(payload.NewIdPayload("block-body"))
	if err != nil {
		t.Fatal(err)
	}
	blockHash, err := blockPayload.Hash()
	if err != nil {
		t.Fatal(err)
	}
	bw := &xl1protocol.BlockBoundWitness{
		BoundWitness: boundwitness.BoundWitness{
			Schema:         payload.SchemaBoundWitness,
			PayloadHashes:  []string{blockHash},
			PayloadSchemas: []string{payload.SchemaId},
		},
		Block: 1,
		Chain: "c5fe2e6f6841cbab12d8c0618be2df8c6156cc44",
	}
	block := xl1protocol.HydratedBlock{BoundWitness: bw, Payloads: []payload.AnyPayload{blockPayload}}

	spoof := strings.Repeat("ab", 32)
	engine := xl1protocol.NewRPCEngine()
	engine.Register(xl1protocol.RPCMethodMempoolRunnerSubmitTransactions, func(context.Context, []json.RawMessage) (any, error) {
		return []string{spoof}, nil
	})
	engine.Register(xl1protocol.RPCMethodMempoolRunnerSubmitBlocks, func(context.Context, []json.RawMessage) (any, error) {
		return []string{spoof}, nil
	})
	viewer, err := xl1protocol.NewXyoViewerHTTP("https://evil.xl1/rpc", xl1protocol.WithRPCHTTPClient(xyotest.NewHandlerHTTPClient(engine)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := viewer.SubmitTransactions(ctx, []xl1protocol.HydratedTransaction{*tx}); !errors.Is(err, xl1protocol.ErrHashMismatch) {
		t.Fatalf("SubmitTransactions expected ErrHashMismatch, got %v", err)
	}
	if _, err := viewer.MempoolRunner.SubmitBlocks(ctx, []xl1protocol.HydratedBlock{block}); !errors.Is(err, xl1protocol.ErrHashMismatch) {
		t.Fatalf("SubmitBlocks expected ErrHashMismatch, got %v", err)
	}

	engine.Register(xl1protocol.RPCMethodMempoolRunnerSubmitTransactions, func(context.Context, []json.RawMessage) (any, error) {
		return []string{tx.Hash, spoof}, nil
	})
	if _, err := viewer.SubmitTransactions(ctx, []xl1protocol.HydratedTransaction{*tx}); !errors.Is(err, xl1protocol.ErrHashMismatch) {
		t.Fatalf("extra submit hash expected ErrHashMismatch, got %v", err)
	}

	engine.Register(xl1protocol.RPCMethodMempoolRunnerSubmitTransactions, func(context.Context, []json.RawMessage) (any, error) {
		return []string{tx.Hash}, nil
	})
	got, err := viewer.SubmitTransactions(ctx, []xl1protocol.HydratedTransaction{*tx})
	if err != nil || len(got) != 1 || got[0] != tx.Hash {
		t.Fatalf("honest submit: got %v err=%v", got, err)
	}
}
