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
	if err != nil || len(gotNumber) != 1 || gotNumber[0].Hash != h {
		t.Fatalf("BlocksByNumber: %+v err=%v", gotNumber, err)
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
