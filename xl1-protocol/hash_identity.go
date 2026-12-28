package xl1protocol

import (
	"errors"
	"fmt"
	"strings"

	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/account"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/payload"
)

// ErrHashMismatch is returned when an RPC result's computed bound-witness hash
// does not match the hash that was requested.
var ErrHashMismatch = errors.New("content hash mismatch")

func canonicalHashHex(h string) string {
	return strings.ToLower(account.StripHexPrefix(strings.TrimSpace(h)))
}

func hashesEqual(a, b string) bool {
	ca, cb := canonicalHashHex(a), canonicalHashHex(b)
	return ca != "" && ca == cb
}

func payloadMatchesCommittedHashes(p payload.AnyPayload, hashes []string) bool {
	if len(hashes) == 0 {
		return false
	}
	want := make(map[string]struct{}, len(hashes))
	for _, h := range hashes {
		key := canonicalHashHex(h)
		if key != "" {
			want[key] = struct{}{}
		}
	}
	if len(want) == 0 {
		return false
	}
	if root, err := p.Hash(); err == nil {
		if _, ok := want[canonicalHashHex(root)]; ok {
			return true
		}
	}
	if data, err := p.DataHash(); err == nil {
		if _, ok := want[canonicalHashHex(data)]; ok {
			return true
		}
	}
	return false
}

func anyPayloadMatchesCommittedHashes(p any, hashes []string) bool {
	ap, err := payload.ToAnyPayload(p)
	if err != nil {
		return false
	}
	return payloadMatchesCommittedHashes(ap, hashes)
}

func requireHashMatch(kind, requested, computed string) error {
	req := canonicalHashHex(requested)
	if req == "" {
		return nil
	}
	got := canonicalHashHex(computed)
	if got == "" || got != req {
		return fmt.Errorf("%w: %s hash mismatch: requested %s, computed %s", ErrHashMismatch, kind, requested, computed)
	}
	return nil
}

func computedTransactionHash(tx HydratedTransaction) (string, error) {
	if tx.BoundWitness == nil {
		return "", fmt.Errorf("%w: missing transaction bound witness", ErrHashMismatch)
	}
	return tx.BoundWitness.Hash()
}

func computedBlockHash(block HydratedBlock) (string, error) {
	if block.BoundWitness == nil {
		return "", fmt.Errorf("%w: missing block bound witness", ErrHashMismatch)
	}
	return block.BoundWitness.Hash()
}

// bindReturnedSubmitHashes requires the JSON-RPC submit result to be 1:1 with the
// locally computed hashes of the objects that were sent. A hostile node cannot
// acknowledge a different transaction or block as "submitted".
func bindReturnedSubmitHashes(kind string, expected, got []string) error {
	if len(got) != len(expected) {
		return fmt.Errorf("%w: %s submit returned %d hashes, want %d", ErrHashMismatch, kind, len(got), len(expected))
	}
	for i := range expected {
		if err := requireHashMatch(kind, expected[i], got[i]); err != nil {
			return err
		}
	}
	return nil
}

func bindCommittedPayloads(kind string, hashes, schemas []string, payloads []any) error {
	if len(hashes) != len(schemas) {
		return fmt.Errorf("%w: inconsistent %s payload metadata counts", ErrHashMismatch, kind)
	}
	type commitment struct{ hash, schema string }
	remaining := make(map[commitment]int, len(hashes))
	for i, h := range hashes {
		remaining[commitment{canonicalHashHex(h), schemas[i]}]++
	}
	seen := make(map[commitment]struct{}, len(remaining))
	for i, p := range payloads {
		body, err := payload.ToAnyPayload(p)
		if err != nil {
			return fmt.Errorf("%w: invalid %s payload %d", ErrHashMismatch, kind, i)
		}
		h, err := payload.Hash(p)
		key := commitment{canonicalHashHex(h), body.GetSchema()}
		if err != nil || remaining[key] == 0 {
			return fmt.Errorf("%w: uncommitted %s payload %d", ErrHashMismatch, kind, i)
		}
		remaining[key]--
		seen[key] = struct{}{}
	}
	if len(seen) != len(remaining) {
		return fmt.Errorf("%w: missing committed %s payloads", ErrHashMismatch, kind)
	}
	return nil
}

func bindReturnedTransaction(tx *HydratedTransaction, requested string) error {
	if tx == nil || tx.BoundWitness == nil {
		return fmt.Errorf("%w: missing transaction bound witness", ErrHashMismatch)
	}
	computed, err := tx.BoundWitness.Hash()
	if err != nil {
		return fmt.Errorf("compute transaction hash: %w", err)
	}
	tx.Hash = computed
	if err := requireHashMatch("transaction", requested, computed); err != nil {
		return err
	}
	return bindCommittedPayloads("transaction", tx.BoundWitness.PayloadHashes, tx.BoundWitness.PayloadSchemas, tx.Payloads)
}

func bindReturnedBlock(block *HydratedBlock, requested string) error {
	if block == nil || block.BoundWitness == nil {
		return fmt.Errorf("%w: missing block bound witness", ErrHashMismatch)
	}
	computed, err := block.BoundWitness.Hash()
	if err != nil {
		return fmt.Errorf("compute block hash: %w", err)
	}
	block.Hash = computed
	if err := requireHashMatch("block", requested, computed); err != nil {
		return err
	}
	bodies := make([]any, len(block.Payloads))
	for i, p := range block.Payloads {
		bodies[i] = p
	}
	return bindCommittedPayloads("block", block.BoundWitness.PayloadHashes, block.BoundWitness.PayloadSchemas, bodies)
}

func bindHydratedTransactionList(txs []HydratedTransaction) []HydratedTransaction {
	out := make([]HydratedTransaction, 0, len(txs))
	for i := range txs {
		if err := bindReturnedTransaction(&txs[i], ""); err != nil {
			continue
		}
		out = append(out, txs[i])
	}
	return out
}

func bindHydratedBlockList(blocks []HydratedBlock) []HydratedBlock {
	out := make([]HydratedBlock, 0, len(blocks))
	for i := range blocks {
		if err := bindReturnedBlock(&blocks[i], ""); err != nil {
			continue
		}
		out = append(out, blocks[i])
	}
	return out
}

// Only return the uninterrupted prefix anchored at the requested hash.
// A later match cannot repair a missing or substituted predecessor.
func linkedBlockPrefix(blocks []HydratedBlock, expected string) []HydratedBlock {
	if canonicalHashHex(expected) == "" {
		return blocks[:0:0]
	}
	for i := range blocks {
		if err := bindReturnedBlock(&blocks[i], expected); err != nil {
			return blocks[:i:i]
		}
		if blocks[i].BoundWitness.Previous == nil || canonicalHashHex(*blocks[i].BoundWitness.Previous) == "" {
			return blocks[: i+1 : i+1]
		}
		expected = *blocks[i].BoundWitness.Previous
	}
	return blocks
}

// Only return the uninterrupted descending prefix anchored at expectedNumber
// whose blocks bind their committed payloads, link through previous hashes, and
// decrement height by 1 at each step.
func linkedBlockNumberPrefix(blocks []HydratedBlock, expectedNumber XL1BlockNumber) []HydratedBlock {
	if len(blocks) == 0 {
		return blocks
	}
	if err := bindReturnedBlock(&blocks[0], ""); err != nil || blocks[0].BoundWitness.Block != int64(expectedNumber) {
		return blocks[:0:0]
	}
	for i := 1; i < len(blocks); i++ {
		prev := blocks[i-1].BoundWitness
		if prev.Previous == nil || canonicalHashHex(*prev.Previous) == "" || prev.Block <= 0 {
			return blocks[:i:i]
		}
		if err := bindReturnedBlock(&blocks[i], *prev.Previous); err != nil {
			return blocks[:i:i]
		}
		if blocks[i].BoundWitness.Block != prev.Block-1 {
			return blocks[:i:i]
		}
	}
	return blocks
}
