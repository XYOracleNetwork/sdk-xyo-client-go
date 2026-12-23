package xl1protocol

import (
	"errors"
	"fmt"
	"strings"

	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/account"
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

func bindReturnedTransaction(tx *HydratedTransaction, requested string) error {
	if tx == nil || tx.BoundWitness == nil {
		return nil
	}
	computed, err := tx.BoundWitness.Hash()
	if err != nil {
		return fmt.Errorf("compute transaction hash: %w", err)
	}
	tx.Hash = computed
	return requireHashMatch("transaction", requested, computed)
}

func filterHydratedBlocksByHash(blocks []HydratedBlock, requested string) []HydratedBlock {
	if canonicalHashHex(requested) == "" {
		return blocks
	}
	out := make([]HydratedBlock, 0, len(blocks))
	for _, b := range blocks {
		computed := b.Hash
		if computed == "" && b.BoundWitness != nil {
			if h, err := b.BoundWitness.Hash(); err == nil {
				computed = h
			}
		}
		if !hashesEqual(computed, requested) {
			continue
		}
		b.Hash = computed
		out = append(out, b)
	}
	return out
}
