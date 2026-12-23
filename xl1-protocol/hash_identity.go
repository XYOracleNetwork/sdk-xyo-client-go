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

// Only return the uninterrupted prefix anchored at the requested hash.
// A later match cannot repair a missing or substituted predecessor.
func linkedBlockPrefix(blocks []HydratedBlock, expected string) []HydratedBlock {
	for i, block := range blocks {
		if block.BoundWitness == nil || !hashesEqual(block.Hash, expected) {
			return blocks[:i:i]
		}
		if block.BoundWitness.Previous == nil {
			return blocks[: i+1 : i+1]
		}
		expected = *block.BoundWitness.Previous
	}
	return blocks
}
