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

func bindReturnedTransaction(tx *HydratedTransaction, requested string) error {
	if tx == nil || tx.BoundWitness == nil {
		return nil
	}
	computed, err := tx.BoundWitness.Hash()
	if err != nil {
		return fmt.Errorf("compute transaction hash: %w", err)
	}
	tx.Hash = computed
	if err := requireHashMatch("transaction", requested, computed); err != nil {
		return err
	}

	// The witness pins the transaction identity. Match each separately supplied
	// body to one signed root hash and schema, independent of response order.
	bw := tx.BoundWitness
	if len(bw.PayloadHashes) != len(tx.Payloads) || len(bw.PayloadSchemas) != len(tx.Payloads) {
		return fmt.Errorf("%w: inconsistent transaction payload counts", ErrHashMismatch)
	}
	type commitment struct{ hash, schema string }
	remaining := make(map[commitment]int, len(tx.Payloads))
	for i, h := range bw.PayloadHashes {
		remaining[commitment{canonicalHashHex(h), bw.PayloadSchemas[i]}]++
	}
	for i, p := range tx.Payloads {
		body, err := payload.ToAnyPayload(p)
		if err != nil {
			return fmt.Errorf("%w: invalid transaction payload %d", ErrHashMismatch, i)
		}
		h, err := payload.Hash(p)
		key := commitment{h, body.GetSchema()}
		if err != nil || remaining[key] == 0 {
			return fmt.Errorf("%w: uncommitted transaction payload %d", ErrHashMismatch, i)
		}
		remaining[key]--
	}
	return nil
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
