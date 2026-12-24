package xl1protocol

import (
	"errors"
	"fmt"
	"strings"

	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/account"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/boundwitness"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/payload"
)

const (
	// MaxTransactionDuration is the maximum permitted transaction window (exp - nbf) in blocks.
	MaxTransactionDuration = 10_000

	elevateScriptPrefix = "elevate|"
)

// ValidationError is a structured XL1 protocol validation error with a machine-readable Code
// (matching Android network.xyo.chain.protocol.validation.ValidationError).
type ValidationError struct {
	Code    string
	Message string
}

func (e ValidationError) Error() string {
	if e.Code == "" {
		return e.Message
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// BlockValidator validates an XL1 BlockBoundWitness and returns any ValidationErrors.
type BlockValidator func(block *BlockBoundWitness) []ValidationError

// TransactionValidator validates an XL1 TransactionBoundWitness and returns any ValidationErrors.
type TransactionValidator func(tx *TransactionBoundWitness) []ValidationError

// SignerValidator reports whether signer is authorized to sign a transfer on behalf of signee
// with optional transfer context.
type SignerValidator func(signer, signee string, ctx map[string]any) bool

// SelfSignerValidator authorizes a transfer only when the transaction signer matches transfer "from".
func SelfSignerValidator(signer, signee string, _ map[string]any) bool {
	ns, err1 := account.NormalizeAddress(signer)
	ne, err2 := account.NormalizeAddress(signee)
	return err1 == nil && err2 == nil && ns == ne
}

// BlockCumulativeBalanceValidator validates core XL1 block invariants (non-negative block number,
// chain presence, genesis vs non-genesis previous hash, and signer addresses).
func BlockCumulativeBalanceValidator(block *BlockBoundWitness) []ValidationError {
	if block == nil {
		return []ValidationError{{Code: "NIL_BLOCK", Message: "block bound witness is nil"}}
	}
	var errs []ValidationError
	if block.Block < 0 {
		errs = append(errs, ValidationError{Code: "INVALID_BLOCK_NUMBER", Message: fmt.Sprintf("block number must be non-negative: %d", block.Block)})
	}
	if strings.TrimSpace(string(block.Chain)) == "" {
		errs = append(errs, ValidationError{Code: "MISSING_CHAIN", Message: "block must specify a chain"})
	}
	if block.Block == 0 && block.Previous != nil && *block.Previous != "" {
		errs = append(errs, ValidationError{Code: "INVALID_GENESIS_PREVIOUS", Message: "genesis block (block 0) must not specify a previous hash"})
	}
	if block.Block > 0 {
		if block.Previous == nil || *block.Previous == "" {
			errs = append(errs, ValidationError{Code: "MISSING_PREVIOUS", Message: "non-genesis block must specify previous block hash"})
		} else if !isHex64(*block.Previous) {
			errs = append(errs, ValidationError{Code: "INVALID_PREVIOUS", Message: fmt.Sprintf("invalid previous block hash: %q", *block.Previous)})
		}
	}
	if len(block.Addresses) == 0 {
		errs = append(errs, ValidationError{Code: "MISSING_ADDRESSES", Message: "block must have at least one signer address"})
	}
	return errs
}

// TransactionDurationValidator validates nbf >= 0, exp >= 0, exp > nbf, and exp - nbf <= MaxTransactionDuration.
func TransactionDurationValidator(tx *TransactionBoundWitness) []ValidationError {
	if tx == nil {
		return []ValidationError{{Code: "NIL_TRANSACTION", Message: "transaction bound witness is nil"}}
	}
	var errs []ValidationError
	if tx.Nbf < 0 {
		errs = append(errs, ValidationError{Code: "INVALID_NBF", Message: fmt.Sprintf("nbf (not before block) must be non-negative: %d", tx.Nbf)})
	}
	if tx.Exp < 0 {
		errs = append(errs, ValidationError{Code: "INVALID_EXP", Message: fmt.Sprintf("exp (expiration block) must be non-negative: %d", tx.Exp)})
	}
	if tx.Exp <= tx.Nbf {
		errs = append(errs, ValidationError{Code: "INVALID_DURATION", Message: fmt.Sprintf("exp (%d) must be greater than nbf (%d)", tx.Exp, tx.Nbf)})
	} else if tx.Exp-tx.Nbf > MaxTransactionDuration {
		errs = append(errs, ValidationError{
			Code:    "INVALID_DURATION",
			Message: fmt.Sprintf("transaction duration (%d) exceeds maximum %d blocks", tx.Exp-tx.Nbf, MaxTransactionDuration),
		})
	}
	return errs
}

// TransactionFromValidator validates that from is a valid XYO address (legacy or quant)
// and that at least one signer address is present and matches from.
func TransactionFromValidator(tx *TransactionBoundWitness) []ValidationError {
	if tx == nil {
		return []ValidationError{{Code: "NIL_TRANSACTION", Message: "transaction bound witness is nil"}}
	}
	var errs []ValidationError
	var normFrom string
	if strings.TrimSpace(tx.From) == "" {
		errs = append(errs, ValidationError{Code: "MISSING_FROM", Message: "transaction must have a 'from' address"})
	} else {
		nf, err := account.NormalizeAddress(tx.From)
		if err != nil {
			errs = append(errs, ValidationError{Code: "INVALID_FROM", Message: fmt.Sprintf("invalid 'from' address format: %q", tx.From)})
		} else {
			normFrom = nf
		}
	}
	if len(tx.Addresses) == 0 {
		errs = append(errs, ValidationError{Code: "MISSING_ADDRESSES", Message: "transaction must have at least one signer address"})
	} else if normFrom != "" {
		foundFrom := false
		for _, a := range tx.Addresses {
			if na, err := account.NormalizeAddress(a); err == nil && na == normFrom {
				foundFrom = true
				break
			}
		}
		if !foundFrom {
			errs = append(errs, ValidationError{Code: "FROM_NOT_SIGNER", Message: fmt.Sprintf("'from' address %s must be present in transaction signer addresses", normFrom)})
		}
	}
	return errs
}

// TransactionGasValidator validates transaction fee hex formatting, gasLimit > 0, and total fee AttoXL1 range.
func TransactionGasValidator(tx *TransactionBoundWitness) []ValidationError {
	if tx == nil {
		return []ValidationError{{Code: "NIL_TRANSACTION", Message: "transaction bound witness is nil"}}
	}
	fees, err := tx.Fees.ToBigInt()
	if err != nil {
		return []ValidationError{{Code: "INVALID_FEES", Message: fmt.Sprintf("invalid fee hex format: %v", err)}}
	}
	var errs []ValidationError
	if fees.GasLimit.BigInt().Sign() <= 0 {
		errs = append(errs, ValidationError{Code: "INVALID_GAS_LIMIT", Message: "gasLimit must be positive"})
	}
	if _, err := NewAttoXL1(fees.Total()); err != nil {
		errs = append(errs, ValidationError{Code: "INVALID_FEES", Message: fmt.Sprintf("total transaction fee overflow: %v", err)})
	}
	return errs
}

// TransactionTransfersValidator validates payload hash/schema alignment and chain presence.
func TransactionTransfersValidator(tx *TransactionBoundWitness) []ValidationError {
	if tx == nil {
		return []ValidationError{{Code: "NIL_TRANSACTION", Message: "transaction bound witness is nil"}}
	}
	var errs []ValidationError
	if len(tx.PayloadHashes) != len(tx.PayloadSchemas) {
		errs = append(errs, ValidationError{
			Code:    "PAYLOAD_MISMATCH",
			Message: fmt.Sprintf("payload_hashes length (%d) must match payload_schemas length (%d)", len(tx.PayloadHashes), len(tx.PayloadSchemas)),
		})
	}
	if strings.TrimSpace(string(tx.Chain)) == "" {
		errs = append(errs, ValidationError{Code: "MISSING_CHAIN", Message: "transaction must specify a chain"})
	}
	return errs
}

// ValidateBlockWith runs cryptographic bound-witness validation plus the provided modular BlockValidators.
func ValidateBlockWith(block *BlockBoundWitness, validators ...BlockValidator) []ValidationError {
	if block == nil {
		return []ValidationError{{Code: "NIL_BLOCK", Message: "block bound witness is nil"}}
	}
	var out []ValidationError
	for _, err := range boundwitness.ValidateCore(&block.BoundWitness, block) {
		out = append(out, ValidationError{Code: "BOUND_WITNESS_INVALID", Message: err.Error()})
	}
	for _, v := range validators {
		if v != nil {
			out = append(out, v(block)...)
		}
	}
	return out
}

// ValidateTransactionWith runs cryptographic bound-witness validation plus the provided modular TransactionValidators.
func ValidateTransactionWith(tx *TransactionBoundWitness, validators ...TransactionValidator) []ValidationError {
	if tx == nil {
		return []ValidationError{{Code: "NIL_TRANSACTION", Message: "transaction bound witness is nil"}}
	}
	var out []ValidationError
	for _, err := range boundwitness.ValidateCore(&tx.BoundWitness, tx) {
		out = append(out, ValidationError{Code: "BOUND_WITNESS_INVALID", Message: err.Error()})
	}
	for _, v := range validators {
		if v != nil {
			out = append(out, v(tx)...)
		}
	}
	return out
}

// ValidateBlock validates an XL1 HydratedBlock structurally and cryptographically.
func ValidateBlock(hb *HydratedBlock) []error {
	if hb == nil || hb.BoundWitness == nil {
		return []error{errors.New("hydrated block or bound witness is nil")}
	}
	bw := hb.BoundWitness
	var errs []error
	for _, ve := range BlockCumulativeBalanceValidator(bw) {
		errs = append(errs, ve)
	}
	errs = append(errs, boundwitness.ValidateCore(&bw.BoundWitness, bw)...)
	errs = append(errs, validateHydratedPayloadsMatch(&bw.BoundWitness, anyPayloadSliceToAny(hb.Payloads))...)
	return errs
}

// ValidateTransaction validates an XL1 HydratedTransaction using SelfSignerValidator for transfer authorization.
func ValidateTransaction(ht *HydratedTransaction) []error {
	return ValidateTransactionWithSigners(ht, SelfSignerValidator)
}

// ValidateTransactionWithSigners validates an XL1 HydratedTransaction with custom transfer SignerValidators.
func ValidateTransactionWithSigners(ht *HydratedTransaction, signerValidators ...SignerValidator) []error {
	if ht == nil || ht.BoundWitness == nil {
		return []error{errors.New("hydrated transaction or bound witness is nil")}
	}
	tx := ht.BoundWitness
	var errs []error

	for _, ve := range TransactionFromValidator(tx) {
		errs = append(errs, ve)
	}
	for _, ve := range TransactionDurationValidator(tx) {
		errs = append(errs, ve)
	}
	for _, ve := range TransactionGasValidator(tx) {
		errs = append(errs, ve)
	}
	for _, ve := range TransactionTransfersValidator(tx) {
		errs = append(errs, ve)
	}

	var normTxFrom string
	if strings.TrimSpace(tx.From) != "" {
		if nf, err := account.NormalizeAddress(tx.From); err == nil {
			normTxFrom = nf
		}
	}

	for i, p := range ht.Payloads {
		if !anyPayloadMatchesCommittedHashes(p, tx.PayloadHashes) {
			continue
		}
		ap, err := payload.ToAnyPayload(p)
		if err != nil {
			errs = append(errs, fmt.Errorf("payload[%d]: %w", i, err))
			continue
		}
		if ap.GetSchema() == payload.SchemaTransfer {
			var tp TransferPayload
			if err := ap.DecodeInto(&tp); err != nil {
				errs = append(errs, fmt.Errorf("transfer payload[%d]: %w", i, err))
				continue
			}
			if strings.TrimSpace(tp.From) == "" {
				errs = append(errs, fmt.Errorf("transfer payload[%d] missing from address", i))
			} else if !account.IsAddress(tp.From) {
				errs = append(errs, fmt.Errorf("transfer payload[%d] invalid from address: %q", i, tp.From))
			} else if normTxFrom != "" {
				normTpFrom, _ := account.NormalizeAddress(tp.From)
				authorized := false
				for _, sv := range signerValidators {
					if sv != nil && sv(normTxFrom, normTpFrom, tp.Context) {
						authorized = true
						break
					}
				}
				if !authorized {
					errs = append(errs, fmt.Errorf("transfer payload[%d] from address %s is not authorized by transaction signer %s", i, normTpFrom, normTxFrom))
				}
			}
			for recipient, amt := range tp.Transfers {
				if !account.IsAddress(recipient) {
					errs = append(errs, fmt.Errorf("transfer payload[%d] invalid recipient: %q", i, recipient))
				}
				if _, err := AttoXL1FromHex(amt); err != nil {
					errs = append(errs, fmt.Errorf("transfer payload[%d] invalid hex amount for %s: %w", i, recipient, err))
				}
			}
		}
	}

	errs = append(errs, validateHydratedPayloadsMatch(&tx.BoundWitness, ht.Payloads)...)
	errs = append(errs, validateElevatedScripts(tx, ht.Payloads)...)
	errs = append(errs, boundwitness.ValidateCore(&tx.BoundWitness, tx)...)
	return errs
}

func indexPayloadsByRootHash(payloads []any) map[string]string {
	present := make(map[string]string, len(payloads))
	for _, p := range payloads {
		ap, err := payload.ToAnyPayload(p)
		if err != nil {
			continue
		}
		if h, err := payload.Hash(p); err == nil {
			present[h] = ap.GetSchema()
		}
	}
	return present
}

func validateHydratedPayloadsMatch(base *boundwitness.BoundWitness, payloads []any) []error {
	if len(base.PayloadHashes) == 0 {
		return nil
	}
	present := indexPayloadsByRootHash(payloads)
	var errs []error
	for i, h := range base.PayloadHashes {
		key := strings.ToLower(account.StripHexPrefix(h))
		gotSchema, ok := present[key]
		if !ok {
			errs = append(errs, fmt.Errorf("payload[%d] missing for committed hash %q", i, h))
			continue
		}
		if i < len(base.PayloadSchemas) && gotSchema != base.PayloadSchemas[i] {
			errs = append(errs, fmt.Errorf("payload[%d] schema mismatch: payload has %q, bound witness declares %q", i, gotSchema, base.PayloadSchemas[i]))
		}
	}
	return errs
}

func validateElevatedScripts(tx *TransactionBoundWitness, payloads []any) []error {
	if len(tx.Script) == 0 {
		return nil
	}
	committed := make(map[string]struct{}, len(tx.PayloadHashes))
	for _, h := range tx.PayloadHashes {
		committed[strings.ToLower(account.StripHexPrefix(h))] = struct{}{}
	}
	present := indexPayloadsByRootHash(payloads)
	var errs []error
	for i, op := range tx.Script {
		if !strings.HasPrefix(op, elevateScriptPrefix) {
			continue
		}
		target := strings.TrimPrefix(op, elevateScriptPrefix)
		if !isCanonicalHex64(target) {
			errs = append(errs, fmt.Errorf("script[%d] elevate target must be 64 lowercase hex chars, got %q", i, target))
			continue
		}
		if _, ok := committed[target]; !ok {
			errs = append(errs, fmt.Errorf("script[%d] elevate target %q is not committed in payload_hashes", i, target))
			continue
		}
		if _, ok := present[target]; !ok {
			errs = append(errs, fmt.Errorf("script[%d] elevate target %q is missing from hydrated payloads", i, target))
		}
	}
	return errs
}

func isHex64(s string) bool {
	clean := account.StripHexPrefix(strings.TrimSpace(s))
	if len(clean) != 64 {
		return false
	}
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isCanonicalHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func anyPayloadSliceToAny(in []payload.AnyPayload) []any {
	out := make([]any, len(in))
	for i, p := range in {
		out[i] = p
	}
	return out
}
