package xl1protocol_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	xl1protocol "github.com/XYOracleNetwork/sdk-xyo-client-go/xl1-protocol"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/account"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/boundwitness"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/payload"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/xyotest"
)

func TestQualifiedBalanceWireValues(t *testing.T) {
	var vectors struct {
		Cases []struct {
			Wire    string `json:"wire_atto"`
			Decimal string `json:"decimal_atto"`
		} `json:"qualified_account_balances"`
	}
	if err := xyotest.LoadVectorFile("xl1-client", "rpc-methods.json", &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Cases) == 0 {
		t.Fatal("missing balance vectors")
	}
	for _, tc := range vectors.Cases {
		viewer := xl1protocol.NewAccountBalanceViewer(&stubRawTransport{fn: func() (json.RawMessage, error) {
			return json.Marshal([]any{map[string]string{"addr": tc.Wire}, xl1protocol.ChainQualification{}})
		}})
		got, err := viewer.QualifiedAccountBalances(context.Background(), []string{"addr"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got.Data["addr"].String() != tc.Decimal {
			t.Errorf("wire %s: got %s want %s", tc.Wire, got.Data["addr"].String(), tc.Decimal)
		}
	}
}

func TestSharedXL1Vectors(t *testing.T) {
	// 1. xl1-protocol/amounts.json
	var amtDoc struct {
		Formatting []struct {
			Atto                  string `json:"atto"`
			Places                int    `json:"places"`
			FullString            string `json:"full_string"`
			ShortString           string `json:"short_string"`
			ShortStringNoGrouping string `json:"short_string_no_grouping"`
		} `json:"formatting"`
	}
	if err := xyotest.LoadVectorFile("xl1-protocol", "amounts.json", &amtDoc); err != nil {
		t.Fatal(err)
	}
	for _, fc := range amtDoc.Formatting {
		bi, ok := new(big.Int).SetString(fc.Atto, 10)
		if !ok {
			t.Fatalf("bad atto %q", fc.Atto)
		}
		amt := xl1protocol.AmountFromAtto(bi)
		if fc.FullString != "" && amt.ToFullString(fc.Places) != fc.FullString {
			t.Errorf("ToFullString(%s): got %s want %s", fc.Atto, amt.ToFullString(fc.Places), fc.FullString)
		}
		if fc.ShortString != "" && amt.ToShortString() != fc.ShortString {
			t.Errorf("ToShortString(%s): got %s want %s", fc.Atto, amt.ToShortString(), fc.ShortString)
		}
		if fc.ShortStringNoGrouping != "" {
			cfg := xl1protocol.DefaultShiftedBigIntConfig()
			cfg.DisableGrouping = true
			if got := amt.Format(cfg); got != fc.ShortStringNoGrouping {
				t.Errorf("Format no grouping(%s): got %s want %s", fc.Atto, got, fc.ShortStringNoGrouping)
			}
		}
	}

	// 2. xl1-protocol/transactions-and-blocks.json
	var tbDoc struct {
		Transaction struct {
			SignerPrivateKey string          `json:"signer_private_key"`
			RecipientAddress string          `json:"recipient_address"`
			Chain            string          `json:"chain"`
			Nbf              int64           `json:"nbf"`
			Exp              int64           `json:"exp"`
			TransferAttoHex  string          `json:"transfer_atto_bare_hex"`
			DataHash         string          `json:"data_hash"`
			RootHash         string          `json:"root_hash"`
			WireTuple        json.RawMessage `json:"wire_tuple"`
		} `json:"transaction"`
		Block struct {
			SignerPrivateKey string          `json:"signer_private_key"`
			Chain            string          `json:"chain"`
			Block            int64           `json:"block"`
			Epoch            int64           `json:"epoch"`
			DataHash         string          `json:"data_hash"`
			RootHash         string          `json:"root_hash"`
			WireTuple        json.RawMessage `json:"wire_tuple"`
		} `json:"block"`
		StepSizes   []int64 `json:"step_sizes"`
		BlockRanges struct {
			Valid []struct {
				Key   string `json:"key"`
				Start int64  `json:"start"`
				End   int64  `json:"end"`
			} `json:"valid"`
			Invalid []string `json:"invalid"`
		} `json:"block_ranges"`
	}
	if err := xyotest.LoadVectorFile("xl1-protocol", "transactions-and-blocks.json", &tbDoc); err != nil {
		t.Fatal(err)
	}

	var txTuple xl1protocol.HydratedTransaction
	if err := json.Unmarshal(tbDoc.Transaction.WireTuple, &txTuple); err != nil {
		t.Fatalf("unmarshal transaction wire_tuple: %v", err)
	}
	if dh, err := txTuple.BoundWitness.DataHash(); err != nil || dh != tbDoc.Transaction.DataHash {
		t.Fatalf("tx dataHash: got %s err=%v want %s", dh, err, tbDoc.Transaction.DataHash)
	}
	if rh, err := txTuple.BoundWitness.Hash(); err != nil || rh != tbDoc.Transaction.RootHash {
		t.Fatalf("tx rootHash: got %s err=%v want %s", rh, err, tbDoc.Transaction.RootHash)
	}
	if errs := xl1protocol.ValidateTransaction(&txTuple); len(errs) != 0 {
		t.Fatalf("ValidateTransaction vector failed: %v", errs)
	}

	// Deterministically reconstruct identical transaction via TransactionBuilder
	txSigner, err := account.AccountFromPrivateKeyHex(tbDoc.Transaction.SignerPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	tp := xl1protocol.NewTransferPayload(
		txSigner.Address(),
		map[string]string{tbDoc.Transaction.RecipientAddress: tbDoc.Transaction.TransferAttoHex},
		nil,
	)
	rebuiltTx, err := xl1protocol.NewTransactionBuilder().
		Chain(xl1protocol.ChainID(tbDoc.Transaction.Chain)).
		Fees(xl1protocol.DefaultTransactionFees()).
		Range(xl1protocol.XL1BlockNumber(tbDoc.Transaction.Nbf), xl1protocol.XL1BlockNumber(tbDoc.Transaction.Exp)).
		Signer(txSigner).
		Payload(tp).
		Build()
	if err != nil {
		t.Fatalf("rebuild tx vector: %v", err)
	}
	if dh, _ := rebuiltTx.BoundWitness.DataHash(); dh != tbDoc.Transaction.DataHash {
		t.Fatalf("rebuilt tx dataHash: got %s want %s", dh, tbDoc.Transaction.DataHash)
	}
	if rebuiltTx.Hash != tbDoc.Transaction.RootHash {
		t.Fatalf("rebuilt tx rootHash: got %s want %s", rebuiltTx.Hash, tbDoc.Transaction.RootHash)
	}

	var blkTuple xl1protocol.HydratedBlock
	if err := json.Unmarshal(tbDoc.Block.WireTuple, &blkTuple); err != nil {
		t.Fatalf("unmarshal block wire_tuple: %v", err)
	}
	if blkTuple.BoundWitness.BlockNumber() != xl1protocol.XL1BlockNumber(tbDoc.Block.Block) {
		t.Fatalf("BlockNumber mismatch: %d", blkTuple.BoundWitness.BlockNumber())
	}
	if dh, err := blkTuple.BoundWitness.DataHash(); err != nil || dh != tbDoc.Block.DataHash {
		t.Fatalf("block dataHash: got %s err=%v want %s", dh, err, tbDoc.Block.DataHash)
	}
	if rh, err := blkTuple.BoundWitness.Hash(); err != nil || rh != tbDoc.Block.RootHash {
		t.Fatalf("block rootHash: got %s err=%v want %s", rh, err, tbDoc.Block.RootHash)
	}
	if ep := xl1protocol.EpochOfBlock(&blkTuple); ep == nil || *ep != tbDoc.Block.Epoch {
		t.Fatalf("EpochOfBlock mismatch: %v", ep)
	}
	if errs := xl1protocol.ValidateBlock(&blkTuple); len(errs) != 0 {
		t.Fatalf("ValidateBlock vector failed: %v", errs)
	}

	if len(tbDoc.StepSizes) != len(xl1protocol.StepSizesValues) {
		t.Fatal("incomplete step sizes")
	}
	for i, want := range tbDoc.StepSizes {
		got, err := xl1protocol.StepSize(i)
		if err != nil || got != want {
			t.Errorf("StepSize(%d): got %d err=%v want %d", i, got, err, want)
		}
	}
	for _, vr := range tbDoc.BlockRanges.Valid {
		r, err := xl1protocol.ParseBlockRange(vr.Key)
		if err != nil || int64(r.Start) != vr.Start || int64(r.End) != vr.End || r.Key() != vr.Key {
			t.Errorf("ParseBlockRange(%q): %+v err=%v", vr.Key, r, err)
		}
	}
	for _, bad := range tbDoc.BlockRanges.Invalid {
		if _, err := xl1protocol.ParseBlockRange(bad); err == nil {
			t.Errorf("ParseBlockRange(%q) expected error", bad)
		}
	}

	// 3. xl1-client/rpc-methods.json
	var rpcDoc struct {
		ErrorCodes map[string]int `json:"jsonrpc_error_codes"`
		LargeAtto  string         `json:"large_integer_precision_atto"`
		Methods    []string       `json:"standard_rpc_methods"`
	}
	if err := xyotest.LoadVectorFile("xl1-client", "rpc-methods.json", &rpcDoc); err != nil {
		t.Fatal(err)
	}
	if rpcDoc.ErrorCodes["parse_error"] != xl1protocol.RPCErrParseError ||
		rpcDoc.ErrorCodes["invalid_request"] != xl1protocol.RPCErrInvalidRequest ||
		rpcDoc.ErrorCodes["method_not_found"] != xl1protocol.RPCErrMethodNotFound ||
		rpcDoc.ErrorCodes["invalid_params"] != xl1protocol.RPCErrInvalidParams ||
		rpcDoc.ErrorCodes["internal_error"] != xl1protocol.RPCErrInternalError {
		t.Fatalf("JSON-RPC error codes mismatch: %+v", rpcDoc.ErrorCodes)
	}
	large, err := xl1protocol.AttoXL1FromString(rpcDoc.LargeAtto)
	if err != nil || large.String() != rpcDoc.LargeAtto {
		t.Fatalf("large integer precision mismatch: %s err=%v", large.String(), err)
	}
	goMethods := append([]string(nil), xl1protocol.StandardRPCMethods...)
	wantMethods := append([]string(nil), rpcDoc.Methods...)
	sort.Strings(goMethods)
	sort.Strings(wantMethods)
	if !reflect.DeepEqual(goMethods, wantMethods) {
		t.Fatalf("StandardRPCMethods mismatch:\n got  %v\n want %v", goMethods, wantMethods)
	}
}

func TestDenominationsAmountTypesAndPayloadsCoverage(t *testing.T) {
	// Denominations edge branches
	if xl1protocol.AttoConvertFactor(0).Int64() != 1 {
		t.Fatal("AttoConvertFactor(0) must be 1")
	}
	if xl1protocol.MaxValueForPlaces(40).Int64() != 0 {
		t.Fatal("MaxValueForPlaces(40) must be 0")
	}
	if a, err := xl1protocol.NewAttoXL1(nil); err != nil || a.String() != "0" {
		t.Fatalf("NewAttoXL1(nil): %v %v", a, err)
	}
	var zeroAtto xl1protocol.AttoXL1
	if zeroAtto.BigInt().Sign() != 0 {
		t.Fatal("zero AttoXL1.BigInt must be 0")
	}
	a10, _ := xl1protocol.NewAttoXL1Int64(10)
	a3, _ := xl1protocol.NewAttoXL1Int64(3)
	if sum, err := a10.Add(a3); err != nil || sum.String() != "13" {
		t.Fatalf("AttoXL1.Add: %v %v", sum, err)
	}
	if diff, err := a10.Sub(a3); err != nil || diff.String() != "7" {
		t.Fatalf("AttoXL1.Sub: %v %v", diff, err)
	}
	if _, err := a3.Sub(a10); err == nil {
		t.Fatal("AttoXL1.Sub negative must fail")
	}

	for _, bad := range []string{"", "0x", "0xzz", "not-a-num"} {
		if _, err := xl1protocol.AttoXL1FromString(bad); err == nil {
			t.Errorf("AttoXL1FromString(%q) expected error", bad)
		}
	}
	if _, err := xl1protocol.AttoXL1FromHex(""); err == nil {
		t.Fatal("empty hex AttoXL1 must fail")
	}
	if _, err := xl1protocol.AttoXL1FromHex("zz"); err == nil {
		t.Fatal("invalid hex AttoXL1 must fail")
	}

	// AttoXL1.UnmarshalJSON edge branches
	var ua xl1protocol.AttoXL1
	if err := json.Unmarshal([]byte(`null`), &ua); err != nil || ua.String() != "0" {
		t.Fatalf("UnmarshalJSON null: %v %v", ua, err)
	}
	if err := json.Unmarshal([]byte(`12345`), &ua); err != nil || ua.String() != "12345" {
		t.Fatalf("UnmarshalJSON number: %v %v", ua, err)
	}
	if err := json.Unmarshal([]byte(`"bad"`), &ua); err == nil {
		t.Fatal("UnmarshalJSON bad string must fail")
	}
	if err := json.Unmarshal([]byte(`{}`), &ua); err == nil {
		t.Fatal("UnmarshalJSON object must fail")
	}
	if err := json.Unmarshal([]byte(`-5`), &ua); err == nil {
		t.Fatal("UnmarshalJSON negative number must fail")
	}
	if err := ua.UnmarshalJSON([]byte(`"unterminated`)); err == nil {
		t.Fatal("UnmarshalJSON malformed string must fail")
	}

	// All 6 non-atto denomination constructors, ToAtto, and safeBigInt(nil)
	var zeroFemto xl1protocol.FemtoXL1
	if zeroFemto.BigInt().Sign() != 0 {
		t.Fatal("zero FemtoXL1 must be 0")
	}
	if f, err := xl1protocol.NewFemtoXL1(big.NewInt(2)); err != nil || f.ToAtto().String() != "2000" {
		t.Fatalf("FemtoXL1: %v %v", f, err)
	}
	if p, err := xl1protocol.NewPicoXL1(big.NewInt(2)); err != nil || p.ToAtto().String() != "2000000" {
		t.Fatalf("PicoXL1: %v %v", p, err)
	}
	if n, err := xl1protocol.NewNanoXL1(big.NewInt(2)); err != nil || n.ToAtto().String() != "2000000000" {
		t.Fatalf("NanoXL1: %v %v", n, err)
	}
	if u, err := xl1protocol.NewMicroXL1(big.NewInt(2)); err != nil || u.ToAtto().String() != "2000000000000" {
		t.Fatalf("MicroXL1: %v %v", u, err)
	}
	if m, err := xl1protocol.NewMilliXL1(big.NewInt(2)); err != nil || m.ToAtto().String() != "2000000000000000" {
		t.Fatalf("MilliXL1: %v %v", m, err)
	}
	if x, err := xl1protocol.NewXL1(big.NewInt(2)); err != nil || x.ToAtto().String() != "2000000000000000000" {
		t.Fatalf("XL1: %v %v", x, err)
	}

	// ShiftedBigInt & XL1Amount formatting & constructors
	sZeroPlaces := xl1protocol.NewShiftedBigInt(big.NewInt(-12345), xl1protocol.ShiftedBigIntConfig{Places: 0})
	if sZeroPlaces.ToFullString() != "-12345" || sZeroPlaces.ToShortString() != "-12,345" {
		t.Fatalf("ShiftedBigInt places=0 mismatch: full=%s short=%s", sZeroPlaces.ToFullString(), sZeroPlaces.ToShortString())
	}
	sNeg := xl1protocol.NewShiftedBigInt(big.NewInt(-1500), xl1protocol.ShiftedBigIntConfig{
		Places: 3, MaxDecimal: 5, MinDecimals: -1,
	})
	if sNeg.ToFullString() != "-1.500" || sNeg.ToShortString() != "-1.5" {
		t.Fatalf("ShiftedBigInt neg mismatch: full=%s short=%s", sNeg.ToFullString(), sNeg.ToShortString())
	}
	sMaxZero := xl1protocol.NewShiftedBigInt(big.NewInt(123456000), xl1protocol.ShiftedBigIntConfig{
		Places: 3, MaxDecimal: 0, MinDecimals: 0,
	})
	if sMaxZero.ToShortString() != "123,456" {
		t.Fatalf("ShiftedBigInt maxDec=0: got %s", sMaxZero.ToShortString())
	}
	sNoFrac := xl1protocol.NewShiftedBigInt(big.NewInt(5000), xl1protocol.ShiftedBigIntConfig{
		Places: 3, MaxDecimal: 3, MinDecimals: 0,
	})
	if sNoFrac.ToShortString() != "5" {
		t.Fatalf("ShiftedBigInt empty frac: got %s", sNoFrac.ToShortString())
	}
	sClampMin := xl1protocol.NewShiftedBigInt(big.NewInt(1500), xl1protocol.ShiftedBigIntConfig{
		Places: 3, MaxDecimal: 1, MinDecimals: 5,
	})
	if sClampMin.ToShortString() != "1.5" {
		t.Fatalf("ShiftedBigInt minDec>len: got %s", sClampMin.ToShortString())
	}

	over := new(big.Int).Add(xl1protocol.MaxValueForPlaces(0), big.NewInt(10))
	if xl1protocol.AmountFromAtto(over).Atto().Cmp(xl1protocol.AmountFromAtto(xl1protocol.MaxValueForPlaces(0)).Atto()) != 0 {
		t.Fatal("AmountFromAtto overflow clamp mismatch")
	}
	if xl1protocol.AmountFromAttoValue(a10).Atto().String() != "10" {
		t.Fatal("AmountFromAttoValue mismatch")
	}
	if xl1protocol.AmountFromPlaces(nil, 3).Atto().String() != "0" {
		t.Fatal("AmountFromPlaces nil must be 0")
	}
	if xl1protocol.AmountFromFemto(big.NewInt(1)).Femto().String() != "1" ||
		xl1protocol.AmountFromPico(big.NewInt(1)).Pico().String() != "1" ||
		xl1protocol.AmountFromNano(big.NewInt(1)).Nano().String() != "1" ||
		xl1protocol.AmountFromMicro(big.NewInt(1)).Micro().String() != "1" ||
		xl1protocol.AmountFromMilli(big.NewInt(1)).Milli().String() != "1" {
		t.Fatal("AmountFrom* denomination round-trip mismatch")
	}
	if xl1protocol.AmountFromXL1(big.NewInt(1)).String() != "1.0" {
		t.Fatal("XL1Amount.String mismatch")
	}

	// AmountFromString edge cases
	for _, bad := range []string{"", "-1", "1.2.3", "abc", "1.xyz"} {
		if _, err := xl1protocol.AmountFromString(bad, xl1protocol.PlacesXL1); err == nil {
			t.Errorf("AmountFromString(%q) expected error", bad)
		}
	}
	if a, err := xl1protocol.AmountFromString(".5", 3); err != nil || a.Atto().String() != "500" {
		t.Fatalf("AmountFromString('.5', 3): %v %v", a, err)
	}
	if a, err := xl1protocol.AmountFromString("1.99999", 2); err != nil || a.Atto().String() != "199" {
		t.Fatalf("AmountFromString truncation: %v %v", a, err)
	}
	if a, err := xl1protocol.AmountFromString("42.99", 0); err != nil || a.Atto().String() != "42" {
		t.Fatalf("AmountFromString places=0: %v %v", a, err)
	}

	// ParseFlexibleAtto across all types
	flexInputs := []any{a10, big.NewInt(10), json.Number("10"), "10", float64(10), int64(10), int(10), uint(10)}
	for _, in := range flexInputs {
		got, err := xl1protocol.ParseFlexibleAtto(in)
		if err != nil || got.String() != "10" {
			t.Errorf("ParseFlexibleAtto(%T): got %v err=%v", in, got, err)
		}
	}

	// ParseBlockRange second-part parse error
	if _, err := xl1protocol.ParseBlockRange("10|bad"); err == nil {
		t.Fatal("ParseBlockRange('10|bad') must fail")
	}

	// Elevatable payload constructors
	csi := xl1protocol.NewChainStakeIntentPayload("addr", "100")
	hp := xl1protocol.NewHashPayload(strings.Repeat("ab", 32))
	scp := xl1protocol.NewStepCompletePayload(1, 10)
	if csi.GetSchema() != payload.SchemaChainStakeIntent || hp.GetSchema() != payload.SchemaHash || scp.GetSchema() != payload.SchemaStepComplete {
		t.Fatal("elevatable payload schemas mismatch")
	}
}

type failingSigner struct {
	account.Account
	err error
}

func (f failingSigner) Sign([]byte) ([]byte, error) { return nil, f.err }

type badAddrSigner struct {
	account.Account
}

func (badAddrSigner) Address() string { return "not-valid" }

func TestBlockTransactionWrappersAndValidationCoverage(t *testing.T) {
	// BlockBoundWitness & HydratedBlock JSON edge branches
	prev := strings.Repeat("11", 32)
	blk := &xl1protocol.BlockBoundWitness{
		BoundWitness: boundwitness.BoundWitness{
			Schema:         payload.SchemaBoundWitness,
			Addresses:      []string{},
			PreviousHashes: []*string{},
			PayloadHashes:  []string{},
			PayloadSchemas: []string{},
			Extra:          map[string]any{"customBlockField": "keep"},
		},
		Block:    1,
		Chain:    "c5fe2e6f6841cbab12d8c0618be2df8c6156cc44",
		Previous: &prev,
	}
	blkBytes, err := json.Marshal(blk)
	if err != nil {
		t.Fatal(err)
	}
	var blkRT xl1protocol.BlockBoundWitness
	if err := json.Unmarshal(blkBytes, &blkRT); err != nil || blkRT.Extra["customBlockField"] != "keep" {
		t.Fatalf("BlockBoundWitness Extra round-trip: %+v err=%v", blkRT.Extra, err)
	}
	badBlk := *blk
	badBlk.Extra = map[string]any{"bad": math.NaN()}
	if _, err := json.Marshal(badBlk); err == nil {
		t.Fatal("BlockBoundWitness NaN Extra must fail")
	}
	if err := json.Unmarshal([]byte(`"not-obj"`), &blkRT); err == nil {
		t.Fatal("BlockBoundWitness non-obj must fail")
	}
	if err := json.Unmarshal([]byte(`{"block":"not-int"}`), &blkRT); err == nil {
		t.Fatal("BlockBoundWitness bad block type must fail")
	}

	hbNilPayloads := xl1protocol.HydratedBlock{BoundWitness: blk}
	hbBytes, err := json.Marshal(hbNilPayloads)
	if err != nil {
		t.Fatal(err)
	}
	var hbRT xl1protocol.HydratedBlock
	if err := json.Unmarshal(hbBytes, &hbRT); err != nil {
		t.Fatal(err)
	}
	// StoredHash round-trips on the bound witness but must not become HydratedBlock.Hash.
	spoofedBlkHash := strings.Repeat("aa", 32)
	storedBlkJSON := `[{"schema":"network.xyo.boundwitness","block":0,"chain":"c5fe2e6f6841cbab12d8c0618be2df8c6156cc44","previous":null,"addresses":[],"previous_hashes":[],"payload_hashes":[],"payload_schemas":[],"_hash":"` + spoofedBlkHash + `"},[]]`
	if err := json.Unmarshal([]byte(storedBlkJSON), &hbRT); err != nil {
		t.Fatalf("HydratedBlock StoredHash unmarshal: %v", err)
	}
	if hbRT.BoundWitness == nil || hbRT.BoundWitness.StoredHash != spoofedBlkHash {
		t.Fatalf("HydratedBlock StoredHash field must round-trip: %+v", hbRT.BoundWitness)
	}
	if hbRT.Hash == spoofedBlkHash {
		t.Fatal("HydratedBlock.Hash must not trust unsigned _hash")
	}
	if computed, err := hbRT.BoundWitness.Hash(); err != nil || hbRT.Hash != computed {
		t.Fatalf("HydratedBlock.Hash must be computed: got %s want %s err=%v", hbRT.Hash, computed, err)
	}
	for _, bad := range []string{`not-json`, `[{}]`, `["bad",[]]`, `[{},"bad"]`} {
		if err := json.Unmarshal([]byte(bad), &hbRT); err == nil {
			t.Errorf("HydratedBlock.UnmarshalJSON(%s) expected error", bad)
		}
	}

	// EpochOfBlock edge branches
	if xl1protocol.EpochOfBlock(nil) != nil {
		t.Fatal("EpochOfBlock(nil) must be nil")
	}
	if xl1protocol.EpochOfBlock(&xl1protocol.HydratedBlock{BoundWitness: blk}) != nil {
		t.Fatal("EpochOfBlock without epoch must be nil")
	}
	epVal := int64(1700000000000)
	blkWithEpoch := *blk
	blkWithEpoch.Epoch = &epVal
	if got := xl1protocol.EpochOfBlock(&xl1protocol.HydratedBlock{BoundWitness: &blkWithEpoch}); got == nil || *got != epVal {
		t.Fatalf("EpochOfBlock $epoch fallback: %v", got)
	}

	// TransactionFeesHex.ToBigInt error branches
	validFees := xl1protocol.DefaultTransactionFees().ToHex()
	for name, f := range map[string]xl1protocol.TransactionFeesHex{
		"base":     {Base: "zz", GasLimit: validFees.GasLimit, GasPrice: validFees.GasPrice, Priority: validFees.Priority},
		"gasLimit": {Base: validFees.Base, GasLimit: "zz", GasPrice: validFees.GasPrice, Priority: validFees.Priority},
		"gasPrice": {Base: validFees.Base, GasLimit: validFees.GasLimit, GasPrice: "zz", Priority: validFees.Priority},
		"priority": {Base: validFees.Base, GasLimit: validFees.GasLimit, GasPrice: validFees.GasPrice, Priority: "zz"},
	} {
		if _, err := f.ToBigInt(); err == nil {
			t.Errorf("ToBigInt invalid %s expected error", name)
		}
	}

	// TransactionBoundWitness & HydratedTransaction JSON edge branches
	txBW := &xl1protocol.TransactionBoundWitness{
		BoundWitness: boundwitness.BoundWitness{
			Schema: payload.SchemaBoundWitness,
			Extra:  map[string]any{"customTxField": "keep"},
		},
		Chain: "c5fe2e6f6841cbab12d8c0618be2df8c6156cc44",
		Fees:  validFees,
	}
	txBytes, err := json.Marshal(txBW)
	if err != nil {
		t.Fatal(err)
	}
	var txBWRT xl1protocol.TransactionBoundWitness
	if err := json.Unmarshal(txBytes, &txBWRT); err != nil || txBWRT.Extra["customTxField"] != "keep" {
		t.Fatalf("TransactionBoundWitness Extra round-trip: %+v err=%v", txBWRT.Extra, err)
	}
	badTxBW := *txBW
	badTxBW.Extra = map[string]any{"bad": math.NaN()}
	if _, err := json.Marshal(badTxBW); err == nil {
		t.Fatal("TransactionBoundWitness NaN Extra must fail")
	}
	if err := json.Unmarshal([]byte(`"not-obj"`), &txBWRT); err == nil {
		t.Fatal("TransactionBoundWitness non-obj must fail")
	}
	if err := json.Unmarshal([]byte(`{"nbf":"not-int"}`), &txBWRT); err == nil {
		t.Fatal("TransactionBoundWitness bad nbf type must fail")
	}

	htNil := xl1protocol.HydratedTransaction{BoundWitness: txBW}
	if b, err := json.Marshal(htNil); err != nil || !strings.HasSuffix(string(b), ",[]]") {
		t.Fatalf("HydratedTransaction nil payloads marshal: %s err=%v", string(b), err)
	}
	var htRT xl1protocol.HydratedTransaction
	spoofedTxHash := strings.Repeat("bb", 32)
	storedTxJSON := `[{"schema":"network.xyo.boundwitness","from":"5e7a847447e7fec41011ae7d32d768f86605ba03","chain":"c5fe2e6f6841cbab12d8c0618be2df8c6156cc44","nbf":1,"exp":2,"fees":{"base":"0","gasLimit":"1","gasPrice":"0","priority":"0"},"addresses":[],"previous_hashes":[],"payload_hashes":[],"payload_schemas":[],"_hash":"` + spoofedTxHash + `"},[]]`
	if err := json.Unmarshal([]byte(storedTxJSON), &htRT); err != nil {
		t.Fatalf("HydratedTransaction StoredHash unmarshal: %v", err)
	}
	if htRT.BoundWitness == nil || htRT.BoundWitness.StoredHash != spoofedTxHash {
		t.Fatalf("HydratedTransaction StoredHash field must round-trip: %+v", htRT.BoundWitness)
	}
	if htRT.Hash == spoofedTxHash {
		t.Fatal("HydratedTransaction.Hash must not trust unsigned _hash")
	}
	if computed, err := htRT.BoundWitness.Hash(); err != nil || htRT.Hash != computed {
		t.Fatalf("HydratedTransaction.Hash must be computed: got %s want %s err=%v", htRT.Hash, computed, err)
	}
	for _, bad := range []string{`not-json`, `[{}]`, `["bad",[]]`, `[{},"bad"]`} {
		if err := json.Unmarshal([]byte(bad), &htRT); err == nil {
			t.Errorf("HydratedTransaction.UnmarshalJSON(%s) expected error", bad)
		}
	}

	// Dual-algorithm TransactionBuilder, Wrappers & Validation coverage
	for _, alg := range xyotest.TestAccountAlgorithms {
		t.Run(string(alg), func(t *testing.T) {
			xyotest.UseAlgorithm(t, alg)
			a1, err := xyotest.RandomAccount()
			if err != nil {
				t.Fatal(err)
			}
			a2, err := xyotest.RandomAccount()
			if err != nil {
				t.Fatal(err)
			}
			chain := xl1protocol.ChainID("c5fe2e6f6841cbab12d8c0618be2df8c6156cc44")
			fees := xl1protocol.DefaultTransactionFees()
			tp := xl1protocol.NewTransferPayload(a1.Address(), map[string]string{a2.Address(): "de0b6b3a7640000"}, nil)

			// Builder happy path with Payloads, Script (with duplicate), Timestamp
			ht, err := xl1protocol.NewTransactionBuilder().
				Chain(chain).
				Fees(fees).
				Range(10, 20).
				From(a1.Address()).
				Signers(a1).
				Payloads(tp).
				Script("custom|op").
				Script("custom|op").
				Timestamp(1700000000000).
				Build()
			if err != nil {
				t.Fatalf("TransactionBuilder.Build: %v", err)
			}
			if errs := xl1protocol.ValidateTransaction(ht); len(errs) != 0 {
				t.Fatalf("ValidateTransaction failed: %v", errs)
			}

			// Builder error branches
			if _, err := xl1protocol.NewTransactionBuilder().Build(); err == nil {
				t.Fatal("missing chain must fail")
			}
			if _, err := xl1protocol.NewTransactionBuilder().Chain(chain).Build(); err == nil {
				t.Fatal("missing fees must fail")
			}
			if _, err := xl1protocol.NewTransactionBuilder().Chain(chain).Fees(fees).Build(); err == nil {
				t.Fatal("missing range must fail")
			}
			if _, err := xl1protocol.NewTransactionBuilder().Chain(chain).Fees(fees).Range(-1, 10).Build(); err == nil {
				t.Fatal("negative nbf must fail")
			}
			if _, err := xl1protocol.NewTransactionBuilder().Chain(chain).Fees(fees).Range(10, 10).Build(); err == nil {
				t.Fatal("exp <= nbf must fail")
			}
			if _, err := xl1protocol.NewTransactionBuilder().Chain(chain).Fees(fees).Range(0, xl1protocol.MaxTransactionDuration+1).Build(); err == nil {
				t.Fatal("duration > MaxTransactionDuration must fail")
			}
			zeroGasFees := fees
			zeroGasFees.GasLimit, _ = xl1protocol.NewAttoXL1Int64(0)
			if _, err := xl1protocol.NewTransactionBuilder().Chain(chain).Fees(zeroGasFees).Range(1, 2).Build(); err == nil {
				t.Fatal("zero gasLimit must fail")
			}
			maxAtto, _ := xl1protocol.NewAttoXL1(xl1protocol.MaxValueForPlaces(0))
			overflowFees := fees
			overflowFees.Base = maxAtto
			if _, err := xl1protocol.NewTransactionBuilder().Chain(chain).Fees(overflowFees).Range(1, 2).Build(); err == nil {
				t.Fatal("total fee overflow must fail")
			}
			if _, err := xl1protocol.NewTransactionBuilder().Chain(chain).Fees(fees).Range(1, 2).Build(); err == nil {
				t.Fatal("missing from and signers must fail")
			}
			if _, err := xl1protocol.NewTransactionBuilder().Chain(chain).Fees(fees).Range(1, 2).From("bad-addr").Build(); err == nil {
				t.Fatal("invalid from must fail")
			}
			if _, err := xl1protocol.NewTransactionBuilder().Chain(chain).Fees(fees).Range(1, 2).Signer(a1).Payload("not-an-obj").Build(); err == nil {
				t.Fatal("non-object payload must fail")
			}
			if _, err := xl1protocol.NewTransactionBuilder().Chain(chain).Fees(fees).Range(1, 2).Signer(a1).Payload(map[string]any{"schema": "BAD"}).Build(); err == nil {
				t.Fatal("bad schema payload must fail")
			}
			if _, err := xl1protocol.NewTransactionBuilder().Chain(chain).Fees(fees).Range(1, 2).Signer(a1).Payload(map[string]any{"schema": "network.xyo.test", "nan": math.NaN()}).Build(); err == nil {
				t.Fatal("NaN payload must fail")
			}
			if _, err := xl1protocol.NewTransactionBuilder().Chain(chain).Fees(fees).Range(1, 2).Signers(a1, a1).Build(); err == nil {
				t.Fatal("duplicate signer must fail")
			}
			if _, err := xl1protocol.NewTransactionBuilder().Chain(chain).Fees(fees).Range(1, 2).Signer(badAddrSigner{Account: a1}).Build(); err == nil {
				t.Fatal("bad signer address must fail")
			}
			// Atomic rollback on second signer failure
			prevBefore := a1.PreviousHashHex()
			if _, err := xl1protocol.NewTransactionBuilder().Chain(chain).Fees(fees).Range(1, 2).
				Signers(a1, failingSigner{Account: a2, err: errors.New("sign err")}).Build(); err == nil {
				t.Fatal("failing second signer must fail")
			}
			prevAfter := a1.PreviousHashHex()
			if (prevBefore == nil) != (prevAfter == nil) || (prevBefore != nil && *prevBefore != *prevAfter) {
				t.Fatal("first signer previousHash was not rolled back")
			}

			// Wrappers full coverage
			aw := xl1protocol.WrapAddress(a1.Address())
			if aw.Raw() != a1.Address() || !aw.IsValid() {
				t.Fatal("AddressWrapper mismatch")
			}
			if b, err := aw.Bytes(); err != nil || len(b) != 20 {
				t.Fatalf("AddressWrapper.Bytes: %v %v", b, err)
			}
			fw := xl1protocol.WrapFees(fees)
			if fw.Base().Cmp(fees.Base) != 0 || fw.GasLimit().Cmp(fees.GasLimit) != 0 ||
				fw.GasPrice().Cmp(fees.GasPrice) != 0 || fw.Priority().Cmp(fees.Priority) != 0 ||
				!strings.Contains(fw.String(), "Fees(") {
				t.Fatal("FeesWrapper getters/String mismatch")
			}
			neg := big.NewInt(-1)
			pos := big.NewInt(1)
			if _, err := xl1protocol.FeesWrapperFromBigInts(neg, pos, pos, pos); err == nil {
				t.Fatal("negative base fee must fail")
			}
			if _, err := xl1protocol.FeesWrapperFromBigInts(pos, neg, pos, pos); err == nil {
				t.Fatal("negative gasLimit must fail")
			}
			if _, err := xl1protocol.FeesWrapperFromBigInts(pos, pos, neg, pos); err == nil {
				t.Fatal("negative gasPrice must fail")
			}
			if _, err := xl1protocol.FeesWrapperFromBigInts(pos, pos, pos, neg); err == nil {
				t.Fatal("negative priority must fail")
			}

			txw := xl1protocol.WrapTransaction(ht)
			if len(txw.Payloads()) != 1 || txw.From() != a1.Address() || txw.Chain() != chain ||
				txw.Nbf() != 10 || txw.Exp() != 20 || !txw.IsValidAt(15) || txw.IsExpiredAt(15) || !txw.IsExpiredAt(20) {
				t.Fatal("HydratedTransactionWrapper getters mismatch")
			}
			if wf, err := txw.Fees(); err != nil || wf.Base().Cmp(fees.Base) != 0 {
				t.Fatalf("HydratedTransactionWrapper.Fees: %v %v", wf, err)
			}
			nilTxW := xl1protocol.WrapTransaction(nil)
			if nilTxW.BoundWitness() != nil || nilTxW.Payloads() != nil || nilTxW.From() != "" ||
				nilTxW.Chain() != "" || nilTxW.Nbf() != 0 || nilTxW.Exp() != 0 ||
				!nilTxW.IsExpiredAt(0) || nilTxW.IsValidAt(0) {
				t.Fatal("nil HydratedTransactionWrapper mismatch")
			}
			if _, err := nilTxW.Fees(); err == nil {
				t.Fatal("nil HydratedTransactionWrapper.Fees must fail")
			}
			badFeesTx := &xl1protocol.HydratedTransaction{BoundWitness: &xl1protocol.TransactionBoundWitness{Fees: xl1protocol.TransactionFeesHex{Base: "zz"}}}
			if _, err := xl1protocol.WrapTransaction(badFeesTx).Fees(); err == nil {
				t.Fatal("invalid fees hex in wrapper must fail")
			}

			// ValidationError & all modular validators + ValidateBlockWith/ValidateTransactionWith
			if (xl1protocol.ValidationError{Message: "plain"}).Error() != "plain" {
				t.Fatal("ValidationError empty code mismatch")
			}
			if (xl1protocol.ValidationError{Code: "C", Message: "m"}).Error() != "C: m" {
				t.Fatal("ValidationError with code mismatch")
			}

			if len(xl1protocol.BlockCumulativeBalanceValidator(nil)) == 0 {
				t.Fatal("nil block must fail")
			}
			badPrevHex := strings.Repeat("z", 64)
			if errs := xl1protocol.BlockCumulativeBalanceValidator(&xl1protocol.BlockBoundWitness{Block: -1}); len(errs) < 3 {
				t.Fatalf("expected >=3 errors for negative/missing chain/no addrs, got %v", errs)
			}
			if errs := xl1protocol.BlockCumulativeBalanceValidator(&xl1protocol.BlockBoundWitness{Block: 0, Chain: chain, Previous: &prev}); len(errs) == 0 {
				t.Fatal("genesis with previous must fail")
			}
			if errs := xl1protocol.BlockCumulativeBalanceValidator(&xl1protocol.BlockBoundWitness{Block: 1, Chain: chain, Previous: &badPrevHex}); len(errs) == 0 {
				t.Fatal("non-hex previous must fail")
			}
			shortPrev := "abcd"
			if errs := xl1protocol.BlockCumulativeBalanceValidator(&xl1protocol.BlockBoundWitness{Block: 1, Chain: chain, Previous: &shortPrev}); len(errs) == 0 {
				t.Fatal("short previous must fail")
			}

			if len(xl1protocol.TransactionDurationValidator(nil)) == 0 {
				t.Fatal("nil tx duration must fail")
			}
			if errs := xl1protocol.TransactionDurationValidator(&xl1protocol.TransactionBoundWitness{Nbf: -2, Exp: -1}); len(errs) < 2 {
				t.Fatalf("negative nbf/exp expected errors: %v", errs)
			}
			if errs := xl1protocol.TransactionDurationValidator(&xl1protocol.TransactionBoundWitness{Nbf: 0, Exp: xl1protocol.MaxTransactionDuration + 1}); len(errs) == 0 {
				t.Fatal("excessive duration must fail")
			}

			if len(xl1protocol.TransactionFromValidator(nil)) == 0 {
				t.Fatal("nil tx from must fail")
			}
			if errs := xl1protocol.TransactionFromValidator(&xl1protocol.TransactionBoundWitness{From: ""}); len(errs) < 2 {
				t.Fatalf("empty from/addresses expected errors: %v", errs)
			}
			if errs := xl1protocol.TransactionFromValidator(&xl1protocol.TransactionBoundWitness{From: "bad", Addresses: []string{a1.Address()}}); len(errs) == 0 {
				t.Fatal("invalid from must fail")
			}
			if errs := xl1protocol.TransactionFromValidator(&xl1protocol.TransactionBoundWitness{From: a2.Address(), Addresses: []string{a1.Address()}}); len(errs) == 0 {
				t.Fatal("from not in signers must fail")
			}

			if len(xl1protocol.TransactionGasValidator(nil)) == 0 {
				t.Fatal("nil tx gas must fail")
			}
			if len(xl1protocol.TransactionGasValidator(&xl1protocol.TransactionBoundWitness{Fees: xl1protocol.TransactionFeesHex{Base: "zz"}})) == 0 {
				t.Fatal("invalid fee hex must fail")
			}
			if len(xl1protocol.TransactionGasValidator(&xl1protocol.TransactionBoundWitness{Fees: zeroGasFees.ToHex()})) == 0 {
				t.Fatal("zero gasLimit must fail")
			}
			if len(xl1protocol.TransactionGasValidator(&xl1protocol.TransactionBoundWitness{Fees: overflowFees.ToHex()})) == 0 {
				t.Fatal("total fee overflow must fail")
			}

			if len(xl1protocol.TransactionTransfersValidator(nil)) == 0 {
				t.Fatal("nil tx transfers must fail")
			}
			if errs := xl1protocol.TransactionTransfersValidator(&xl1protocol.TransactionBoundWitness{
				BoundWitness: boundwitness.BoundWitness{PayloadHashes: []string{"a"}, PayloadSchemas: []string{}},
			}); len(errs) < 2 {
				t.Fatalf("payload mismatch + missing chain expected >=2 errors, got %v", errs)
			}

			if len(xl1protocol.ValidateBlockWith(nil)) == 0 {
				t.Fatal("ValidateBlockWith(nil) must fail")
			}
			if errs := xl1protocol.ValidateBlockWith(&xl1protocol.BlockBoundWitness{}, xl1protocol.BlockCumulativeBalanceValidator); len(errs) == 0 {
				t.Fatal("ValidateBlockWith empty block must fail")
			}
			if len(xl1protocol.ValidateTransactionWith(nil)) == 0 {
				t.Fatal("ValidateTransactionWith(nil) must fail")
			}
			if errs := xl1protocol.ValidateTransactionWith(&xl1protocol.TransactionBoundWitness{}, xl1protocol.TransactionFromValidator); len(errs) == 0 {
				t.Fatal("ValidateTransactionWith empty tx must fail")
			}
			if len(xl1protocol.ValidateBlock(nil)) == 0 {
				t.Fatal("ValidateBlock(nil) must fail")
			}
			if len(xl1protocol.ValidateTransaction(nil)) == 0 {
				t.Fatal("ValidateTransaction(nil) must fail")
			}

			// ValidateTransactionWithSigners: custom signer auth, unauthorized transfer, bad transfer fields,
			// missing/mismatched hydrated payloads, and bad elevate scripts.
			tpOther := xl1protocol.NewTransferPayload(a2.Address(), map[string]string{a1.Address(): "1"}, nil)
			htOther, err := xl1protocol.NewTransactionBuilder().Chain(chain).Fees(fees).Range(1, 10).Signer(a1).Payload(tpOther).Build()
			if err != nil {
				t.Fatal(err)
			}
			if errs := xl1protocol.ValidateTransaction(htOther); len(errs) == 0 {
				t.Fatal("unauthorized third-party transfer must fail under SelfSignerValidator")
			}
			allowAll := func(string, string, map[string]any) bool { return true }
			if errs := xl1protocol.ValidateTransactionWithSigners(htOther, allowAll); len(errs) != 0 {
				t.Fatalf("custom SignerValidator should authorize transfer, got %v", errs)
			}

			// Malformed transfer payloads, missing hydrated payloads, schema mismatch, invalid elevate scripts
			badTransferPayloads := []any{
				"not-an-object",
				payload.AnyPayload{"schema": payload.SchemaTransfer, "transfers": "not-a-map"},
				payload.AnyPayload{"schema": payload.SchemaTransfer, "from": "", "transfers": map[string]string{"bad-recip": "not-hex"}},
				payload.AnyPayload{"schema": payload.SchemaTransfer, "from": "not-valid-addr"},
			}
			pGood := payload.NewIdPayload("schema-mismatch")
			pGoodH, _ := payload.Hash(pGood)
			var committedTransferHashes []string
			var committedTransferSchemas []string
			for _, p := range badTransferPayloads[1:] {
				h, err := payload.Hash(p)
				if err != nil {
					t.Fatal(err)
				}
				committedTransferHashes = append(committedTransferHashes, h)
				committedTransferSchemas = append(committedTransferSchemas, payload.SchemaTransfer)
			}
			badHT := &xl1protocol.HydratedTransaction{
				BoundWitness: &xl1protocol.TransactionBoundWitness{
					BoundWitness: boundwitness.BoundWitness{
						Schema:         payload.SchemaBoundWitness,
						Addresses:      []string{a1.Address()},
						PreviousHashes: []*string{nil},
						PayloadHashes:  append([]string{pGoodH, strings.Repeat("ee", 32)}, committedTransferHashes...),
						PayloadSchemas: append([]string{"network.xyo.wrong", "network.xyo.id"}, committedTransferSchemas...),
					},
					From:  a1.Address(),
					Chain: chain,
					Nbf:   1,
					Exp:   5,
					Fees:  fees.ToHex(),
					Script: []string{
						"noop|ignored",
						"elevate|short",
						"elevate|" + strings.Repeat("A", 64),
						"elevate|" + strings.Repeat("cc", 32),
						"elevate|" + strings.Repeat("ee", 32),
					},
				},
				Payloads: append(badTransferPayloads, pGood),
			}
			if errs := xl1protocol.ValidateTransaction(badHT); len(errs) < 8 {
				t.Fatalf("expected many validation errors for badHT, got %d: %v", len(errs), errs)
			}
		})
	}
}

type rpcRoundTripFunc func(*http.Request) (*http.Response, error)

func (f rpcRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type rpcErrReader struct{}

func (rpcErrReader) Read([]byte) (int, error) { return 0, errors.New("boom read") }
func (rpcErrReader) Close() error             { return nil }

func TestRPCEngineTransportViewersAndRunnersCoverage(t *testing.T) {
	ctx := context.Background()

	// JSONRPCError.Error nil & non-nil
	var nilRPCErr *xl1protocol.JSONRPCError
	if nilRPCErr.Error() != "" {
		t.Fatal("nil JSONRPCError.Error must be empty")
	}
	if !strings.Contains((&xl1protocol.JSONRPCError{Code: -32601, Message: "missing"}).Error(), "-32601") {
		t.Fatal("JSONRPCError.Error mismatch")
	}

	// RPCEngine options, redaction, batch cap, body cap, strict id, ServeHTTP, proxy connection
	engine := xl1protocol.NewRPCEngine(
		xl1protocol.WithMaxBodyBytes(4096),
		xl1protocol.WithMaxBatchSize(2),
		xl1protocol.WithExposeErrors(false),
	)
	engine.Register("ok", func(_ context.Context, params []json.RawMessage) (any, error) {
		return map[string]any{"count": len(params)}, nil
	})
	engine.Register("rpcErr", func(context.Context, []json.RawMessage) (any, error) {
		return nil, &xl1protocol.JSONRPCError{Code: -32001, Message: "custom rpc"}
	})
	engine.Register("plainErr", func(context.Context, []json.RawMessage) (any, error) {
		return nil, errors.New("secret-db-password")
	})
	engine.Register("badMarshal", func(context.Context, []json.RawMessage) (any, error) {
		return func() {}, nil
	})
	if len(engine.Methods()) != 4 {
		t.Fatalf("Methods count: got %d", len(engine.Methods()))
	}

	// Body too large on HandleRaw and HandleRawBytes
	huge := []byte(strings.Repeat(" ", 5000))
	if r := engine.HandleRaw(ctx, huge); r.Error == nil || r.Error.Code != xl1protocol.RPCErrInvalidRequest {
		t.Fatalf("HandleRaw oversized: %+v", r)
	}
	if raw, ok := engine.HandleRawBytes(ctx, huge); !ok || !strings.Contains(string(raw), "body too large") {
		t.Fatalf("HandleRawBytes oversized: %s %v", string(raw), ok)
	}
	// Empty request
	if r := engine.HandleRaw(ctx, []byte("   ")); r.Error == nil || r.Error.Code != xl1protocol.RPCErrParseError {
		t.Fatalf("HandleRaw empty: %+v", r)
	}
	if raw, ok := engine.HandleRawBytes(ctx, []byte("   ")); !ok || !strings.Contains(string(raw), "-32700") {
		t.Fatalf("HandleRawBytes empty: %s", string(raw))
	}
	// Batch edge cases: bad JSON, empty batch, exceeds MaxBatchSize, all-notifications batch
	if raw, ok := engine.HandleRawBytes(ctx, []byte(`[bad`)); !ok || !strings.Contains(string(raw), "-32700") {
		t.Fatalf("bad batch JSON: %s", string(raw))
	}
	if raw, ok := engine.HandleRawBytes(ctx, []byte(`[]`)); !ok || !strings.Contains(string(raw), "empty batch") {
		t.Fatalf("empty batch: %s", string(raw))
	}
	if raw, ok := engine.HandleRawBytes(ctx, []byte(`[{},{},{}]`)); !ok || !strings.Contains(string(raw), "exceeds maximum") {
		t.Fatalf("oversized batch: %s", string(raw))
	}
	if raw, ok := engine.HandleRawBytes(ctx, []byte(`[{"jsonrpc":"2.0","method":"ok"}]`)); ok || raw != nil {
		t.Fatalf("all-notification batch must not reply: %s %v", string(raw), ok)
	}
	if raw, ok := engine.HandleRawBytes(ctx, []byte(`{"jsonrpc":"2.0","method":"ok"}`)); ok || raw != nil {
		t.Fatalf("single notification must not reply: %s %v", string(raw), ok)
	}

	// Non-object valid JSON -> -32600 vs invalid JSON -> -32700
	if r := engine.HandleRaw(ctx, []byte(`123`)); r.Error == nil || r.Error.Code != xl1protocol.RPCErrInvalidRequest {
		t.Fatalf("scalar JSON expected -32600, got %+v", r)
	}
	if r := engine.HandleRaw(ctx, []byte(`not-json`)); r.Error == nil || r.Error.Code != xl1protocol.RPCErrParseError {
		t.Fatalf("invalid non-object JSON expected -32700, got %+v", r)
	}
	if r := engine.HandleRaw(ctx, []byte(`{bad`)); r.Error == nil || r.Error.Code != xl1protocol.RPCErrParseError {
		t.Fatalf("invalid object JSON expected -32700, got %+v", r)
	}

	// Invalid IDs (bool, object, array), bad jsonrpc/method, object params, scalar params, error redaction
	for _, badID := range []string{`true`, `{}`, `[]`} {
		r := engine.HandleRaw(ctx, []byte(`{"jsonrpc":"2.0","id":`+badID+`,"method":"ok"}`))
		if r.Error == nil || r.Error.Code != xl1protocol.RPCErrInvalidRequest {
			t.Errorf("id=%s expected -32600, got %+v", badID, r)
		}
	}
	if r := engine.HandleRaw(ctx, []byte(`{"jsonrpc":"1.0","id":1,"method":"ok"}`)); r.Error == nil || r.Error.Code != xl1protocol.RPCErrInvalidRequest {
		t.Fatalf("bad jsonrpc version expected -32600, got %+v", r)
	}
	if r := engine.HandleRaw(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"ok","params":{"a":1}}`)); r.Error != nil {
		t.Fatalf("object params failed: %+v", r)
	}
	if r := engine.HandleRaw(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"ok","params":123}`)); r.Error == nil || r.Error.Code != xl1protocol.RPCErrInvalidParams {
		t.Fatalf("scalar params expected -32602, got %+v", r)
	}
	if r := engine.HandleRaw(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"rpcErr"}`)); r.Error == nil || r.Error.Code != -32001 {
		t.Fatalf("custom JSONRPCError mismatch: %+v", r)
	}
	if r := engine.HandleRaw(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"plainErr"}`)); r.Error == nil || strings.Contains(r.Error.Message, "secret-db-password") {
		t.Fatalf("plainErr must be redacted when exposeErrors=false: %+v", r)
	}
	if r := engine.HandleRaw(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"badMarshal"}`)); r.Error == nil || r.Error.Message != "Internal error" {
		t.Fatalf("badMarshal must be redacted when exposeErrors=false: %+v", r)
	}

	// ExposeErrors = true paths
	exposed := xl1protocol.NewRPCEngine(xl1protocol.WithExposeErrors(true))
	exposed.Register("plainErr", func(context.Context, []json.RawMessage) (any, error) {
		return nil, errors.New("detailed-error")
	})
	exposed.Register("badMarshal", func(context.Context, []json.RawMessage) (any, error) {
		return func() {}, nil
	})
	if raw, _ := exposed.HandleRawBytes(ctx, []byte(`[bad`)); !strings.Contains(string(raw), "Parse error:") {
		t.Fatalf("exposed batch parse error: %s", string(raw))
	}
	if r := exposed.HandleRaw(ctx, []byte(`not-json`)); !strings.Contains(r.Error.Message, "Parse error:") {
		t.Fatalf("exposed non-obj parse error: %+v", r)
	}
	if r := exposed.HandleRaw(ctx, []byte(`{bad`)); !strings.Contains(r.Error.Message, "Parse error:") {
		t.Fatalf("exposed obj parse error: %+v", r)
	}
	if r := exposed.HandleRaw(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"plainErr"}`)); r.Error == nil || r.Error.Message != "detailed-error" {
		t.Fatalf("exposed plainErr: %+v", r)
	}
	if r := exposed.HandleRaw(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"badMarshal"}`)); r.Error == nil || !strings.Contains(r.Error.Message, "marshal result:") {
		t.Fatalf("exposed badMarshal: %+v", r)
	}

	// ServeHTTP: 405 GET, 413 oversized, 204 notification
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/rpc", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET expected 405, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	oversize := httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(strings.Repeat("x", 5000)))
	oversize.Header.Set("Content-Type", "application/json")
	engine.ServeHTTP(rec, oversize)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized POST expected 413, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	notify := httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(`{"jsonrpc":"2.0","method":"ok"}`))
	notify.Header.Set("Content-Type", "application/json")
	engine.ServeHTTP(rec, notify)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("notification POST expected 204, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	plain := httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ok"}`))
	plain.Header.Set("Content-Type", "text/plain")
	engine.ServeHTTP(rec, plain)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain POST expected 415, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	engine.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ok"}`)))
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("missing Content-Type POST expected 415, got %d", rec.Code)
	}

	// HTTPRPCTransport edge cases
	if _, err := xl1protocol.NewHTTPRPCTransport(""); err == nil {
		t.Fatal("empty endpoint must fail")
	}
	if _, err := xl1protocol.NewXyoViewerHTTP(""); err == nil {
		t.Fatal("NewXyoViewerHTTP empty endpoint must fail")
	}
	var gotHeader string
	tr, err := xl1protocol.NewHTTPRPCTransport(
		"https://xl1.test/rpc",
		xl1protocol.WithRPCHeader("X-API-Key", "secret"),
		xl1protocol.WithRPCHTTPClient(xyotest.NewHandlerHTTPClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotHeader = r.Header.Get("X-API-Key")
			engine.ServeHTTP(w, r)
		}))),
	)
	if err != nil || tr.Endpoint() != "https://xl1.test/rpc" {
		t.Fatalf("NewHTTPRPCTransport: %v", err)
	}
	if err := tr.Call(ctx, "ok", nil); err != nil || gotHeader != "secret" {
		t.Fatalf("Call with nil out & custom header: err=%v header=%q", err, gotHeader)
	}
	if _, err := tr.CallRaw(ctx, "ok", math.NaN()); err == nil {
		t.Fatal("unmarshalable RPC param must fail")
	}
	var wrongOut int
	if err := tr.Call(ctx, "ok", &wrongOut); err == nil {
		t.Fatal("unmarshal mismatch in Call must fail")
	}
	badURLTr, _ := xl1protocol.NewHTTPRPCTransport("https://xl1.test/\x7f")
	if _, err := badURLTr.CallRaw(ctx, "ok"); err == nil {
		t.Fatal("bad URL control char must fail")
	}
	errHTTPTr, _ := xl1protocol.NewHTTPRPCTransport("https://xl1.test/rpc", xl1protocol.WithRPCHTTPClient(&http.Client{
		Transport: rpcRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("net err")
		}),
	}))
	if _, err := errHTTPTr.CallRaw(ctx, "ok"); err == nil {
		t.Fatal("transport error must propagate")
	}
	errReadTr, _ := xl1protocol.NewHTTPRPCTransport("https://xl1.test/rpc", xl1protocol.WithRPCHTTPClient(&http.Client{
		Transport: rpcRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: rpcErrReader{}}, nil
		}),
	}))
	if _, err := errReadTr.CallRaw(ctx, "ok"); err == nil {
		t.Fatal("body read error must propagate")
	}
	status500Tr, _ := xl1protocol.NewHTTPRPCTransport("https://xl1.test/rpc", xl1protocol.WithRPCHTTPClient(xyotest.NewHandlerHTTPClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "err", http.StatusInternalServerError)
	}))))
	if _, err := status500Tr.CallRaw(ctx, "ok"); err == nil {
		t.Fatal("HTTP 500 must fail")
	}
	badJSONRespTr, _ := xl1protocol.NewHTTPRPCTransport("https://xl1.test/rpc", xl1protocol.WithRPCHTTPClient(xyotest.NewHandlerHTTPClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`not-json`))
	}))))
	if _, err := badJSONRespTr.CallRaw(ctx, "ok"); err == nil {
		t.Fatal("bad JSON response must fail")
	}

	readOnlyViewer, err := xl1protocol.NewXyoViewerHTTP("https://backend.xl1/rpc", xl1protocol.WithRPCHTTPClient(xyotest.NewHandlerHTTPClient(xl1protocol.NewRPCEngine())))
	if err != nil {
		t.Fatal(err)
	}
	defaultProxy := xl1protocol.RPCEngineFromConnection(xl1protocol.RPCConnection{Viewer: readOnlyViewer})
	hasViewer, hasRunner := false, false
	for _, m := range defaultProxy.Methods() {
		if m == xl1protocol.RPCMethodBlockViewerCurrentBlock {
			hasViewer = true
		}
		if m == xl1protocol.RPCMethodStakeRunnerWithdrawStake || m == xl1protocol.RPCMethodMempoolRunnerSubmitTransactions {
			hasRunner = true
		}
	}
	if !hasViewer {
		t.Fatal("default proxy must auto-wire viewer methods")
	}
	if hasRunner {
		t.Fatal("default proxy must not auto-wire mempool/stake runner methods")
	}

	// Comprehensive mock XL1 server covering EVERY viewer & runner method + RPCEngineFromConnection proxy!
	sampleBlockPayload := payload.AnyPayload{"schema": payload.SchemaTime, "epoch": int64(1700000000000)}
	sampleBlockPayloadHash, err := sampleBlockPayload.Hash()
	if err != nil {
		t.Fatal(err)
	}
	sampleBlock := xl1protocol.HydratedBlock{
		BoundWitness: &xl1protocol.BlockBoundWitness{
			BoundWitness: boundwitness.BoundWitness{
				Schema:         payload.SchemaBoundWitness,
				PayloadHashes:  []string{sampleBlockPayloadHash},
				PayloadSchemas: []string{payload.SchemaTime},
			},
			Block: 42,
			Chain: "c5fe2e6f6841cbab12d8c0618be2df8c6156cc44",
		},
		Payloads: []payload.AnyPayload{sampleBlockPayload},
	}
	sampleTx := xl1protocol.HydratedTransaction{
		BoundWitness: &xl1protocol.TransactionBoundWitness{
			BoundWitness: boundwitness.BoundWitness{Schema: payload.SchemaBoundWitness},
			From:         "5e7a847447e7fec41011ae7d32d768f86605ba03",
			Chain:        "c5fe2e6f6841cbab12d8c0618be2df8c6156cc44",
			Nbf:          1,
			Exp:          10,
			Fees:         xl1protocol.DefaultTransactionFees().ToHex(),
		},
		Payloads: []any{payload.NewIdPayload("txp")},
	}
	sampleStake := xl1protocol.Stake{ID: 1, Staker: "5e7a847447e7fec41011ae7d32d768f86605ba03", Staked: "6370ef2f4db3611d657b90667de398a2cc2a370c", Amount: "100", AddBlock: 1}
	samplePos := xl1protocol.Position{Stake: sampleStake}
	sampleTP := xl1protocol.NewTimePayload(1700000000000)
	sampleHash := strings.Repeat("aa", 32)
	sampleAddr := "5e7a847447e7fec41011ae7d32d768f86605ba03"
	sampleBlockHash, err := sampleBlock.BoundWitness.Hash()
	if err != nil {
		t.Fatal(err)
	}
	bodyHash, err := payload.Hash(sampleTx.Payloads[0])
	if err != nil {
		t.Fatal(err)
	}
	sampleTx.BoundWitness.PayloadHashes = []string{bodyHash}
	sampleTx.BoundWitness.PayloadSchemas = []string{payload.SchemaId}
	sampleTxHash, err := sampleTx.BoundWitness.Hash()
	if err != nil {
		t.Fatal(err)
	}

	backend := xl1protocol.NewRPCEngine()
	backend.Register(xl1protocol.RPCMethodBlockViewerCurrentBlock, func(context.Context, []json.RawMessage) (any, error) { return sampleBlock, nil })
	backend.Register(xl1protocol.RPCMethodBlockViewerBlocksByHash, func(context.Context, []json.RawMessage) (any, error) {
		return []xl1protocol.HydratedBlock{sampleBlock}, nil
	})
	backend.Register(xl1protocol.RPCMethodBlockViewerBlocksByNumber, func(context.Context, []json.RawMessage) (any, error) {
		return []xl1protocol.HydratedBlock{sampleBlock}, nil
	})
	backend.Register(xl1protocol.RPCMethodBlockViewerPayloadsByHash, func(context.Context, []json.RawMessage) (any, error) {
		return []payload.AnyPayload{{"schema": "network.xyo.id", "salt": "1"}}, nil
	})
	backend.Register(xl1protocol.RPCMethodTransactionViewerByHash, func(context.Context, []json.RawMessage) (any, error) { return sampleTx, nil })
	backend.Register(xl1protocol.RPCMethodTransactionViewerTransactionByHash, func(context.Context, []json.RawMessage) (any, error) { return sampleTx, nil })
	backend.Register(xl1protocol.RPCMethodTransactionViewerTransactionByBlockHashAndIndex, func(context.Context, []json.RawMessage) (any, error) { return sampleTx, nil })
	backend.Register(xl1protocol.RPCMethodTransactionViewerTransactionByBlockNumAndIndex, func(context.Context, []json.RawMessage) (any, error) { return sampleTx, nil })
	backend.Register(xl1protocol.RPCMethodAccountBalanceViewerQualifiedBalances, func(context.Context, []json.RawMessage) (any, error) {
		return []any{map[string]any{sampleAddr: "52b7d2dcc80cd2e3ffffff"}, xl1protocol.ChainQualification{Head: sampleHash, Range: []int64{0, 42}}}, nil
	})
	backend.Register(xl1protocol.RPCMethodAccountBalanceViewerQualifiedBalanceHistories, func(context.Context, []json.RawMessage) (any, error) {
		return []any{
			map[string]any{sampleAddr: []any{map[string]any{"block": 10, "balance": "100"}, "raw-history-entry"}},
			xl1protocol.ChainQualification{Head: sampleHash, Range: []int64{0, 42}},
		}, nil
	})
	backend.Register(xl1protocol.RPCMethodFinalizationViewerHead, func(context.Context, []json.RawMessage) (any, error) { return sampleBlock, nil })
	backend.Register(xl1protocol.RPCMethodMempoolViewerPendingTransactions, func(context.Context, []json.RawMessage) (any, error) {
		return []xl1protocol.HydratedTransaction{sampleTx}, nil
	})
	backend.Register(xl1protocol.RPCMethodMempoolViewerPendingBlocks, func(context.Context, []json.RawMessage) (any, error) {
		return []xl1protocol.HydratedBlock{sampleBlock}, nil
	})
	backend.Register(xl1protocol.RPCMethodMempoolRunnerSubmitTransactions, func(context.Context, []json.RawMessage) (any, error) { return []string{sampleTxHash}, nil })
	backend.Register(xl1protocol.RPCMethodMempoolRunnerSubmitBlocks, func(context.Context, []json.RawMessage) (any, error) { return []string{sampleBlockHash}, nil })
	backend.Register(xl1protocol.RPCMethodTimeSyncViewerConvertTime, func(context.Context, []json.RawMessage) (any, error) { return int64(42), nil })
	backend.Register(xl1protocol.RPCMethodTimeSyncViewerCurrentTime, func(context.Context, []json.RawMessage) (any, error) { return []any{"xl1", int64(42)}, nil })
	backend.Register(xl1protocol.RPCMethodTimeSyncViewerCurrentTimeAndHash, func(context.Context, []json.RawMessage) (any, error) { return []any{int64(42), sampleHash}, nil })
	backend.Register(xl1protocol.RPCMethodTimeSyncViewerCurrentTimePayload, func(context.Context, []json.RawMessage) (any, error) { return sampleTP, nil })
	backend.Register(xl1protocol.RPCMethodStakeViewerStakeByID, func(context.Context, []json.RawMessage) (any, error) { return sampleStake, nil })
	backend.Register(xl1protocol.RPCMethodStakeViewerStakeByStaker, func(context.Context, []json.RawMessage) (any, error) { return sampleStake, nil })
	backend.Register(xl1protocol.RPCMethodStakeViewerStakesByStaked, func(context.Context, []json.RawMessage) (any, error) { return []xl1protocol.Stake{sampleStake}, nil })
	backend.Register(xl1protocol.RPCMethodStakeViewerStakesByStaker, func(context.Context, []json.RawMessage) (any, error) { return []xl1protocol.Stake{sampleStake}, nil })
	backend.Register(xl1protocol.RPCMethodStakeViewerMinWithdrawalBlocks, func(context.Context, []json.RawMessage) (any, error) { return int64(100), nil })
	backend.Register(xl1protocol.RPCMethodStakeViewerRewardsContract, func(context.Context, []json.RawMessage) (any, error) { return sampleAddr, nil })
	backend.Register(xl1protocol.RPCMethodStakeViewerStakingTokenAddress, func(context.Context, []json.RawMessage) (any, error) { return sampleAddr, nil })
	for _, m := range []string{
		xl1protocol.RPCMethodStakeTotalsViewerActive,
		xl1protocol.RPCMethodStakeTotalsViewerActiveByStaked,
		xl1protocol.RPCMethodStakeTotalsViewerActiveByStaker,
		xl1protocol.RPCMethodStakeTotalsViewerPending,
		xl1protocol.RPCMethodStakeTotalsViewerPendingByStaker,
		xl1protocol.RPCMethodStakeTotalsViewerWithdrawn,
		xl1protocol.RPCMethodStakeTotalsViewerWithdrawnByStaker,
		xl1protocol.RPCMethodStepViewerStake,
		xl1protocol.RPCMethodStepViewerWeight,
		xl1protocol.RPCMethodTransferBalanceViewerBalance,
		xl1protocol.RPCMethodTransferBalanceViewerPairBalance,
		xl1protocol.RPCMethodBlockRewardViewerAllowedRewardForBlock,
	} {
		backend.Register(m, func(context.Context, []json.RawMessage) (any, error) { return "500", nil })
	}
	backend.Register(xl1protocol.RPCMethodStakeRunnerAddStake, func(context.Context, []json.RawMessage) (any, error) { return map[string]any{"ok": true}, nil })
	backend.Register(xl1protocol.RPCMethodStakeRunnerRemoveStake, func(context.Context, []json.RawMessage) (any, error) { return map[string]any{"ok": true}, nil })
	backend.Register(xl1protocol.RPCMethodStakeRunnerWithdrawStake, func(context.Context, []json.RawMessage) (any, error) { return map[string]any{"ok": true}, nil })
	backend.Register(xl1protocol.RPCMethodNetworkStakeViewerActive, func(context.Context, []json.RawMessage) (any, error) { return map[string]any{"active": "100"}, nil })
	backend.Register(xl1protocol.RPCMethodStepViewerPositionCount, func(context.Context, []json.RawMessage) (any, error) { return int64(3), nil })
	backend.Register(xl1protocol.RPCMethodStepViewerPositions, func(context.Context, []json.RawMessage) (any, error) { return []xl1protocol.Position{samplePos}, nil })
	backend.Register(xl1protocol.RPCMethodStepViewerRandomizer, func(context.Context, []json.RawMessage) (any, error) { return sampleHash, nil })
	backend.Register(xl1protocol.RPCMethodStepViewerStakerCount, func(context.Context, []json.RawMessage) (any, error) { return int64(2), nil })
	backend.Register(xl1protocol.RPCMethodStepViewerStakers, func(context.Context, []json.RawMessage) (any, error) { return []string{sampleAddr}, nil })
	backend.Register(xl1protocol.RPCMethodDataLakeViewerGet, func(context.Context, []json.RawMessage) (any, error) {
		return []payload.AnyPayload{{"schema": "network.xyo.id"}}, nil
	})
	backend.Register(xl1protocol.RPCMethodDataLakeViewerNext, func(context.Context, []json.RawMessage) (any, error) {
		return []payload.AnyPayload{{"schema": "network.xyo.id"}}, nil
	})
	for _, m := range []string{
		xl1protocol.RPCMethodLegacyNetworkStakeRewardsByPosition,
		xl1protocol.RPCMethodLegacyNetworkStakeRewardsByStaker,
		xl1protocol.RPCMethodLegacyNetworkStakeRewardsByStep,
		xl1protocol.RPCMethodLegacyNetworkStakeRewardsTotal,
		xl1protocol.RPCMethodTransferBalanceViewerBalanceHistory,
		xl1protocol.RPCMethodTransferBalanceViewerPairBalanceHistory,
		xl1protocol.RPCMethodTransferBalanceViewerPairBalances,
		xl1protocol.RPCMethodForkViewerForkHistory,
	} {
		backend.Register(m, func(context.Context, []json.RawMessage) (any, error) { return map[string]any{"v": 1}, nil })
	}
	backend.Register(xl1protocol.RPCMethodTransferBalanceViewerBalances, func(context.Context, []json.RawMessage) (any, error) {
		return map[string]any{sampleAddr: "777"}, nil
	})
	for _, prefix := range []string{
		xl1protocol.RPCMethodRewardsByPositionPrefix,
		xl1protocol.RPCMethodRewardsByStakerPrefix,
		xl1protocol.RPCMethodRewardsByStepPrefix,
		xl1protocol.RPCMethodRewardsTotalPrefix,
	} {
		for _, suffix := range []string{"bonus", "claimed", "earned", "total", "unclaimed"} {
			backend.Register(prefix+suffix, func(context.Context, []json.RawMessage) (any, error) {
				return map[string]any{"k": "123"}, nil
			})
		}
	}

	backendViewer, err := xl1protocol.NewXyoViewerHTTP("https://backend.xl1/rpc", xl1protocol.WithRPCHTTPClient(xyotest.NewHandlerHTTPClient(backend)))
	if err != nil {
		t.Fatal(err)
	}
	// Wire RPCEngineFromConnection proxy in front of backendViewer!
	proxyEngine := xl1protocol.RPCEngineFromConnection(xl1protocol.RPCConnection{
		Viewer:       backendViewer,
		ProxyRunners: true,
		Handlers: map[string]xl1protocol.RPCMethodHandler{
			"custom_ping": func(context.Context, []json.RawMessage) (any, error) { return "pong", nil },
		},
	})
	viewer, err := xl1protocol.NewXyoViewerHTTP("https://proxy.xl1/rpc", xl1protocol.WithRPCHTTPClient(xyotest.NewHandlerHTTPClient(proxyEngine)))
	if err != nil {
		t.Fatal(err)
	}

	// Exercise all XyoViewer convenience methods & custom Call
	var pingOut string
	if err := viewer.Call(ctx, "custom_ping", &pingOut); err != nil || pingOut != "pong" {
		t.Fatalf("viewer.Call custom_ping: %q %v", pingOut, err)
	}
	if b, err := viewer.CurrentBlock(ctx); err != nil || b.BoundWitness.Block != 42 {
		t.Fatalf("CurrentBlock: %v", err)
	}
	if bs, err := viewer.Block.BlocksByHash(ctx, sampleBlockHash, 5); err != nil || len(bs) != 1 {
		t.Fatalf("BlocksByHash: %v", err)
	}
	if bs, err := viewer.Block.BlocksByNumber(ctx, 42, 5); err != nil || len(bs) != 1 {
		t.Fatalf("BlocksByNumber: %v", err)
	}
	payloadByHash := payload.AnyPayload{"schema": "network.xyo.id", "salt": "1"}
	payloadByHashDigest, err := payloadByHash.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if ps, err := viewer.Block.PayloadsByHash(ctx, []string{payloadByHashDigest}); err != nil || len(ps) != 1 {
		t.Fatalf("PayloadsByHash: %v", err)
	}
	if tx, err := viewer.ByHash(ctx, sampleTxHash); err != nil || tx == nil {
		t.Fatalf("ByHash: %v", err)
	}
	if tx, err := viewer.TransactionByHash(ctx, sampleTxHash); err != nil || tx == nil {
		t.Fatalf("TransactionByHash: %v", err)
	}
	if tx, err := viewer.Transaction.TransactionByBlockHashAndIndex(ctx, sampleHash, 0); err != nil || tx == nil {
		t.Fatalf("TransactionByBlockHashAndIndex: %v", err)
	}
	if tx, err := viewer.Transaction.TransactionByBlockNumberAndIndex(ctx, 42, 0); err != nil || tx == nil {
		t.Fatalf("TransactionByBlockNumberAndIndex: %v", err)
	}
	if bal, err := viewer.AccountBalances(ctx, []string{sampleAddr}, &xl1protocol.AccountBalanceConfig{Head: sampleHash}); err != nil || bal.Data[sampleAddr].String() != "99999999999999999999999999" {
		t.Fatalf("AccountBalances: %+v err=%v", bal, err)
	}
	if hist, err := viewer.AccountBalance.QualifiedAccountBalanceHistories(ctx, []string{sampleAddr}, &xl1protocol.AccountBalanceConfig{Head: sampleHash}); err != nil || len(hist.Data[sampleAddr]) != 2 {
		t.Fatalf("QualifiedAccountBalanceHistories: %+v err=%v", hist, err)
	}
	if head, err := viewer.FinalizedHead(ctx); err != nil || head.BoundWitness.Block != 42 {
		t.Fatalf("FinalizedHead: %v", err)
	}
	if ptx, err := viewer.PendingTransactions(ctx); err != nil || len(ptx) != 1 {
		t.Fatalf("PendingTransactions: %v", err)
	}
	if pb, err := viewer.Mempool.PendingBlocks(ctx); err != nil || len(pb) != 1 {
		t.Fatalf("PendingBlocks: %v", err)
	}
	if sh, err := viewer.SubmitTransactions(ctx, []xl1protocol.HydratedTransaction{sampleTx}); err != nil || len(sh) != 1 || sh[0] != sampleTxHash {
		t.Fatalf("SubmitTransactions: %v", err)
	}
	if sb, err := viewer.MempoolRunner.SubmitBlocks(ctx, []xl1protocol.HydratedBlock{sampleBlock}); err != nil || len(sb) != 1 || sb[0] != sampleBlockHash {
		t.Fatalf("SubmitBlocks: %v", err)
	}
	if ct, err := viewer.TimeSync.ConvertTime(ctx, xl1protocol.TimeDomainEpoch, xl1protocol.TimeDomainXL1, 100); err != nil || ct != 42 {
		t.Fatalf("ConvertTime: %v", err)
	}
	if dom, val, err := viewer.TimeSync.CurrentTime(ctx, xl1protocol.TimeDomainXL1); err != nil || dom != "xl1" || val != 42 {
		t.Fatalf("CurrentTime: %s %d %v", dom, val, err)
	}
	if val, h, err := viewer.TimeSync.CurrentTimeAndHash(ctx, xl1protocol.TimeDomainXL1); err != nil || val != 42 || h != sampleHash {
		t.Fatalf("CurrentTimeAndHash: %d %s %v", val, h, err)
	}
	if tp, err := viewer.TimeSync.CurrentTimePayload(ctx); err != nil || tp == nil {
		t.Fatalf("CurrentTimePayload: %v", err)
	}
	if st, err := viewer.Stake.StakeByID(ctx, 1); err != nil || st.ID != 1 {
		t.Fatalf("StakeByID: %v", err)
	}
	if st, err := viewer.Stake.StakeByStaker(ctx, sampleAddr, 0); err != nil || st.ID != 1 {
		t.Fatalf("StakeByStaker: %v", err)
	}
	if sts, err := viewer.Stake.StakesByStaked(ctx, sampleAddr); err != nil || len(sts) != 1 {
		t.Fatalf("StakesByStaked: %v", err)
	}
	if sts, err := viewer.Stake.StakesByStaker(ctx, sampleAddr); err != nil || len(sts) != 1 {
		t.Fatalf("StakesByStaker: %v", err)
	}
	if mw, err := viewer.Stake.MinWithdrawalBlocks(ctx); err != nil || mw != 100 {
		t.Fatalf("MinWithdrawalBlocks: %v", err)
	}
	if rc, err := viewer.Stake.RewardsContract(ctx); err != nil || rc != sampleAddr {
		t.Fatalf("RewardsContract: %v", err)
	}
	if sta, err := viewer.Stake.StakingTokenAddress(ctx); err != nil || sta != sampleAddr {
		t.Fatalf("StakingTokenAddress: %v", err)
	}
	if v, err := viewer.StakeTotals.Active(ctx, 10); err != nil || v.String() != "500" {
		t.Fatalf("StakeTotals.Active: %v", err)
	}
	if v, err := viewer.StakeTotals.ActiveByStaked(ctx, sampleAddr, 10); err != nil || v.String() != "500" {
		t.Fatalf("StakeTotals.ActiveByStaked: %v", err)
	}
	if v, err := viewer.StakeTotals.ActiveByStaker(ctx, sampleAddr, 10); err != nil || v.String() != "500" {
		t.Fatalf("StakeTotals.ActiveByStaker: %v", err)
	}
	if v, err := viewer.StakeTotals.Pending(ctx, 10); err != nil || v.String() != "500" {
		t.Fatalf("StakeTotals.Pending: %v", err)
	}
	if v, err := viewer.StakeTotals.PendingByStaker(ctx, sampleAddr, 10); err != nil || v.String() != "500" {
		t.Fatalf("StakeTotals.PendingByStaker: %v", err)
	}
	if v, err := viewer.StakeTotals.Withdrawn(ctx, 10); err != nil || v.String() != "500" {
		t.Fatalf("StakeTotals.Withdrawn: %v", err)
	}
	if v, err := viewer.StakeTotals.WithdrawnByStaker(ctx, sampleAddr, 10); err != nil || v.String() != "500" {
		t.Fatalf("StakeTotals.WithdrawnByStaker: %v", err)
	}
	a100, _ := xl1protocol.NewAttoXL1Int64(100)
	if _, err := viewer.StakeRunner.AddStake(ctx, sampleAddr, a100); err != nil {
		t.Fatalf("AddStake: %v", err)
	}
	if _, err := viewer.StakeRunner.RemoveStake(ctx, 1); err != nil {
		t.Fatalf("RemoveStake: %v", err)
	}
	if _, err := viewer.StakeRunner.WithdrawStake(ctx, 1); err != nil {
		t.Fatalf("WithdrawStake: %v", err)
	}
	if _, err := viewer.NetworkStake.Active(ctx, 42); err != nil {
		t.Fatalf("NetworkStake.Active: %v", err)
	}
	if n, err := viewer.Step.PositionCount(ctx, 1); err != nil || n != 3 {
		t.Fatalf("Step.PositionCount: %v", err)
	}
	if ps, err := viewer.Step.Positions(ctx, 1); err != nil || len(ps) != 1 {
		t.Fatalf("Step.Positions: %v", err)
	}
	if r, err := viewer.Step.Randomizer(ctx, 1); err != nil || r != sampleHash {
		t.Fatalf("Step.Randomizer: %v", err)
	}
	if s, err := viewer.Step.Stake(ctx, 1); err != nil || s.String() != "500" {
		t.Fatalf("Step.Stake: %v", err)
	}
	if n, err := viewer.Step.StakerCount(ctx, 1); err != nil || n != 2 {
		t.Fatalf("Step.StakerCount: %v", err)
	}
	if st, err := viewer.Step.Stakers(ctx, 1); err != nil || len(st) != 1 {
		t.Fatalf("Step.Stakers: %v", err)
	}
	if w, err := viewer.Step.Weight(ctx, 1); err != nil || w.String() != "500" {
		t.Fatalf("Step.Weight: %v", err)
	}
	dataLakePayload := payload.AnyPayload{"schema": "network.xyo.id"}
	dataLakeHash, err := dataLakePayload.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if dl, err := viewer.DataLake.Get(ctx, []string{dataLakeHash}); err != nil || len(dl) != 1 {
		t.Fatalf("DataLake.Get: %v", err)
	}
	if dl, err := viewer.DataLake.Get(ctx, []string{sampleHash}); err != nil || len(dl) != 0 {
		t.Fatalf("DataLake.Get must drop unmatched payloads: len=%d err=%v", len(dl), err)
	}
	if dl, err := viewer.DataLake.Next(ctx); err != nil || len(dl) != 1 {
		t.Fatalf("DataLake.Next: %v", err)
	}
	for _, rv := range []*xl1protocol.NetworkStakingStepRewardsViewer{
		viewer.RewardsByPosition, viewer.RewardsByStaker, viewer.RewardsByStep, viewer.RewardsTotal,
	} {
		if m, err := rv.Bonus(ctx); err != nil || m["k"].String() != "123" {
			t.Fatalf("Rewards.Bonus: %v", err)
		}
		if m, err := rv.Claimed(ctx); err != nil || m["k"].String() != "123" {
			t.Fatalf("Rewards.Claimed: %v", err)
		}
		if m, err := rv.Earned(ctx); err != nil || m["k"].String() != "123" {
			t.Fatalf("Rewards.Earned: %v", err)
		}
		if m, err := rv.Total(ctx); err != nil || m["k"].String() != "123" {
			t.Fatalf("Rewards.Total: %v", err)
		}
		if m, err := rv.Unclaimed(ctx); err != nil || m["k"].String() != "123" {
			t.Fatalf("Rewards.Unclaimed: %v", err)
		}
	}
	if _, err := viewer.LegacyStepRewards.ByPosition(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := viewer.LegacyStepRewards.ByStaker(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := viewer.LegacyStepRewards.ByStep(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := viewer.LegacyStepRewards.Total(ctx); err != nil {
		t.Fatal(err)
	}
	if tb, err := viewer.TransferBalance.TransferBalance(ctx, sampleAddr); err != nil || tb.String() != "500" {
		t.Fatalf("TransferBalance: %v", err)
	}
	if tbs, err := viewer.TransferBalance.TransferBalances(ctx, []string{sampleAddr}); err != nil || tbs[sampleAddr].String() != "777" {
		t.Fatalf("TransferBalances: %v", err)
	}
	if _, err := viewer.TransferBalance.TransferBalanceHistory(ctx, sampleAddr); err != nil {
		t.Fatal(err)
	}
	if pb, err := viewer.TransferBalance.TransferPairBalance(ctx, sampleAddr, sampleAddr); err != nil || pb.String() != "500" {
		t.Fatalf("TransferPairBalance: %v", err)
	}
	if _, err := viewer.TransferBalance.TransferPairBalanceHistory(ctx, sampleAddr, sampleAddr); err != nil {
		t.Fatal(err)
	}
	if _, err := viewer.TransferBalance.TransferPairBalances(ctx, [][]string{{sampleAddr, sampleAddr}}); err != nil {
		t.Fatal(err)
	}
	if ar, err := viewer.BlockReward.AllowedRewardForBlock(ctx, 42); err != nil || ar.String() != "500" {
		t.Fatalf("AllowedRewardForBlock: %v", err)
	}
	if _, err := viewer.Fork.ForkHistory(ctx); err != nil {
		t.Fatal(err)
	}

	// ConfirmSubmittedTransaction: timeout & context cancellation paths
	nullEngine := xl1protocol.NewRPCEngine()
	nullEngine.Register(xl1protocol.RPCMethodTransactionViewerByHash, func(context.Context, []json.RawMessage) (any, error) {
		return nil, nil
	})
	nullViewer, _ := xl1protocol.NewXyoViewerHTTP("https://null.xl1/rpc", xl1protocol.WithRPCHTTPClient(xyotest.NewHandlerHTTPClient(nullEngine)))
	if _, err := xl1protocol.ConfirmSubmittedTransaction(ctx, nullViewer.Transaction, sampleHash, time.Millisecond, 2); err == nil {
		t.Fatal("ConfirmSubmittedTransaction timeout expected error")
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := xl1protocol.ConfirmSubmittedTransaction(cancelCtx, nullViewer.Transaction, sampleHash, time.Hour, 2); !errors.Is(err, context.Canceled) {
		t.Fatalf("ConfirmSubmittedTransaction cancel expected context.Canceled, got %v", err)
	}

	// Viewer error & malformed response branches using a failing / bad-data transport
	failViewer := xl1protocol.NewXyoViewer(errHTTPTr)
	if _, err := failViewer.Block.BlocksByHash(ctx, sampleHash); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.Block.BlocksByNumber(ctx, 1); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.Block.PayloadsByHash(ctx, []string{sampleHash}); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.AccountBalance.QualifiedAccountBalances(ctx, []string{sampleAddr}, nil); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.AccountBalance.QualifiedAccountBalanceHistories(ctx, []string{sampleAddr}, nil); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.Mempool.PendingTransactions(ctx); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.Mempool.PendingBlocks(ctx); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.MempoolRunner.SubmitTransactions(ctx, nil); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.MempoolRunner.SubmitBlocks(ctx, nil); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.TimeSync.ConvertTime(ctx, "a", "b", 1); err == nil {
		t.Fatal("expected error")
	}
	if _, _, err := failViewer.TimeSync.CurrentTime(ctx, "a"); err == nil {
		t.Fatal("expected error")
	}
	if _, _, err := failViewer.TimeSync.CurrentTimeAndHash(ctx, "a"); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.Stake.StakesByStaked(ctx, sampleAddr); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.Stake.StakesByStaker(ctx, sampleAddr); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.Stake.MinWithdrawalBlocks(ctx); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.Stake.RewardsContract(ctx); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.Stake.StakingTokenAddress(ctx); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.StakeTotals.Active(ctx); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.Step.Stake(ctx, 1); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.Step.Weight(ctx, 1); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.TransferBalance.TransferBalance(ctx, sampleAddr); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.TransferBalance.TransferPairBalance(ctx, sampleAddr, sampleAddr); err == nil {
		t.Fatal("expected error")
	}
	if _, err := failViewer.BlockReward.AllowedRewardForBlock(ctx, 1); err == nil {
		t.Fatal("expected error")
	}

	// Malformed payload responses on tuple/json viewers + null decodeRawAtto
	var rawResp json.RawMessage
	stubViewer := xl1protocol.NewXyoViewer(&stubRawTransport{fn: func() (json.RawMessage, error) { return rawResp, nil }})
	rawResp = json.RawMessage(`null`)
	if v, err := stubViewer.StakeTotals.Active(ctx); err != nil || v.String() != "0" {
		t.Fatalf("decodeRawAtto null expected 0: %v %v", v, err)
	}
	if v, err := stubViewer.RewardsTotal.Total(ctx); err != nil || v != nil {
		t.Fatalf("rewards null expected nil: %v %v", v, err)
	}
	if v, err := stubViewer.TransferBalance.TransferBalances(ctx, nil); err != nil || v != nil {
		t.Fatalf("TransferBalances null expected nil: %v %v", v, err)
	}

	rawResp = json.RawMessage(`"not-valid-for-struct"`)
	if _, err := stubViewer.Block.CurrentBlock(ctx); err == nil {
		t.Fatal("expected unmarshal error")
	}
	if _, err := stubViewer.Transaction.ByHash(ctx, sampleHash); err == nil {
		t.Fatal("expected unmarshal error")
	}
	if _, err := stubViewer.Transaction.TransactionByHash(ctx, sampleHash); err == nil {
		t.Fatal("expected unmarshal error")
	}
	if _, err := stubViewer.Transaction.TransactionByBlockHashAndIndex(ctx, sampleHash, 0); err == nil {
		t.Fatal("expected unmarshal error")
	}
	if _, err := stubViewer.Transaction.TransactionByBlockNumberAndIndex(ctx, 1, 0); err == nil {
		t.Fatal("expected unmarshal error")
	}
	if _, err := stubViewer.Finalization.Head(ctx); err == nil {
		t.Fatal("expected unmarshal error")
	}
	if _, err := stubViewer.TimeSync.CurrentTimePayload(ctx); err == nil {
		t.Fatal("expected unmarshal error")
	}
	if _, err := stubViewer.Stake.StakeByID(ctx, 1); err == nil {
		t.Fatal("expected unmarshal error")
	}
	if _, err := stubViewer.Stake.StakeByStaker(ctx, sampleAddr, 0); err == nil {
		t.Fatal("expected unmarshal error")
	}
	if _, err := stubViewer.AccountBalance.QualifiedAccountBalances(ctx, nil, nil); err == nil {
		t.Fatal("expected unmarshal error")
	}
	if _, err := stubViewer.AccountBalance.QualifiedAccountBalanceHistories(ctx, nil, nil); err == nil {
		t.Fatal("expected unmarshal error")
	}
	if _, err := stubViewer.RewardsTotal.Total(ctx); err == nil {
		t.Fatal("expected unmarshal error")
	}
	if _, err := stubViewer.TransferBalance.TransferBalances(ctx, nil); err == nil {
		t.Fatal("expected unmarshal error")
	}

	// Short tuples and bad inner values
	rawResp = json.RawMessage(`[1]`)
	if _, err := stubViewer.AccountBalance.QualifiedAccountBalances(ctx, nil, nil); err == nil {
		t.Fatal("short balances tuple must fail")
	}
	if _, err := stubViewer.AccountBalance.QualifiedAccountBalanceHistories(ctx, nil, nil); err == nil {
		t.Fatal("short histories tuple must fail")
	}
	if _, _, err := stubViewer.TimeSync.CurrentTime(ctx, "xl1"); err == nil {
		t.Fatal("short CurrentTime tuple must fail")
	}
	if _, _, err := stubViewer.TimeSync.CurrentTimeAndHash(ctx, "xl1"); err == nil {
		t.Fatal("short CurrentTimeAndHash tuple must fail")
	}

	rawResp = json.RawMessage(`["bad", {}]`)
	if _, err := stubViewer.AccountBalance.QualifiedAccountBalances(ctx, nil, nil); err == nil {
		t.Fatal("bad balances map must fail")
	}
	if _, err := stubViewer.AccountBalance.QualifiedAccountBalanceHistories(ctx, nil, nil); err == nil {
		t.Fatal("bad histories map must fail")
	}
	rawResp = json.RawMessage(`[{"a":"bad-atto"}, {}]`)
	if _, err := stubViewer.AccountBalance.QualifiedAccountBalances(ctx, nil, nil); err == nil {
		t.Fatal("bad balance value must fail")
	}
	rawResp = json.RawMessage(`[{}, "bad-qual"]`)
	if _, err := stubViewer.AccountBalance.QualifiedAccountBalances(ctx, nil, nil); err == nil {
		t.Fatal("bad balance qualification must fail")
	}
	if _, err := stubViewer.AccountBalance.QualifiedAccountBalanceHistories(ctx, nil, nil); err == nil {
		t.Fatal("bad histories qualification must fail")
	}
	rawResp = json.RawMessage(`{"k":"bad-atto"}`)
	if _, err := stubViewer.RewardsTotal.Total(ctx); err == nil {
		t.Fatal("bad reward value must fail")
	}
	if _, err := stubViewer.TransferBalance.TransferBalances(ctx, nil); err == nil {
		t.Fatal("bad transfer balance value must fail")
	}
	rawResp = json.RawMessage(`[123, 456]`)
	if _, _, err := stubViewer.TimeSync.CurrentTime(ctx, "xl1"); err == nil {
		t.Fatal("bad CurrentTime domain must fail")
	}
	rawResp = json.RawMessage(`["xl1", "not-int"]`)
	if _, _, err := stubViewer.TimeSync.CurrentTime(ctx, "xl1"); err == nil {
		t.Fatal("bad CurrentTime val must fail")
	}
	rawResp = json.RawMessage(`["not-int", "hash"]`)
	if _, _, err := stubViewer.TimeSync.CurrentTimeAndHash(ctx, "xl1"); err == nil {
		t.Fatal("bad CurrentTimeAndHash val must fail")
	}
	rawResp = json.RawMessage(`[123, 456]`)
	if _, _, err := stubViewer.TimeSync.CurrentTimeAndHash(ctx, "xl1"); err == nil {
		t.Fatal("bad CurrentTimeAndHash hash must fail")
	}
	rawResp = json.RawMessage(`{bad`)
	if _, err := stubViewer.StakeTotals.Active(ctx); err == nil {
		t.Fatal("decodeRawAtto invalid JSON must fail")
	}
}

type stubRawTransport struct {
	fn func() (json.RawMessage, error)
}

func (s *stubRawTransport) CallRaw(context.Context, string, ...any) (json.RawMessage, error) {
	return s.fn()
}

func (s *stubRawTransport) Call(ctx context.Context, method string, out any, params ...any) error {
	raw, err := s.CallRaw(ctx, method, params...)
	if err != nil {
		return err
	}
	if out == nil || len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	return json.Unmarshal(raw, out)
}
