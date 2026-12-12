package boundwitness_test

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/account"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/boundwitness"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/payload"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/xyotest"
)

type failingAccount struct {
	account.Account
	err error
}

func (f failingAccount) Sign([]byte) ([]byte, error) {
	return nil, f.err
}

func TestBoundWitnessDualAlgorithmAndFullBranches(t *testing.T) {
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
			a3, err := xyotest.RandomAccount()
			if err != nil {
				t.Fatal(err)
			}

			p1 := payload.NewIdPayload("bw-1")
			p2 := payload.NewValuePayload("bw-2")

			// BuildUnsigned & IsSigned/IsPartiallySigned/Clone/Extra/JSON round-trip
			unsigned, _, err := boundwitness.NewBuilder().
				Signer(nil).
				Signer(a1).
				Participant(a2.Address(), nil).
				Payload(nil).
				Payloads(p1, p2).
				Timestamp(1700000000000).
				Destination(a2.Address()).
				SourceQuery(strings.Repeat("a", 64)).
				Version(1_000_000).
				BuildUnsigned()
			if err != nil {
				t.Fatalf("BuildUnsigned: %v", err)
			}
			if unsigned.IsSigned() || unsigned.IsPartiallySigned() {
				t.Fatal("unsigned BW must report IsSigned=false and IsPartiallySigned=false")
			}

			// Partial sign -> Cosign -> fully signed
			partial, builtPayloads, err := boundwitness.NewBuilder().
				Signer(a1).
				Participant(a2.Address(), nil).
				Payloads(p1, p2).
				Timestamp(1700000000000).
				Destination(a2.Address()).
				SourceQuery(strings.Repeat("a", 64)).
				Version(1_000_000).
				Build()
			if err != nil {
				t.Fatalf("partial Build: %v", err)
			}
			if partial.IsSigned() || !partial.IsPartiallySigned() {
				t.Fatal("partial BW must report IsSigned=false, IsPartiallySigned=true")
			}

			cosigned, err := boundwitness.CosignBoundWitness(partial, a2)
			if err != nil {
				t.Fatalf("CosignBoundWitness: %v", err)
			}
			if !cosigned.IsSigned() || cosigned.IsPartiallySigned() {
				t.Fatal("cosigned BW must report IsSigned=true, IsPartiallySigned=false")
			}
			if errs := boundwitness.ValidateBoundWitness(cosigned); len(errs) != 0 {
				t.Fatalf("ValidateBoundWitness cosigned failed: %v", errs)
			}

			// Extra fields preserved across JSON Marshal/Unmarshal & Clone
			extBW := cosigned.Clone()
			extBW.Extra = map[string]any{"customExt": "preserved"}
			rawJSON, err := json.Marshal(extBW)
			if err != nil {
				t.Fatal(err)
			}
			var rt boundwitness.BoundWitness
			if err := json.Unmarshal(rawJSON, &rt); err != nil {
				t.Fatal(err)
			}
			if rt.Extra["customExt"] != "preserved" || rt.GetSchema() != boundwitness.SchemaBoundWitness {
				t.Fatalf("Extra round-trip failed: %+v", rt.Extra)
			}
			cl := rt.Clone()
			if cl.Extra["customExt"] != "preserved" {
				t.Fatal("Clone lost Extra")
			}
			var nilBW *boundwitness.BoundWitness
			if nilBW.GetSchema() != "" || nilBW.IsSigned() || nilBW.IsPartiallySigned() || nilBW.Clone() != nil {
				t.Fatal("nil BoundWitness helper mismatch")
			}

			// Cosign error branches
			if _, err := boundwitness.CosignBoundWitness(nil, a2); err == nil {
				t.Fatal("nil bw cosign must fail")
			}
			if _, err := boundwitness.CosignBoundWitness(partial, nil); err == nil {
				t.Fatal("nil signer cosign must fail")
			}
			if _, err := boundwitness.CosignBoundWitness(cosigned, a2); err == nil {
				t.Fatal("already signed cosign must fail")
			}
			if _, err := boundwitness.CosignBoundWitness(partial, a3); err == nil {
				t.Fatal("unlisted signer cosign must fail")
			}
			badPrev := partial.Clone()
			badPrev.PreviousHashes = nil
			if _, err := boundwitness.CosignBoundWitness(badPrev, a2); err == nil {
				t.Fatal("mismatched previous_hashes length cosign must fail")
			}
			wrongPrevStr := strings.Repeat("f", 64)
			mismatchPrev := partial.Clone()
			mismatchPrev.PreviousHashes[1] = &wrongPrevStr
			if _, err := boundwitness.CosignBoundWitness(mismatchPrev, a2); err == nil {
				t.Fatal("previous_hash mismatch cosign must fail")
			}

			// Builder error branches + atomic rollback when second signer fails
			if _, _, err := boundwitness.NewBuilder().Signer(a1).Signer(a1).Build(); err == nil {
				t.Fatal("duplicate signer must fail")
			}
			if _, _, err := boundwitness.NewBuilder().Participant("not-an-address", nil).Build(); err == nil {
				t.Fatal("invalid participant address must fail")
			}
			if _, _, err := boundwitness.NewBuilder().Signer(a1).Payload(map[string]any{"x": 1}).Build(); err == nil {
				t.Fatal("payload missing schema must fail")
			}
			if _, _, err := boundwitness.NewBuilder().Signer(a1).Payload(payload.BasePayload{Schema: "BadSchema"}).Build(); err == nil {
				t.Fatal("invalid payload schema must fail")
			}

			prevBefore := a1.PreviousHash()
			failAcct := failingAccount{Account: a3, err: errors.New("boom")}
			if _, _, err := boundwitness.NewBuilder().Signers(a1, failAcct).Payload(p1).Build(); err == nil {
				t.Fatal("failing second signer must fail Build")
			}
			if string(a1.PreviousHash()) != string(prevBefore) {
				t.Fatal("a1 previous_hash must be rolled back after second signer failure")
			}

			// QueryBoundWitness builder, JSON round-trip with Extra, Clone, Hash, DataHash, Validate
			q := payload.NewBasePayload("network.xyo.query.module.describe")
			errHash := strings.Repeat("e", 64)
			qbw, _, err := boundwitness.NewQueryBuilder().
				Query(q).
				Payload(p1).
				Payloads(p2).
				Signer(a1).
				Signers(a2).
				Participant(a3.Address(), nil).
				ErrorHashes(errHash).
				Timestamp(1700000001000).
				Destination(a3.Address()).
				Build()
			if err != nil {
				t.Fatalf("QueryBuilder.Build: %v", err)
			}
			qbw.Extra = map[string]any{"qext": 42}
			qRaw, err := json.Marshal(qbw)
			if err != nil {
				t.Fatal(err)
			}
			var qRT boundwitness.QueryBoundWitness
			if err := json.Unmarshal(qRaw, &qRT); err != nil {
				t.Fatal(err)
			}
			if qRT.Extra["qext"] == nil || qRT.Query != qbw.Query || len(qRT.ErrorHashes) != 1 {
				t.Fatalf("QueryBoundWitness round-trip failed: %+v", qRT)
			}
			if qRT.Clone() == nil || (*boundwitness.QueryBoundWitness)(nil).Clone() != nil {
				t.Fatal("QueryBoundWitness Clone mismatch")
			}
			if h, err := qRT.Hash(); err != nil || len(h) != 64 {
				t.Fatalf("QueryBoundWitness Hash: %v", err)
			}
			if dh, err := qRT.DataHash(); err != nil || len(dh) != 64 {
				t.Fatalf("QueryBoundWitness DataHash: %v", err)
			}
			if dhb, err := qRT.DataHashBytes(); err != nil || len(dhb) != 32 {
				t.Fatalf("QueryBoundWitness DataHashBytes: %v", err)
			}
			if _, _, err := boundwitness.NewQueryBuilder().Signer(a1).Build(); err == nil {
				t.Fatal("QueryBuilder without Query must fail")
			}

			// Validator full negative branches (including invalid $version & ValidateCore)
			if errs := boundwitness.ValidateBoundWitness(nil); len(errs) == 0 {
				t.Fatal("nil BW must fail ValidateBoundWitness")
			}
			if errs := boundwitness.ValidateCore(nil, nil); len(errs) == 0 {
				t.Fatal("nil BW must fail ValidateCore")
			}
			if errs := boundwitness.ValidateQueryBoundWitness(nil); len(errs) == 0 {
				t.Fatal("nil QBW must fail ValidateQueryBoundWitness")
			}
			badVer := -1
			badHash := "not-hex"
			badBW := &boundwitness.BoundWitness{
				Schema:         "wrong.schema",
				Version:        &badVer,
				Addresses:      []string{"bad-addr", a1.Address(), a1.Address()},
				PreviousHashes: []*string{&badHash},
				PayloadHashes:  []string{"bad-hash"},
				PayloadSchemas: []string{"BadSchema", "network.xyo.id"},
			}
			if errs := boundwitness.ValidateBoundWitness(badBW); len(errs) < 6 {
				t.Fatalf("expected >=6 validation errors, got %v", errs)
			}
			badQBW := &boundwitness.QueryBoundWitness{
				BoundWitness: *cosigned.Clone(),
				Query:        "bad",
				ErrorHashes:  []string{"bad-err-hash"},
			}
			if errs := boundwitness.ValidateQueryBoundWitness(badQBW); len(errs) < 2 {
				t.Fatalf("expected QBW query/error_hashes errors, got %v", errs)
			}
			badQBW.Query = ""
			if errs := boundwitness.ValidateQueryBoundWitness(badQBW); len(errs) == 0 {
				t.Fatal("missing QBW query must fail")
			}
			// Missing signature & invalid signature
			missingSig := cosigned.Clone()
			missingSig.Signatures[0] = nil
			badSigStr := strings.Repeat("0", 128)
			missingSig.Signatures[1] = &badSigStr
			if errs := boundwitness.ValidateBoundWitness(missingSig); len(errs) < 2 {
				t.Fatalf("expected missing & invalid signature errors, got %v", errs)
			}

			// BoundWitnessWrapper full branches (Wrap, ParseTuple, maps, MissingPayloads, Dig, Prev, ToResult, Validate)
			if _, err := boundwitness.Wrap(nil, nil); err == nil {
				t.Fatal("Wrap(nil) must fail")
			}
			if _, err := boundwitness.Wrap(cosigned, []any{[]int{1}}); err == nil {
				t.Fatal("Wrap invalid payload must fail")
			}
			wrap, err := boundwitness.Wrap(cosigned, builtPayloads, payload.NewModuleErrorPayload("W", "m", ""))
			if err != nil {
				t.Fatal(err)
			}
			if h, err := wrap.Hash(); err != nil || len(h) != 64 {
				t.Fatalf("wrap.Hash: %v", err)
			}
			if dh, err := wrap.DataHash(); err != nil || len(dh) != 64 {
				t.Fatalf("wrap.DataHash: %v", err)
			}
			if missing, err := wrap.MissingPayloads(); err != nil || len(missing) != 0 {
				t.Fatalf("MissingPayloads: %v err=%v", missing, err)
			}
			if len(wrap.HashesBySchema(payload.SchemaId)) != 1 || len(wrap.PayloadsBySchema(payload.SchemaId)) != 1 {
				t.Fatal("HashesBySchema / PayloadsBySchema mismatch")
			}
			p1H, _ := payload.Hash(p1)
			p1DH, _ := payload.DataHash(p1)
			if byH, err := wrap.PayloadsByHashes([]string{p1H}); err != nil || len(byH) != 1 {
				t.Fatalf("PayloadsByHashes: %v", err)
			}
			if byDH, err := wrap.PayloadsByDataHashes([]string{p1DH}); err != nil || len(byDH) != 1 {
				t.Fatalf("PayloadsByDataHashes: %v", err)
			}
			if wrappedP, err := wrap.WrappedPayloads(); err != nil || len(wrappedP) != 2 {
				t.Fatalf("WrappedPayloads: %v", err)
			}
			if wrap.Prev(a1.Address()) != nil || wrap.PreviousHashForAddress("unknown") != nil {
				t.Fatal("Prev on genesis / unknown should be nil")
			}
			if len(wrap.ToResult()) != 3 {
				t.Fatal("ToResult must have 3 elements")
			}
			if errs := wrap.Validate(); len(errs) != 0 {
				t.Fatalf("wrap.Validate failed: %v", errs)
			}

			// Nested BW Dig(0), Dig(1), Dig(2)
			outerBW, outerPayloads, err := boundwitness.NewBuilder().Signer(a1).Payload(cosigned).Build()
			if err != nil {
				t.Fatal(err)
			}
			outerWrap, err := boundwitness.Wrap(outerBW, outerPayloads)
			if err != nil {
				t.Fatal(err)
			}
			if len(outerWrap.Dig(0)) != 1 || len(outerWrap.Dig(1)) != 1 || len(outerWrap.Dig(2)) != 1 {
				t.Fatal("Dig depth 0/1/2 mismatch")
			}
			// MissingPayloads when payloads omitted
			emptyWrap, err := boundwitness.Wrap(cosigned, nil)
			if err != nil {
				t.Fatal(err)
			}
			if missing, err := emptyWrap.MissingPayloads(); err != nil || len(missing) != 2 {
				t.Fatalf("expected 2 missing payloads, got %v err=%v", missing, err)
			}

			// ParseTuple valid & error cases
			tupleBytes, _ := json.Marshal(wrap.ToResult())
			parsedWrap, err := boundwitness.ParseTuple(tupleBytes)
			if err != nil || len(parsedWrap.Payloads) != 2 || len(parsedWrap.Errors) != 1 {
				t.Fatalf("ParseTuple failed: %+v err=%v", parsedWrap, err)
			}
			for _, badTuple := range []string{`not-json`, `[{}]`, `["bad",[]]`, `[{},"bad"]`, `[{},[],"bad"]`} {
				if _, err := boundwitness.ParseTuple([]byte(badTuple)); err == nil {
					t.Errorf("ParseTuple(%s) expected error", badTuple)
				}
			}
		})
	}
}

type emptySchemaPayload struct{}

func (emptySchemaPayload) GetSchema() string { return "" }

func TestBoundWitnessAdditionalEdgeBranches(t *testing.T) {
	// WithBuildLock
	called := false
	if err := boundwitness.WithBuildLock(func() error {
		called = true
		return nil
	}); err != nil || !called {
		t.Fatalf("WithBuildLock failed: called=%v err=%v", called, err)
	}

	a1, _ := account.RandomAccount()
	a2, _ := account.RandomAccount()
	prevHex := "0x" + strings.Repeat("aa", 32)
	p1 := payload.NewIdPayload("edge")

	// Participant with non-nil PreviousHash
	bwPart, _, err := boundwitness.NewBuilder().
		Signer(a1).
		Participant(a2.Address(), &prevHex).
		Payload(p1).
		Build()
	if err != nil || bwPart.PreviousHashes[1] == nil || *bwPart.PreviousHashes[1] != strings.Repeat("aa", 32) {
		t.Fatalf("Participant with previous hash failed: %+v err=%v", bwPart, err)
	}
	// CosignBoundWitness when bwPrev != nil and signerPrev == nil (stringPtrEqual mismatch)
	if _, err := boundwitness.CosignBoundWitness(bwPart, a2); err == nil {
		t.Fatal("cosign with nil signer prev vs non-nil bw prev must fail")
	}
	// CosignBoundWitness with Signatures == nil expansion & failing signer
	bwNoSig, _, err := boundwitness.NewBuilder().Participant(a2.Address(), nil).Payload(p1).Build()
	if err != nil {
		t.Fatal(err)
	}
	bwNoSig.Signatures = nil
	if _, err := boundwitness.CosignBoundWitness(bwNoSig, failingAccount{Account: a2, err: errors.New("sign fail")}); err == nil {
		t.Fatal("failing cosigner must return error")
	}
	cosignedExpanded, err := boundwitness.CosignBoundWitness(bwNoSig, a2)
	if err != nil || len(cosignedExpanded.Signatures) != 1 || cosignedExpanded.Signatures[0] == nil {
		t.Fatalf("cosign with nil Signatures expansion failed: %+v err=%v", cosignedExpanded, err)
	}

	// Builder error paths: empty schema typed payload, unmarshalable payload, bad QBW query payload & failing QBW signer
	if _, _, err := boundwitness.NewBuilder().Payload(emptySchemaPayload{}).Build(); err == nil {
		t.Fatal("empty schema typed payload must fail")
	}
	if _, _, err := boundwitness.NewBuilder().Payload(map[string]any{"schema": "network.xyo.test", "nan": math.NaN()}).Build(); err == nil {
		t.Fatal("NaN payload must fail")
	}
	if _, _, err := boundwitness.NewQueryBuilder().Query(map[string]any{"schema": "network.xyo.query", "nan": math.NaN()}).Build(); err == nil {
		t.Fatal("NaN query payload must fail")
	}
	if _, _, err := boundwitness.NewQueryBuilder().Query(map[string]any{"schema": "network.xyo.query"}).Participant("bad-addr", nil).Build(); err == nil {
		t.Fatal("bad QBW participant must fail")
	}
	if _, _, err := boundwitness.NewQueryBuilder().Query(map[string]any{"schema": "network.xyo.query"}).Signer(failingAccount{Account: a1, err: errors.New("qbw fail")}).Build(); err == nil {
		t.Fatal("failing QBW signer must fail")
	}

	// BoundWitness & QueryBoundWitness MarshalJSON / UnmarshalJSON error branches
	badBW := &boundwitness.BoundWitness{Schema: boundwitness.SchemaBoundWitness, Extra: map[string]any{"bad": math.NaN()}}
	if _, err := json.Marshal(badBW); err == nil {
		t.Fatal("MarshalJSON with NaN Extra must fail")
	}
	var outBW boundwitness.BoundWitness
	if err := json.Unmarshal([]byte(`"not-obj"`), &outBW); err == nil {
		t.Fatal("UnmarshalJSON non-object BW must fail")
	}
	if err := json.Unmarshal([]byte(`{"addresses":"bad"}`), &outBW); err == nil {
		t.Fatal("UnmarshalJSON bad addresses BW must fail")
	}
	var outQBW boundwitness.QueryBoundWitness
	if err := json.Unmarshal([]byte(`"not-obj"`), &outQBW); err == nil {
		t.Fatal("UnmarshalJSON non-object QBW must fail")
	}
	badQBW := &boundwitness.QueryBoundWitness{BoundWitness: *badBW, Query: strings.Repeat("aa", 32)}
	if _, err := json.Marshal(badQBW); err == nil {
		t.Fatal("MarshalJSON bad QBW Extra must fail")
	}

	// ValidateCore & invalid $version & invalid hex char in payload_hashes
	validBW, _, _ := boundwitness.NewBuilder().Signer(a1).Payload(p1).Build()
	if errs := boundwitness.ValidateCore(validBW, validBW); len(errs) != 0 {
		t.Fatalf("ValidateCore valid BW failed: %v", errs)
	}
	badVer := -5
	badVerBW := validBW.Clone()
	badVerBW.Version = &badVer
	if errs := boundwitness.ValidateBoundWitness(badVerBW); len(errs) == 0 {
		t.Fatal("negative $version must fail validation")
	}
	badHexBW := validBW.Clone()
	badHexBW.PayloadHashes = []string{strings.Repeat("g", 64)}
	if errs := boundwitness.ValidateBoundWitness(badHexBW); len(errs) == 0 {
		t.Fatal("non-hex payload hash must fail validation")
	}

	// Wrapper edge branches: dataHash fallback in MissingPayloads & Dig, missing/invalid/duplicate nested BW, NaN payload errors
	metaPayload := payload.AnyPayload{"schema": "network.xyo.test", "$meta": "x", "v": 1}
	dhOnly, _ := metaPayload.DataHash()
	dhBW := &boundwitness.BoundWitness{
		Schema:         boundwitness.SchemaBoundWitness,
		Addresses:      []string{},
		PreviousHashes: []*string{},
		PayloadHashes:  []string{dhOnly},
		PayloadSchemas: []string{"network.xyo.test"},
	}
	dhWrap, err := boundwitness.Wrap(dhBW, []any{metaPayload})
	if err != nil {
		t.Fatal(err)
	}
	if missing, err := dhWrap.MissingPayloads(); err != nil || len(missing) != 0 {
		t.Fatalf("MissingPayloads dataHash match failed: %v %v", missing, err)
	}
	// Dig with dataHash match, missing hash, non-BW payload pretending to be BW schema, and duplicate nested hash
	innerBW, _, _ := boundwitness.NewBuilder().Signer(a1).Payload(p1).Build()
	innerDH, _ := innerBW.DataHash()
	innerWithMeta, _ := payload.ToAnyPayload(innerBW)
	innerWithMeta["$extra"] = "changes-root-hash"
	badNested := payload.AnyPayload{"schema": boundwitness.SchemaBoundWitness, "addresses": "not-a-slice"}
	badNestedH, _ := badNested.Hash()
	digBW := &boundwitness.BoundWitness{
		Schema:         boundwitness.SchemaBoundWitness,
		Addresses:      []string{"not-valid-addr"},
		PreviousHashes: []*string{nil},
		PayloadHashes:  []string{innerDH, innerDH, strings.Repeat("ff", 32), badNestedH},
		PayloadSchemas: []string{boundwitness.SchemaBoundWitness, boundwitness.SchemaBoundWitness, boundwitness.SchemaBoundWitness, boundwitness.SchemaBoundWitness},
	}
	digWrap := &boundwitness.BoundWitnessWrapper{
		BoundWitness: digBW,
		Payloads:     []payload.AnyPayload{innerWithMeta, badNested},
	}
	if dug := digWrap.Dig(2); len(dug) != 1 {
		t.Fatalf("expected 1 unique dug nested BW, got %d", len(dug))
	}
	if digWrap.PreviousHashForAddress("not-valid-addr") != nil {
		t.Fatal("expected nil prev hash for non-normalized address")
	}

	// Wrapper NaN payload error paths
	nanWrap := &boundwitness.BoundWitnessWrapper{
		BoundWitness: validBW,
		Payloads:     []payload.AnyPayload{{"schema": "network.xyo.test", "nan": math.NaN()}},
	}
	if _, err := nanWrap.PayloadsHashMap(); err == nil {
		t.Fatal("expected PayloadsHashMap error")
	}
	if _, err := nanWrap.PayloadsDataHashMap(); err == nil {
		t.Fatal("expected PayloadsDataHashMap error")
	}
	if _, err := nanWrap.MissingPayloads(); err == nil {
		t.Fatal("expected MissingPayloads error")
	}
	if _, err := nanWrap.PayloadsByHashes([]string{strings.Repeat("aa", 32)}); err == nil {
		t.Fatal("expected PayloadsByHashes error")
	}
	if _, err := nanWrap.PayloadsByDataHashes([]string{strings.Repeat("aa", 32)}); err == nil {
		t.Fatal("expected PayloadsByDataHashes error")
	}
	if dug := nanWrap.Dig(1); dug != nil {
		t.Fatalf("expected nil Dig on unhashable payload, got %v", dug)
	}
}
