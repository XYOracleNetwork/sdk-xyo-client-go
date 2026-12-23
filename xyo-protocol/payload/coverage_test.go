package payload_test

import (
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/payload"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/xyotest"
)

func TestSharedSequencesSchemasHuriAndCanonicalEdgeVectors(t *testing.T) {
	// 1. xyo-protocol/payloads.json (Yellow Paper + §8.3.2 + canonical edge cases)
	var pDoc struct {
		YellowPaper []struct {
			ID       string `json:"id"`
			RawJSON  string `json:"raw_json"`
			Hash     string `json:"hash"`
			DataHash string `json:"data_hash"`
		} `json:"yellow_paper_vectors"`
		IDs []struct {
			Salt string `json:"salt"`
			Hash string `json:"hash"`
		} `json:"yellow_paper_8_3_2_id_payloads"`
		CanonicalEdges []struct {
			ID               string `json:"id"`
			RawJSON          string `json:"raw_json"`
			CanonicalAllMeta string `json:"canonical_all_meta"`
			Hash             string `json:"hash"`
			DataHash         string `json:"data_hash"`
		} `json:"canonical_edge_cases"`
	}
	if err := xyotest.LoadVectorFile("xyo-protocol", "payloads.json", &pDoc); err != nil {
		t.Fatal(err)
	}
	for _, tc := range pDoc.YellowPaper {
		raw := json.RawMessage(tc.RawJSON)
		if tc.Hash != "" {
			if got, err := payload.Hash(raw); err != nil || got != tc.Hash {
				t.Errorf("%s hash: got %s err=%v want %s", tc.ID, got, err, tc.Hash)
			}
		}
		if tc.DataHash != "" {
			if got, err := payload.DataHash(raw); err != nil || got != tc.DataHash {
				t.Errorf("%s dataHash: got %s err=%v want %s", tc.ID, got, err, tc.DataHash)
			}
		}
	}
	for _, tc := range pDoc.IDs {
		got, err := payload.Hash(payload.NewIdPayload(tc.Salt))
		if err != nil || got != tc.Hash {
			t.Errorf("IdPayload(%s): got %s err=%v want %s", tc.Salt, got, err, tc.Hash)
		}
	}
	for _, tc := range pDoc.CanonicalEdges {
		raw := json.RawMessage(tc.RawJSON)
		canon, err := payload.CanonicalJSON(raw, payload.MetaExclusionAllMeta)
		if err != nil {
			t.Fatalf("%s CanonicalJSON error: %v", tc.ID, err)
		}
		// Verify SHA-256 hashes (authoritative cross-SDK check) and UTF-16 ordering.
		if got, err := payload.Hash(raw); err != nil || got != tc.Hash {
			t.Errorf("%s hash: got %s err=%v want %s", tc.ID, got, err, tc.Hash)
		}
		if got, err := payload.DataHash(raw); err != nil || got != tc.DataHash {
			t.Errorf("%s dataHash: got %s err=%v want %s", tc.ID, got, err, tc.DataHash)
		}
		if string(canon) != tc.CanonicalAllMeta {
			t.Errorf("%s canon:\n got  %s\n want %s", tc.ID, string(canon), tc.CanonicalAllMeta)
		}
	}

	// 2. xyo-protocol/sequences-and-huri.json
	var seqDoc struct {
		Sequences []struct {
			EpochMs           uint64 `json:"epoch_ms"`
			Nonce             uint32 `json:"nonce"`
			Hash              string `json:"hash"`
			Address           string `json:"address"`
			LocalSequence     string `json:"local_sequence"`
			QualifiedSequence string `json:"qualified_sequence"`
		} `json:"sequences"`
		Schemas struct {
			Valid []struct {
				Schema     string `json:"schema"`
				RootDomain string `json:"root_domain"`
				Levels     int    `json:"levels"`
			} `json:"valid"`
			Invalid []string `json:"invalid"`
		} `json:"schemas"`
		Huris struct {
			Valid []struct {
				Input  string `json:"input"`
				Scheme string `json:"scheme"`
				Host   string `json:"host"`
				Path   string `json:"path"`
				Hash   string `json:"hash"`
			} `json:"valid"`
			Invalid []string `json:"invalid"`
		} `json:"huris"`
	}
	if err := xyotest.LoadVectorFile("xyo-protocol", "sequences-and-huri.json", &seqDoc); err != nil {
		t.Fatal(err)
	}
	for _, s := range seqDoc.Sequences {
		loc, err := payload.LocalSequence(s.EpochMs, s.Nonce, s.Hash)
		if err != nil || loc != s.LocalSequence || !payload.IsValidLocalSequence(loc) {
			t.Fatalf("LocalSequence mismatch: got %q err=%v want %q", loc, err, s.LocalSequence)
		}
		qual, err := payload.QualifiedSequence(s.EpochMs, s.Nonce, s.Hash, s.Address)
		if err != nil || qual != s.QualifiedSequence || !payload.IsValidQualifiedSequence(qual) {
			t.Fatalf("QualifiedSequence mismatch: got %q err=%v want %q", qual, err, s.QualifiedSequence)
		}
	}
	if payload.CompareSequence(seqDoc.Sequences[0].LocalSequence, seqDoc.Sequences[1].LocalSequence) >= 0 {
		t.Fatal("CompareSequence order mismatch")
	}
	if _, err := payload.LocalSequence(1, 0, "short"); err == nil {
		t.Fatal("short hash must fail LocalSequence")
	}
	if _, err := payload.QualifiedSequence(1, 0, "short", seqDoc.Sequences[0].Address); err == nil {
		t.Fatal("short hash must fail QualifiedSequence")
	}
	if _, err := payload.QualifiedSequence(1, 0, seqDoc.Sequences[0].Hash, "bad"); err == nil {
		t.Fatal("bad address must fail QualifiedSequence")
	}
	if payload.IsValidLocalSequence("") || payload.IsValidQualifiedSequence("") {
		t.Fatal("empty sequences must be invalid")
	}

	for _, sc := range seqDoc.Schemas.Valid {
		if err := payload.ValidateSchemaName(sc.Schema); err != nil {
			t.Errorf("valid schema %q failed: %v", sc.Schema, err)
		}
		dom, err := payload.SchemaRootDomain(sc.Schema)
		if err != nil || dom != sc.RootDomain || payload.SchemaNameLevels(sc.Schema) != sc.Levels {
			t.Errorf("schema helpers mismatch for %q: dom=%q err=%v levels=%d", sc.Schema, dom, err, payload.SchemaNameLevels(sc.Schema))
		}
	}
	for _, bad := range seqDoc.Schemas.Invalid {
		if err := payload.ValidateSchemaName(bad); err == nil {
			t.Errorf("invalid schema %q expected error", bad)
		}
	}
	if _, err := payload.SchemaRootDomain("single"); err == nil || payload.SchemaNameLevels("") != 0 {
		t.Fatal("edge schema helpers mismatch")
	}

	for _, hv := range seqDoc.Huris.Valid {
		h, err := payload.ParseHuri(hv.Input)
		if err != nil || h.Hash != hv.Hash {
			t.Fatalf("ParseHuri(%q): %+v err=%v", hv.Input, h, err)
		}
		if strings.Contains(hv.Input, "://") {
			if h.Protocol != hv.Scheme || h.Host != hv.Host || h.Path != hv.Path || h.String() != hv.Input {
				t.Errorf("URL HURI mismatch: %+v -> %s", h, h.String())
			}
		} else if h.String() != hv.Hash {
			t.Errorf("bare HURI String(): got %q", h.String())
		}
	}
	for _, bad := range seqDoc.Huris.Invalid {
		if _, err := payload.ParseHuri(bad); err == nil {
			t.Errorf("ParseHuri(%q) expected error", bad)
		}
	}
	if _, err := payload.ParseHuri(""); err == nil {
		t.Fatal("empty HURI must fail")
	}
	if _, err := payload.ParseHuri("https://onlyhost/"); err == nil {
		t.Fatal("missing hash segment HURI must fail")
	}
	if _, err := payload.ParseHuri("http://[::1]:bad/abc"); err == nil {
		t.Fatal("malformed URL HURI must fail")
	}
	var nilH *payload.Huri
	if nilH.String() != "" {
		t.Fatal("nil Huri String() must be empty")
	}
	noProtoH := &payload.Huri{Host: "example.com", Hash: seqDoc.Sequences[0].Hash}
	if noProtoH.String() != "https://example.com/"+seqDoc.Sequences[0].Hash {
		t.Errorf("default https Huri String(): got %q", noProtoH.String())
	}
}

func TestCanonicalPayloadHelpersTypesAndValidatorFullBranches(t *testing.T) {
	// CanonicalJSON edge cases: nil, raw bytes, control chars, exponents, depth limit, unsupported/invalid inputs
	if b, err := payload.CanonicalJSON(nil, payload.MetaExclusionNone); err != nil || string(b) != "null" {
		t.Fatalf("nil canonical: %s err=%v", b, err)
	}
	if b, err := payload.CanonicalJSON([]byte(`{"a":"\b\f\n\r\t\"\\\u0001","b":18446744073709551615,"c":1e22,"d":1e-7,"e":0.0}`), payload.MetaExclusionNone); err != nil || !strings.Contains(string(b), `\u0001`) || !strings.Contains(string(b), `1e+22`) {
		t.Fatalf("control/number canonical: %s err=%v", b, err)
	}
	if _, err := payload.CanonicalJSON(map[string]any{"bad": math.NaN()}, payload.MetaExclusionNone); err == nil {
		t.Fatal("NaN must fail canonical JSON")
	}
	if _, err := payload.CanonicalJSON([]byte("{invalid"), payload.MetaExclusionNone); err == nil {
		t.Fatal("invalid JSON bytes must fail")
	}
	if _, err := payload.CanonicalJSONWithMaxDepth(map[string]any{"a": 1}, payload.MetaExclusionNone, -1); err == nil {
		t.Fatal("negative maxDepth must fail")
	}
	// Deeply nested object exceeds depth limit
	nested := map[string]any{"leaf": 1}
	for i := 0; i < 10; i++ {
		nested = map[string]any{"n": nested}
	}
	if _, err := payload.CanonicalJSONWithMaxDepth(nested, payload.MetaExclusionNone, 5); err == nil {
		t.Fatal("exceeding maxDepth must fail")
	}
	if b, err := payload.HashBytes(payload.NewIdPayload("hb")); err != nil || len(b) != 32 {
		t.Fatalf("HashBytes: %v", err)
	}
	if b, err := payload.DataHashBytes(payload.NewIdPayload("dhb")); err != nil || len(b) != 32 {
		t.Fatalf("DataHashBytes: %v", err)
	}
	if _, err := payload.SHA256Hex(func() {}, payload.MetaExclusionNone); err == nil {
		t.Fatal("unmarshalable func must fail SHA256Hex")
	}
	if _, err := payload.SHA256Bytes(func() {}, payload.MetaExclusionNone); err == nil {
		t.Fatal("unmarshalable func must fail SHA256Bytes")
	}
	// UTF-16 sorting edge: prefix match & length tie-breaking with non-ASCII keys
	if b, err := payload.CanonicalJSON(map[string]any{"é": 1, "éa": 2, "é0": 3}, payload.MetaExclusionNone); err != nil || string(b) != `{"é":1,"é0":3,"éa":2}` {
		t.Fatalf("UTF-16 tie-break canonical: %s err=%v", b, err)
	}

	// AnyPayload getters, Builder, OmitMeta helpers, batch helpers
	ap := payload.NewAnyPayload("NETWORK.XYO.TEST", map[string]any{
		"s":    "hello",
		"i":    7,
		"i64":  int64(8),
		"f":    float64(9),
		"num":  json.Number("10"),
		"b":    true,
		"_st":  "storage",
		"$cli": "client",
	})
	if ap.GetSchema() != "network.xyo.test" {
		t.Fatal("schema should be lowercased")
	}
	if (payload.AnyPayload{}).GetSchema() != "" {
		t.Fatal("empty AnyPayload schema should be empty")
	}
	if v, ok := ap.String("s"); !ok || v != "hello" {
		t.Fatal("String getter failed")
	}
	if v, ok := ap.Int64("i"); !ok || v != 7 {
		t.Fatal("Int64(int) failed")
	}
	if v, ok := ap.Int64("i64"); !ok || v != 8 {
		t.Fatal("Int64(int64) failed")
	}
	if v, ok := ap.Int64("f"); !ok || v != 9 {
		t.Fatal("Int64(float64) failed")
	}
	if v, ok := ap.Int64("num"); !ok || v != 10 {
		t.Fatal("Int64(json.Number) failed")
	}
	if _, ok := ap.Int64("s"); ok {
		t.Fatal("Int64 on string must be false")
	}
	if v, ok := ap.Bool("b"); !ok || !v {
		t.Fatal("Bool getter failed")
	}
	if _, err := ap.Hash(); err != nil {
		t.Fatal(err)
	}
	if _, err := ap.DataHash(); err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Schema string `json:"schema"`
		S      string `json:"s"`
	}
	if err := ap.DecodeInto(&decoded); err != nil || decoded.S != "hello" {
		t.Fatalf("DecodeInto failed: %+v err=%v", decoded, err)
	}

	// ToAnyPayload branches: AnyPayload, map[string]any, struct, invalid non-object, unmarshalable
	if _, err := payload.ToAnyPayload(ap); err != nil {
		t.Fatal(err)
	}
	if _, err := payload.ToAnyPayload(map[string]any{"schema": "network.xyo.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := payload.ToAnyPayload(payload.NewIdPayload("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := payload.ToAnyPayload([]int{1, 2}); err == nil {
		t.Fatal("array must fail ToAnyPayload")
	}
	if _, err := payload.ToAnyPayload(func() {}); err == nil {
		t.Fatal("func must fail ToAnyPayload")
	}

	// PayloadBuilder & Omit helpers
	if _, err := payload.NewBuilder("").Build(); err == nil {
		t.Fatal("empty schema builder must fail")
	}
	if _, err := payload.NewBuilder("").BuildWithHashMeta(); err == nil {
		t.Fatal("empty schema BuildWithHashMeta must fail")
	}
	built, err := payload.NewBuilder("network.xyo.test").
		Field("k", "v").
		Fields(map[string]any{"$c": 1, "_s": 2}).
		BuildWithHashMeta()
	if err != nil {
		t.Fatal(err)
	}
	if _, has := payload.OmitStorageMeta(built)["_s"]; has {
		t.Fatal("OmitStorageMeta must strip _s")
	}
	if _, has := payload.OmitClientMeta(built)["$c"]; has {
		t.Fatal("OmitClientMeta must strip $c")
	}
	om := payload.OmitMeta(built)
	if _, has := om["_s"]; has {
		t.Fatal("OmitMeta must strip _s")
	}
	if _, has := om["$c"]; has {
		t.Fatal("OmitMeta must strip $c")
	}
	if _, err := payload.AddHashMeta([]int{1}); err == nil {
		t.Fatal("AddHashMeta non-object must fail")
	}

	// Typed constructors
	_ = payload.NewBasePayload("network.xyo.test")
	if payload.NewModuleErrorPayload("E", "msg", "q").GetSchema() != payload.SchemaModuleError {
		t.Fatal("NewModuleErrorPayload schema mismatch")
	}
	if payload.NewPayloadBundle("root").GetSchema() != payload.SchemaPayloadBundle {
		t.Fatal("NewPayloadBundle schema mismatch")
	}
	if payload.NewEventPayload("ev", 123).GetSchema() != payload.SchemaEvent {
		t.Fatal("NewEventPayload schema mismatch")
	}
	if payload.NewSystemInfoPayload(map[string]any{"d": 1}, nil, nil).GetSchema() != payload.SchemaSystemInfo {
		t.Fatal("NewSystemInfoPayload schema mismatch")
	}

	// Batch helpers + error paths
	items := []payload.IdPayload{payload.NewIdPayload("0"), payload.NewIdPayload("1"), payload.NewIdPayload("2")}
	hs, err := payload.Hashes(items)
	if err != nil || len(hs) != 3 {
		t.Fatalf("Hashes: %v", err)
	}
	dhs, err := payload.DataHashes(items)
	if err != nil || len(dhs) != 3 {
		t.Fatalf("DataHashes: %v", err)
	}
	if pairs, err := payload.HashPairs(items); err != nil || len(pairs) != 3 {
		t.Fatalf("HashPairs: %v", err)
	}
	if dpairs, err := payload.DataHashPairs(items); err != nil || len(dpairs) != 3 {
		t.Fatalf("DataHashPairs: %v", err)
	}
	if hm, err := payload.ToHashMap(items); err != nil || hm[hs[1]].Salt != "1" {
		t.Fatalf("ToHashMap: %v", err)
	}
	if dhm, err := payload.ToDataHashMap(items); err != nil || dhm[dhs[2]].Salt != "2" {
		t.Fatalf("ToDataHashMap: %v", err)
	}
	if ex, err := payload.FilterExcludeByHash(items, []string{hs[0]}); err != nil || len(ex) != 2 {
		t.Fatalf("FilterExcludeByHash: %v", err)
	}
	if ex, err := payload.FilterExcludeByDataHash(items, []string{dhs[0]}); err != nil || len(ex) != 2 {
		t.Fatalf("FilterExcludeByDataHash: %v", err)
	}
	if inc, err := payload.FilterIncludeByHash(items, []string{hs[1]}); err != nil || len(inc) != 1 {
		t.Fatalf("FilterIncludeByHash: %v", err)
	}
	if inc, err := payload.FilterIncludeByDataHash(items, []string{dhs[2]}); err != nil || len(inc) != 1 {
		t.Fatalf("FilterIncludeByDataHash: %v", err)
	}
	anyItems := []payload.AnyPayload{
		{"schema": "network.xyo.id", "salt": "0"},
		{"schema": "network.xyo.id", "salt": "1"},
	}
	anyHash0, err := anyItems[0].Hash()
	if err != nil {
		t.Fatal(err)
	}
	if matched, err := payload.FilterByRequestedHashes(anyItems, []string{"0x" + anyHash0}); err != nil || len(matched) != 1 || matched[0]["salt"] != "0" {
		t.Fatalf("FilterByRequestedHashes: %+v err=%v", matched, err)
	}
	if matched, err := payload.FilterByRequestedHashes(anyItems, []string{strings.Repeat("aa", 32)}); err != nil || len(matched) != 0 {
		t.Fatalf("FilterByRequestedHashes unmatched: %+v err=%v", matched, err)
	}
	if matched, err := payload.FilterByRequestedHashes(anyItems, nil); err != nil || matched != nil {
		t.Fatalf("FilterByRequestedHashes empty hashes: %+v err=%v", matched, err)
	}
	if matched, err := payload.FilterByRequestedHashes(anyItems, []string{"  "}); err != nil || matched != nil {
		t.Fatalf("FilterByRequestedHashes blank hashes: %+v err=%v", matched, err)
	}
	anyDH1, err := anyItems[1].DataHash()
	if err != nil {
		t.Fatal(err)
	}
	if matched, err := payload.FilterByRequestedHashes(anyItems, []string{anyDH1}); err != nil || len(matched) != 1 || matched[0]["salt"] != "1" {
		t.Fatalf("FilterByRequestedHashes dataHash: %+v err=%v", matched, err)
	}
	if _, err := payload.FilterByRequestedHashes([]payload.AnyPayload{{"bad": math.NaN()}}, []string{anyHash0}); err == nil {
		t.Fatal("FilterByRequestedHashes must fail on non-canonical payload")
	}
	if found, ok, err := payload.FindByHash(items, hs[1]); err != nil || !ok || found.Salt != "1" {
		t.Fatalf("FindByHash: %v", err)
	}
	if _, ok, err := payload.FindByHash(items, strings.Repeat("0", 64)); err != nil || ok {
		t.Fatal("FindByHash missing should return false")
	}
	if found, ok, err := payload.FindByDataHash(items, dhs[2]); err != nil || !ok || found.Salt != "2" {
		t.Fatalf("FindByDataHash: %v", err)
	}
	if _, ok, err := payload.FindByDataHash(items, strings.Repeat("0", 64)); err != nil || ok {
		t.Fatal("FindByDataHash missing should return false")
	}
	// Error propagation in batch helpers
	badItems := []any{func() {}}
	if _, err := payload.Hashes(badItems); err == nil {
		t.Fatal("Hashes error expected")
	}
	if _, err := payload.DataHashes(badItems); err == nil {
		t.Fatal("DataHashes error expected")
	}
	if _, err := payload.HashPairs(badItems); err == nil {
		t.Fatal("HashPairs error expected")
	}
	if _, err := payload.DataHashPairs(badItems); err == nil {
		t.Fatal("DataHashPairs error expected")
	}
	if _, err := payload.ToHashMap(badItems); err == nil {
		t.Fatal("ToHashMap error expected")
	}
	if _, err := payload.ToDataHashMap(badItems); err == nil {
		t.Fatal("ToDataHashMap error expected")
	}
	if _, err := payload.FilterExcludeByHash(badItems, nil); err == nil {
		t.Fatal("FilterExcludeByHash error expected")
	}
	if _, err := payload.FilterExcludeByDataHash(badItems, nil); err == nil {
		t.Fatal("FilterExcludeByDataHash error expected")
	}
	if _, err := payload.FilterIncludeByHash(badItems, nil); err == nil {
		t.Fatal("FilterIncludeByHash error expected")
	}
	if _, err := payload.FilterIncludeByDataHash(badItems, nil); err == nil {
		t.Fatal("FilterIncludeByDataHash error expected")
	}
	if _, _, err := payload.FindByHash(badItems, "abc"); err == nil {
		t.Fatal("FindByHash error expected")
	}
	if _, _, err := payload.FindByDataHash(badItems, "abc"); err == nil {
		t.Fatal("FindByDataHash error expected")
	}

	// ValidatePayload & PayloadWrapper full branches
	if errs := payload.ValidatePayload(nil); len(errs) == 0 {
		t.Fatal("nil payload must fail ValidatePayload")
	}
	if errs := payload.ValidatePayload(payload.NewIdPayload("ok")); len(errs) != 0 {
		t.Fatalf("valid payload failed ValidatePayload: %v", errs)
	}
	if errs := payload.ValidatePayload(payload.BasePayload{Schema: "Bad"}); len(errs) == 0 {
		t.Fatal("invalid schema must fail ValidatePayload")
	}
	if _, err := payload.Wrap(nil); err == nil {
		t.Fatal("Wrap(nil) must fail")
	}
	if _, err := payload.Wrap([]int{1}); err == nil {
		t.Fatal("Wrap(array) must fail")
	}
	if _, err := payload.Wrap(map[string]any{"x": 1}); err == nil {
		t.Fatal("Wrap missing schema must fail")
	}
	pw, err := payload.Wrap(map[string]any{"schema": "network.xyo.id", "salt": "w"})
	if err != nil || pw.Schema() != "network.xyo.id" || pw.Payload() == nil {
		t.Fatalf("Wrap map: %v", err)
	}
	// Cached Hash & DataHash calls
	h1, _ := pw.Hash()
	h2, _ := pw.Hash()
	dh1, _ := pw.DataHash()
	dh2, _ := pw.DataHash()
	if h1 != h2 || dh1 != dh2 {
		t.Fatal("cached Hash/DataHash mismatch")
	}
	badSchemaPW, err := payload.Wrap(payload.BasePayload{Schema: "BadSchema"})
	if err != nil {
		t.Fatal(err)
	}
	if errs := badSchemaPW.Validate(); len(errs) == 0 {
		t.Fatal("bad schema wrapper must fail Validate")
	}
}
