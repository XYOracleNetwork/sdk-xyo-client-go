package xyoclient_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"

	xyoclient "github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-client"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/account"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/boundwitness"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/payload"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/xyotest"
)

func TestSharedModuleQueriesAndArchivistNextVectors(t *testing.T) {
	var doc struct {
		QuerySchemas []string `json:"query_schemas"`
		NextSem      struct {
			Salts []string `json:"salts"`
			Cases []struct {
				CursorIndex   int      `json:"cursor_index"`
				Open          bool     `json:"open"`
				Order         string   `json:"order"`
				Limit         int      `json:"limit"`
				ExpectedSalts []string `json:"expected_salts"`
			} `json:"cases"`
		} `json:"archivist_next_semantics"`
		Mnemonics []string `json:"deterministic_test_mnemonics"`
	}
	if err := xyotest.LoadVectorFile("xyo-client", "module-queries.json", &doc); err != nil {
		t.Fatal(err)
	}

	// 1. Verify all 27 canonical QuerySchemas match the shared vector catalog
	goSchemas := []string{
		xyoclient.QuerySchemaArchivistAll,
		xyoclient.QuerySchemaArchivistClear,
		xyoclient.QuerySchemaArchivistCommit,
		xyoclient.QuerySchemaArchivistDelete,
		xyoclient.QuerySchemaArchivistGet,
		xyoclient.QuerySchemaArchivistInsert,
		xyoclient.QuerySchemaArchivistNext,
		xyoclient.QuerySchemaArchivistSnapshot,
		xyoclient.QuerySchemaBridgeConnect,
		xyoclient.QuerySchemaBridgeDisconnect,
		xyoclient.QuerySchemaBridgeExpose,
		xyoclient.QuerySchemaBridgeUnexpose,
		xyoclient.QuerySchemaDivinerDivine,
		xyoclient.QuerySchemaModuleAddress,
		xyoclient.QuerySchemaModuleAddressPreviousHash,
		xyoclient.QuerySchemaModuleDescribe,
		xyoclient.QuerySchemaModuleDiscover,
		xyoclient.QuerySchemaModuleManifest,
		xyoclient.QuerySchemaModuleState,
		xyoclient.QuerySchemaModuleSubscribe,
		xyoclient.QuerySchemaNodeAttach,
		xyoclient.QuerySchemaNodeAttached,
		xyoclient.QuerySchemaNodeCertify,
		xyoclient.QuerySchemaNodeDetach,
		xyoclient.QuerySchemaNodeRegistered,
		xyoclient.QuerySchemaSentinelReport,
		xyoclient.QuerySchemaWitnessObserve,
	}
	sort.Strings(goSchemas)
	wantSchemas := append([]string(nil), doc.QuerySchemas...)
	sort.Strings(wantSchemas)
	if !reflect.DeepEqual(goSchemas, wantSchemas) {
		t.Fatalf("QuerySchemas mismatch:\n got  %v\n want %v", goSchemas, wantSchemas)
	}

	// 2. Verify Archivist.Next cursor pagination semantics from shared vectors
	ctx := context.Background()
	mem, err := xyoclient.NewMemoryArchivist(nil)
	if err != nil {
		t.Fatal(err)
	}
	hashes := make([]string, len(doc.NextSem.Salts))
	for i, salt := range doc.NextSem.Salts {
		p := payload.NewIdPayload(salt)
		ins, err := mem.Insert(ctx, p)
		if err != nil || len(ins) != 1 {
			t.Fatalf("Insert salt %q failed: %v", salt, err)
		}
		h, _ := ins[0].String("_hash")
		hashes[i] = h
	}
	for _, tc := range doc.NextSem.Cases {
		open := tc.Open
		limit := tc.Limit
		res, err := mem.Next(ctx, &xyoclient.ArchivistNextOptions{
			Cursor: hashes[tc.CursorIndex],
			Open:   &open,
			Order:  tc.Order,
			Limit:  &limit,
		})
		if err != nil {
			t.Fatalf("Next(%+v) error: %v", tc, err)
		}
		gotSalts := make([]string, len(res))
		for i, p := range res {
			gotSalts[i], _ = p.String("salt")
		}
		if !reflect.DeepEqual(gotSalts, tc.ExpectedSalts) {
			t.Errorf("Next(%+v): got salts %v, want %v", tc, gotSalts, tc.ExpectedSalts)
		}
	}

	// Unknown cursor and cursor at last element -> empty slice
	if res, err := mem.Next(ctx, &xyoclient.ArchivistNextOptions{Cursor: strings.Repeat("ff", 32)}); err != nil || len(res) != 0 {
		t.Fatalf("unknown cursor Next: got %v err=%v", res, err)
	}
	openTrue := true
	if res, err := mem.Next(ctx, &xyoclient.ArchivistNextOptions{Cursor: hashes[len(hashes)-1], Open: &openTrue}); err != nil || len(res) != 0 {
		t.Fatalf("past-end cursor Next: got %v err=%v", res, err)
	}

	// 3. Verify deterministic test mnemonics across both algorithms
	for _, alg := range xyotest.TestAccountAlgorithms {
		t.Run("mnemonics_"+string(alg), func(t *testing.T) {
			xyotest.UseAlgorithm(t, alg)
			for _, phrase := range doc.Mnemonics {
				if !account.IsValidMnemonic(phrase) {
					t.Fatalf("invalid shared mnemonic: %q", phrase)
				}
				a, err := xyotest.WalletFromPhrase(phrase, "")
				if err != nil || string(a.Algorithm()) != string(alg) {
					t.Fatalf("WalletFromPhrase failed for %s: %v", alg, err)
				}
			}
		})
	}
}

func TestMemoryArchivistSharedDataHashAliasOnDelete(t *testing.T) {
	// Mirrors sdk-xyo-client-js identity.spec.ts: deleting one $version variant preserves
	// the shared _dataHash lookup alias for surviving variants until the last variant is deleted.
	ctx := context.Background()
	mem, err := xyoclient.NewMemoryArchivist(nil)
	if err != nil {
		t.Fatal(err)
	}

	v1 := payload.AnyPayload{"schema": "network.xyo.test", "value": "versioned", "$version": 1000000}
	v2 := payload.AnyPayload{"schema": "network.xyo.test", "value": "versioned", "$version": 2001003}
	v3 := payload.AnyPayload{"schema": "network.xyo.test", "value": "versioned", "$version": 3000000}

	ins, err := mem.Insert(ctx, v1, v2, v3)
	if err != nil || len(ins) != 3 {
		t.Fatalf("Insert 3 variants: %v", err)
	}
	dh, _ := ins[0].String("_dataHash")
	h1, _ := ins[0].String("_hash")
	h2, _ := ins[1].String("_hash")
	h3, _ := ins[2].String("_hash")
	if h1 == h2 || h2 == h3 || h1 == h3 || dh == h1 || dh == h2 || dh == h3 {
		t.Fatal("versioned variants must have distinct root hashes different from shared dataHash")
	}

	// Lookup by shared dataHash resolves via m.byData to latest inserted (v3)
	got, err := mem.Get(ctx, []string{dh})
	if err != nil || len(got) != 1 {
		t.Fatalf("Get by dataHash: got %v err=%v", got, err)
	}
	if gh, _ := got[0].String("_hash"); gh != h3 {
		t.Fatalf("expected latest hash %s, got %s", h3, gh)
	}

	// Delete by dataHash deletes v3 and re-points dataHash alias to surviving variant (v1)
	deleted, err := mem.Delete(ctx, []string{dh})
	if err != nil || len(deleted) != 1 || deleted[0] != h3 {
		t.Fatalf("Delete by dataHash: got %v err=%v", deleted, err)
	}
	got, err = mem.Get(ctx, []string{dh})
	if err != nil || len(got) != 1 {
		t.Fatalf("Get by dataHash after deleting v3 must still find a survivor: got %v err=%v", got, err)
	}
	if gh, _ := got[0].String("_hash"); gh != h1 {
		t.Fatalf("expected survivor %s, got %s", h1, gh)
	}

	// Delete h1 -> re-points to h2
	if _, err := mem.Delete(ctx, []string{h1}); err != nil {
		t.Fatal(err)
	}
	got, _ = mem.Get(ctx, []string{dh})
	if len(got) != 1 {
		t.Fatalf("expected survivor h2, got %v", got)
	}
	if gh, _ := got[0].String("_hash"); gh != h2 {
		t.Fatalf("expected survivor %s, got %s", h2, gh)
	}

	// Delete final variant h2 -> dataHash alias removed
	if _, err := mem.Delete(ctx, []string{h2}); err != nil {
		t.Fatal(err)
	}
	if got, _ := mem.Get(ctx, []string{dh}); len(got) != 0 {
		t.Fatalf("expected empty after deleting all variants, got %v", got)
	}

	// Insert error branch (NaN payload)
	if _, err := mem.Insert(ctx, map[string]any{"schema": "network.xyo.test", "nan": math.NaN()}); err == nil {
		t.Fatal("Insert NaN payload must fail")
	}

	// Commit error branch when signer fails
	badAcct := failingClientAccount{Account: mustRandomAccount(t), err: errors.New("sign boom")}
	badMem, _ := xyoclient.NewMemoryArchivist(badAcct)
	if _, err := badMem.Commit(ctx); err == nil {
		t.Fatal("MemoryArchivist.Commit with failing account must fail")
	}
}

type failingClientAccount struct {
	account.Account
	err error
}

func (f failingClientAccount) Sign([]byte) ([]byte, error) {
	return nil, f.err
}

func mustRandomAccount(t *testing.T) account.Account {
	t.Helper()
	a, err := xyotest.RandomAccount()
	if err != nil {
		t.Fatal(err)
	}
	return a
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type errReadCloser struct{}

func (errReadCloser) Read([]byte) (int, error) { return 0, errors.New("read failed") }
func (errReadCloser) Close() error             { return nil }

func TestNodeClientArchivistWrapperAndRemoteModuleBranches(t *testing.T) {
	// APIConfig.String redaction & EndpointURL defaults
	cfg := xyoclient.APIConfig{Domain: "https://node.example.com/", Module: "Archivist", Token: "super-secret-jwt"}
	s := cfg.String()
	if strings.Contains(s, "super-secret-jwt") || !strings.Contains(s, "<redacted>") {
		t.Fatalf("APIConfig.String failed to redact token: %s", s)
	}
	emptyCfg := xyoclient.APIConfig{}
	if strings.Contains(emptyCfg.String(), "<redacted>") {
		t.Fatalf("empty token should not print <redacted>: %s", emptyCfg.String())
	}
	if emptyCfg.EndpointURL() != xyoclient.DefaultAPIDomain {
		t.Fatalf("default EndpointURL: got %s, want %s", emptyCfg.EndpointURL(), xyoclient.DefaultAPIDomain)
	}

	// NewNodeClient empty URL error
	if _, err := xyoclient.NewNodeClient("   ", nil); err == nil {
		t.Fatal("empty URL must fail NewNodeClient")
	}

	for _, alg := range xyotest.TestAccountAlgorithms {
		t.Run(string(alg), func(t *testing.T) {
			xyotest.UseAlgorithm(t, alg)
			ctx := context.Background()
			acct := mustRandomAccount(t)

			// Test response format matrix on NodeClient.Query
			var mode string
			respPayload := payload.NewIdPayload("resp")
			bwResp, builtResp, err := boundwitness.NewBuilder().Signer(acct).Payload(respPayload).Build()
			if err != nil {
				t.Fatal(err)
			}
			directPayload := payload.NewIdPayload("direct")
			bwDirect, builtDirect, err := boundwitness.NewBuilder().Signer(acct).Payload(directPayload).Build()
			if err != nil {
				t.Fatal(err)
			}
			innerBW, _, err := boundwitness.NewBuilder().Signer(acct).Payload(payload.NewIdPayload("inner")).Build()
			if err != nil {
				t.Fatal(err)
			}
			commitBW, commitPayloads, err := boundwitness.NewBuilder().Signer(acct).Payload(innerBW).Build()
			if err != nil {
				t.Fatal(err)
			}
			notDesc := payload.NewIdPayload("not-desc")
			bwNotDesc, builtNotDesc, err := boundwitness.NewBuilder().Signer(acct).Payload(notDesc).Build()
			if err != nil {
				t.Fatal(err)
			}

			hc := xyotest.NewHandlerHTTPClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch mode {
				case "http500":
					http.Error(w, "boom", http.StatusInternalServerError)
				case "empty":
					w.WriteHeader(http.StatusOK)
				case "bad_json_env":
					_, _ = w.Write([]byte(`{not-json`))
				case "null_data_errors":
					_, _ = w.Write([]byte(`{"data":null,"errors":[{"message":"denied"}]}`))
				case "null_data_ok":
					_, _ = w.Write([]byte(`{"data":null}`))
				case "bad_tuple_env":
					_, _ = w.Write([]byte(`{"data":["bad"]}`))
				case "env_with_errors":
					b, _ := json.Marshal(map[string]any{
						"data":   []any{bwResp, builtResp},
						"errors": []any{map[string]any{"name": "Warn", "message": "partial"}, "plain-string-err"},
					})
					_, _ = w.Write(b)
				case "direct_tuple":
					b, _ := json.Marshal([]any{bwDirect, builtDirect})
					_, _ = w.Write(b)
				case "unexpected_format":
					_, _ = w.Write([]byte(`"just-a-string"`))
				case "commit_bw":
					b, _ := json.Marshal(map[string]any{
						"data": []any{commitBW, commitPayloads},
					})
					_, _ = w.Write(b)
				case "describe_no_desc":
					b, _ := json.Marshal(map[string]any{
						"data": []any{bwNotDesc, builtNotDesc},
					})
					_, _ = w.Write(b)
				case "unsigned":
					unsigned, unsignedPayloads, _ := boundwitness.NewBuilder().Signer(acct).Payload(payload.NewIdPayload("forged")).BuildUnsigned()
					b, _ := json.Marshal([]any{unsigned, unsignedPayloads})
					_, _ = w.Write(b)
				case "swapped_payload":
					b, _ := json.Marshal([]any{bwResp, []any{payload.NewIdPayload("swapped")}})
					_, _ = w.Write(b)
				}
			}))

			nc, err := xyoclient.NewNodeClient("https://xyo.test/Archivist", acct, xyoclient.WithHTTPClient(hc), xyoclient.WithToken("tok"))
			if err != nil {
				t.Fatal(err)
			}
			if nc.URL() != "https://xyo.test/Archivist" || nc.Account().Address() != acct.Address() {
				t.Fatal("NodeClient getters mismatch")
			}

			q := payload.NewBasePayload(xyoclient.QuerySchemaModuleDiscover)

			// Build query error (nil query payload)
			if _, err := nc.Query(ctx, nil); err == nil {
				t.Fatal("nil query payload must fail")
			}

			mode = "http500"
			if _, err := nc.Query(ctx, q); err == nil {
				t.Fatal("HTTP 500 must return error")
			}
			mode = "empty"
			if res, err := nc.Query(ctx, q); err != nil || res.BoundWitness != nil {
				t.Fatalf("empty body expected empty result, got %+v err=%v", res, err)
			}
			mode = "bad_json_env"
			if _, err := nc.Query(ctx, q); err == nil {
				t.Fatal("bad json envelope must fail")
			}
			mode = "null_data_errors"
			if _, err := nc.Query(ctx, q); err == nil {
				t.Fatal("null data with errors must fail")
			}
			mode = "null_data_ok"
			if res, err := nc.Query(ctx, q); err != nil || res.BoundWitness != nil {
				t.Fatalf("null data ok expected empty result, got %+v err=%v", res, err)
			}
			mode = "bad_tuple_env"
			if _, err := nc.Query(ctx, q); err == nil {
				t.Fatal("bad tuple in envelope must fail")
			}
			mode = "env_with_errors"
			res, err := nc.Query(ctx, q)
			if err != nil || len(res.Errors) != 2 {
				t.Fatalf("env_with_errors: got %+v err=%v", res, err)
			}
			if res.Errors[0].Schema != payload.SchemaModuleError || res.Errors[1].Name != "EnvelopeError" {
				t.Fatalf("unexpected envelope errors: %+v", res.Errors)
			}
			mode = "direct_tuple"
			if res, err := nc.Query(ctx, q); err != nil || len(res.Payloads) != 1 {
				t.Fatalf("direct_tuple failed: %+v err=%v", res, err)
			}
			mode = "unexpected_format"
			if _, err := nc.Query(ctx, q); err == nil {
				t.Fatal("unexpected response format must fail")
			}
			mode = "unsigned"
			if _, err := nc.Query(ctx, q); err == nil {
				t.Fatal("unsigned query response must fail")
			}
			mode = "swapped_payload"
			if _, err := nc.Query(ctx, q); err == nil {
				t.Fatal("payload-swapped query response must fail")
			}

			// Transport error & body read error & bad URL request error
			errTransportClient := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("dial failed")
			})}
			ncErrTrans, _ := xyoclient.NewNodeClient("https://xyo.test/Archivist", acct, xyoclient.WithHTTPClient(errTransportClient))
			if _, err := ncErrTrans.Query(ctx, q); err == nil {
				t.Fatal("transport error must propagate")
			}
			errBodyClient := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: errReadCloser{}}, nil
			})}
			ncErrBody, _ := xyoclient.NewNodeClient("https://xyo.test/Archivist", acct, xyoclient.WithHTTPClient(errBodyClient))
			if _, err := ncErrBody.Query(ctx, q); err == nil {
				t.Fatal("body read error must propagate")
			}
			ncBadURL, _ := xyoclient.NewNodeClient("https://xyo.test/\x7fbad", acct, xyoclient.WithHTTPClient(hc))
			if _, err := ncBadURL.Query(ctx, q); err == nil {
				t.Fatal("invalid URL control char must fail NewRequestWithContext")
			}

			// ArchivistWrapper: Node(), Commit decoding BW payloads, and error propagation for all methods
			aw := xyoclient.NewArchivistWrapper(nc)
			if aw.Node() != nc {
				t.Fatal("ArchivistWrapper.Node mismatch")
			}
			mode = "commit_bw"
			bws, err := aw.Commit(ctx)
			if err != nil || len(bws) != 1 {
				t.Fatalf("ArchivistWrapper.Commit failed: %v err=%v", bws, err)
			}

			mode = "http500"
			if _, err := aw.Get(ctx, []string{"abc"}); err == nil {
				t.Fatal("Get error must propagate")
			}
			if _, err := aw.Insert(ctx, payload.NewIdPayload("x")); err == nil {
				t.Fatal("Insert error must propagate")
			}
			if _, err := aw.Delete(ctx, []string{"abc"}); err == nil {
				t.Fatal("Delete error must propagate")
			}
			if _, err := aw.All(ctx); err == nil {
				t.Fatal("All error must propagate")
			}
			if _, err := aw.Next(ctx, nil); err == nil {
				t.Fatal("Next error must propagate")
			}
			if _, err := aw.Commit(ctx); err == nil {
				t.Fatal("Commit error must propagate")
			}
			if _, err := aw.Snapshot(ctx); err == nil {
				t.Fatal("Snapshot error must propagate")
			}

			// RemoteModule.Describe error propagation & fallback description
			rm := xyoclient.NewRemoteModule(nc, acct.Address(), "FallbackMod", []string{xyoclient.QuerySchemaModuleDescribe})
			if _, err := rm.Describe(ctx); err == nil {
				t.Fatal("RemoteModule.Describe error must propagate")
			}
			mode = "describe_no_desc"
			desc, err := rm.Describe(ctx)
			if err != nil || desc.Name != "FallbackMod" || desc.Address != acct.Address() {
				t.Fatalf("RemoteModule.Describe fallback mismatch: %+v err=%v", desc, err)
			}
		})
	}
}

type failingArchivist struct {
	*xyoclient.MemoryArchivist
	insertErr error
}

func (f *failingArchivist) Insert(context.Context, ...any) ([]payload.AnyPayload, error) {
	return nil, f.insertErr
}

func TestModuleResolverWitnessAndPanelEdgeBranches(t *testing.T) {
	ctx := context.Background()

	// ModuleQueryResult.BWDataHash nil cases
	var nilRes *xyoclient.ModuleQueryResult
	if h, err := nilRes.BWDataHash(); err != nil || h != "" {
		t.Fatalf("nil BWDataHash: %q %v", h, err)
	}
	if h, err := (&xyoclient.ModuleQueryResult{}).BWDataHash(); err != nil || h != "" {
		t.Fatalf("nil BW BWDataHash: %q %v", h, err)
	}

	// IsSupportedQuery(nil) & StaticModuleResolver.Add / miss paths
	if xyoclient.IsSupportedQuery(nil, xyoclient.QuerySchemaArchivistGet) {
		t.Fatal("nil module must not support queries")
	}
	res := xyoclient.NewStaticModuleResolver()
	res.Add(nil)
	if len(res.ResolveAll()) != 0 {
		t.Fatal("Add(nil) must be no-op")
	}
	nc, _ := xyoclient.NewNodeClient("https://xyo.test", nil)
	mod := xyoclient.NewRemoteModule(nc, nc.Account().Address(), "M1", []string{xyoclient.QuerySchemaArchivistGet})
	res.Add(mod)
	if res.ResolveByAddress("0xdeadbeef") != nil || res.ResolveByName("missing") != nil {
		t.Fatal("missing resolver lookups must return nil")
	}

	// Witness Account() getters and edge cases
	acct, _ := account.RandomAccount()
	bwNil := xyoclient.NewBasicWitness(acct, nil)
	if bwNil.Account().Address() != acct.Address() {
		t.Fatal("BasicWitness.Account mismatch")
	}
	if obs, err := bwNil.Observe(ctx); err != nil || obs != nil {
		t.Fatalf("BasicWitness nil observer: %v %v", obs, err)
	}

	ewNil := xyoclient.NewEventWitness(acct, nil)
	if ewNil.Account().Address() != acct.Address() {
		t.Fatal("EventWitness.Account mismatch")
	}
	if obs, err := ewNil.Observe(ctx); err != nil || obs != nil {
		t.Fatalf("EventWitness nil fn: %v %v", obs, err)
	}
	ewErr := xyoclient.NewEventWitness(acct, func(context.Context) (string, error) {
		return "", errors.New("event boom")
	})
	if _, err := ewErr.Observe(ctx); err == nil {
		t.Fatal("EventWitness error must propagate")
	}
	ewEmpty := xyoclient.NewEventWitness(acct, func(context.Context) (string, error) {
		return "", nil
	})
	if obs, err := ewEmpty.Observe(ctx); err != nil || obs != nil {
		t.Fatalf("EventWitness empty event: %v %v", obs, err)
	}

	tw := xyoclient.NewTimestampWitness(acct)
	if tw.Account().Address() != acct.Address() {
		t.Fatal("TimestampWitness.Account mismatch")
	}

	// XyoPanel: Account(), witness errors + archivist insert errors recorded as ModuleErrorPayloads, and Report build error
	mem, _ := xyoclient.NewMemoryArchivist(acct)
	failArch := &failingArchivist{MemoryArchivist: mem, insertErr: errors.New("archivist down")}
	panel, err := xyoclient.NewPanel(acct, []xyoclient.ArchivistInstance{nil, failArch}, nil, ewErr, tw)
	if err != nil {
		t.Fatal(err)
	}
	if panel.Account().Address() != acct.Address() {
		t.Fatal("XyoPanel.Account mismatch")
	}
	qRes, err := panel.ReportQuery(ctx, payload.NewIdPayload("adhoc"))
	if err != nil {
		t.Fatalf("ReportQuery failed: %v", err)
	}
	if len(qRes.Errors) != 2 {
		t.Fatalf("expected 2 ModuleErrorPayloads (witness + archivist), got %+v", qRes.Errors)
	}
	// Report build error (unhashable adhoc payload)
	if _, err := panel.Report(ctx, map[string]any{"schema": "network.xyo.test", "nan": math.NaN()}); err == nil {
		t.Fatal("Report with NaN adhoc payload must fail")
	}
}
