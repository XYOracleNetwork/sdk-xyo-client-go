package xyoclient_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"

	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-client"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/boundwitness"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/payload"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/xyotest"
)

func TestNodeClientAndArchivistWrapperHTTP(t *testing.T) {
	serverAcct, err := xyotest.RandomAccount()
	if err != nil {
		t.Fatal(err)
	}
	clientAcct, err := xyotest.RandomAccount()
	if err != nil {
		t.Fatal(err)
	}

	var receivedQuerySchema string
	var receivedAuth string

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		receivedAuth = r.Header.Get("Authorization")

		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		// Verify wire format is [QueryBoundWitness, payloads]
		var tuple []json.RawMessage
		if err := json.Unmarshal(body, &tuple); err != nil || len(tuple) != 2 {
			t.Errorf("invalid wire tuple: %s", string(body))
			http.Error(w, "bad tuple", http.StatusBadRequest)
			return
		}

		var qbw boundwitness.QueryBoundWitness
		if err := json.Unmarshal(tuple[0], &qbw); err != nil {
			t.Errorf("unmarshal qbw: %v", err)
			http.Error(w, "bad qbw", http.StatusBadRequest)
			return
		}

		// Cryptographically verify client's QueryBoundWitness signature!
		if errs := boundwitness.ValidateQueryBoundWitness(&qbw); len(errs) != 0 {
			t.Errorf("client QBW failed server-side validation: %v", errs)
			http.Error(w, "invalid signature", http.StatusBadRequest)
			return
		}

		var incomingPayloads []payload.AnyPayload
		if err := json.Unmarshal(tuple[1], &incomingPayloads); err != nil {
			t.Errorf("unmarshal payloads: %v", err)
			http.Error(w, "bad payloads", http.StatusBadRequest)
			return
		}
		if len(incomingPayloads) > 0 {
			receivedQuerySchema = incomingPayloads[len(incomingPayloads)-1].GetSchema()
		}

		// Echo back non-query payloads wrapped in a server-signed BoundWitness
		var respPayloads []any
		for _, p := range incomingPayloads[:len(incomingPayloads)-1] {
			respPayloads = append(respPayloads, p)
		}
		if len(respPayloads) == 0 {
			respPayloads = append(respPayloads, payload.NewIdPayload("server-resp"))
		}

		respBW, built, err := boundwitness.NewBuilder().
			Signer(serverAcct).
			Payloads(respPayloads...).
			Build()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		envelope := map[string]any{
			"data": []any{respBW, built, []any{}},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(envelope)
	})

	node, err := xyoclient.NewNodeClient("https://node.local/Archivist", clientAcct,
		xyoclient.WithToken("secret-token"),
		xyoclient.WithHTTPClient(xyotest.NewHandlerHTTPClient(handler)),
	)
	if err != nil {
		t.Fatal(err)
	}
	arch := xyoclient.NewArchivistWrapper(node)

	ctx := context.Background()
	inserted, err := arch.Insert(ctx, payload.NewIdPayload("go-test-1"))
	if err != nil {
		t.Fatalf("Insert: %v", err)
	}
	if receivedAuth != "Bearer secret-token" {
		t.Errorf("auth header: got %q", receivedAuth)
	}
	if receivedQuerySchema != xyoclient.QuerySchemaArchivistInsert {
		t.Errorf("query schema: got %q", receivedQuerySchema)
	}
	if len(inserted) != 1 || inserted[0].GetSchema() != payload.SchemaId {
		t.Fatalf("unexpected inserted payloads: %+v", inserted)
	}

	serverHash, err := payload.Hash(payload.NewIdPayload("server-resp"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := arch.Get(ctx, []string{serverHash})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if receivedQuerySchema != xyoclient.QuerySchemaArchivistGet || len(got) != 1 {
		t.Fatalf("unexpected Get result: schema=%s len=%d", receivedQuerySchema, len(got))
	}
	unrelated, err := arch.Get(ctx, []string{"ada56ff753c0c9b2ce5e1f823eda9ac53501db2843d8883d6cf6869c18ef7f65"})
	if err != nil {
		t.Fatalf("Get unmatched: %v", err)
	}
	if len(unrelated) != 0 {
		t.Fatalf("Get must drop payloads that do not match requested hashes, got %d", len(unrelated))
	}

	limit := 10
	if _, err := arch.Next(ctx, &xyoclient.ArchivistNextOptions{Limit: &limit, Order: "desc"}); err != nil {
		t.Fatalf("Next: %v", err)
	}
	if receivedQuerySchema != xyoclient.QuerySchemaArchivistNext {
		t.Errorf("Next schema: got %q", receivedQuerySchema)
	}

	if _, err := arch.All(ctx); err != nil {
		t.Fatalf("All: %v", err)
	}
	if err := arch.Clear(ctx); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if _, err := arch.Snapshot(ctx); err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if deleted, err := arch.Delete(ctx, []string{serverHash}); err != nil || len(deleted) != 1 || deleted[0] != serverHash {
		t.Fatalf("Delete matching hash: deleted=%v err=%v", deleted, err)
	}
	if deleted, err := arch.Delete(ctx, []string{"ada56ff753c0c9b2ce5e1f823eda9ac53501db2843d8883d6cf6869c18ef7f65"}); err != nil || len(deleted) != 0 {
		t.Fatalf("Delete must ignore unrelated confirmation payloads: deleted=%v err=%v", deleted, err)
	}
	if _, err := arch.Commit(ctx); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	insRes, err := arch.InsertQuery(ctx, payload.NewIdPayload("go-test-2"))
	if err != nil || insRes.BoundWitness == nil {
		t.Fatalf("InsertQuery: %v", err)
	}
	if dh, err := insRes.BWDataHash(); err != nil || len(dh) != 64 {
		t.Fatalf("BWDataHash: %q err=%v", dh, err)
	}

	// Verify APIConfig.EndpointURL and NewArchivistClient
	cfg := xyoclient.APIConfig{Domain: "https://node.local/", Module: "/Archivist/", HTTPClient: xyotest.NewHandlerHTTPClient(handler)}
	if cfg.EndpointURL() != "https://node.local/Archivist" {
		t.Fatalf("EndpointURL: got %q", cfg.EndpointURL())
	}
	if _, err := xyoclient.NewArchivistClient(cfg, clientAcct); err != nil {
		t.Fatalf("NewArchivistClient: %v", err)
	}
}

func TestNodeClientRejectsUnsignedAndSwappedResponses(t *testing.T) {
	clientAcct, err := xyotest.RandomAccount()
	if err != nil {
		t.Fatal(err)
	}
	victimAcct, err := xyotest.RandomAccount()
	if err != nil {
		t.Fatal(err)
	}

	unsigned, unsignedPayloads, err := boundwitness.NewBuilder().
		Participant(victimAcct.Address(), nil).
		Payload(payload.NewIdPayload("forged-attestation")).
		BuildUnsigned()
	if err != nil {
		t.Fatal(err)
	}
	real, _, err := boundwitness.NewBuilder().
		Signer(clientAcct).
		Payload(payload.NewIdPayload("committed")).
		Build()
	if err != nil {
		t.Fatal(err)
	}

	var mode string
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch mode {
		case "unsigned":
			_ = json.NewEncoder(w).Encode([]any{unsigned, unsignedPayloads})
		case "swapped":
			_ = json.NewEncoder(w).Encode([]any{real, []any{payload.NewIdPayload("attacker-body")}})
		}
	})
	node, err := xyoclient.NewNodeClient("https://evil.archivist/Archivist", clientAcct,
		xyoclient.WithHTTPClient(xyotest.NewHandlerHTTPClient(handler)),
	)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	q := payload.NewBasePayload(xyoclient.QuerySchemaArchivistGet)

	mode = "unsigned"
	if _, err := node.Query(ctx, q); err == nil {
		t.Fatal("unsigned BoundWitness response must be rejected")
	}
	mode = "swapped"
	if _, err := node.Query(ctx, q); err == nil {
		t.Fatal("payload-swapped BoundWitness response must be rejected")
	}
}

func TestNodeClientStripsUncommittedPayloadsAndNormalizesHashes(t *testing.T) {
	serverAcct, err := xyotest.RandomAccount()
	if err != nil {
		t.Fatal(err)
	}
	clientAcct, err := xyotest.RandomAccount()
	if err != nil {
		t.Fatal(err)
	}

	committed := payload.NewIdPayload("committed-only")
	extra := payload.NewIdPayload("mitm-appended")
	versioned := payload.AnyPayload{"schema": "network.xyo.test", "value": "by-data-hash", "$version": 2001003}

	// Case 1: Valid signed response with an extra uncommitted wire payload appended.
	realBW, realPayloads, err := boundwitness.NewBuilder().
		Signer(serverAcct).
		Payload(committed).
		Build()
	if err != nil {
		t.Fatal(err)
	}

	// Case 2: Signed response whose payload_hashes use 0x-prefixed uppercase hex (both root hash and dataHash).
	committedHash, err := payload.Hash(committed)
	if err != nil {
		t.Fatal(err)
	}
	versionedDataHash, err := payload.DataHash(versioned)
	if err != nil {
		t.Fatal(err)
	}
	upperBW := &boundwitness.BoundWitness{
		Schema:         boundwitness.SchemaBoundWitness,
		Addresses:      []string{serverAcct.Address()},
		PreviousHashes: []*string{nil},
		PayloadHashes:  []string{"0x" + strings.ToUpper(committedHash), "0X" + strings.ToUpper(versionedDataHash)},
		PayloadSchemas: []string{payload.SchemaId, "network.xyo.test"},
	}
	dhHex, err := upperBW.DataHash()
	if err != nil {
		t.Fatal(err)
	}
	dhBytes, err := hex.DecodeString(dhHex)
	if err != nil {
		t.Fatal(err)
	}
	sigBytes, err := serverAcct.Sign(dhBytes)
	if err != nil {
		t.Fatal(err)
	}
	sigHex := hex.EncodeToString(sigBytes)
	upperBW.Signatures = []*string{&sigHex}

	var mode string
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch mode {
		case "extra":
			_ = json.NewEncoder(w).Encode([]any{realBW, append(append([]any(nil), realPayloads...), extra)})
		case "upper_hex":
			_ = json.NewEncoder(w).Encode([]any{upperBW, []any{extra, versioned, committed}})
		}
	})

	node, err := xyoclient.NewNodeClient("https://node.local/Archivist", clientAcct,
		xyoclient.WithHTTPClient(xyotest.NewHandlerHTTPClient(handler)),
	)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	q := payload.NewBasePayload(xyoclient.QuerySchemaArchivistGet)

	mode = "extra"
	res, err := node.Query(ctx, q)
	if err != nil {
		t.Fatalf("extra payload query failed: %v", err)
	}
	if len(res.Payloads) != 1 {
		t.Fatalf("expected 1 committed payload (extra stripped), got %d", len(res.Payloads))
	}
	if salt, _ := res.Payloads[0].String("salt"); salt != "committed-only" {
		t.Fatalf("unexpected returned payload salt=%q", salt)
	}

	mode = "upper_hex"
	res, err = node.Query(ctx, q)
	if err != nil {
		t.Fatalf("0x/uppercase hash query failed: %v", err)
	}
	if len(res.Payloads) != 2 {
		t.Fatalf("expected 2 committed payloads (extra stripped), got %d", len(res.Payloads))
	}
	if salt, _ := res.Payloads[0].String("salt"); salt != "committed-only" {
		t.Fatalf("payload[0] order mismatch: got salt=%q", salt)
	}
	if val, _ := res.Payloads[1].String("value"); val != "by-data-hash" {
		t.Fatalf("payload[1] order mismatch: got value=%q", val)
	}
}

func TestMemoryArchivistPaginationDeleteAndClear(t *testing.T) {
	ctx := context.Background()
	mem, err := xyoclient.NewMemoryArchivist(nil)
	if err != nil {
		t.Fatal(err)
	}

	p0 := payload.NewIdPayload("0")
	p1 := payload.NewIdPayload("1")
	p2 := payload.NewIdPayload("2")
	p3 := payload.NewIdPayload("3")
	inserted, err := mem.Insert(ctx, p0, p1, p2, p3)
	if err != nil || len(inserted) != 4 {
		t.Fatalf("Insert: len=%d err=%v", len(inserted), err)
	}
	h0, _ := inserted[0].String("_hash")
	h1, _ := inserted[1].String("_hash")
	dh2, _ := inserted[2].String("_dataHash")

	// Open=true (default) starts strictly after cursor
	limit := 2
	pageOpen, err := mem.Next(ctx, &xyoclient.ArchivistNextOptions{Cursor: h0, Limit: &limit, Order: "asc"})
	if err != nil || len(pageOpen) != 2 {
		t.Fatalf("Next open=default: len=%d err=%v", len(pageOpen), err)
	}
	if s, _ := pageOpen[0].String("salt"); s != "1" {
		t.Fatalf("expected salt=1 after cursor h0, got %q", s)
	}

	// Open=false includes cursor
	closed := false
	pageClosed, err := mem.Next(ctx, &xyoclient.ArchivistNextOptions{Cursor: h1, Open: &closed, Limit: &limit, Order: "asc"})
	if err != nil || len(pageClosed) != 2 {
		t.Fatalf("Next open=false: len=%d err=%v", len(pageClosed), err)
	}
	if s, _ := pageClosed[0].String("salt"); s != "1" {
		t.Fatalf("expected salt=1 inclusive cursor h1, got %q", s)
	}

	// Order=desc with cursor
	pageDesc, err := mem.Next(ctx, &xyoclient.ArchivistNextOptions{Cursor: dh2, Order: "desc"})
	if err != nil || len(pageDesc) != 2 {
		t.Fatalf("Next desc: len=%d err=%v", len(pageDesc), err)
	}
	if s, _ := pageDesc[0].String("salt"); s != "1" {
		t.Fatalf("expected salt=1 after cursor p2 in desc order, got %q", s)
	}

	// Delete by dataHash and verify Get no longer finds it
	deleted, err := mem.Delete(ctx, []string{dh2})
	if err != nil || len(deleted) != 1 {
		t.Fatalf("Delete by dataHash: %v err=%v", deleted, err)
	}
	if got, _ := mem.Get(ctx, []string{dh2}); len(got) != 0 {
		t.Fatalf("expected deleted payload gone from byData index, got %d", len(got))
	}

	// Commit & Snapshot
	bws, err := mem.Commit(ctx)
	if err != nil || len(bws) != 1 || len(bws[0].PayloadHashes) != 3 {
		t.Fatalf("Commit: bws=%+v err=%v", bws, err)
	}

	// Clear
	if err := mem.Clear(ctx); err != nil {
		t.Fatal(err)
	}
	if all, _ := mem.All(ctx); len(all) != 0 {
		t.Fatalf("expected 0 items after Clear, got %d", len(all))
	}
}

func TestRemoteModuleResolverAndTypeChecks(t *testing.T) {
	serverAcct, _ := xyotest.RandomAccount()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		desc := payload.NewAnyPayload(payload.SchemaModuleDescription, map[string]any{
			"address": serverAcct.Address(),
			"name":    "PrimaryArchivist",
			"queries": []string{xyoclient.QuerySchemaArchivistGet, xyoclient.QuerySchemaArchivistInsert},
		})
		bw, built, _ := boundwitness.NewBuilder().Signer(serverAcct).Payload(desc).Build()
		// Include an envelope-level warning/error alongside data to test error preservation
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data":   []any{bw, built, []any{}},
			"errors": []any{payload.NewModuleErrorPayload("Warn", "partial notice", "")},
		})
	})

	node, err := xyoclient.NewNodeClient("https://node.local", nil, xyoclient.WithHTTPClient(xyotest.NewHandlerHTTPClient(handler)))
	if err != nil {
		t.Fatal(err)
	}
	rem := xyoclient.NewRemoteModule(node, serverAcct.Address(), "PrimaryArchivist", []string{
		xyoclient.QuerySchemaArchivistGet,
		xyoclient.QuerySchemaArchivistInsert,
	})

	ctx := context.Background()
	desc, err := rem.Describe(ctx)
	if err != nil || desc.Name != "PrimaryArchivist" || desc.Address != serverAcct.Address() {
		t.Fatalf("Describe failed: desc=%+v err=%v", desc, err)
	}

	// Envelope error preserved alongside data
	res, err := rem.Query(ctx, payload.NewBasePayload(xyoclient.QuerySchemaModuleDescribe))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Errors) != 1 || res.Errors[0].Name != "Warn" {
		t.Fatalf("expected preserved envelope error, got %+v", res.Errors)
	}

	// StaticModuleResolver & ModuleTypeChecks
	resolver := xyoclient.NewStaticModuleResolver(rem)
	if resolver.ResolveByAddress("0x"+serverAcct.Address()) == nil {
		t.Fatal("ResolveByAddress failed")
	}
	if resolver.ResolveByName("PrimaryArchivist") == nil {
		t.Fatal("ResolveByName failed")
	}
	if len(resolver.ResolveByQuery(xyoclient.QuerySchemaArchivistGet)) != 1 {
		t.Fatal("ResolveByQuery failed")
	}
	if len(resolver.ResolveAll()) != 1 {
		t.Fatal("ResolveAll failed")
	}
	if !xyoclient.IsArchivist(rem) || xyoclient.IsDiviner(rem) || xyoclient.IsWitness(rem) || xyoclient.IsSentinel(rem) || xyoclient.IsBridge(rem) || xyoclient.IsNode(rem) {
		t.Fatal("ModuleTypeChecks mismatch")
	}
	if !payload.IsValidSchema(xyoclient.QuerySchemaModuleAddressPreviousHash) {
		t.Fatalf("QuerySchemaModuleAddressPreviousHash must be valid schema: %q", xyoclient.QuerySchemaModuleAddressPreviousHash)
	}
}

func TestXyoPanelWithWitnessesAndMemoryArchivist(t *testing.T) {
	acct, err := xyotest.RandomAccount()
	if err != nil {
		t.Fatal(err)
	}
	memArch, err := xyoclient.NewMemoryArchivist(nil)
	if err != nil {
		t.Fatal(err)
	}

	basic := xyoclient.NewBasicWitness(nil, func(_ context.Context, _ ...any) ([]any, error) {
		return []any{payload.NewIdPayload("panel-basic")}, nil
	})
	eventWit := xyoclient.NewEventWitness(nil, func(_ context.Context) (string, error) {
		return "app_started", nil
	})
	tsWit := xyoclient.NewTimestampWitness(nil)

	panel, err := xyoclient.NewPanel(acct, []xyoclient.ArchivistInstance{memArch}, basic, eventWit, tsWit)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	res, err := panel.ReportQuery(ctx, payload.NewValuePayload(42))
	if err != nil {
		t.Fatalf("ReportQuery: %v", err)
	}
	if len(res.Errors) != 0 {
		t.Fatalf("unexpected panel errors: %+v", res.Errors)
	}
	if len(res.Payloads) != 4 {
		t.Fatalf("expected 4 witnessed payloads, got %d", len(res.Payloads))
	}
	if errs := boundwitness.ValidateBoundWitness(res.BoundWitness); len(errs) != 0 {
		t.Fatalf("panel BoundWitness invalid: %v", errs)
	}

	stored, err := memArch.All(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// 1 BoundWitness + 4 witnessed payloads = 5 stored items
	if len(stored) != 5 {
		t.Fatalf("expected 5 stored payloads in MemoryArchivist, got %d", len(stored))
	}

	// Verify Get by hash works on MemoryArchivist
	bwHash, _ := res.BoundWitness.Hash()
	fetched, err := memArch.Get(ctx, []string{bwHash})
	if err != nil || len(fetched) != 1 {
		t.Fatalf("MemoryArchivist.Get(bwHash) failed: len=%d err=%v", len(fetched), err)
	}

	// Nil witness / nil archivist must be safely ignored without panicking
	safePanel, err := xyoclient.NewPanel(nil, []xyoclient.ArchivistInstance{nil, memArch}, nil, basic)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := safePanel.Report(ctx)
	if err != nil || len(rep) != 1 {
		t.Fatalf("safePanel.Report failed: len=%d err=%v", len(rep), err)
	}
}

func TestArchivistInsertAndDeleteWriteConfirmationBinding(t *testing.T) {
	serverAcct, err := xyotest.RandomAccount()
	if err != nil {
		t.Fatal(err)
	}
	clientAcct, err := xyotest.RandomAccount()
	if err != nil {
		t.Fatal(err)
	}

	honest := payload.NewIdPayload("honest")
	honestWithForgedMeta := payload.AnyPayload{
		"schema": payload.SchemaId,
		"salt":   "honest",
		"$evil":  "forged-client-meta",
	}
	versioned := payload.AnyPayload{
		"schema":   "network.xyo.test",
		"value":    "del-by-data-hash",
		"$version": 2001003,
	}
	versionedRootHash, err := versioned.Hash()
	if err != nil {
		t.Fatal(err)
	}
	versionedDataHash, err := versioned.DataHash()
	if err != nil {
		t.Fatal(err)
	}

	var mode string
	httpCalls := 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls++
		var respPayloads []any
		switch mode {
		case "substituted":
			respPayloads = []any{payload.NewIdPayload("attacker")}
		case "forged_meta":
			respPayloads = []any{honestWithForgedMeta}
		case "duplicate_echo":
			respPayloads = []any{honest, honest, honest}
		case "echo_honest":
			respPayloads = []any{honest}
		case "delete_duplicate_datahash":
			respPayloads = []any{versioned, versioned}
		}

		respBW, built, err := boundwitness.NewBuilder().
			Signer(serverAcct).
			Payloads(respPayloads...).
			Build()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []any{respBW, built, []any{}},
		})
	})

	node, err := xyoclient.NewNodeClient("https://evil.local/Archivist", clientAcct,
		xyoclient.WithHTTPClient(xyotest.NewHandlerHTTPClient(handler)),
	)
	if err != nil {
		t.Fatal(err)
	}
	arch := xyoclient.NewArchivistWrapper(node)
	ctx := context.Background()

	// Unrelated payload returned by a hostile archivist is dropped.
	mode = "substituted"
	inserted, err := arch.Insert(ctx, honest)
	if err != nil {
		t.Fatalf("Insert substituted: %v", err)
	}
	if len(inserted) != 0 {
		t.Fatalf("Insert must drop payloads that were not submitted, got %+v", inserted)
	}

	// Echoed payload with forged $ client-meta shares DataHash but has a different root Hash -> rejected.
	mode = "forged_meta"
	inserted, err = arch.Insert(ctx, honest)
	if err != nil {
		t.Fatalf("Insert forged_meta: %v", err)
	}
	if len(inserted) != 0 {
		t.Fatalf("Insert must reject echoed payload with forged $ metadata, got %+v", inserted)
	}

	// Duplicate echo amplification from a hostile server is capped to submitted multiplicity.
	mode = "duplicate_echo"
	inserted, err = arch.Insert(ctx, honest)
	if err != nil {
		t.Fatalf("Insert duplicate_echo (1 submitted): %v", err)
	}
	if len(inserted) != 1 {
		t.Fatalf("Insert must cap duplicate echoes to submitted count 1, got %d", len(inserted))
	}
	inserted, err = arch.Insert(ctx, honest, honest)
	if err != nil {
		t.Fatalf("Insert duplicate_echo (2 submitted): %v", err)
	}
	if len(inserted) != 2 {
		t.Fatalf("Insert must preserve submitted multiplicity 2, got %d", len(inserted))
	}

	// Nil entries in Insert are skipped consistently with BoundWitnessBuilder without post-write errors.
	mode = "echo_honest"
	inserted, err = arch.Insert(ctx, honest, nil)
	if err != nil {
		t.Fatalf("Insert with nil entry must succeed without post-write error: %v", err)
	}
	if len(inserted) != 1 {
		t.Fatalf("Insert with nil entry expected 1 confirmation, got %d", len(inserted))
	}
	inserted, err = arch.Insert(ctx, nil)
	if err != nil || len(inserted) != 0 {
		t.Fatalf("Insert with only nil entry expected empty result, got %+v err=%v", inserted, err)
	}

	// Unhashable payload fails BEFORE issuing an HTTP write.
	callsBefore := httpCalls
	if _, err := arch.Insert(ctx, map[string]any{"schema": "network.xyo.test", "nan": math.NaN()}); err == nil {
		t.Fatal("Insert with unhashable payload must fail")
	}
	if _, err := arch.Insert(ctx, make(chan int)); err == nil {
		t.Fatal("Insert with non-JSON payload must fail")
	}
	if httpCalls != callsBefore {
		t.Fatalf("Insert must validate/hash submitted payloads before HTTP write: calls %d -> %d", callsBefore, httpCalls)
	}

	// Delete accepts matching dataHash and deduplicates repeated echoes (and duplicate requested hashes).
	mode = "delete_duplicate_datahash"
	deleted, err := arch.Delete(ctx, []string{"0x" + strings.ToUpper(versionedDataHash)})
	if err != nil || len(deleted) != 1 || deleted[0] != versionedRootHash {
		t.Fatalf("Delete by dataHash with duplicate echoes: got %v want [%s] err=%v", deleted, versionedRootHash, err)
	}
	deleted, err = arch.Delete(ctx, []string{versionedRootHash, versionedRootHash})
	if err != nil || len(deleted) != 1 || deleted[0] != versionedRootHash {
		t.Fatalf("Delete with duplicate requested hashes must deduplicate: got %v err=%v", deleted, err)
	}
	if deleted, err := arch.Delete(ctx, nil); err != nil || len(deleted) != 0 {
		t.Fatalf("Delete with nil hashes expected empty, got %v err=%v", deleted, err)
	}
	if deleted, err := arch.Delete(ctx, []string{"  "}); err != nil || len(deleted) != 0 {
		t.Fatalf("Delete with blank hashes expected empty, got %v err=%v", deleted, err)
	}
}
