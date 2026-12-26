package account_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/account"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/xyotest"
)

func int64Ptr(v int64) *int64 { return &v }

func TestES256KJWTMatchesSharedJSVector(t *testing.T) {
	var doc struct {
		JWT struct {
			PrivateKey string         `json:"private_key"`
			Address    string         `json:"address"`
			Audience   string         `json:"audience"`
			Now        int64          `json:"now"`
			TTL        int64          `json:"ttl"`
			Claims     map[string]any `json:"claims"`
			Token      string         `json:"token"`
			Header     map[string]any `json:"header"`
			Payload    map[string]any `json:"payload"`
		} `json:"jwt_es256k"`
	}
	if err := xyotest.LoadVectorFile("xyo-protocol", "accounts.json", &doc); err != nil {
		t.Fatalf("load accounts.json: %v", err)
	}
	vec := doc.JWT

	acct, err := account.AccountFromPrivateKeyHex(vec.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if acct.PreviousHash() != nil {
		t.Fatal("expected nil initial previous_hash")
	}

	res, err := acct.SignJWT(account.SignJWTOptions{
		Audience: vec.Audience,
		Now:      int64Ptr(vec.Now),
		TTL:      int64Ptr(vec.TTL),
		Claims:   vec.Claims,
	})
	if err != nil {
		t.Fatalf("SignJWT: %v", err)
	}
	if res.Token != vec.Token {
		t.Fatalf("ES256K JWT mismatch vs sdk-protocol-js:\n got  %s\n want %s", res.Token, vec.Token)
	}
	// Detached signing must NOT advance previous_hash!
	if acct.PreviousHash() != nil {
		t.Fatal("SignJWT must not advance account previous_hash")
	}

	ver, err := account.VerifyJWT(res.Token, account.VerifyJWTOptions{
		Audience: vec.Audience,
		Now:      int64Ptr(vec.Now + 100),
	})
	if err != nil {
		t.Fatalf("VerifyJWT: %v", err)
	}
	if !ver.OK || len(ver.Reasons) != 0 {
		t.Fatalf("expected valid JWT, got reasons=%v", ver.Reasons)
	}
	if ver.Header["kid"] != vec.Address || ver.Payload["nonce"] != "vector-nonce-1" {
		t.Fatalf("unexpected decoded claims: header=%+v payload=%+v", ver.Header, ver.Payload)
	}
}

func TestJWTCreationVerificationEdgeCasesAndErrors(t *testing.T) {
	acct, err := account.RandomAccount()
	if err != nil {
		t.Fatal(err)
	}
	// HDWallet inherits SignJWT
	w, _, err := account.RandomWallet()
	if err != nil {
		t.Fatal(err)
	}
	now := int64(1_700_000_000)
	exp := now + 600
	wRes, err := w.SignJWT(account.SignJWTOptions{
		Audience: "https://wallet.local",
		Now:      int64Ptr(now),
		Exp:      int64Ptr(exp),
		Schema:   "network.xyo.auth.custom",
		Claims:   map[string]any{"role": "admin", "nbf": now - 10},
	})
	if err != nil {
		t.Fatalf("HDWallet.SignJWT: %v", err)
	}
	wVer, err := account.VerifyJWT(wRes.Token, account.VerifyJWTOptions{
		Audience: "https://wallet.local",
		Now:      int64Ptr(now),
	})
	if err != nil || !wVer.OK {
		t.Fatalf("VerifyJWT wallet token: ok=%v reasons=%v err=%v", wVer.OK, wVer.Reasons, err)
	}
	if wVer.Payload["schema"] != "network.xyo.auth.custom" {
		t.Fatalf("expected custom schema, got %v", wVer.Payload["schema"])
	}

	// Schema inherited from Claims["schema"] when opts.Schema is empty, plus default now/ttl
	claimSchemaRes, err := account.CreateJWT(acct, account.SignJWTOptions{
		Audience: "https://default-time.local",
		Claims:   map[string]any{"schema": "network.xyo.auth.fromclaims"},
	})
	if err != nil {
		t.Fatalf("CreateJWT default time: %v", err)
	}
	if claimSchemaRes.Payload["schema"] != "network.xyo.auth.fromclaims" {
		t.Fatalf("expected schema from claims, got %v", claimSchemaRes.Payload["schema"])
	}
	if verDefaultNow, err := account.VerifyJWT(claimSchemaRes.Token, account.VerifyJWTOptions{Audience: "https://default-time.local"}); err != nil || !verDefaultNow.OK {
		t.Fatalf("VerifyJWT default now failed: %+v err=%v", verDefaultNow, err)
	}
	if verNoAud, err := account.VerifyJWT(claimSchemaRes.Token, account.VerifyJWTOptions{}); err != nil || verNoAud.OK {
		t.Fatalf("VerifyJWT without audience must fail closed: %+v err=%v", verNoAud, err)
	}
	if verWrongAud, err := account.VerifyJWT(claimSchemaRes.Token, account.VerifyJWTOptions{Audience: "https://other.local"}); err != nil || verWrongAud.OK {
		t.Fatalf("VerifyJWT with foreign audience must fail: %+v err=%v", verWrongAud, err)
	}

	// QuantAccount & QuantHDWallet reject JWT signing
	qa, _ := account.RandomQuantAccount()
	if _, err := qa.SignJWT(account.SignJWTOptions{Audience: "https://a.local"}); !errors.Is(err, account.ErrJWTUnsupported) {
		t.Fatalf("expected ErrJWTUnsupported for QuantAccount, got %v", err)
	}
	qw, _, _ := account.RandomQuantWallet()
	if _, err := qw.SignJWT(account.SignJWTOptions{Audience: "https://a.local"}); !errors.Is(err, account.ErrJWTUnsupported) {
		t.Fatalf("expected ErrJWTUnsupported for QuantHDWallet, got %v", err)
	}

	// CreateJWT validation errors
	if _, err := account.CreateJWT(nil, account.SignJWTOptions{Audience: "a"}); err == nil {
		t.Fatal("expected error for nil account")
	}
	if _, err := account.CreateJWT(acct, account.SignJWTOptions{}); err == nil {
		t.Fatal("expected error for missing audience")
	}
	if _, err := account.CreateJWT(acct, account.SignJWTOptions{Audience: "a", TTL: int64Ptr(10), Exp: int64Ptr(20)}); err == nil {
		t.Fatal("expected error when both TTL and Exp set")
	}
	if _, err := account.CreateJWT(acct, account.SignJWTOptions{Audience: "a", Now: int64Ptr(100), Exp: int64Ptr(100)}); err == nil {
		t.Fatal("expected error when exp <= now")
	}

	// Base64URL error cases
	if _, err := account.Base64URLDecode(""); err == nil {
		t.Fatal("empty base64url must fail")
	}
	if _, err := account.Base64URLDecode("abc="); err == nil {
		t.Fatal("padded base64url must fail")
	}
	if _, err := account.Base64URLDecode("a"); err == nil {
		t.Fatal("mod4==1 base64url must fail")
	}
	if _, err := account.Base64URLDecodeJSON(account.Base64URLEncode([]byte(`[1,2]`))); err == nil {
		t.Fatal("non-object JSON segment must fail")
	}
	if _, err := account.Base64URLDecodeJSON(account.Base64URLEncode([]byte(`{bad`))); err == nil {
		t.Fatal("invalid JSON segment must fail")
	}

	// Malformed JWT decoding
	if _, err := account.DecodeJWT("only.two"); err == nil {
		t.Fatal("expected error for 2-part JWT")
	}
	if _, err := account.DecodeJWT("=.abc.def"); err == nil {
		t.Fatal("expected error for bad header")
	}
	goodHdr, _ := account.Base64URLEncodeJSON(map[string]any{"alg": "ES256K"})
	if _, err := account.DecodeJWT(goodHdr + ".=.def"); err == nil {
		t.Fatal("expected error for bad payload")
	}
	if _, err := account.DecodeJWT(goodHdr + "." + goodHdr + ".="); err == nil {
		t.Fatal("expected error for bad sig")
	}

	// VerifyJWT negative cases
	makeRaw := func(hdr, pay map[string]any, sig []byte) string {
		hb, _ := account.Base64URLEncodeJSON(hdr)
		pb, _ := account.Base64URLEncodeJSON(pay)
		return hb + "." + pb + "." + account.Base64URLEncode(sig)
	}

	// 1. Missing required header/payload fields
	badShape := makeRaw(map[string]any{"alg": "HS256", "typ": "BAD"}, map[string]any{}, make([]byte, 64))
	vShape, err := account.VerifyJWT(badShape, account.VerifyJWTOptions{})
	if err != nil || vShape.OK || len(vShape.Reasons) < 8 {
		t.Fatalf("expected >=8 shape failure reasons, got %+v err=%v", vShape, err)
	}

	// 2. Expired, future nbf, audience mismatch, kid != iss
	other, _ := account.RandomAccount()
	expiredTok := makeRaw(
		map[string]any{"alg": "ES256K", "typ": "JWT", "kid": acct.Address(), "pub": acct.PublicKeyUncompressedHex()},
		map[string]any{"schema": "network.xyo.auth.signin", "iss": other.Address(), "aud": "https://wrong", "iat": 100, "exp": 200, "nbf": 300},
		make([]byte, 64),
	)
	vExp, err := account.VerifyJWT(expiredTok, account.VerifyJWTOptions{Audience: "https://right", Now: int64Ptr(250)})
	if err != nil || vExp.OK {
		t.Fatalf("expected expired/nbf/aud/kid!=iss failures, got %+v err=%v", vExp, err)
	}
	joined := strings.Join(vExp.Reasons, "; ")
	for _, want := range []string{"expired", "not yet valid", "audience mismatch", "does not match", "signature verification failed"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing expected reason %q in %q", want, joined)
		}
	}

	// 3. Invalid kid/iss address
	badAddrTok := makeRaw(
		map[string]any{"alg": "ES256K", "typ": "JWT", "kid": "not-an-address", "pub": acct.PublicKeyUncompressedHex()},
		map[string]any{"schema": "network.xyo.auth.signin", "iss": acct.Address(), "aud": "a", "iat": 100, "exp": 500},
		make([]byte, 64),
	)
	if v, err := account.VerifyJWT(badAddrTok, account.VerifyJWTOptions{Now: int64Ptr(200)}); err != nil || v.OK {
		t.Fatalf("expected invalid kid failure, got %+v err=%v", v, err)
	}

	// 4. Invalid public key hex & wrong public key length & mismatched public key
	for _, badPub := range []string{"zzzz", "0102", other.PublicKeyUncompressedHex()} {
		tok := makeRaw(
			map[string]any{"alg": "ES256K", "typ": "JWT", "kid": acct.Address(), "pub": badPub},
			map[string]any{"schema": "network.xyo.auth.signin", "iss": acct.Address(), "aud": "a", "iat": 100, "exp": 500},
			make([]byte, 64),
		)
		if v, err := account.VerifyJWT(tok, account.VerifyJWTOptions{Now: int64Ptr(200)}); err != nil || v.OK {
			t.Fatalf("expected pubkey failure for %q, got %+v err=%v", badPub, v, err)
		}
	}

	// 5. Tampered payload fails signature verification
	parts := strings.Split(wRes.Token, ".")
	tamperedPayload, _ := account.Base64URLEncodeJSON(map[string]any{
		"role":   "superadmin",
		"schema": "network.xyo.auth.custom",
		"iss":    w.Address(),
		"aud":    "https://wallet.local",
		"iat":    now,
		"exp":    exp,
	})
	tampered := parts[0] + "." + tamperedPayload + "." + parts[2]
	if v, err := account.VerifyJWT(tampered, account.VerifyJWTOptions{Audience: "https://wallet.local", Now: int64Ptr(now)}); err != nil || v.OK {
		t.Fatalf("expected tampered JWT to fail verification, got %+v err=%v", v, err)
	}
}
