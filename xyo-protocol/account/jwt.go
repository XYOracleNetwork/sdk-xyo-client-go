package account

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	// JWTAlgES256K is the JWS algorithm identifier used by XYO secp256k1 account JWTs.
	JWTAlgES256K = "ES256K"
	// JWTTyp is the standard JWT typ header value.
	JWTTyp = "JWT"
	// JWTSchemaSignin is the default XYO authentication sign-in schema.
	JWTSchemaSignin = "network.xyo.auth.signin"
)

// ErrJWTUnsupported is returned when attempting ES256K JWT signing with a non-secp256k1 account.
var ErrJWTUnsupported = errors.New("JWT signing is only supported for secp256k1 accounts (ES256K)")

// Base64URLEncode encodes raw bytes using unpadded RFC 7515 / JWS base64url encoding.
func Base64URLEncode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

// Base64URLDecode decodes a strictly unpadded base64url segment.
func Base64URLDecode(value string) ([]byte, error) {
	if value == "" {
		return nil, errors.New("invalid unpadded base64url segment: empty")
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return nil, fmt.Errorf("invalid unpadded base64url character %q", c)
		}
	}
	if len(value)%4 == 1 {
		return nil, errors.New("invalid base64url segment length")
	}
	return base64.RawURLEncoding.DecodeString(value)
}

// Base64URLEncodeJSON marshals value as compact UTF-8 JSON (without HTML escaping) and base64url-encodes it.
func Base64URLEncodeJSON(value any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return "", err
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	return Base64URLEncode(raw), nil
}

// Base64URLDecodeJSON decodes a base64url-encoded JSON object segment.
func Base64URLDecodeJSON(value string) (map[string]any, error) {
	raw, err := Base64URLDecode(value)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, fmt.Errorf("decode JWT JSON segment: %w", err)
	}
	obj, ok := parsed.(map[string]any)
	if !ok {
		return nil, errors.New("JWT JSON segment must be an object")
	}
	return obj, nil
}

// JWTParts holds the decoded segments of a compact 3-part JWS/JWT string.
type JWTParts struct {
	Header       map[string]any
	Payload      map[string]any
	Signature    []byte
	HeaderB64    string
	PayloadB64   string
	SignatureB64 string
}

// SignJWTOptions configures ES256K JWT creation (matching @xyo-network/sdk-protocol SignJwtOptions).
type SignJWTOptions struct {
	Audience string
	TTL      *int64
	Exp      *int64
	Now      *int64
	Claims   map[string]any
	Schema   string
}

// SignJWTResult is returned by CreateJWT and Account.SignJWT.
type SignJWTResult struct {
	Token   string
	Header  map[string]any
	Payload map[string]any
}

// VerifyJWTOptions configures ES256K JWT verification.
// Audience is required; verification fails closed when it is empty so a token
// issued for one application cannot be accepted by another that omitted the check.
type VerifyJWTOptions struct {
	Audience string
	Now      *int64
}

// VerifyJWTResult is returned by VerifyJWT.
type VerifyJWTResult struct {
	OK      bool
	Header  map[string]any
	Payload map[string]any
	Reasons []string
}

// DecodeJWT splits and decodes a compact JWT without verifying its signature.
func DecodeJWT(token string) (*JWTParts, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("malformed JWT: expected 3 segments, got %d", len(parts))
	}
	header, err := Base64URLDecodeJSON(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode JWT header: %w", err)
	}
	payload, err := Base64URLDecodeJSON(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode JWT payload: %w", err)
	}
	sig, err := Base64URLDecode(parts[2])
	if err != nil {
		return nil, fmt.Errorf("decode JWT signature: %w", err)
	}
	return &JWTParts{
		Header:       header,
		Payload:      payload,
		Signature:    sig,
		HeaderB64:    parts[0],
		PayloadB64:   parts[1],
		SignatureB64: parts[2],
	}, nil
}

type jwtHeaderWire struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
	Pub string `json:"pub"`
}

func marshalOrderedJWTPayload(claims map[string]any, schema, iss, aud string, iat, exp int64) ([]byte, error) {
	reserved := map[string]struct{}{
		"schema": {},
		"iss":    {},
		"aud":    {},
		"iat":    {},
		"exp":    {},
	}
	extraKeys := make([]string, 0, len(claims))
	for k := range claims {
		if _, isReserved := reserved[k]; !isReserved {
			extraKeys = append(extraKeys, k)
		}
	}
	sort.Strings(extraKeys)

	var buf bytes.Buffer
	buf.WriteByte('{')
	first := true
	writeField := func(k string, v any) error {
		if !first {
			buf.WriteByte(',')
		}
		first = false
		kb, err := marshalNoEscape(k)
		if err != nil {
			return err
		}
		vb, err := marshalNoEscape(v)
		if err != nil {
			return err
		}
		buf.Write(kb)
		buf.WriteByte(':')
		buf.Write(vb)
		return nil
	}

	for _, k := range extraKeys {
		if err := writeField(k, claims[k]); err != nil {
			return nil, err
		}
	}
	if err := writeField("schema", schema); err != nil {
		return nil, err
	}
	if err := writeField("iss", iss); err != nil {
		return nil, err
	}
	if err := writeField("aud", aud); err != nil {
		return nil, err
	}
	if err := writeField("iat", iat); err != nil {
		return nil, err
	}
	if err := writeField("exp", exp); err != nil {
		return nil, err
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// CreateJWT creates and signs an ES256K JWT using a detached secp256k1 signature over
// sha256(header_b64 + "." + payload_b64), matching @xyo-network/sdk-protocol createJwt bit-for-bit.
// Because signing uses SignDetached, issuing a JWT never advances the account's previous_hash chain.
func CreateJWT(acct Account, opts SignJWTOptions) (*SignJWTResult, error) {
	if acct == nil {
		return nil, errors.New("account is required")
	}
	if acct.Algorithm() != AlgorithmSecp256k1 {
		return nil, ErrJWTUnsupported
	}
	if opts.Audience == "" {
		return nil, errors.New("audience is required")
	}
	if opts.TTL != nil && opts.Exp != nil {
		return nil, errors.New("specify only one of TTL or Exp")
	}

	effectiveNow := time.Now().Unix()
	if opts.Now != nil {
		effectiveNow = *opts.Now
	}
	effectiveTTL := int64(3600)
	if opts.TTL != nil {
		effectiveTTL = *opts.TTL
	}
	effectiveExp := effectiveNow + effectiveTTL
	if opts.Exp != nil {
		effectiveExp = *opts.Exp
	}
	if effectiveExp <= effectiveNow {
		return nil, fmt.Errorf("exp (%d) must be greater than now (%d)", effectiveExp, effectiveNow)
	}

	schemaValue := JWTSchemaSignin
	if opts.Schema != "" {
		schemaValue = opts.Schema
	} else if opts.Claims != nil {
		if s, ok := opts.Claims["schema"].(string); ok && s != "" {
			schemaValue = s
		}
	}

	iss, err := NormalizeAddress(acct.Address())
	if err != nil {
		return nil, fmt.Errorf("normalize issuer address: %w", err)
	}
	pubBytes := acct.PublicKeyUncompressed()
	if len(pubBytes) != Secp256k1UncompressedPubKeySize {
		return nil, errors.New("account is missing 64-byte uncompressed public key")
	}
	pubHex := hex.EncodeToString(pubBytes)

	headerWire := jwtHeaderWire{
		Alg: JWTAlgES256K,
		Typ: JWTTyp,
		Kid: iss,
		Pub: pubHex,
	}
	headerB64, err := Base64URLEncodeJSON(headerWire)
	if err != nil {
		return nil, fmt.Errorf("encode JWT header: %w", err)
	}

	payloadJSON, err := marshalOrderedJWTPayload(opts.Claims, schemaValue, iss, opts.Audience, effectiveNow, effectiveExp)
	if err != nil {
		return nil, fmt.Errorf("encode JWT payload: %w", err)
	}
	payloadB64 := Base64URLEncode(payloadJSON)

	digest := sha256.Sum256([]byte(headerB64 + "." + payloadB64))
	sig, err := acct.SignDetached(digest[:])
	if err != nil {
		return nil, fmt.Errorf("sign JWT: %w", err)
	}
	sigB64 := Base64URLEncode(sig)
	token := headerB64 + "." + payloadB64 + "." + sigB64

	headerMap := map[string]any{
		"alg": JWTAlgES256K,
		"typ": JWTTyp,
		"kid": iss,
		"pub": pubHex,
	}
	payloadMap := make(map[string]any, len(opts.Claims)+5)
	for k, v := range opts.Claims {
		payloadMap[k] = v
	}
	payloadMap["schema"] = schemaValue
	payloadMap["iss"] = iss
	payloadMap["aud"] = opts.Audience
	payloadMap["iat"] = effectiveNow
	payloadMap["exp"] = effectiveExp

	return &SignJWTResult{
		Token:   token,
		Header:  headerMap,
		Payload: payloadMap,
	}, nil
}

func jwtNumberClaim(m map[string]any, key string) (float64, bool) {
	raw, exists := m[key]
	if !exists || raw == nil {
		return 0, false
	}
	switch v := raw.(type) {
	case json.Number:
		f, err := v.Float64()
		if err != nil {
			return 0, false
		}
		return f, true
	case float64:
		return v, true
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	default:
		return 0, false
	}
}

// VerifyJWT verifies an ES256K XYO JWT's structure, header/payload claims, time window,
// required audience, kid/iss/pub derivation consistency, and secp256k1 signature.
func VerifyJWT(token string, opts VerifyJWTOptions) (*VerifyJWTResult, error) {
	parts, err := DecodeJWT(token)
	if err != nil {
		return nil, err
	}
	header := parts.Header
	payload := parts.Payload
	var reasons []string

	if alg, _ := header["alg"].(string); alg != JWTAlgES256K {
		reasons = append(reasons, fmt.Sprintf("unsupported alg: %v", header["alg"]))
	}
	if typ, _ := header["typ"].(string); typ != JWTTyp {
		reasons = append(reasons, fmt.Sprintf("unsupported typ: %v", header["typ"]))
	}
	pubHex, _ := header["pub"].(string)
	if pubHex == "" {
		reasons = append(reasons, "header.pub missing")
	}
	kid, _ := header["kid"].(string)
	if kid == "" {
		reasons = append(reasons, "header.kid missing")
	}

	if s, _ := payload["schema"].(string); s == "" {
		reasons = append(reasons, "payload.schema missing")
	}
	iss, hasIss := payload["iss"].(string)
	if !hasIss {
		reasons = append(reasons, "payload.iss missing")
	}
	aud, hasAud := payload["aud"].(string)
	if !hasAud {
		reasons = append(reasons, "payload.aud missing")
	}
	if _, ok := jwtNumberClaim(payload, "iat"); !ok {
		reasons = append(reasons, "payload.iat missing")
	}
	expVal, hasExp := jwtNumberClaim(payload, "exp")
	if !hasExp {
		reasons = append(reasons, "payload.exp missing")
	}

	if len(reasons) > 0 {
		return &VerifyJWTResult{OK: false, Header: header, Payload: payload, Reasons: reasons}, nil
	}

	effectiveNow := float64(time.Now().Unix())
	if opts.Now != nil {
		effectiveNow = float64(*opts.Now)
	}
	if expVal <= effectiveNow {
		reasons = append(reasons, fmt.Sprintf("expired: exp=%v now=%v", expVal, effectiveNow))
	}
	if nbfVal, hasNbf := jwtNumberClaim(payload, "nbf"); hasNbf && nbfVal > effectiveNow {
		reasons = append(reasons, fmt.Sprintf("not yet valid: nbf=%v now=%v", nbfVal, effectiveNow))
	}
	if opts.Audience == "" {
		reasons = append(reasons, "audience is required")
	} else if aud != opts.Audience {
		reasons = append(reasons, fmt.Sprintf("audience mismatch: expected %s, got %s", opts.Audience, aud))
	}

	normKid, kidErr := NormalizeAddress(kid)
	normIss, issErr := NormalizeAddress(iss)
	if kidErr != nil || issErr != nil {
		errMsg := kidErr
		if errMsg == nil {
			errMsg = issErr
		}
		reasons = append(reasons, fmt.Sprintf("invalid address in kid/iss: %v", errMsg))
		return &VerifyJWTResult{OK: false, Header: header, Payload: payload, Reasons: reasons}, nil
	}
	if normKid != normIss {
		reasons = append(reasons, "header.kid does not match payload.iss")
	}

	pubBytes, pubErr := DecodeHex(pubHex)
	if pubErr != nil || len(pubBytes) != Secp256k1UncompressedPubKeySize {
		if pubErr != nil {
			reasons = append(reasons, fmt.Sprintf("invalid public key: %v", pubErr))
		} else {
			reasons = append(reasons, fmt.Sprintf("invalid public key: expected %d bytes, got %d", Secp256k1UncompressedPubKeySize, len(pubBytes)))
		}
		return &VerifyJWTResult{OK: false, Header: header, Payload: payload, Reasons: reasons}, nil
	}

	derivedBytes := AddressFromPublicKey(pubBytes)
	derivedAddr := hex.EncodeToString(derivedBytes)
	if derivedAddr != normKid {
		reasons = append(reasons, fmt.Sprintf("public key does not derive to kid: derived=%s kid=%s", derivedAddr, normKid))
	}

	digest := sha256.Sum256([]byte(parts.HeaderB64 + "." + parts.PayloadB64))
	if !VerifySecp256k1Signature(derivedBytes, digest[:], parts.Signature) {
		reasons = append(reasons, "signature verification failed")
	}

	return &VerifyJWTResult{
		OK:      len(reasons) == 0,
		Header:  header,
		Payload: payload,
		Reasons: reasons,
	}, nil
}

// SignJWT creates and signs an ES256K JWT for this secp256k1 account (and embedded HDWallet).
func (a *Secp256k1Account) SignJWT(opts SignJWTOptions) (*SignJWTResult, error) {
	return CreateJWT(a, opts)
}

// SignJWT returns ErrJWTUnsupported for post-quantum ML-DSA-65 accounts (and embedded QuantHDWallet).
func (a *QuantAccount) SignJWT(opts SignJWTOptions) (*SignJWTResult, error) {
	return CreateJWT(a, opts)
}
