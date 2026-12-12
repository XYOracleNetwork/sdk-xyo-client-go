// Package xyotest provides dual-algorithm (secp256k1 / ml-dsa-65) protocol test identities,
// shared cross-SDK test-vector loading with SHA-256 verification, and in-memory HTTP test helpers
// mirroring @xyo-network/sdk-protocol-test.
package xyotest

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/account"
)

// TestAccountAlgorithmEnv is the environment variable controlling the default test signing algorithm.
const TestAccountAlgorithmEnv = "XYO_TEST_ACCOUNT_ALGORITHM"

// TestAccountAlgorithm identifies the cryptographic algorithm used by dual-algorithm test helpers.
type TestAccountAlgorithm string

const (
	// AlgorithmSecp256k1 selects classical secp256k1 accounts and HDWallets.
	AlgorithmSecp256k1 TestAccountAlgorithm = "secp256k1"
	// AlgorithmMLDSA65 selects post-quantum NIST FIPS 204 ML-DSA-65 QuantAccounts and QuantHDWallets.
	AlgorithmMLDSA65 TestAccountAlgorithm = "ml-dsa-65"
)

// TestAccountAlgorithms lists all supported dual-algorithm test modes.
var TestAccountAlgorithms = []TestAccountAlgorithm{
	AlgorithmSecp256k1,
	AlgorithmMLDSA65,
}

var (
	algMu      sync.RWMutex
	currentAlg TestAccountAlgorithm
	algInit    bool
)

// IsTestAccountAlgorithm reports whether value is a supported test account algorithm.
func IsTestAccountAlgorithm(value string) bool {
	return value == string(AlgorithmSecp256k1) || value == string(AlgorithmMLDSA65)
}

// AssertTestAccountAlgorithm validates and returns value as a TestAccountAlgorithm.
func AssertTestAccountAlgorithm(value string) (TestAccountAlgorithm, error) {
	switch strings.TrimSpace(strings.ToLower(value)) {
	case string(AlgorithmSecp256k1):
		return AlgorithmSecp256k1, nil
	case string(AlgorithmMLDSA65):
		return AlgorithmMLDSA65, nil
	default:
		return "", fmt.Errorf("unsupported %s value %q (expected %q or %q)",
			TestAccountAlgorithmEnv, value, AlgorithmSecp256k1, AlgorithmMLDSA65)
	}
}

// AlgorithmFromEnv reads XYO_TEST_ACCOUNT_ALGORITHM (defaulting to secp256k1 when unset/empty).
func AlgorithmFromEnv() (TestAccountAlgorithm, error) {
	raw := strings.TrimSpace(os.Getenv(TestAccountAlgorithmEnv))
	if raw == "" {
		return AlgorithmSecp256k1, nil
	}
	return AssertTestAccountAlgorithm(raw)
}

// CurrentAlgorithm returns the active test account algorithm (initialized from env on first call).
func CurrentAlgorithm() TestAccountAlgorithm {
	algMu.RLock()
	if algInit {
		a := currentAlg
		algMu.RUnlock()
		return a
	}
	algMu.RUnlock()

	algMu.Lock()
	defer algMu.Unlock()
	if !algInit {
		alg, err := AlgorithmFromEnv()
		if err != nil {
			panic(err)
		}
		currentAlg = alg
		algInit = true
	}
	return currentAlg
}

// SetAlgorithm sets the active test account algorithm process-wide.
func SetAlgorithm(value string) error {
	alg, err := AssertTestAccountAlgorithm(value)
	if err != nil {
		return err
	}
	algMu.Lock()
	currentAlg = alg
	algInit = true
	algMu.Unlock()
	return nil
}

// ResetAlgorithmFromEnv re-reads the active test account algorithm from XYO_TEST_ACCOUNT_ALGORITHM.
func ResetAlgorithmFromEnv() error {
	alg, err := AlgorithmFromEnv()
	if err != nil {
		return err
	}
	algMu.Lock()
	currentAlg = alg
	algInit = true
	algMu.Unlock()
	return nil
}

// UseAlgorithm temporarily switches the active test algorithm for the duration of t,
// restoring the previous algorithm automatically via t.Cleanup.
func UseAlgorithm(t testing.TB, alg TestAccountAlgorithm) {
	t.Helper()
	prev := CurrentAlgorithm()
	if err := SetAlgorithm(string(alg)); err != nil {
		t.Fatalf("UseAlgorithm(%q): %v", alg, err)
	}
	t.Cleanup(func() {
		_ = SetAlgorithm(string(prev))
	})
}

// RandomAccount constructs a random Account using the currently active test algorithm.
func RandomAccount(opts ...account.AccountOption) (account.Account, error) {
	if CurrentAlgorithm() == AlgorithmMLDSA65 {
		return account.RandomQuantAccount(opts...)
	}
	return account.RandomAccount(opts...)
}

// AccountFromPrivateKey constructs a deterministic Account from 32-byte key/seed material
// using the currently active test algorithm.
func AccountFromPrivateKey(key []byte, opts ...account.AccountOption) (account.Account, error) {
	if CurrentAlgorithm() == AlgorithmMLDSA65 {
		return account.QuantAccountFromSeed(key, opts...)
	}
	return account.AccountFromPrivateKey(key, opts...)
}

// AccountFromPrivateKeyHex constructs a deterministic Account from a 64-char hex key/seed
// using the currently active test algorithm.
func AccountFromPrivateKeyHex(keyHex string, opts ...account.AccountOption) (account.Account, error) {
	if CurrentAlgorithm() == AlgorithmMLDSA65 {
		return account.QuantAccountFromSeedHex(keyHex, opts...)
	}
	return account.AccountFromPrivateKeyHex(keyHex, opts...)
}

// WalletFromPhrase constructs an HD wallet (HDWallet or QuantHDWallet) from a BIP-39 phrase
// and optional path using the currently active test algorithm.
func WalletFromPhrase(phrase, path string, opts ...account.AccountOption) (account.Account, error) {
	if CurrentAlgorithm() == AlgorithmMLDSA65 {
		return account.QuantWalletFromMnemonic(phrase, path, opts...)
	}
	return account.WalletFromMnemonic(phrase, path, opts...)
}

// RandomWallet constructs a random HD wallet and returns the wallet and its 24-word mnemonic
// using the currently active test algorithm.
func RandomWallet(opts ...account.AccountOption) (account.Account, string, error) {
	if CurrentAlgorithm() == AlgorithmMLDSA65 {
		return account.RandomQuantWallet(opts...)
	}
	return account.RandomWallet(opts...)
}

type handlerRoundTripper struct {
	handler http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

// NewHandlerHTTPClient returns an *http.Client that dispatches requests directly into handler
// in-memory via httptest.NewRecorder without binding loopback TCP sockets.
func NewHandlerHTTPClient(handler http.Handler) *http.Client {
	return &http.Client{Transport: handlerRoundTripper{handler: handler}}
}
