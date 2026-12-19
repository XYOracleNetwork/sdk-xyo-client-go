package xyotest_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/account"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/xyotest"
)

func TestAlgorithmHelpersAndDualModeIdentities(t *testing.T) {
	if !xyotest.IsTestAccountAlgorithm("secp256k1") || !xyotest.IsTestAccountAlgorithm("ml-dsa-65") {
		t.Fatal("expected secp256k1 and ml-dsa-65 to be valid")
	}
	if xyotest.IsTestAccountAlgorithm("ed25519") {
		t.Fatal("ed25519 must not be valid")
	}
	if alg, err := xyotest.AssertTestAccountAlgorithm("SECP256K1"); err != nil || alg != xyotest.AlgorithmSecp256k1 {
		t.Fatalf("AssertTestAccountAlgorithm secp256k1: %v %v", alg, err)
	}
	if alg, err := xyotest.AssertTestAccountAlgorithm("ml-dsa-65"); err != nil || alg != xyotest.AlgorithmMLDSA65 {
		t.Fatalf("AssertTestAccountAlgorithm ml-dsa-65: %v %v", alg, err)
	}
	if _, err := xyotest.AssertTestAccountAlgorithm("bad"); err == nil {
		t.Fatal("expected error for bad algorithm")
	}
	if err := xyotest.SetAlgorithm("bad"); err == nil {
		t.Fatal("SetAlgorithm should fail for invalid value")
	}

	// Environment variable handling
	t.Setenv(xyotest.TestAccountAlgorithmEnv, "")
	if alg, err := xyotest.AlgorithmFromEnv(); err != nil || alg != xyotest.AlgorithmSecp256k1 {
		t.Fatalf("empty env should default to secp256k1: %v %v", alg, err)
	}
	t.Setenv(xyotest.TestAccountAlgorithmEnv, "ml-dsa-65")
	if err := xyotest.ResetAlgorithmFromEnv(); err != nil {
		t.Fatal(err)
	}
	if xyotest.CurrentAlgorithm() != xyotest.AlgorithmMLDSA65 {
		t.Fatalf("expected ml-dsa-65 after reset, got %s", xyotest.CurrentAlgorithm())
	}
	t.Setenv(xyotest.TestAccountAlgorithmEnv, "invalid")
	if err := xyotest.ResetAlgorithmFromEnv(); err == nil {
		t.Fatal("expected error on invalid env value")
	}

	seedHex := "7f71bc5644f8f521f7e9b73f7a391e82c05432f8a9d36c44d6b1edbf1d8db62f"
	seedBytes, _ := account.DecodeHex(seedHex)
	mnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	msg := make([]byte, 32)
	msg[0] = 0xab

	for _, alg := range xyotest.TestAccountAlgorithms {
		t.Run(string(alg), func(t *testing.T) {
			xyotest.UseAlgorithm(t, alg)
			if xyotest.CurrentAlgorithm() != alg {
				t.Fatalf("CurrentAlgorithm: got %s want %s", xyotest.CurrentAlgorithm(), alg)
			}

			acct, err := xyotest.RandomAccount()
			if err != nil {
				t.Fatal(err)
			}
			if string(acct.Algorithm()) != string(alg) {
				t.Fatalf("RandomAccount alg: got %s want %s", acct.Algorithm(), alg)
			}
			sig, err := acct.Sign(msg)
			if err != nil || !acct.Verify(msg, sig) {
				t.Fatalf("sign/verify failed: err=%v", err)
			}

			det1, err := xyotest.AccountFromPrivateKey(seedBytes)
			if err != nil {
				t.Fatal(err)
			}
			det2, err := xyotest.AccountFromPrivateKeyHex(seedHex)
			if err != nil {
				t.Fatal(err)
			}
			if det1.Address() != det2.Address() {
				t.Fatalf("deterministic key mismatch: %s vs %s", det1.Address(), det2.Address())
			}

			w, err := xyotest.WalletFromPhrase(mnemonic, "")
			if err != nil {
				t.Fatal(err)
			}
			if string(w.Algorithm()) != string(alg) {
				t.Fatalf("WalletFromPhrase alg: got %s want %s", w.Algorithm(), alg)
			}

			rw, phrase, err := xyotest.RandomWallet()
			if err != nil || phrase == "" || string(rw.Algorithm()) != string(alg) {
				t.Fatalf("RandomWallet failed: alg=%v err=%v", rw, err)
			}
		})
	}
}

func TestVectorLoaderVerifierAndDownloader(t *testing.T) {
	t.Setenv(xyotest.VectorsDirEnv, "")
	t.Setenv(xyotest.VectorsRefreshEnv, "")
	root, err := xyotest.ResolveVectorsRoot()
	if err != nil {
		t.Fatalf("ResolveVectorsRoot: %v", err)
	}
	wantCache := xyotest.DefaultVectorsCacheDir()
	if root != wantCache {
		t.Fatalf("ResolveVectorsRoot should resolve to untracked local cache: got %q, want %q", root, wantCache)
	}
	manifest, err := xyotest.VerifyVectorsDirectory(root)
	if err != nil {
		t.Fatalf("VerifyVectorsDirectory: %v", err)
	}
	if len(manifest.Groups) < 4 {
		t.Fatalf("expected at least 4 groups, got %d", len(manifest.Groups))
	}

	// Offline fallback: pre-populated verified isolated cache still resolves when remote URL is unreachable
	isolatedCache := filepath.Join(t.TempDir(), "offline-cache")
	if _, err := xyotest.CopyVectorsDirectory(root, isolatedCache); err != nil {
		t.Fatalf("seed isolated cache: %v", err)
	}
	_ = os.Remove(filepath.Join(isolatedCache, ".last_checked"))
	t.Setenv(xyotest.VectorsCacheDirEnv, isolatedCache)
	t.Setenv(xyotest.VectorsURLEnv, "http://127.0.0.1:1/unreachable")
	if gotOffline, err := xyotest.ResolveVectorsRoot(); err != nil || gotOffline != isolatedCache {
		t.Fatalf("offline fallback to verified cache failed: got %q err=%v", gotOffline, err)
	}
	// Cold cache with unreachable URL returns an error
	t.Setenv(xyotest.VectorsCacheDirEnv, filepath.Join(t.TempDir(), "cold-cache"))
	if _, err := xyotest.ResolveVectorsRoot(); err == nil {
		t.Fatal("expected error when cold cache cannot reach remote registry")
	}
	t.Setenv(xyotest.VectorsCacheDirEnv, "")
	t.Setenv(xyotest.VectorsURLEnv, "")

	// Env override valid & invalid
	t.Setenv(xyotest.VectorsDirEnv, root)
	gotRoot, err := xyotest.ResolveVectorsRoot()
	if err != nil || gotRoot != root {
		t.Fatalf("env ResolveVectorsRoot: got %q err=%v", gotRoot, err)
	}

	emptyDir := t.TempDir()
	t.Setenv(xyotest.VectorsDirEnv, emptyDir)
	if _, err := xyotest.ResolveVectorsRoot(); err == nil {
		t.Fatal("expected error when XYO_TEST_VECTORS_DIR lacks manifest.json")
	}
	t.Setenv(xyotest.VectorsDirEnv, "")

	// CopyVectorsDirectory + DownloadVectorsToCache via in-memory http.FileServer (cold + overwrite)
	dstCopy := filepath.Join(t.TempDir(), "copied")
	if _, err := xyotest.CopyVectorsDirectory(root, dstCopy); err != nil {
		t.Fatalf("CopyVectorsDirectory: %v", err)
	}

	fsHandler := http.StripPrefix("/vectors/", http.FileServer(http.Dir(root)))
	client := xyotest.NewHandlerHTTPClient(fsHandler)

	dstDownload := filepath.Join(t.TempDir(), "downloaded")
	dlManifest, err := xyotest.DownloadVectorsToCache(dstDownload, "https://vectors.local/vectors", client)
	if err != nil {
		t.Fatalf("DownloadVectorsToCache: %v", err)
	}
	if len(dlManifest.Groups) < 4 {
		t.Fatalf("expected at least 4 downloaded groups, got %d", len(dlManifest.Groups))
	}
	// Atomic swap over an existing cache directory
	if _, err := xyotest.DownloadVectorsToCache(dstDownload, "https://vectors.local/vectors", client); err != nil {
		t.Fatalf("DownloadVectorsToCache overwrite: %v", err)
	}

	// Unsupported scheme rejected
	if _, err := xyotest.DownloadVectorsToCache(t.TempDir(), "file:///etc/passwd", client); err == nil {
		t.Fatal("expected error for file:// URL scheme")
	}

	// HTTP 404 rejected
	if _, err := xyotest.DownloadVectorsToCache(t.TempDir(), "https://vectors.local/missing", client); err == nil {
		t.Fatal("expected error for HTTP 404")
	}

	// Tampered file fails VerifyVectorsDirectory
	tamperPath := filepath.Join(dstCopy, "xyo-protocol", "accounts.json")
	if err := os.WriteFile(tamperPath, []byte(`{"tampered":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := xyotest.VerifyVectorsDirectory(dstCopy); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch on tampered vector, got %v", err)
	}

	// Tampered group manifest fails VerifyVectorsDirectory
	dstCopy2 := filepath.Join(t.TempDir(), "copied2")
	if _, err := xyotest.CopyVectorsDirectory(root, dstCopy2); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dstCopy2, "xyo-protocol", "manifest.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := xyotest.VerifyVectorsDirectory(dstCopy2); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch on tampered group manifest, got %v", err)
	}

	// Tampered compat bundle fails VerifyVectorsDirectory
	dstCopy3 := filepath.Join(t.TempDir(), "copied3")
	if _, err := xyotest.CopyVectorsDirectory(root, dstCopy3); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dstCopy3, "compat", "jsCompatVectors.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := xyotest.VerifyVectorsDirectory(dstCopy3); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch on tampered compat bundle, got %v", err)
	}

	// LoadVectorManifest with empty root & LoadVectorFile error case
	if _, err := xyotest.LoadVectorManifest(""); err != nil {
		t.Fatalf("LoadVectorManifest(''): %v", err)
	}
	var dummy map[string]any
	if err := xyotest.LoadVectorFile("xyo-protocol", "nonexistent.json", &dummy); err == nil {
		t.Fatal("expected error for missing vector file")
	}
}
