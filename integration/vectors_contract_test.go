package integration_test

import (
	"path/filepath"
	"testing"

	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/xyotest"
)

func TestSharedVectorsManifestAndSHA256Integrity(t *testing.T) {
	root, err := xyotest.ResolveVectorsRoot()
	if err != nil {
		t.Fatalf("ResolveVectorsRoot: %v", err)
	}
	manifest, err := xyotest.VerifyVectorsDirectory(root)
	if err != nil {
		t.Fatalf("VerifyVectorsDirectory(%s): %v", root, err)
	}

	wantGroups := []string{"xyo-protocol", "xl1-protocol", "xyo-client", "xl1-client"}
	if len(manifest.Groups) != len(wantGroups) {
		t.Fatalf("groups count: got %d, want %d", len(manifest.Groups), len(wantGroups))
	}
	for i, want := range wantGroups {
		if manifest.Groups[i].Group != want {
			t.Errorf("group[%d]: got %q, want %q", i, manifest.Groups[i].Group, want)
		}
		if len(manifest.Groups[i].Files) == 0 {
			t.Errorf("group %q has no files", want)
		}
	}

	// Verify offline fallback testdata/vectors is also intact
	fallbackRoot := filepath.Join(xyotest.RepoRoot(), "testdata", "vectors")
	if _, err := xyotest.VerifyVectorsDirectory(fallbackRoot); err != nil {
		t.Fatalf("offline fallback testdata/vectors integrity failed: %v", err)
	}

	// Verify unified compat superset bundle contract
	var compat struct {
		MessageHashes []string `json:"message_hashes"`
		Accounts      []any    `json:"accounts"`
		HDWallets     []struct {
			Derivations []any `json:"derivations"`
		} `json:"hd_wallets"`
		PayloadHashes  []any `json:"payload_hashes"`
		BoundWitnesses []struct {
			ID       string `json:"id"`
			RootHash string `json:"root_hash"`
		} `json:"bound_witnesses"`
		XL1Amounts []any `json:"xl1_amounts"`
	}
	if err := xyotest.LoadVectorFile("compat", "jsCompatVectors.json", &compat); err != nil {
		t.Fatalf("load compat/jsCompatVectors.json: %v", err)
	}
	if len(compat.MessageHashes) != 3 {
		t.Errorf("message_hashes count: got %d, want 3", len(compat.MessageHashes))
	}
	if len(compat.Accounts) != 5 {
		t.Errorf("accounts count: got %d, want 5", len(compat.Accounts))
	}
	totalDeriv := 0
	for _, w := range compat.HDWallets {
		totalDeriv += len(w.Derivations)
	}
	if totalDeriv != 14 {
		t.Errorf("hd_wallets derivations: got %d, want 14", totalDeriv)
	}
	if len(compat.PayloadHashes) != 35 {
		t.Errorf("payload_hashes count: got %d, want 35", len(compat.PayloadHashes))
	}
	if len(compat.BoundWitnesses) != 3 {
		t.Errorf("bound_witnesses count: got %d, want 3", len(compat.BoundWitnesses))
	}
	for _, bw := range compat.BoundWitnesses {
		if len(bw.RootHash) != 64 {
			t.Errorf("bound_witness %q missing 64-char root_hash", bw.ID)
		}
	}
	if len(compat.XL1Amounts) != 13 {
		t.Errorf("xl1_amounts count: got %d, want 13", len(compat.XL1Amounts))
	}
}
