package xyotest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	// DefaultVectorsBaseURL is the public HTTPS registry for shared XYO & XL1 test vectors.
	DefaultVectorsBaseURL = "https://vectors.protocol.xyo.network/vectors"
	// VectorsDirEnv overrides the resolved local shared test vectors root directory.
	VectorsDirEnv = "XYO_TEST_VECTORS_DIR"
	// VectorsURLEnv overrides the remote base URL used by DownloadVectorsToCache.
	VectorsURLEnv = "XYO_TEST_VECTORS_URL"
)

// VectorFileEntry describes a single JSON vector file listed in a manifest.
type VectorFileEntry struct {
	ID            string `json:"id"`
	Filename      string `json:"filename"`
	Path          string `json:"path"`
	URL           string `json:"url"`
	Description   string `json:"description"`
	SchemaVersion string `json:"schema_version"`
	VectorCount   int    `json:"vector_count"`
	Bytes         int    `json:"bytes"`
	SHA256        string `json:"sha256"`
}

// VectorGroupManifest describes a group of test vectors (xyo-protocol, xl1-protocol, xyo-client, xl1-client).
type VectorGroupManifest struct {
	SchemaVersion  string            `json:"schema_version"`
	Group          string            `json:"group"`
	Title          string            `json:"title"`
	PrimaryDomain  string            `json:"primary_domain"`
	Description    string            `json:"description"`
	ManifestPath   string            `json:"manifest_path"`
	ManifestSHA256 string            `json:"manifest_sha256"`
	Files          []VectorFileEntry `json:"files"`
}

// CompatBundleEntry describes the unified legacy-compatible superset bundle in compat/jsCompatVectors.json.
type CompatBundleEntry struct {
	ID          string         `json:"id"`
	Filename    string         `json:"filename"`
	Path        string         `json:"path"`
	Description string         `json:"description"`
	Counts      map[string]int `json:"counts"`
	Bytes       int            `json:"bytes"`
	SHA256      string         `json:"sha256"`
}

// RootVectorManifest is the top-level manifest.json at the root of the shared test vectors tree.
type RootVectorManifest struct {
	SchemaVersion string                `json:"schema_version"`
	Repository    string                `json:"repository"`
	Domains       map[string]string     `json:"domains"`
	Groups        []VectorGroupManifest `json:"groups"`
	Compat        *CompatBundleEntry    `json:"compat,omitempty"`
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func dirExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

// RepoRoot walks up from this source file (and cwd as fallback) to locate the workspace root.
func RepoRoot() string {
	var starts []string
	if _, file, _, ok := runtime.Caller(0); ok {
		starts = append(starts, filepath.Dir(file))
	}
	if wd, err := os.Getwd(); err == nil {
		starts = append(starts, wd)
	}
	for _, start := range starts {
		cur := start
		for {
			if fileExists(filepath.Join(cur, "go.work")) || dirExists(filepath.Join(cur, "testdata", "vectors")) {
				return cur
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	wd, _ := os.Getwd()
	return wd
}

// ResolveVectorsRoot locates the shared test vectors root directory containing manifest.json:
//  1. XYO_TEST_VECTORS_DIR environment variable (if set)
//  2. Local cache directory <repo>/.cache/test-vectors
//  3. Synced repository fixtures <repo>/testdata/vectors
//  4. Sibling ../web-vectors.protocol-astro/public/vectors (or legacy ../sdk-xyo-client-test-vectors/public/vectors) checkout
func ResolveVectorsRoot() (string, error) {
	if envDir := strings.TrimSpace(os.Getenv(VectorsDirEnv)); envDir != "" {
		abs, err := filepath.Abs(envDir)
		if err != nil {
			return "", err
		}
		if fileExists(filepath.Join(abs, "manifest.json")) {
			return abs, nil
		}
		return "", fmt.Errorf("%s=%q does not contain manifest.json", VectorsDirEnv, envDir)
	}

	repo := RepoRoot()
	candidates := []string{
		filepath.Join(repo, ".cache", "test-vectors"),
		filepath.Join(repo, "testdata", "vectors"),
		filepath.Join(filepath.Dir(repo), "web-vectors.protocol-astro", "public", "vectors"),
		filepath.Join(filepath.Dir(repo), "sdk-xyo-client-test-vectors", "public", "vectors"),
	}
	for _, c := range candidates {
		if fileExists(filepath.Join(c, "manifest.json")) {
			return c, nil
		}
	}
	return "", errors.New("unable to locate shared test vectors (checked .cache/test-vectors, testdata/vectors, and ../web-vectors.protocol-astro/public/vectors)")
}

func sha256File(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// LoadVectorManifest loads and parses manifest.json from vectorsRoot (or ResolveVectorsRoot if empty).
func LoadVectorManifest(vectorsRoot string) (*RootVectorManifest, error) {
	root := vectorsRoot
	if root == "" {
		var err error
		root, err = ResolveVectorsRoot()
		if err != nil {
			return nil, err
		}
	}
	raw, err := os.ReadFile(filepath.Join(root, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var m RootVectorManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse manifest.json: %w", err)
	}
	return &m, nil
}

// VerifyVectorsDirectory verifies every group manifest, listed JSON vector file, and compat bundle
// under vectorsRoot against the SHA-256 digests recorded in manifest.json.
func VerifyVectorsDirectory(vectorsRoot string) (*RootVectorManifest, error) {
	m, err := LoadVectorManifest(vectorsRoot)
	if err != nil {
		return nil, err
	}
	for _, group := range m.Groups {
		gmPath := filepath.Join(vectorsRoot, group.Group, "manifest.json")
		gotGM, err := sha256File(gmPath)
		if err != nil {
			return nil, fmt.Errorf("read %s/manifest.json: %w", group.Group, err)
		}
		if gotGM != group.ManifestSHA256 {
			return nil, fmt.Errorf("SHA-256 mismatch for %s/manifest.json: got %s, want %s",
				group.Group, gotGM, group.ManifestSHA256)
		}
		for _, entry := range group.Files {
			fp := filepath.Join(vectorsRoot, group.Group, entry.Filename)
			got, err := sha256File(fp)
			if err != nil {
				return nil, fmt.Errorf("read %s/%s: %w", group.Group, entry.Filename, err)
			}
			if got != entry.SHA256 {
				return nil, fmt.Errorf("SHA-256 mismatch for %s/%s: got %s, want %s",
					group.Group, entry.Filename, got, entry.SHA256)
			}
		}
	}
	if m.Compat != nil && m.Compat.Filename != "" && m.Compat.SHA256 != "" {
		cp := filepath.Join(vectorsRoot, "compat", m.Compat.Filename)
		got, err := sha256File(cp)
		if err != nil {
			return nil, fmt.Errorf("read compat/%s: %w", m.Compat.Filename, err)
		}
		if got != m.Compat.SHA256 {
			return nil, fmt.Errorf("SHA-256 mismatch for compat/%s: got %s, want %s",
				m.Compat.Filename, got, m.Compat.SHA256)
		}
	}
	return m, nil
}

// LoadVectorFile loads <vectorsRoot>/<group>/<filename> into dst using ResolveVectorsRoot().
func LoadVectorFile(group, filename string, dst any) error {
	root, err := ResolveVectorsRoot()
	if err != nil {
		return err
	}
	return LoadVectorFileFrom(root, group, filename, dst)
}

// LoadVectorFileFrom loads <vectorsRoot>/<group>/<filename> and unmarshals JSON into dst.
func LoadVectorFileFrom(vectorsRoot, group, filename string, dst any) error {
	p := filepath.Join(vectorsRoot, group, filename)
	raw, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("unmarshal %s/%s: %w", group, filename, err)
	}
	return nil
}

func fetchBytes(client *http.Client, url string) ([]byte, error) {
	if !strings.HasPrefix(url, "https://") && !strings.HasPrefix(url, "http://") {
		return nil, fmt.Errorf("unsupported vector URL scheme: %q", url)
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d fetching %s", resp.StatusCode, url)
	}
	return io.ReadAll(resp.Body)
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// DownloadVectorsToCache downloads the root manifest and every listed vector file into cacheDir,
// verifying every SHA-256 digest before returning the verified RootVectorManifest.
func DownloadVectorsToCache(cacheDir, baseURL string, client *http.Client) (*RootVectorManifest, error) {
	effectiveBase := strings.TrimSpace(baseURL)
	if effectiveBase == "" {
		effectiveBase = strings.TrimSpace(os.Getenv(VectorsURLEnv))
	}
	if effectiveBase == "" {
		effectiveBase = DefaultVectorsBaseURL
	}
	effectiveBase = strings.TrimRight(effectiveBase, "/")

	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, err
	}

	rootBytes, err := fetchBytes(client, effectiveBase+"/manifest.json")
	if err != nil {
		return nil, err
	}
	var rootManifest RootVectorManifest
	if err := json.Unmarshal(rootBytes, &rootManifest); err != nil {
		return nil, fmt.Errorf("parse remote manifest.json: %w", err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "manifest.json"), rootBytes, 0o644); err != nil {
		return nil, err
	}

	for _, group := range rootManifest.Groups {
		groupDir := filepath.Join(cacheDir, group.Group)
		if err := os.MkdirAll(groupDir, 0o755); err != nil {
			return nil, err
		}
		gmBytes, err := fetchBytes(client, fmt.Sprintf("%s/%s/manifest.json", effectiveBase, group.Group))
		if err != nil {
			return nil, err
		}
		if sha256HexBytes(gmBytes) != group.ManifestSHA256 {
			return nil, fmt.Errorf("SHA-256 verification failed for %s/manifest.json", group.Group)
		}
		if err := os.WriteFile(filepath.Join(groupDir, "manifest.json"), gmBytes, 0o644); err != nil {
			return nil, err
		}
		for _, entry := range group.Files {
			data, err := fetchBytes(client, fmt.Sprintf("%s/%s/%s", effectiveBase, group.Group, entry.Filename))
			if err != nil {
				return nil, err
			}
			if sha256HexBytes(data) != entry.SHA256 {
				return nil, fmt.Errorf("SHA-256 verification failed for %s/%s", group.Group, entry.Filename)
			}
			if err := os.WriteFile(filepath.Join(groupDir, entry.Filename), data, 0o644); err != nil {
				return nil, err
			}
		}
	}

	if rootManifest.Compat != nil && rootManifest.Compat.Filename != "" {
		compatDir := filepath.Join(cacheDir, "compat")
		if err := os.MkdirAll(compatDir, 0o755); err != nil {
			return nil, err
		}
		data, err := fetchBytes(client, fmt.Sprintf("%s/compat/%s", effectiveBase, rootManifest.Compat.Filename))
		if err != nil {
			return nil, err
		}
		if sha256HexBytes(data) != rootManifest.Compat.SHA256 {
			return nil, fmt.Errorf("SHA-256 verification failed for compat/%s", rootManifest.Compat.Filename)
		}
		if err := os.WriteFile(filepath.Join(compatDir, rootManifest.Compat.Filename), data, 0o644); err != nil {
			return nil, err
		}
	}

	return VerifyVectorsDirectory(cacheDir)
}

// CopyVectorsDirectory verifies srcDir, replaces dstDir with its verified vector tree, and re-verifies dstDir.
func CopyVectorsDirectory(srcDir, dstDir string) (*RootVectorManifest, error) {
	m, err := VerifyVectorsDirectory(srcDir)
	if err != nil {
		return nil, err
	}
	if err := os.RemoveAll(dstDir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return nil, err
	}
	copyFile := func(rel string) error {
		src := filepath.Join(srcDir, rel)
		dst := filepath.Join(dstDir, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, data, 0o644)
	}
	if err := copyFile("manifest.json"); err != nil {
		return nil, err
	}
	for _, group := range m.Groups {
		if err := copyFile(filepath.Join(group.Group, "manifest.json")); err != nil {
			return nil, err
		}
		for _, entry := range group.Files {
			if err := copyFile(filepath.Join(group.Group, entry.Filename)); err != nil {
				return nil, err
			}
		}
	}
	if m.Compat != nil && m.Compat.Filename != "" {
		if err := copyFile(filepath.Join("compat", m.Compat.Filename)); err != nil {
			return nil, err
		}
	}
	return VerifyVectorsDirectory(dstDir)
}
