// Command fetch-test-vectors downloads and SHA-256 verifies shared XYO & XL1 test vectors
// from https://vectors.protocol.xyo.network/vectors into the untracked local cache directory
// (.cache/test-vectors by default).
//
// Usage:
//
//	go run ./cmd/fetch-test-vectors
//	go run ./cmd/fetch-test-vectors --url https://vectors.protocol.xyo.network/vectors
//	go run ./cmd/fetch-test-vectors --from-dir ../web-vectors.protocol-astro/public/vectors
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/xyotest"
)

func main() {
	cacheDir := flag.String("cache-dir", xyotest.DefaultVectorsCacheDir(), "Destination local untracked cache directory")
	baseURL := flag.String("url", "", "Remote base URL (default: $XYO_TEST_VECTORS_URL or "+xyotest.DefaultVectorsBaseURL+")")
	fromDir := flag.String("from-dir", "", "Optional: copy and verify from a local vectors directory instead of downloading over HTTPS")
	flag.Parse()

	absCache, err := filepath.Abs(*cacheDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve cache-dir: %v\n", err)
		os.Exit(1)
	}

	var manifest *xyotest.RootVectorManifest
	if *fromDir != "" {
		absSrc, err := filepath.Abs(*fromDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "resolve from-dir: %v\n", err)
			os.Exit(1)
		}
		manifest, err = xyotest.CopyVectorsDirectory(absSrc, absCache)
		if err != nil {
			fmt.Fprintf(os.Stderr, "copy & verify vectors: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Copied & verified %d vector groups from %s -> %s\n", len(manifest.Groups), absSrc, absCache)
	} else {
		manifest, err = xyotest.DownloadVectorsToCache(absCache, *baseURL, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "download & verify vectors: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Downloaded & verified %d vector groups -> %s\n", len(manifest.Groups), absCache)
	}
}
