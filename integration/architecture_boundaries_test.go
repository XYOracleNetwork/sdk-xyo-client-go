package integration_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/xyotest"
)

const modulePrefix = "github.com/XYOracleNetwork/sdk-xyo-client-go/"

func collectGoImports(t *testing.T, dir string) map[string][]string {
	t.Helper()
	fset := token.NewFileSet()
	results := make(map[string][]string)

	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "testdata" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		var imports []string
		for _, spec := range f.Imports {
			imports = append(imports, strings.Trim(spec.Path.Value, `"`))
		}
		results[path] = imports
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	return results
}

func assertNoForbiddenImports(t *testing.T, moduleDir string, forbiddenPrefixes []string) {
	t.Helper()
	repoRoot := xyotest.RepoRoot()
	absDir := filepath.Join(repoRoot, moduleDir)
	importsByFile := collectGoImports(t, absDir)
	if len(importsByFile) == 0 {
		t.Fatalf("no Go files found under %s", absDir)
	}
	for file, imports := range importsByFile {
		rel, _ := filepath.Rel(repoRoot, file)
		for _, imp := range imports {
			for _, bad := range forbiddenPrefixes {
				if imp == bad || strings.HasPrefix(imp, bad+"/") {
					t.Errorf("architecture boundary violation: %s imports forbidden package %q", rel, imp)
				}
			}
		}
	}
}

func TestXyoProtocolHasZeroUpwardDependencies(t *testing.T) {
	assertNoForbiddenImports(t, "xyo-protocol", []string{
		modulePrefix + "xyo-client",
		modulePrefix + "xl1-protocol",
		modulePrefix + "integration",
		modulePrefix + "cmd",
	})
}

func TestXyoClientDependsOnlyOnXyoProtocol(t *testing.T) {
	assertNoForbiddenImports(t, "xyo-client", []string{
		modulePrefix + "xl1-protocol",
		modulePrefix + "integration",
		modulePrefix + "cmd",
	})
}

func TestXL1ProtocolDependsOnlyOnXyoProtocol(t *testing.T) {
	assertNoForbiddenImports(t, "xl1-protocol", []string{
		modulePrefix + "xyo-client",
		modulePrefix + "integration",
		modulePrefix + "cmd",
	})
}
