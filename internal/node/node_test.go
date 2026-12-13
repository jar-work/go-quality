package node

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBinAndVersionLookInParents(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "packages", "app")
	write(t, filepath.Join(root, "node_modules", ".bin", "vitest"), "")
	write(t, filepath.Join(project, "node_modules", ".bin", "tsc"), "")
	write(t, filepath.Join(root, "node_modules", "@vitest", "coverage-v8", "package.json"), `{"version": "5.0.5"}`)
	write(t, filepath.Join(project, "node_modules", "typescript", "package.json"), `{"version": "6.0.3"}`)
	write(t, filepath.Join(project, "node_modules", "broken", "package.json"), `{`)
	write(t, filepath.Join(project, "node_modules", "noversion", "package.json"), `{}`)

	if p, err := Bin(project, "tsc"); err != nil || p != filepath.Join(project, "node_modules", ".bin", "tsc") {
		t.Errorf("tsc = %s %v", p, err)
	}
	if p, err := Bin(project, "vitest"); err != nil || p != filepath.Join(root, "node_modules", ".bin", "vitest") {
		t.Errorf("hoisted vitest = %s %v", p, err)
	}
	if _, err := Bin(project, "stryker"); err == nil || !strings.Contains(err.Error(), "stryker is not in node_modules/.bin") {
		t.Errorf("missing: %v", err)
	}
	if v, ok := Version(project, "typescript"); !ok || v != "6.0.3" {
		t.Errorf("typescript = %s %v", v, ok)
	}
	if v, ok := Version(project, "@vitest/coverage-v8"); !ok || v != "5.0.5" {
		t.Errorf("scoped hoisted = %s %v", v, ok)
	}
	for _, pkg := range []string{"missing", "broken", "noversion"} {
		if v, ok := Version(project, pkg); ok {
			t.Errorf("%s = %s", pkg, v)
		}
	}
}
