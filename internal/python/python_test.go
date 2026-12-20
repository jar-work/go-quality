package python

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestInterpreter(t *testing.T) {
	dir := t.TempDir()
	if _, err := Interpreter(dir, ".venv/bin/python"); err == nil || !strings.Contains(err.Error(), "no Python interpreter at .venv/bin/python") ||
		!strings.Contains(err.Error(), "python3 -m venv .venv") {
		t.Errorf("missing: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".venv", "bin", "python"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := Interpreter(dir, ".venv/bin/python"); err == nil || !strings.Contains(err.Error(), "is a directory") {
		t.Errorf("directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "py"), nil, 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := Interpreter(dir, "py"); err != nil || got != filepath.Join(dir, "py") {
		t.Errorf("relative: %s %v", got, err)
	}
	abs := filepath.Join(dir, "py")
	if got, err := Interpreter(t.TempDir(), abs); err != nil || got != abs {
		t.Errorf("absolute: %s %v", got, err)
	}
	blocked := filepath.Join(dir, "blocked")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Interpreter(dir, "blocked/python"); err == nil || strings.Contains(err.Error(), "no Python interpreter") {
		t.Errorf("unreadable path: %v", err)
	}
}

func TestPackages(t *testing.T) {
	p := Packages{Dists: []Dist{{Name: "Pip", Version: "24.3.1"}, {Name: "Ruff", Version: "0.17.8"}, {Name: "typing_extensions", Version: "4.16.0"}}}
	if v, ok := p.Version("ruff"); !ok || v != "0.17.8" {
		t.Errorf("ruff = %s %v", v, ok)
	}
	if v, ok := p.Version("Typing.Extensions"); !ok || v != "4.16.0" {
		t.Errorf("typing-extensions = %s %v", v, ok)
	}
	if v, ok := p.Version("pip"); !ok || v != "24.3.1" {
		t.Errorf("the first package = %s %v", v, ok)
	}
	if _, ok := p.Version("mypy"); ok {
		t.Error("mypy found")
	}
	if got := p.Requirements(); got != "Ruff==0.17.8\ntyping_extensions==4.16.0\n" {
		t.Errorf("requirements = %q", got)
	}
	if Normalize("Zope.Interface_x") != "zope-interface-x" {
		t.Errorf("normalize = %s", Normalize("Zope.Interface_x"))
	}
}

func fake(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "python")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestInstalled(t *testing.T) {
	p, err := Installed(fake(t, `[ "$1" = -I ] && [ "$2" = -c ] || exit 9
echo '{"python": "3.12.8", "dists": [{"name": "mypy", "version": "2.5.0"}]}'`))
	if err != nil || p.Python != "3.12.8" || len(p.Dists) != 1 || p.Dists[0].Name != "mypy" {
		t.Errorf("installed = %+v %v", p, err)
	}
	if _, err := Installed(fake(t, `echo boom >&2; exit 1`)); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("failing python: %v", err)
	}
	if _, err := Installed(fake(t, `echo not json`)); err == nil {
		t.Error("invalid output accepted")
	}
	if _, err := Installed(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("a missing interpreter is not an error")
	}
}

// The script itself, with the machine's Python.
func TestInstalledWithARealPython(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	p, err := Installed(py)
	if err != nil || !strings.HasPrefix(p.Python, "3.") {
		t.Fatalf("installed = %+v %v", p, err)
	}
	for i := 1; i < len(p.Dists); i++ {
		if strings.ToLower(p.Dists[i-1].Name) > strings.ToLower(p.Dists[i].Name) {
			t.Errorf("not sorted: %s before %s", p.Dists[i-1].Name, p.Dists[i].Name)
		}
	}
}
