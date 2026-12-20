package pysource

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, dir, name string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSelect(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{
		"app/__init__.py", "app/main.py", "app/routers/items.py", "app/legacy/old.py", "app/notes.txt",
		"app/test_main.py", "app/main_test.py", "app/conftest.py", "app/tests/test_x.py", "app/tests/helpers.py",
		"app/__pycache__/main.cpython-312.py", "app/.hidden/h.py", "app/venv/v.py", "app/mutants/m.py",
		"app/build/b.py", "app/dist/d.py", "app/node_modules/n.py",
		"tools/gen.py", "tests/test_main.py", "setup.py",
	} {
		write(t, dir, f)
	}
	files, err := Select(dir, []string{"app", "tools/gen.py", "app/routers"}, []string{"app/legacy/**"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(files, " "); got != "app/__init__.py app/main.py app/routers/items.py tools/gen.py" {
		t.Errorf("files = %s", got)
	}
	if _, err := Select(dir, []string{"src"}, nil); err == nil || !strings.Contains(err.Error(), "source.include src") {
		t.Errorf("missing include: %v", err)
	}
	if _, err := Select(dir, []string{"app"}, []string{""}); err == nil {
		t.Error("an empty pattern is accepted")
	}
	// A hidden directory named as the include itself is walked.
	write(t, dir, ".src/a.py")
	if files, err := Select(dir, []string{".src"}, nil); err != nil || strings.Join(files, " ") != ".src/a.py" {
		t.Errorf("hidden include = %v %v", files, err)
	}
}

func TestSelectWalkError(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "app/a.py")
	locked := filepath.Join(dir, "app", "locked")
	if err := os.Mkdir(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	if _, err := Select(dir, []string{"app"}, nil); err == nil {
		t.Error("an unreadable directory is not an error")
	}
}
