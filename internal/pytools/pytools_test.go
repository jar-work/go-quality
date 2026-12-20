package pytools

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Recorded from ruff 0.17.8 and mypy 2.5.0.
const ruffJSON = `[
  {"cell": null, "code": "F401", "end_location": {"column": 10, "row": 1}, "filename": "PROJECT/app/a.py",
   "fix": null, "location": {"column": 8, "row": 1}, "message": "` + "`os`" + ` imported but unused", "noqa_row": 1, "url": "x"},
  {"cell": null, "code": null, "filename": "PROJECT/app/b.py", "location": {"column": 1, "row": 3},
   "message": "Expected an expression\n  or a statement"},
  {"code": "E501", "filename": "/elsewhere/c.py", "location": {"row": 9}, "message": "Line too long"}]`

const mypyJSON = `{"file": "app/a.py", "line": 6, "column": 11, "message": "Incompatible return value type (got \"int\", expected \"str\")", "hint": null, "code": "return-value", "severity": "error"}
{"file": "app/a.py", "line": 6, "column": 11, "message": "See https://mypy.rtfd.io", "hint": null, "code": null, "severity": "note"}
Success: no issues found in 1 source file
{"file": "app/b.py", "line": 1, "column": 0, "message": "invalid syntax", "hint": null, "code": null, "severity": "error"}
`

func TestParseRuff(t *testing.T) {
	dir := t.TempDir()
	found, err := ParseRuff(strings.ReplaceAll(ruffJSON, "PROJECT", dir), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 3 {
		t.Fatalf("found = %+v", found)
	}
	if f := found[0]; f.Key() != "F401 app/a.py" || f.Text != "app/a.py:1: F401 `os` imported but unused" {
		t.Errorf("first = %+v", f)
	}
	if f := found[1]; f.Key() != "syntax-error app/b.py" || f.Text != "app/b.py:3: syntax-error Expected an expression or a statement" {
		t.Errorf("syntax error = %+v", f)
	}
	if f := found[2]; f.File != "/elsewhere/c.py" {
		t.Errorf("outside = %+v", f)
	}
	if found, err := ParseRuff("[]", dir); err != nil || len(found) != 0 {
		t.Errorf("none = %v %v", found, err)
	}
	if _, err := ParseRuff("All checks passed!", dir); err == nil {
		t.Error("text output accepted")
	}
}

func TestParseMypy(t *testing.T) {
	found, err := ParseMypy(mypyJSON, "/p")
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 2 || found[0].Key() != "return-value app/a.py" ||
		found[0].Text != `app/a.py:6: [return-value] Incompatible return value type (got "int", expected "str")` ||
		found[1].Key() != "error app/b.py" {
		t.Errorf("found = %+v", found)
	}
	if _, err := ParseMypy("{not json\n", "/p"); err == nil {
		t.Error("invalid line accepted")
	}
	if found, err := ParseMypy("", "/p"); err != nil || len(found) != 0 {
		t.Errorf("empty = %v %v", found, err)
	}
}

func TestRelative(t *testing.T) {
	dir := t.TempDir()
	for path, want := range map[string]string{
		filepath.Join(dir, "app", "a.py"): "app/a.py",
		"./app/b.py":                      "app/b.py",
		"/elsewhere/c.py":                 "/elsewhere/c.py",
	} {
		if got := Relative(dir, path); got != want {
			t.Errorf("Relative(%s) = %s, want %s", path, got, want)
		}
	}
	// /private/tmp and /tmp are the same directory on macOS.
	if resolved, err := filepath.EvalSymlinks(dir); err == nil && resolved != dir {
		if got := Relative(dir, filepath.Join(resolved, "x.py")); got != "x.py" {
			t.Errorf("through a symlink = %s", got)
		}
	}
}

// fakePython answers like `python -m ruff` and `python -m mypy`: it records its arguments, prints
// the file named after the tool (with PROJECT replaced by its directory) and exits with the
// code in <tool>-exit.
func fakePython(t *testing.T) (python, dir string) {
	t.Helper()
	dir = t.TempDir()
	python = filepath.Join(t.TempDir(), "python")
	script := `#!/bin/sh
tool=$2
[ "$3" = format ] && tool=format
echo "$@" >> "$PWD/args"
[ -f "$PWD/$tool.out" ] && sed "s#PROJECT#$PWD#g" "$PWD/$tool.out"
[ -f "$PWD/$tool.err" ] && cat "$PWD/$tool.err" >&2
exit $(cat "$PWD/$tool-exit" 2>/dev/null || echo 0)
`
	if err := os.WriteFile(python, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return python, dir
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func args(t *testing.T, dir string) string {
	t.Helper()
	data, _ := os.ReadFile(filepath.Join(dir, "args"))
	return string(data)
}

func TestLintAndSecurity(t *testing.T) {
	python, dir := fakePython(t)
	write(t, dir, "ruff.out", strings.Replace(ruffJSON, `"E501"`, `"S603"`, 1))
	found, err := Lint(python, dir)
	if err != nil || len(found) != 3 {
		t.Fatalf("lint = %+v %v", found, err)
	}
	if got := args(t, dir); got != "-m ruff check --output-format json --no-cache --exit-zero .\n" {
		t.Errorf("lint args = %q", got)
	}
	os.Remove(filepath.Join(dir, "args"))
	found, err = Security(python, dir, []string{"app/a.py", "app/b.py"})
	if err != nil || len(found) != 1 || found[0].Rule != "S603" {
		t.Fatalf("security = %+v %v", found, err)
	}
	want := "-m ruff check --output-format json --no-cache --exit-zero --select S --config lint.extend-select = [] --config lint.ignore = [] " +
		"--config lint.per-file-ignores = {} --config lint.extend-per-file-ignores = {} app/a.py app/b.py\n"
	if got := args(t, dir); got != want {
		t.Errorf("security args = %q", got)
	}
	if found, err := Security(python, dir, nil); err != nil || found != nil {
		t.Errorf("no files = %v %v", found, err)
	}
	write(t, dir, "ruff-exit", "2")
	write(t, dir, "ruff.err", "ruff failed: bad config")
	if _, err := Lint(python, dir); err == nil || !strings.Contains(err.Error(), "ruff check exited 2: ruff failed: bad config") {
		t.Errorf("failing ruff: %v", err)
	}
	if _, err := Lint(filepath.Join(t.TempDir(), "none"), dir); err == nil {
		t.Error("a missing interpreter is not an error")
	}
}

func TestMypy(t *testing.T) {
	python, dir := fakePython(t)
	write(t, dir, "mypy.out", mypyJSON)
	write(t, dir, "mypy-exit", "1")
	found, err := Mypy(python, dir, "/cache", []string{"app", "lib"})
	if err != nil || len(found) != 2 {
		t.Fatalf("mypy = %+v %v", found, err)
	}
	if got := args(t, dir); got != "-m mypy -O json --cache-dir /cache --no-error-summary --no-color-output --no-pretty app lib\n" {
		t.Errorf("args = %q", got)
	}
	write(t, dir, "mypy-exit", "0")
	if _, err := Mypy(python, dir, "/cache", []string{"app"}); err != nil {
		t.Errorf("exit 0: %v", err)
	}
	write(t, dir, "mypy-exit", "2")
	write(t, dir, "mypy.err", "mypy: can't read file")
	if _, err := Mypy(python, dir, "/cache", []string{"app"}); err == nil || !strings.Contains(err.Error(), "mypy exited 2: mypy: can't read file") {
		t.Errorf("crash: %v", err)
	}
	if _, err := Mypy(filepath.Join(t.TempDir(), "none"), dir, "/c", nil); err == nil {
		t.Error("a missing interpreter is not an error")
	}
}

func TestFormat(t *testing.T) {
	python, dir := fakePython(t)
	var out bytes.Buffer
	if ok, err := Format(python, dir, &out); !ok || err != nil {
		t.Errorf("clean: %v %v", ok, err)
	}
	if got := args(t, dir); got != "-m ruff format --check --diff --no-cache .\n" {
		t.Errorf("args = %q", got)
	}
	write(t, dir, "format.out", "--- app/a.py\n+++ app/a.py\n")
	write(t, dir, "format-exit", "1")
	if ok, err := Format(python, dir, &out); ok || err != nil || !strings.Contains(out.String(), "+++ app/a.py") {
		t.Errorf("unformatted: %v %v %q", ok, err, out.String())
	}
	write(t, dir, "format-exit", "2")
	if _, err := Format(python, dir, &out); err == nil || !strings.Contains(err.Error(), "ruff format exited 2") {
		t.Errorf("failing: %v", err)
	}
	if _, err := Format(filepath.Join(t.TempDir(), "none"), dir, &out); err == nil {
		t.Error("a missing interpreter is not an error")
	}
}
