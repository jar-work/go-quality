package mutmut

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jar-work/go-quality/internal/config"
	"github.com/jar-work/go-quality/internal/lock"
	"github.com/jar-work/go-quality/internal/mutation"
	"github.com/jar-work/go-quality/internal/pyanalysis"
)

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
}

func contains(t *testing.T, got string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
}

func TestArgsAlwaysCapChildren(t *testing.T) {
	cfg := config.PyMutation{Workers: 3}
	if got := strings.Join(Args(cfg, nil), " "); got != "-m mutmut run --max-children 3" {
		t.Errorf("args = %s", got)
	}
	if got := strings.Join(Args(cfg, []string{"a.x_f__mutmut_*", "a.x_g__mutmut_*"}), " "); got != "-m mutmut run --max-children 3 a.x_f__mutmut_* a.x_g__mutmut_*" {
		t.Errorf("args with globs = %s", got)
	}
}

func TestNames(t *testing.T) {
	for file, want := range map[string]string{"app/variants.py": "app.variants", "src/pkg/a.py": "pkg.a", "main.py": "main", "app/src/b.py": "app.src.b"} {
		if got := Module(file); got != want {
			t.Errorf("Module(%s) = %s, want %s", file, got, want)
		}
	}
	for want, in := range map[string][2]string{
		"app.variants.x_pick__mutmut_":      {"app/variants.py", "x_pick"},
		"app.xǁServiceǁrun__mutmut_":        {"app/__init__.py", "xǁServiceǁrun"},
		"pkg.sub.x_f__mutmut_":              {"src/pkg/sub/__init__.py", "x_f"},
		"app.routers.items.x_list__mutmut_": {"app/routers/items.py", "x_list"},
	} {
		if got := MutantPrefix(in[0], in[1]); got != want {
			t.Errorf("MutantPrefix(%v) = %s, want %s", in, got, want)
		}
	}
}

func TestCheckProjectConfig(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "pyproject.toml", "[tool.ruff]\nline-length = 100\n")
	write(t, dir, "setup.cfg", "[flake8]\nmax-line-length = 100\n")
	if err := CheckProjectConfig(dir); err != nil {
		t.Errorf("unrelated settings refused: %v", err)
	}
	write(t, dir, "pyproject.toml", "[tool.ruff]\n  [tool.mutmut]\nsource_paths = ['app']\n")
	if err := CheckProjectConfig(dir); err == nil || !strings.Contains(err.Error(), "pyproject.toml configures mutmut ([tool.mutmut])") {
		t.Errorf("pyproject: %v", err)
	}
	write(t, dir, "pyproject.toml", "[tool.mutmut.extra]\n")
	if err := CheckProjectConfig(dir); err == nil {
		t.Error("a [tool.mutmut.*] table was accepted")
	}
	write(t, dir, "pyproject.toml", "")
	write(t, dir, "setup.cfg", "[mutmut]\npaths_to_mutate = app\n")
	if err := CheckProjectConfig(dir); err == nil || !strings.Contains(err.Error(), "setup.cfg configures mutmut") {
		t.Errorf("setup.cfg: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "setup.cfg")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "setup.cfg"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := CheckProjectConfig(dir); err == nil {
		t.Error("an unreadable setup.cfg is not an error")
	}
}

func TestWriteConfig(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "setup.cfg", "[flake8]\nmax-line-length = 100\n")
	cfg := config.PyMutation{Workers: 2, TimeoutMultiplier: 15, TimeoutConstant: 1.25, ProcessIsolation: "forkserver"}
	if err := WriteConfig(dir, cfg, []string{"app/a.py", "app/sub/b.py", "main.py"}, []string{"app", "main.py", "queries", "tests"}); err != nil {
		t.Fatal(err)
	}
	want := "[flake8]\nmax-line-length = 100\n\n[mutmut]\n" +
		"source_paths =\n    app\n    main.py\n" +
		"only_mutate =\n    app/a.py\n    app/sub/b.py\n    main.py\n" +
		"also_copy =\n    queries\n    tests\n" +
		"pytest_add_cli_args =\n    -m\n    not db\n" +
		"timeout_multiplier = 15\ntimeout_constant = 1.25\nprocess_isolation = forkserver\nuse_git_change_detection = false\n"
	if got := read(t, filepath.Join(dir, "setup.cfg")); got != want {
		t.Errorf("setup.cfg =\n%s\nwant\n%s", got, want)
	}
	other := t.TempDir()
	if err := WriteConfig(other, cfg, []string{"app/a.py"}, []string{"app"}); err != nil {
		t.Fatal(err)
	}
	if got := read(t, filepath.Join(other, "setup.cfg")); strings.Contains(got, "also_copy") || !strings.HasPrefix(got, "\n[mutmut]\nsource_paths =\n    app\n") {
		t.Errorf("new setup.cfg = %s", got)
	}
	if err := WriteConfig(filepath.Join(other, "missing"), cfg, []string{"a.py"}, nil); err == nil {
		t.Error("an unwritable copy is not an error")
	}
}

func TestSnapshot(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, ".gitignore", ".env\n")
	write(t, dir, "app/a.py", "a = 1\n")
	write(t, dir, "app/gone.py", "gone = 1\n")
	write(t, dir, "tests/test_a.py", "def test(): pass\n")
	git(t, dir, "init", "-q", "-b", "main")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-qm", "init")
	write(t, dir, "app/new.py", "new = 1\n")              // untracked: copied
	write(t, dir, ".env", "SECRET=x\n")                   // ignored: left out
	write(t, dir, "venv/bin/python", "#!/bin/sh\n")       // the interpreter's virtualenv, not ignored
	write(t, dir, "venv/lib/x.py", "x = 1\n")             // likewise
	write(t, dir, "mutants/app/a.py", "old mutant\n")     // a leftover of a direct run
	write(t, dir, "queries/items.sql", "-- name: list\n") // data the app reads
	if err := os.Remove(filepath.Join(dir, "app/gone.py")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.py", filepath.Join(dir, "app/link.py")); err != nil {
		t.Fatal(err)
	}
	copyDir := t.TempDir()
	entries, err := Snapshot(dir, copyDir, filepath.Join(dir, "venv", "bin", "python"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(entries, " "); got != ".gitignore app queries tests" {
		t.Errorf("entries = %s", got)
	}
	for _, f := range []string{"app/a.py", "app/new.py", "tests/test_a.py", "queries/items.sql"} {
		if _, err := os.Stat(filepath.Join(copyDir, f)); err != nil {
			t.Errorf("%s not copied: %v", f, err)
		}
	}
	for _, f := range []string{".env", "venv", "mutants", "app/gone.py"} {
		if _, err := os.Lstat(filepath.Join(copyDir, f)); err == nil {
			t.Errorf("%s copied", f)
		}
	}
	if target, err := os.Readlink(filepath.Join(copyDir, "app/link.py")); err != nil || target != "a.py" {
		t.Errorf("symlink = %s %v", target, err)
	}
	if _, err := Snapshot(t.TempDir(), t.TempDir(), "/usr/bin/python3"); err == nil || !strings.Contains(err.Error(), "git ls-files failed") {
		t.Errorf("outside git: %v", err)
	}
}

func TestReadMeta(t *testing.T) {
	m, err := ReadMeta(filepath.Join("testdata", "calc.py.meta"))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.ExitCodeByKey) != 16 || *m.ExitCodeByKey["app.calc.x_add__mutmut_1"] != 0 || m.ExitCodeByKey["app.calc.x_sign__mutmut_1"] != nil {
		t.Errorf("exit codes = %v", m.ExitCodeByKey)
	}
	if _, ok := m.HashByFunctionName["xǁBoxǁbigger"]; !ok || len(m.HashByFunctionName) != 4 {
		t.Errorf("hashes = %v", m.HashByFunctionName)
	}
	if span := m.SourceSpanByKey["app.calc.x_add__mutmut_1"]; len(span) != 4 || span[0] != 5 {
		t.Errorf("span = %v", span)
	}
	if m, err := ReadMeta(filepath.Join(t.TempDir(), "none.meta")); err != nil || m.ExitCodeByKey != nil {
		t.Errorf("missing meta: %+v %v", m, err)
	}
	bad := filepath.Join(t.TempDir(), "bad.meta")
	write(t, filepath.Dir(bad), "bad.meta", "{")
	if _, err := ReadMeta(bad); err == nil || !strings.Contains(err.Error(), "bad.meta") {
		t.Errorf("invalid meta: %v", err)
	}
	if _, err := ReadMeta(t.TempDir()); err == nil {
		t.Error("a directory is not an error")
	}
}

func code(c int) *int { return &c }

func TestStatus(t *testing.T) {
	for want, codes := range map[string][]int{
		"killed": {1, 3}, "survived": {0}, "no tests": {5, 33}, "check was interrupted by user": {2}, "skipped": {34},
		"timeout": {36, -24, 24, 152, 255}, "caught by type check": {37}, "segfault": {-11, -9}, "suspicious": {35, 4, 99},
	} {
		for _, c := range codes {
			if got := Status(code(c)); got != want {
				t.Errorf("Status(%d) = %s, want %s", c, got, want)
			}
		}
	}
	if Status(nil) != "not checked" {
		t.Error("nil is not 'not checked'")
	}
}

func TestSummarize(t *testing.T) {
	meta := Meta{
		ExitCodeByKey: map[string]*int{
			"app.a.x_f__mutmut_1": code(1), "app.a.x_f__mutmut_2": code(0), "app.a.x_f__mutmut_3": code(33),
			"app.a.x_f__mutmut_4": code(36), "app.a.x_f__mutmut_5": code(37), "app.a.x_f__mutmut_6": code(34),
			"app.a.x_f__mutmut_7": code(35), "app.a.x_f__mutmut_8": code(-11), "app.a.x_f__mutmut_9": nil,
			"app.a.x_f__mutmut_10":    code(2),
			"app.a.x_other__mutmut_1": code(0), // not selected
		},
		HashByFunctionName: map[string]string{"x_f": "h", "x_other": "h"},
		SourceSpanByKey:    map[string][]int{"app.a.x_f__mutmut_2": {7, 4, 7, 9}},
	}
	sel := selection{
		prefixes: []string{"app.a.x_f__mutmut_"},
		required: map[string][]string{"app/a.py": {"x_f", "xǁCǁm"}},
		names:    map[string]string{"app/a.py x_f": "f", "app/a.py xǁCǁm": "C.m"},
	}
	res := summarize(map[string]Meta{"app/a.py": meta}, sel, false)
	s := res.Summary
	if s.Killed != 1 || s.Lived != 1 || s.NotCovered != 1 || s.TimedOut != 1 || s.NotViable != 1 || s.Skipped != 1 {
		t.Errorf("summary = %+v", s)
	}
	if s.Efficacy != 50 || int(s.MutantCoverage*100) != 7500 {
		t.Errorf("efficacy %v, coverage %v", s.Efficacy, s.MutantCoverage)
	}
	if len(res.Survived) != 1 || res.Survived[0].String() != "app/a.py:7 f (app.a.x_f__mutmut_2)" {
		t.Errorf("survived = %v", res.Survived)
	}
	if len(res.NoCoverage) != 1 || res.NoCoverage[0].Line != 0 {
		t.Errorf("no coverage = %v", res.NoCoverage)
	}
	broken := ": the run is broken, not strict (a segfault on every mutant is a fork problem: try process-isolation: forkserver)"
	want := []string{
		"mutmut created no mutant in app/a.py:C.m (xǁCǁm), which has code it mutates: the names do not match, so it was not checked",
		"1 mutants were interrupted" + broken, "1 mutants were not checked" + broken, "1 mutants crashed (segfault)" + broken,
	}
	if strings.Join(res.Problems, "\n") != strings.Join(want, "\n") {
		t.Errorf("problems =\n%s\nwant\n%s", strings.Join(res.Problems, "\n"), strings.Join(want, "\n"))
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "1 suspicious mutants") {
		t.Errorf("warnings = %v", res.Warnings)
	}

	// Without prefixes every mutant counts; with noTests, all of them had no test.
	all := summarize(map[string]Meta{"app/a.py": meta}, selection{}, true)
	if all.Summary.NotCovered != 11 || all.Summary.Killed != 0 || len(all.Problems) != 0 || len(all.Warnings) != 0 || all.Summary.MutantCoverage != 0 {
		t.Errorf("no tests = %+v %v", all.Summary, all.Problems)
	}
	if all.NoCoverage[0].Function != "x_f" {
		t.Errorf("function without a name = %q", all.NoCoverage[0].Function)
	}
	if empty := summarize(nil, selection{}, false); !empty.Summary.Empty() || empty.Summary.Efficacy != 0 || empty.Summary.MutantCoverage != 0 {
		t.Errorf("empty = %+v", empty)
	}
}

// Recorded from mutmut 3.10.0's `mutmut show`.
const showOutput = `# app.calc.x_add__mutmut_1: survived
--- app/calc.py
+++ app/calc.py
@@ -1,2 +1,2 @@
 def add(a: int, b: int) -> int:
-    return a + b + 0 * LIMIT
+    return a + b - 0 * LIMIT
`

func TestChange(t *testing.T) {
	if got := Change(showOutput); got != "return a + b + 0 * LIMIT -> return a + b - 0 * LIMIT" {
		t.Errorf("change = %q", got)
	}
	renamed := "--- a.py\n+++ a.py\n-def x_f__mutmut_orig(x):\n+def x_f__mutmut_1(x):\n-    return 1\n+    return 2\n"
	if got := Change(renamed); got != "return 1 -> return 2" {
		t.Errorf("renamed = %q", got)
	}
	if got := Change("-" + strings.Repeat("x", 60) + "\n+y\n"); got != strings.Repeat("x", 60)+" -> y" {
		t.Errorf("60 characters = %q", got)
	}
	long := "-    " + strings.Repeat("x", 70) + "\n+    y\n"
	if got := Change(long); !strings.HasSuffix(strings.Split(got, " -> ")[0], "...") || len(strings.Split(got, " -> ")[0]) != 60 {
		t.Errorf("long = %q", got)
	}
	if got := Change("nothing changed\n"); got != "" {
		t.Errorf("no change = %q", got)
	}
	if got := Change("+    added only\n"); got != " -> added only" {
		t.Errorf("addition = %q", got)
	}
}

func TestStatusFilter(t *testing.T) {
	var out bytes.Buffer
	w := &statusFilter{out: &out}
	for _, chunk := range []string{"⠋ Generating", " mutants\n", "\r⠙ 1/3\r⠹ 2/3", "\r⠸ 3/3  🎉 3\n", "\n", "\rredrawn\n", "tail"} {
		if _, err := w.Write([]byte(chunk)); err != nil {
			t.Fatal(err)
		}
	}
	w.Flush()
	if got := out.String(); got != "⠋ Generating mutants\n⠸ 3/3  🎉 3\nredrawn\ntail\n" {
		t.Errorf("filtered = %q", got)
	}
	// Lines go out as they come, not at the end.
	out.Reset()
	if _, err := w.Write([]byte("\nnow\n")); err != nil || out.String() != "now\n" {
		t.Errorf("written = %q %v", out.String(), err)
	}
	if got := clean("a\r b\nc\n"); got != " b\nc\n" {
		t.Errorf("clean = %q", got)
	}
}

func TestLastLines(t *testing.T) {
	if got := lastLines("a\nb\nc\n", 2); got != "b\nc" {
		t.Errorf("lastLines = %q", got)
	}
}

// calcPy is the file the recorded meta was made from.
const calcPy = `LIMIT = 3


def add(a: int, b: int) -> int:
    return a + b + 0 * LIMIT


def sign(x: int) -> str:
    if x > 0:
        return "positive"
    if x < 0:
        return "negative"
    return "zero"


class Box:
    def __init__(self, size: int) -> None:
        self.size = size

    def bigger(self, other: "Box") -> bool:
        return self.size > other.size


def route(f):
    return f


@route
def handler(x: int) -> int:
    return add(x, 2) - 1
`

var calcAnalysis = map[string]pyanalysis.File{"app/calc.py": {Functions: []pyanalysis.Function{
	{Name: "add", Start: 4, End: 5, Body: 5, Key: "x_add", Mutable: true},
	{Name: "sign", Start: 8, End: 13, Body: 9, Key: "x_sign", Mutable: true},
	{Name: "Box.__init__", Start: 17, End: 18, Body: 18, Key: "xǁBoxǁ__init__", Mutable: true},
	{Name: "Box.bigger", Start: 20, End: 21, Body: 21, Key: "xǁBoxǁbigger", Mutable: true},
	{Name: "route", Start: 24, End: 25, Body: 25, Key: "x_route"},
	{Name: "handler", Start: 28, End: 30, Body: 30, Key: "x_handler", Skip: "decorated"},
}}}

// newProject is a repository whose main branch has calc.py before the change the recorded meta
// comes from, and the change in the worktree.
func newProject(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	before := strings.Replace(strings.Replace(calcPy, "LIMIT = 3\n\n\n", "", 1), "return a + b + 0 * LIMIT", "return a + b", 1)
	before = strings.Replace(before, "return add(x, 2) - 1", "return add(x, 1)", 1)
	write(t, dir, "app/__init__.py", "")
	write(t, dir, "app/calc.py", before)
	write(t, dir, "tests/test_calc.py", "def test(): pass\n")
	write(t, dir, ".gitignore", ".venv/\n")
	git(t, dir, "init", "-q", "-b", "main")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-qm", "init")
	write(t, dir, "app/calc.py", calcPy)
	return dir
}

// fakePython stands in for the virtualenv's python running mutmut: `run` records its arguments
// and the copy's setup.cfg in log, copies $FAKE_META to mutants/app/calc.py.meta, prints
// $FAKE_OUTPUT and exits $FAKE_EXIT; `show` prints a diff.
func fakePython(t *testing.T, meta, output string, exit int) (python, log string) {
	t.Helper()
	log = t.TempDir()
	python = filepath.Join(t.TempDir(), "python")
	script := `#!/bin/sh
case "$3" in
run)
  echo "$*" >> "` + log + `/args"
  echo "$PWD" > "` + log + `/cwd"
  cp setup.cfg "` + log + `/setup.cfg"
  find . -type f | sort > "` + log + `/files"
  mkdir -p mutants/app
  [ -n "$FAKE_META" ] && cp "$FAKE_META" mutants/app/calc.py.meta
  printf '%s' "$FAKE_OUTPUT"
  exit $FAKE_EXIT;;
show)
  echo "$4" >> "` + log + `/shown"
  printf -- '--- app/calc.py\n+++ app/calc.py\n-    return a\n+    return b\n';;
esac
`
	if err := os.WriteFile(python, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_META", meta)
	t.Setenv("FAKE_OUTPUT", output)
	t.Setenv("FAKE_EXIT", string(rune('0'+exit)))
	return python, log
}

var (
	cfg    = config.PyMutation{Workers: 2, TimeoutMultiplier: 15, TimeoutConstant: 1, ProcessIsolation: "fork"}
	target = config.MutationPackage{Path: "app/calc.py", Efficacy: 50}
)

func TestRunDiff(t *testing.T) {
	dir := newProject(t)
	meta, _ := filepath.Abs(filepath.Join("testdata", "calc.py.meta"))
	python, log := fakePython(t, meta, "⠋ Generating\r⠙ done\nMutant results\n", 0)
	lockDir := t.TempDir()
	var out bytes.Buffer
	res, err := Run(dir, python, cfg, target, []string{"app/calc.py"}, calcAnalysis, Options{Diff: "main", LockDir: lockDir}, &out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if got := read(t, filepath.Join(log, "args")); got != "-m mutmut run --max-children 2 app.calc.x_add__mutmut_*\n" {
		t.Errorf("args = %q", got)
	}
	if h, err := lock.ReadHolder(filepath.Join(lockDir, mutation.LockName)); err != nil || h.Package != "mutmut app/calc.py (diff main)" || h.Dir != dir {
		t.Errorf("holder = %+v %v", h, err)
	}
	contains(t, read(t, filepath.Join(log, "setup.cfg")), "source_paths =\n    app\n", "only_mutate =\n    app/calc.py\n", "also_copy =\n    .gitignore\n    tests\n")
	contains(t, read(t, filepath.Join(log, "files")), "./app/calc.py", "./tests/test_calc.py")
	if cwd := strings.TrimSpace(read(t, filepath.Join(log, "cwd"))); strings.HasPrefix(cwd, dir) {
		t.Errorf("mutmut ran in the project: %s", cwd)
	}
	if _, err := os.Stat(filepath.Join(dir, "mutants")); err == nil {
		t.Error("mutants/ written to the project")
	}
	s := res.Summary
	if s.Killed != 2 || s.Lived != 2 || s.Efficacy != 50 || s.MutantCoverage != 100 || len(res.Problems) != 0 {
		t.Errorf("summary = %+v, problems %v", s, res.Problems)
	}
	if len(res.Survived) != 2 || res.Survived[0].String() != "app/calc.py:5 add: return a -> return b" {
		t.Errorf("survived = %v", res.Survived)
	}
	if got := strings.Join(res.NotMutated, "\n"); got != "app/calc.py:handler: not mutated: mutmut skips decorated functions (keep the logic in a plain function the handler calls)\n"+
		"app/calc.py:1: module-level code, which mutmut does not mutate" {
		t.Errorf("not mutated = %q", got)
	}
	if got := out.String(); !strings.Contains(got, "⠙ done\nMutant results\n") || strings.Contains(got, "Generating") {
		t.Errorf("output = %q", got)
	}
}

func TestRunDiffGuards(t *testing.T) {
	dir := newProject(t)
	meta, _ := filepath.Abs(filepath.Join("testdata", "calc.py.meta"))
	python, _ := fakePython(t, meta, "", 0)
	// The analyzer names add differently from mutmut: the run must fail, not pass empty.
	renamed := map[string]pyanalysis.File{"app/calc.py": {Functions: []pyanalysis.Function{
		{Name: "add", Start: 4, End: 5, Body: 5, Key: "x_add_renamed", Mutable: true},
	}}}
	res, err := Run(dir, python, cfg, target, []string{"app/calc.py"}, renamed, Options{Diff: "main", LockDir: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "mutmut created no mutant in app/calc.py:add (x_add_renamed)") || !res.Summary.Empty() {
		t.Errorf("result = %+v", res)
	}
	// A pragma makes the missing mutants expected.
	renamed["app/calc.py"].Functions[0].Pragma = true
	res, err = Run(dir, python, cfg, target, []string{"app/calc.py"}, renamed, Options{Diff: "main", LockDir: t.TempDir()}, nil)
	if err != nil || len(res.Problems) != 0 {
		t.Errorf("pragma: %+v %v", res, err)
	}
}

func TestRunDiffWithNothingToMutate(t *testing.T) {
	dir := newProject(t)
	python, log := fakePython(t, "", "", 0)
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-qm", "change")
	res, err := Run(dir, python, cfg, target, []string{"app/calc.py"}, calcAnalysis, Options{Diff: "main", LockDir: t.TempDir()}, nil)
	if err != nil || !res.Unchanged {
		t.Errorf("unchanged: %+v %v", res, err)
	}
	// Only the decorated handler changes: mutmut does not run.
	write(t, dir, "app/calc.py", strings.Replace(calcPy, "return add(x, 2) - 1", "return add(x, 3) - 2", 1))
	res, err = Run(dir, python, cfg, target, []string{"app/calc.py"}, calcAnalysis, Options{Diff: "main", LockDir: t.TempDir()}, nil)
	if err != nil || res.Unchanged || !res.Summary.Empty() || len(res.NotMutated) != 1 || !strings.Contains(res.NotMutated[0], "app/calc.py:handler: not mutated") {
		t.Errorf("handler only: %+v %v", res, err)
	}
	// route has no code mutmut mutates.
	write(t, dir, "app/calc.py", strings.Replace(calcPy, "    return f\n", "    return f  # same\n", 1))
	res, _ = Run(dir, python, cfg, target, []string{"app/calc.py"}, calcAnalysis, Options{Diff: "main", LockDir: t.TempDir()}, nil)
	if len(res.NotMutated) != 1 || res.NotMutated[0] != "app/calc.py:route: no code mutmut mutates" {
		t.Errorf("route: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(log, "args")); err == nil {
		t.Error("mutmut ran with nothing to mutate")
	}
	if _, err := Run(dir, python, cfg, target, []string{"app/calc.py"}, calcAnalysis, Options{Diff: "no-such-ref", LockDir: t.TempDir()}, nil); err == nil {
		t.Error("an unknown ref is not an error")
	}
}

func TestRunWholeTarget(t *testing.T) {
	dir := newProject(t)
	meta, _ := filepath.Abs(filepath.Join("testdata", "calc.py.meta"))
	python, log := fakePython(t, meta, "", 0)
	res, err := Run(dir, python, cfg, target, []string{"app/calc.py"}, calcAnalysis, Options{LockDir: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := read(t, filepath.Join(log, "args")); got != "-m mutmut run --max-children 2\n" {
		t.Errorf("args = %q", got)
	}
	// Every mutant counts: the recorded sign, __init__ and bigger mutants were not checked.
	if res.Summary.Killed != 2 || res.Summary.Lived != 2 || len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "12 mutants were not checked") {
		t.Errorf("result = %+v", res)
	}
	if got := strings.Join(res.NotMutated, "\n"); got != "1 function: not mutated: mutmut skips decorated functions (keep the logic in a plain function the handler calls)" {
		t.Errorf("not mutated = %q", got)
	}
	// Nothing mutmut mutates in the whole target: it does not run, and the target fails for
	// that reason.
	none := map[string]pyanalysis.File{"app/calc.py": {Functions: []pyanalysis.Function{{Name: "route", Key: "x_route"}}}}
	os.Remove(filepath.Join(log, "args"))
	res, err = Run(dir, python, cfg, target, []string{"app/calc.py"}, none, Options{LockDir: t.TempDir()}, nil)
	if err != nil || !res.Summary.Empty() || !res.Nothing || len(res.Problems) != 1 ||
		res.Problems[0] != "app/calc.py has no function mutmut mutates (decorated, or nothing to mutate; module-level code is never mutated): remove it from mutation.targets" {
		t.Errorf("nothing mutable: %+v %v", res, err)
	}
	if _, err := os.Stat(filepath.Join(log, "args")); err == nil {
		t.Error("mutmut ran with nothing to mutate")
	}
}

func TestRunNoTests(t *testing.T) {
	dir := newProject(t)
	meta, _ := filepath.Abs(filepath.Join("testdata", "calc.py.meta"))
	python, _ := fakePython(t, meta, "Stopping early, because we could not find any test case for any mutant. It seems...\n", 1)
	res, err := Run(dir, python, cfg, target, []string{"app/calc.py"}, calcAnalysis, Options{Diff: "main", LockDir: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.NotCovered != 4 || res.Summary.Killed != 0 || len(res.NoCoverage) != 4 || len(res.Problems) != 0 {
		t.Errorf("result = %+v", res)
	}
}

func TestRunFailures(t *testing.T) {
	dir := newProject(t)
	python, _ := fakePython(t, "", "⠋ Generating\r⠙ Running\nFailed to run clean test\n", 1)
	if _, err := Run(dir, python, cfg, target, nil, calcAnalysis, Options{}, nil); err == nil || !strings.Contains(err.Error(), "app/calc.py holds no source file") {
		t.Errorf("no files: %v", err)
	}
	_, err := Run(dir, python, cfg, target, []string{"app/calc.py"}, calcAnalysis, Options{LockDir: t.TempDir()}, nil)
	if err == nil || err.Error() != "mutmut exited 1: ⠙ Running\nFailed to run clean test" {
		t.Errorf("failing run: %v", err)
	}
	meta := filepath.Join(t.TempDir(), "bad.meta")
	write(t, filepath.Dir(meta), "bad.meta", "{")
	python, _ = fakePython(t, meta, "", 0)
	if _, err := Run(dir, python, cfg, target, []string{"app/calc.py"}, calcAnalysis, Options{LockDir: t.TempDir()}, nil); err == nil || !strings.Contains(err.Error(), "calc.py.meta") {
		t.Errorf("bad meta: %v", err)
	}
	write(t, dir, "pyproject.toml", "[tool.mutmut]\n")
	if _, err := Run(dir, python, cfg, target, []string{"app/calc.py"}, calcAnalysis, Options{LockDir: t.TempDir()}, nil); err == nil || !strings.Contains(err.Error(), "configures mutmut") {
		t.Errorf("project config: %v", err)
	}
	if _, err := Run(t.TempDir(), python, cfg, target, []string{"app/calc.py"}, calcAnalysis, Options{LockDir: t.TempDir()}, nil); err == nil {
		t.Error("outside git: no error")
	}
	if _, err := Run(dir, filepath.Join(t.TempDir(), "none"), cfg, target, []string{"app/calc.py"}, calcAnalysis, Options{}, nil); err == nil {
		t.Error("a missing interpreter is not an error")
	}
}

func TestRunWaitsForTheSharedLock(t *testing.T) {
	dir := newProject(t)
	python, log := fakePython(t, "", "", 0)
	lockDir := t.TempDir()
	held, err := lock.Acquire(lock.Options{Dir: lockDir, Name: mutation.LockName}, lock.Holder{PID: os.Getpid(), Package: "stryker src"})
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	var out bytes.Buffer
	_, err = Run(dir, python, cfg, target, []string{"app/calc.py"}, calcAnalysis, Options{LockDir: lockDir, LockTimeout: 300 * time.Millisecond}, &out)
	if !errors.Is(err, lock.ErrTimeout) || !strings.Contains(out.String(), "stryker src") {
		t.Errorf("err = %v\n%s", err, out.String())
	}
	if _, err := os.Stat(filepath.Join(log, "args")); err == nil {
		t.Error("mutmut ran without the lock")
	}
}

// Only the first ShownChanges mutants get a mutmut show.
func TestShowIsCapped(t *testing.T) {
	python, log := fakePython(t, "", "", 0)
	var mutants []Mutant
	for i := 0; i < ShownChanges+5; i++ {
		mutants = append(mutants, Mutant{Name: "app.a.x_f__mutmut_" + string(rune('a'+i))})
	}
	show(python, t.TempDir(), mutants)
	if n := strings.Count(read(t, filepath.Join(log, "shown")), "\n"); n != ShownChanges {
		t.Errorf("%d shown", n)
	}
	if mutants[0].Change != "return a -> return b" || mutants[ShownChanges-1].Change == "" || mutants[ShownChanges].Change != "" {
		t.Errorf("changes = %q %q", mutants[0].Change, mutants[ShownChanges].Change)
	}
}

func TestMutantOrder(t *testing.T) {
	meta := Meta{
		ExitCodeByKey: map[string]*int{"a.x_f__mutmut_10": code(0), "a.x_f__mutmut_2": code(0), "a.x_f__mutmut_1": code(0), "a.x_g__mutmut_1": code(0)},
		SourceSpanByKey: map[string][]int{
			"a.x_f__mutmut_10": {3, 0, 3, 1}, "a.x_f__mutmut_2": {3, 0, 3, 1}, "a.x_f__mutmut_1": {4, 0, 4, 1}, "a.x_g__mutmut_1": {1, 0, 1, 1},
		},
	}
	res := summarize(map[string]Meta{"b.py": meta, "a.py": {ExitCodeByKey: map[string]*int{"z.x_h__mutmut_1": code(33)}}}, selection{}, false)
	var names []string
	for _, m := range res.Survived {
		names = append(names, m.Name)
	}
	if got := strings.Join(names, " "); got != "a.x_g__mutmut_1 a.x_f__mutmut_2 a.x_f__mutmut_10 a.x_f__mutmut_1" {
		t.Errorf("order = %s", got)
	}
	a, b := Mutant{File: "a.py", Line: 1, Name: "x"}, Mutant{File: "a.py", Line: 1, Name: "y"}
	if compareMutants(a, b) >= 0 || compareMutants(b, a) <= 0 || compareMutants(a, a) != 0 {
		t.Error("names do not break ties")
	}
}

func TestUncovered(t *testing.T) {
	got := Uncovered([]Mutant{
		{File: "app/a.py", Function: "f", Line: 7}, {File: "app/a.py", Function: "f", Line: 3}, {File: "app/a.py", Function: "f", Line: 9},
		{File: "app/a.py", Function: "g", Line: 12},
		{File: "app/b.py", Function: "f", Line: 2}, {File: "app/b.py", Function: "f", Line: 2},
	})
	want := "app/a.py:3-9 f: 3 mutants\napp/a.py:12 g: 1 mutant\napp/b.py:2 f: 2 mutants"
	if strings.Join(got, "\n") != want {
		t.Errorf("uncovered =\n%s", strings.Join(got, "\n"))
	}
	if Uncovered(nil) != nil {
		t.Error("nothing uncovered gives lines")
	}
}
