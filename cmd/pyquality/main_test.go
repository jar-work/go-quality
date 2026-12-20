package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jar-work/go-quality/internal/config"
	"github.com/jar-work/go-quality/internal/findings"
	"github.com/jar-work/go-quality/internal/lock"
	"github.com/jar-work/go-quality/internal/mutation"
	"github.com/jar-work/go-quality/internal/mutmut"
	"github.com/jar-work/go-quality/internal/pyanalysis"
	"github.com/jar-work/go-quality/internal/python"
	"github.com/jar-work/go-quality/internal/tools"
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

const offlineConfig = "source:\n  include: [app]\nsecurity:\n  osv: {disabled: true}\n  gitleaks: {disabled: true}\n  hadolint: {disabled: true}\n  trivy: {disabled: true}\n"

const samplePy = `def tested(x):
    return 1 if x > 0 else -1


def complex(a, b):
    if a > 0 and b > 0:
        return "both"
    if a > 0 or b > 0:
        return "one"
    for i in range(a):
        if i == b:
            return "found"
    return "none"
`

// coverageJSON: the tests ran tested() and nothing of complex().
const coverageJSON = `{"files": {"app/sample.py": {"executed_lines": [1, 2, 5], "missing_lines": [6, 7, 8, 9, 10, 11, 12, 13]}}}`

// fakePython stands in for the virtualenv's interpreter. It logs its arguments to calls.log and
// answers for ruff (format.out / format-exit, lint.out, security.out), mypy (mypy.out /
// mypy-exit), pytest under coverage (pytest-exit) and coverage json (copies coverage.json).
const fakePython = `#!/bin/sh
d=$(cd "$(dirname "$0")/../.." && pwd)
echo "$*" >> "$d/calls.log"
case "$2 $3" in
"ruff format") cat "$d/format.out" 2>/dev/null; exit $(cat "$d/format-exit" 2>/dev/null || echo 0);;
"ruff check")
  case "$*" in *"--select S"*) f=security;; *) f=lint;; esac
  if [ -f "$d/$f.out" ]; then sed "s#PROJECT#$PWD#g" "$d/$f.out"; else echo '[]'; fi;;
"mypy "*) cat "$d/mypy.out" 2>/dev/null; exit $(cat "$d/mypy-exit" 2>/dev/null || echo 0);;
"coverage run") echo "pytest COVERAGE_FILE=$COVERAGE_FILE"; exit $(cat "$d/pytest-exit" 2>/dev/null || echo 0);;
"coverage json") [ -f "$d/coverage.json" ] && cp "$d/coverage.json" "$6";;
esac
exit 0
`

// newProject writes a project with a fake virtualenv in .venv.
func newProject(t *testing.T, cfg string) string {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, "requirements.txt", "fastapi==1.0\n")
	write(t, dir, ".quality.yaml", cfg)
	write(t, dir, ".gitignore", ".venv/\ncalls.log\n")
	write(t, dir, "app/sample.py", samplePy)
	write(t, dir, "tests/test_sample.py", "def test(): pass\n")
	write(t, dir, "coverage.json", coverageJSON)
	write(t, dir, ".venv/bin/python", fakePython)
	if err := os.Chmod(filepath.Join(dir, ".venv/bin/python"), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func pinned() python.Packages {
	p := python.Packages{Python: "3.12.8"}
	for _, pkg := range tools.Python {
		p.Dists = append(p.Dists, python.Dist{Name: pkg.Name, Version: pkg.Version})
	}
	return p
}

// fakeInstalled replaces the listing of the virtualenv's packages.
func fakeInstalled(t *testing.T, p python.Packages) *int {
	t.Helper()
	calls := 0
	previous := installed
	installed = func(py string) (python.Packages, error) {
		calls++
		if filepath.Base(py) != "python" || !filepath.IsAbs(py) {
			t.Errorf("listed the packages of %s", py)
		}
		return p, nil
	}
	t.Cleanup(func() { installed = previous })
	return &calls
}

var sampleFunctions = []pyanalysis.Function{
	{Name: "tested", Start: 1, End: 2, Body: 2, Complexity: 2, Key: "x_tested", Mutable: true},
	{Name: "complex", Start: 5, End: 13, Body: 6, Complexity: 8, Key: "x_complex", Mutable: true},
}

// fakeAnalysis replaces the analyzer with the facts of sample.py plus suppressions.
func fakeAnalysis(t *testing.T, suppressions []pyanalysis.Mark) *int {
	t.Helper()
	calls := 0
	previous := analyze
	analyze = func(py, dir string, files []string) (pyanalysis.Result, error) {
		calls++
		if !slices.Contains(files, "app/sample.py") || slices.ContainsFunc(files, func(f string) bool { return strings.HasPrefix(f, "tests/") }) {
			t.Errorf("analyzed files %v", files)
		}
		return pyanalysis.Result{Files: map[string]pyanalysis.File{"app/sample.py": {Functions: sampleFunctions, Suppressions: suppressions}}}, nil
	}
	t.Cleanup(func() { analyze = previous })
	return &calls
}

func runIn(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(dir, args, &out)
	return out.String(), err
}

func contains(t *testing.T, out string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestCheckPassesOnACleanProject(t *testing.T) {
	analyzed := fakeAnalysis(t, nil)
	listed := fakeInstalled(t, pinned())
	dir := newProject(t, offlineConfig+"crap:\n  max: 100\n")
	out, err := runIn(t, dir, "check")
	if err != nil {
		t.Fatalf("check failed: %v\n%s", err, out)
	}
	contains(t, out, "Format: ok", "Lint: ok", "Typecheck: ok", "Suppressions: ok", "code: ok", "Security: ok",
		"pytest COVERAGE_FILE="+filepath.Join(dir, ".venv", ".cache", "pyquality", ".coverage"),
		"Tests: ok", "Total: 27.3% of 11 executable lines", "Coverage: ok", "CRAP: ok", "Mutation: no targets configured", "Quality: ok")
	calls := read(t, filepath.Join(dir, "calls.log"))
	contains(t, calls,
		"-m ruff format --check --diff --no-cache .\n",
		"-m ruff check --output-format json --no-cache --exit-zero .\n",
		"-m mypy -O json --cache-dir "+filepath.Join(dir, ".venv", ".cache", "pyquality", "mypy")+" --no-error-summary --no-color-output --no-pretty app\n",
		"--select S", " app/sample.py\n",
		"-m coverage run --source=app -m pytest -p no:cacheprovider\n",
		"-m coverage json -q -o "+filepath.Join(dir, ".venv", ".cache", "pyquality", "coverage.json")+"\n")
	if *analyzed != 1 || *listed != 1 {
		t.Errorf("one check analyzed %d times and listed the packages %d times", *analyzed, *listed)
	}
	if strings.Contains(out, "warning") {
		t.Errorf("warnings with the pinned versions:\n%s", out)
	}
}

const lintJSON = `[{"code": "F401", "filename": "PROJECT/app/sample.py", "location": {"row": 1}, "message": "os imported but unused"}]`
const securityJSON = `[{"code": "S307", "filename": "PROJECT/app/sample.py", "location": {"row": 9}, "message": "Use of eval"}]`
const mypyJSON = `{"file": "app/sample.py", "line": 2, "column": 4, "message": "Incompatible return value", "hint": null, "code": "return-value", "severity": "error"}
`

func TestCheckReportsEveryFailure(t *testing.T) {
	fakeAnalysis(t, []pyanalysis.Mark{{Rule: "type-ignore", Line: 2, Text: "# type: ignore"}})
	fakeInstalled(t, pinned())
	dir := newProject(t, offlineConfig+"crap:\n  max: 10\n")
	write(t, dir, "format.out", "--- app/sample.py\n+++ app/sample.py\n")
	write(t, dir, "format-exit", "1")
	write(t, dir, "lint.out", lintJSON)
	write(t, dir, "security.out", securityJSON)
	write(t, dir, "mypy.out", mypyJSON)
	write(t, dir, "mypy-exit", "1")
	out, err := runIn(t, dir, "check", "--skip", "mutation")
	if !errors.Is(err, errFailed) {
		t.Fatalf("err = %v\n%s", err, out)
	}
	contains(t, out,
		"+++ app/sample.py", "Run ruff format", "Format: FAILED",
		"NEW   app/sample.py:1: F401 os imported but unused", "do not add # noqa", "Lint: new findings",
		"NEW   app/sample.py:2: [return-value] Incompatible return value", "Typecheck: new findings",
		"NEW   app/sample.py:2: type-ignore: # type: ignore", "Suppressions: new findings",
		"NEW   app/sample.py:9: S307 Use of eval",
		"NEW        app/sample.py:complex: CRAP 72.0 > 10 (complexity 8, coverage 0.0%)",
		"== mutation (skipped)",
		"Quality: FAILED (format, lint, typecheck, suppressions, security, crap)")
	if strings.Contains(out, "sample.py:tested") {
		t.Errorf("the covered function is reported:\n%s", out)
	}
}

func TestCoverageAndCrapSkippedWhenTestsFail(t *testing.T) {
	fakeAnalysis(t, nil)
	fakeInstalled(t, pinned())
	dir := newProject(t, offlineConfig)
	write(t, dir, "pytest-exit", "5")
	out, err := runIn(t, dir, "check", "--skip", "format,lint,typecheck,suppressions,security,mutation")
	if !errors.Is(err, errFailed) {
		t.Fatalf("err = %v", err)
	}
	contains(t, out, "pytest collected no tests.", "Tests: FAILED", "== coverage (skipped: tests failed)", "== crap (skipped: tests failed)")
	write(t, dir, "pytest-exit", "0")
	if err := os.Remove(filepath.Join(dir, "coverage.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := runIn(t, dir, "test"); err == nil || !strings.Contains(err.Error(), "coverage json wrote no report") {
		t.Errorf("no report: %v", err)
	}
}

// The data of an earlier run is removed first: a failing run never leaves the last good report
// for coverage and crap to read.
func TestTestRemovesOldCoverage(t *testing.T) {
	fakeAnalysis(t, nil)
	fakeInstalled(t, pinned())
	dir := newProject(t, offlineConfig)
	if out, err := runIn(t, dir, "test"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	report := filepath.Join(dir, ".venv", ".cache", "pyquality", "coverage.json")
	if _, err := os.Stat(report); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "pytest-exit", "1")
	if _, err := runIn(t, dir, "test"); !errors.Is(err, errFailed) {
		t.Fatal(err)
	}
	if _, err := os.Stat(report); err == nil {
		t.Error("the old report survived a failing run")
	}
}

func TestBaselines(t *testing.T) {
	fakeAnalysis(t, []pyanalysis.Mark{{Rule: "noqa", Line: 1, Text: "# noqa"}})
	fakeInstalled(t, pinned())
	dir := newProject(t, offlineConfig)
	write(t, dir, "lint.out", lintJSON)
	write(t, dir, "mypy.out", mypyJSON)
	write(t, dir, "mypy-exit", "1")
	for _, c := range []struct{ command, file, kind string }{
		{"lint", "quality/ruff-baseline.txt", "lint findings"},
		{"typecheck", "quality/mypy-baseline.txt", "type errors"},
		{"suppressions", "quality/suppressions-baseline.txt", "suppressions"},
	} {
		if _, err := runIn(t, dir, c.command); !errors.Is(err, errFailed) {
			t.Errorf("%s without a baseline: %v", c.command, err)
		}
		if out, err := runIn(t, dir, c.command, "--update-baseline"); !errors.Is(err, errFailed) || !strings.Contains(out, "cannot absorb new "+c.kind) {
			t.Errorf("%s update absorbed: %v\n%s", c.command, err, out)
		}
		if out, err := runIn(t, dir, c.command, "--init-baseline"); err != nil || out != "Baseline created: 1 "+c.kind+"\n" {
			t.Errorf("%s init: %v %q", c.command, err, out)
		}
		if !strings.HasPrefix(read(t, filepath.Join(dir, c.file)), "# Generated by pyquality. Pre-existing "+c.kind) {
			t.Errorf("%s header:\n%s", c.file, read(t, filepath.Join(dir, c.file)))
		}
		if out, err := runIn(t, dir, c.command); err != nil {
			t.Errorf("%s with its baseline: %v\n%s", c.command, err, out)
		}
		if _, err := runIn(t, dir, c.command, "--init-baseline"); err == nil || !strings.Contains(err.Error(), "already exists") {
			t.Errorf("%s second init: %v", c.command, err)
		}
		if _, err := runIn(t, dir, c.command, "--init-baseline", "--update-baseline"); err == nil || !strings.Contains(err.Error(), "exclude each other") {
			t.Errorf("%s both flags: %v", c.command, err)
		}
	}
	write(t, dir, "lint.out", "[]")
	if out, err := runIn(t, dir, "lint"); err != nil || !strings.Contains(out, "FIXED  F401 app/sample.py: remove it from quality/ruff-baseline.txt") {
		t.Errorf("fixed: %v\n%s", err, out)
	}
	if out, err := runIn(t, dir, "lint", "--update-baseline"); err != nil || out != "Baseline updated: 0 lint findings (was 1)\n" {
		t.Errorf("update: %v %q", err, out)
	}
}

func TestDisabledChecks(t *testing.T) {
	fakeInstalled(t, pinned())
	dir := newProject(t, offlineConfig+"format: {disabled: true}\nlint: {disabled: true}\ntypecheck: {disabled: true}\nsuppressions: {disabled: true}\n")
	for command, want := range map[string]string{"format": "Format: disabled\n", "lint": "Lint: disabled\n", "typecheck": "Typecheck: disabled\n", "suppressions": "Suppressions: disabled\n"} {
		if out, err := runIn(t, dir, command); err != nil || out != want {
			t.Errorf("%s: %v %q", command, err, out)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "calls.log")); err == nil {
		t.Error("a disabled check ran a tool")
	}
}

func TestCrapBaseline(t *testing.T) {
	fakeAnalysis(t, nil)
	fakeInstalled(t, pinned())
	dir := newProject(t, offlineConfig+"crap:\n  max: 10\n")
	if _, err := runIn(t, dir, "crap"); !errors.Is(err, errFailed) {
		t.Errorf("crap above max: %v", err)
	}
	if out, err := runIn(t, dir, "crap", "--init-baseline"); err != nil {
		t.Errorf("init: %v\n%s", err, out)
	}
	if out, err := runIn(t, dir, "crap"); err != nil {
		t.Errorf("crap with its baseline: %v\n%s", err, out)
	}
	if out, err := runIn(t, dir, "crap", "--update-baseline"); err != nil {
		t.Errorf("update: %v\n%s", err, out)
	}
	if _, err := runIn(t, dir, "crap", "--update-baseline", "--init-baseline"); err == nil {
		t.Error("both flags accepted")
	}
	write(t, dir, "pytest-exit", "1")
	if _, err := runIn(t, dir, "crap"); !errors.Is(err, errFailed) {
		t.Errorf("crap after failing tests: %v", err)
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
}

func TestCoverageOfChangedLines(t *testing.T) {
	fakeAnalysis(t, nil)
	fakeInstalled(t, pinned())
	dir := newProject(t, offlineConfig+"coverage:\n  changed-lines: 50\n")
	git(t, dir, "init", "-q", "-b", "main")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-qm", "init")
	// Line 2 ran; line 7 did not: 1 of 2.
	changed := strings.Replace(strings.Replace(samplePy, "else -1", "else -2", 1), `"both"`, `"all"`, 1)
	write(t, dir, "app/sample.py", changed)
	out, err := runIn(t, dir, "coverage", "--diff", "main")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	contains(t, out, "NOT RUN  app/sample.py: 7", "Changed lines since main: 1 of 2 executable lines ran (50.0%), threshold 50%", "Coverage: ok")
	// A change on a later line of a multi-line statement counts as the statement's first line,
	// which is where coverage.py records it: here line 3 continues the statement on line 2.
	previous := analyze
	analyze = func(py, dir string, files []string) (pyanalysis.Result, error) {
		r, err := previous(py, dir, files)
		f := r.Files["app/sample.py"]
		f.Statements = [][2]int{{2, 3}}
		r.Files["app/sample.py"] = f
		return r, err
	}
	write(t, dir, "app/sample.py", strings.Replace(samplePy, "-1\n\n", "-1\n# continued\n", 1))
	out, err = runIn(t, dir, "coverage", "--diff", "main")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	contains(t, out, "Changed lines since main: 1 of 1 executable lines ran (100.0%)")
	analyze = previous
	write(t, dir, "app/sample.py", changed)
	write(t, dir, ".quality.yaml", offlineConfig+"coverage:\n  changed-lines: 80\n")
	out, err = runIn(t, dir, "coverage", "--diff", "main")
	if !errors.Is(err, errFailed) {
		t.Fatalf("below the threshold: %v\n%s", err, out)
	}
	contains(t, out, "threshold 80%", "Write tests that run the changed lines", "Coverage: FAILED")
	// A new file coverage has no data for counts as not run.
	write(t, dir, "app/new.py", "def f():\n    return 1\n")
	out, _ = runIn(t, dir, "coverage", "--diff", "main")
	contains(t, out, "warning: coverage has no data for app/new.py", "NOT RUN  app/new.py: 1-2", "1 of 4 executable lines")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-qm", "change")
	out, err = runIn(t, dir, "check", "--skip", "format,lint,typecheck,suppressions,security,crap,mutation", "--diff", "HEAD")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	contains(t, out, "No executable line of the source changed since HEAD.", "Coverage: ok")
	// Without the tests, coverage would read the last run's report, which may not match the code.
	write(t, dir, "app/untested.py", "def f():\n    return 1\n")
	out, err = runIn(t, dir, "check", "--skip", "format,lint,typecheck,suppressions,security,test,mutation", "--diff", "HEAD")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	contains(t, out, "== coverage (skipped: tests not run)", "== crap (skipped: tests not run)")
	if strings.Contains(out, "Coverage:") || strings.Contains(out, "CRAP:") {
		t.Errorf("coverage or crap ran without the tests:\n%s", out)
	}
	if _, err := runIn(t, dir, "coverage", "--diff", "no-such-ref"); err == nil {
		t.Error("an unknown ref is not an error")
	}
}

func TestToolsComeFromTheVirtualenv(t *testing.T) {
	fakeAnalysis(t, nil)
	dir := newProject(t, offlineConfig)
	p := pinned()
	p.Dists = slices.DeleteFunc(p.Dists, func(d python.Dist) bool { return d.Name == "coverage" })
	for i := range p.Dists {
		if p.Dists[i].Name == "mypy" {
			p.Dists[i].Version = "1.0"
		}
	}
	fakeInstalled(t, p)
	if _, err := runIn(t, dir, "test"); err == nil || err.Error() != "coverage is not installed in the virtualenv: add coverage==7.18.0 to requirements-dev.txt and install it" {
		t.Errorf("missing tool: %v", err)
	}
	out, _ := runIn(t, dir, "check", "--skip", "test,format,lint,suppressions,security,mutation")
	if strings.Count(out, "warning: mypy 1.0 is installed, pyquality is pinned to 2.5.0") != 1 {
		t.Errorf("version warning:\n%s", out)
	}
	if err := os.RemoveAll(filepath.Join(dir, ".venv")); err != nil {
		t.Fatal(err)
	}
	if _, err := runIn(t, dir, "lint"); err == nil || !strings.Contains(err.Error(), "python3 -m venv .venv") {
		t.Errorf("no virtualenv: %v", err)
	}
}

func TestOSVScansInstalledPackages(t *testing.T) {
	fakeInstalled(t, python.Packages{Dists: []python.Dist{{Name: "fastapi", Version: "1.0"}, {Name: "starlette", Version: "0.1"}}})
	dir := newProject(t, "source:\n  include: [app]\nsecurity:\n  code: {disabled: true}\n  gitleaks: {disabled: true}\n  hadolint: {disabled: true}\n  trivy: {disabled: true}\n")
	previous := scanOSV
	t.Cleanup(func() { scanOSV = previous })
	var requirements string
	scanOSV = func(d, lockfile string) ([]findings.Finding, error) {
		requirements = read(t, lockfile)
		return []findings.Finding{{Rule: "GHSA-1", File: "starlette", Text: "starlette 0.1: GHSA-1"}}, nil
	}
	out, err := runIn(t, dir, "security")
	if !errors.Is(err, errFailed) {
		t.Fatalf("%v\n%s", err, out)
	}
	if requirements != "fastapi==1.0\nstarlette==0.1\n" {
		t.Errorf("requirements = %q", requirements)
	}
	contains(t, out, "-- osv-scanner (packages installed in the virtualenv)", "NEW   starlette 0.1: GHSA-1", "upgrade them", "Security: FAILED")
	scanOSV = func(string, string) ([]findings.Finding, error) { return nil, errors.New("osv-scanner is missing") }
	if _, err := runIn(t, dir, "security"); err == nil || !strings.Contains(err.Error(), "osv-scanner is missing") {
		t.Errorf("scanner error: %v", err)
	}
}

func TestCommandLine(t *testing.T) {
	dir := newProject(t, offlineConfig)
	for _, args := range [][]string{nil, {"help"}, {"--help"}} {
		if out, err := runIn(t, dir, args...); err != nil || !strings.HasPrefix(out, "usage: pyquality") {
			t.Errorf("%v: %v", args, err)
		}
	}
	if _, err := runIn(t, dir, "deploy"); err == nil || !strings.Contains(err.Error(), `unknown command "deploy"`) {
		t.Errorf("unknown: %v", err)
	}
	if out, err := runIn(t, dir, "mutation", "-h"); err != nil || !strings.Contains(out, "-target") {
		t.Errorf("-h: %v %q", err, out)
	}
	if out, _ := runIn(t, dir, "help"); !strings.Contains(out, "# mypy: ignore-errors, # mypy: disable-error-code") {
		t.Errorf("usage lacks the mypy comments:\n%s", out)
	}
	// An empty --diff, from an unset shell variable, must not pass as "no --diff".
	for _, args := range [][]string{{"check", "--diff", ""}, {"coverage", "--diff="}, {"mutation", "--diff", " "}} {
		if _, err := runIn(t, dir, args...); err == nil || err.Error() != "--diff needs a ref" {
			t.Errorf("%q: %v", args, err)
		}
	}
	if _, err := runIn(t, dir, "format", "extra"); err == nil {
		t.Error("an argument to format was accepted")
	}
	if _, err := runIn(t, t.TempDir(), "check"); err == nil || !strings.Contains(err.Error(), "pyproject.toml") {
		t.Errorf("outside a project: %v", err)
	}
	write(t, dir, ".quality.yaml", "lint: {max: 1}\n")
	if _, err := runIn(t, dir, "check"); err == nil {
		t.Error("an invalid configuration was accepted")
	}
}

func TestProjectPath(t *testing.T) {
	dir := t.TempDir()
	for in, want := range map[string]string{"app": "app", "./app/": "app", ".": ".", filepath.Join(dir, "app", "a.py"): "app/a.py", "app/../lib": "lib"} {
		if got, err := projectPath(dir, in); err != nil || got != want {
			t.Errorf("projectPath(%s) = %s %v, want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"..", "../x", filepath.Dir(dir)} {
		if _, err := projectPath(dir, in); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
}

type mutmutCall struct {
	target config.MutationPackage
	files  []string
	opts   mutmut.Options
	funcs  int
}

// fakeMutmut replaces the mutmut run with results by target path.
func fakeMutmut(t *testing.T, results map[string]mutmut.Result, errs map[string]error) *[]mutmutCall {
	t.Helper()
	var calls []mutmutCall
	previous := runMutmut
	runMutmut = func(dir, py string, cfg config.PyMutation, target config.MutationPackage, files []string, analysis map[string]pyanalysis.File, opts mutmut.Options, out io.Writer) (mutmut.Result, error) {
		n := 0
		for _, f := range analysis {
			n += len(f.Functions)
		}
		calls = append(calls, mutmutCall{target, files, opts, n})
		return results[target.Path], errs[target.Path]
	}
	t.Cleanup(func() { runMutmut = previous })
	return &calls
}

var goodRun = mutmut.Result{Summary: mutation.Summary{Killed: 9, Lived: 1, Efficacy: 90, MutantCoverage: 100}}

func TestMutationJudgesConfiguredTargets(t *testing.T) {
	fakeAnalysis(t, nil)
	fakeInstalled(t, pinned())
	dir := newProject(t, offlineConfig+"mutation:\n  targets:\n    - {path: app, efficacy: 80, mutant-coverage: 90}\n")
	weak := goodRun
	weak.Survived = []mutmut.Mutant{{File: "app/sample.py", Line: 7, Function: "complex", Change: `"both" -> "XXbothXX"`}}
	weak.NoCoverage = []mutmut.Mutant{{File: "app/sample.py", Line: 10, Function: "complex"}, {File: "app/sample.py", Line: 12, Function: "complex"}}
	weak.Summary.Efficacy = 70
	weak.NotMutated = []string{"app/sample.py:handler: not mutated: mutmut skips decorated functions"}
	calls := fakeMutmut(t, map[string]mutmut.Result{"app": weak}, nil)
	out, err := runIn(t, dir, "mutation", "--diff", "main", "--lock-timeout", "5m")
	if !errors.Is(err, errFailed) {
		t.Fatalf("%v\n%s", err, out)
	}
	contains(t, out, "-- app (tests every mutant", "   app/sample.py:handler: not mutated: mutmut skips decorated functions",
		`SURVIVED      app/sample.py:7 complex: "both" -> "XXbothXX"`,
		"NO COVERAGE   app/sample.py:10-12 complex: 2 mutants",
		"killed 9, survived 1, no coverage 0, timed out 0, caught by type check 0, skipped 0: efficacy 70.00%, mutant coverage 100.00%",
		"FAILED: efficacy 70.00% < 80%", "Mutation: FAILED")
	if len(*calls) != 1 || strings.Join((*calls)[0].files, ",") != "app/sample.py" || (*calls)[0].opts != (mutmut.Options{Diff: "main", LockTimeout: 5 * time.Minute}) || (*calls)[0].funcs != 2 {
		t.Errorf("calls = %+v", *calls)
	}
	fakeMutmut(t, map[string]mutmut.Result{"app": goodRun}, nil)
	if out, err := runIn(t, dir, "mutation"); err != nil || !strings.Contains(out, "Mutation: ok") {
		t.Errorf("passing: %v\n%s", err, out)
	}
	// A function mutmut created no mutant for fails the target, whatever the thresholds say.
	guarded := goodRun
	guarded.Problems = []string{"mutmut created no mutant in app/sample.py:tested (x_tested)"}
	fakeMutmut(t, map[string]mutmut.Result{"app": guarded}, nil)
	if out, err := runIn(t, dir, "check", "--skip", "format,lint,typecheck,suppressions,security,test,coverage,crap"); !errors.Is(err, errFailed) || !strings.Contains(out, "FAILED: mutmut created no mutant in app/sample.py:tested") {
		t.Errorf("guard: %v\n%s", err, out)
	}
	fakeMutmut(t, map[string]mutmut.Result{"app": {Unchanged: true}}, nil)
	if out, err := runIn(t, dir, "mutation", "--diff", "main"); err != nil || !strings.Contains(out, "no change under app since main: not mutated") {
		t.Errorf("unchanged: %v\n%s", err, out)
	}
	fakeMutmut(t, map[string]mutmut.Result{"app": {NotMutated: []string{"app/sample.py:route: no code mutmut mutates"}}}, nil)
	if out, err := runIn(t, dir, "mutation", "--diff", "main"); err != nil || !strings.Contains(out, "no function mutmut mutates changed since main: nothing to check") {
		t.Errorf("nothing mutable changed: %v\n%s", err, out)
	}
	// A configured target with nothing mutmut mutates fails for that reason, not for its tests.
	nothing := "app has no function mutmut mutates (decorated, or nothing to mutate; module-level code is never mutated): remove it from mutation.targets"
	fakeMutmut(t, map[string]mutmut.Result{"app": {Nothing: true, Problems: []string{nothing}}}, nil)
	if out, err := runIn(t, dir, "mutation"); !errors.Is(err, errFailed) || !strings.Contains(out, "FAILED: "+nothing) || strings.Contains(out, "no mutant ran against a test") {
		t.Errorf("nothing to mutate: %v\n%s", err, out)
	}
	fakeMutmut(t, nil, map[string]error{"app": errors.New("mutmut exited 1: clean tests failed")})
	if out, err := runIn(t, dir, "mutation"); !errors.Is(err, errFailed) || !strings.Contains(out, "FAILED: mutmut exited 1: clean tests failed") {
		t.Errorf("broken run: %v\n%s", err, out)
	}
}

func TestMutationNamedTargets(t *testing.T) {
	fakeAnalysis(t, nil)
	fakeInstalled(t, pinned())
	dir := newProject(t, offlineConfig+"mutation:\n  targets:\n    - {path: app/sample.py, efficacy: 95}\n")
	write(t, dir, "app/other.py", "x = 1\n")
	weak := goodRun
	weak.Problems = []string{"mutmut created no mutant in app/other.py:f (x_f)"}
	calls := fakeMutmut(t, map[string]mutmut.Result{"app/other.py": weak, "app/sample.py": goodRun}, nil)
	out, err := runIn(t, dir, "mutation", "--target", "./app/other.py", "--target", filepath.Join(dir, "app/other.py"))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	contains(t, out, "report only: app/other.py is not in .quality.yaml", "warning: mutmut created no mutant in app/other.py:f", "Mutation: report only (not judged)")
	if len(*calls) != 1 {
		t.Errorf("a target named twice ran %d times", len(*calls))
	}
	if _, err := runIn(t, dir, "mutation", "--target", "app"); err == nil || !strings.Contains(err.Error(), "--target app contains configured targets (app/sample.py)") {
		t.Errorf("containing target: %v", err)
	}
	if _, err := runIn(t, dir, "mutation", "--target", "nowhere"); err == nil || !strings.Contains(err.Error(), "not a file or directory") {
		t.Errorf("missing target: %v", err)
	}
	if _, err := runIn(t, dir, "mutation", "--target", "../x"); err == nil || !strings.Contains(err.Error(), "outside the project") {
		t.Errorf("outside target: %v", err)
	}
	if out, err := runIn(t, dir, "mutation", "--target", "app/sample.py", "--target", "app/other.py"); !errors.Is(err, errFailed) || !strings.Contains(out, "FAILED: efficacy 90.00% < 95%") {
		t.Errorf("configured and report-only: %v\n%s", err, out)
	}
	write(t, dir, ".quality.yaml", offlineConfig+"mutation:\n  targets:\n    - {path: ../lib}\n")
	if _, err := runIn(t, dir, "mutation"); err == nil || !strings.Contains(err.Error(), "mutation target") {
		t.Errorf("configured outside: %v", err)
	}
}

func TestMutationLockTimeoutStopsTheRun(t *testing.T) {
	fakeAnalysis(t, nil)
	fakeInstalled(t, pinned())
	dir := newProject(t, offlineConfig+"mutation:\n  targets:\n    - {path: app/sample.py}\n    - {path: tests}\n")
	calls := fakeMutmut(t, nil, map[string]error{"app/sample.py": lock.ErrTimeout})
	out, err := runIn(t, dir, "mutation", "--lock-timeout", "1s")
	if !errors.Is(err, lock.ErrTimeout) || !strings.Contains(err.Error(), "raise --lock-timeout") {
		t.Errorf("err = %v", err)
	}
	contains(t, out, "not run: app/sample.py", "not run: tests", "Mutation: FAILED")
	if len(*calls) != 1 {
		t.Errorf("%d runs after the timeout", len(*calls))
	}
}

func TestMutationNeedsMutmut(t *testing.T) {
	fakeAnalysis(t, nil)
	p := pinned()
	p.Dists = p.Dists[:len(p.Dists)-1]
	for _, d := range p.Dists {
		if d.Name == "mutmut" {
			t.Fatal("the last pin is not mutmut")
		}
	}
	fakeInstalled(t, p)
	dir := newProject(t, offlineConfig+"mutation:\n  targets:\n    - {path: app}\n")
	calls := fakeMutmut(t, nil, nil)
	if _, err := runIn(t, dir, "mutation"); err == nil || !strings.Contains(err.Error(), "mutmut==3.10.0") {
		t.Errorf("no mutmut: %v", err)
	}
	if len(*calls) != 0 {
		t.Error("mutmut ran")
	}
	if out, err := runIn(t, newProject(t, offlineConfig), "mutation"); err != nil || out != "Mutation: no targets configured (skipped)\n" {
		t.Errorf("no targets: %v %q", err, out)
	}
}

// An interpreter outside the project keeps pyquality's data in the user's cache, never in the
// project.
func TestInterpreterOutsideTheProject(t *testing.T) {
	fakeAnalysis(t, nil)
	fakeInstalled(t, pinned())
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
	outside := t.TempDir() // the fake reads its answers two levels above itself
	venv := filepath.Join(outside, "env")
	write(t, venv, "bin/python", fakePython)
	if err := os.Chmod(filepath.Join(venv, "bin/python"), 0o700); err != nil {
		t.Fatal(err)
	}
	dir := newProject(t, offlineConfig+"python: "+filepath.Join(venv, "bin/python")+"\n")
	write(t, outside, "coverage.json", coverageJSON)
	out, err := runIn(t, dir, "test")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out, "pytest COVERAGE_FILE="+filepath.Join(cache, "goquality", "pyquality", projectKey(dir), ".coverage"))
	// Another project with the same interpreter keeps its data apart.
	other := newProject(t, offlineConfig+"python: "+filepath.Join(venv, "bin/python")+"\n")
	out, err = runIn(t, other, "test")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if projectKey(other) == projectKey(dir) || len(projectKey(dir)) != 16 || !strings.Contains(out, filepath.Join(cache, "goquality", "pyquality", projectKey(other), ".coverage")) {
		t.Errorf("shared cache: %s %s\n%s", projectKey(dir), projectKey(other), out)
	}
	if projectKey(dir) != projectKey(dir+"/") {
		t.Error("the key depends on how the path is written")
	}
	if _, err := os.Stat(filepath.Join(dir, ".venv", ".cache")); err == nil {
		t.Error("data written to the project")
	}
}
