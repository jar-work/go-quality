package stryker

import (
	"bytes"
	"encoding/json"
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
	"github.com/jar-work/go-quality/internal/tools"
)

const reportJSON = `{"schemaVersion": "2", "files": {
  "src/b.ts": {"mutants": [
    {"mutatorName": "ConditionalExpression", "replacement": "true", "status": "Survived", "location": {"start": {"line": 3, "column": 4}}},
    {"mutatorName": "StringLiteral", "replacement": "\"\"", "status": "Killed", "location": {"start": {"line": 4, "column": 1}}}]},
  "%s/src/a.ts": {"mutants": [
    {"mutatorName": "EqualityOperator", "replacement": "a <= b", "status": "Killed", "location": {"start": {"line": 1}}},
    {"mutatorName": "BlockStatement", "replacement": "{\n  }", "status": "NoCoverage", "location": {"start": {"line": 9}}},
    {"mutatorName": "ArithmeticOperator", "status": "Timeout", "location": {"start": {"line": 2}}},
    {"mutatorName": "ArithmeticOperator", "status": "CompileError", "location": {"start": {"line": 2}}},
    {"mutatorName": "ArithmeticOperator", "status": "RuntimeError", "location": {"start": {"line": 2}}},
    {"mutatorName": "Regex", "status": "Ignored", "location": {"start": {"line": 5}}}]}}}`

func TestParseReport(t *testing.T) {
	dir := "/project"
	res, err := ParseReport([]byte(strings.Replace(reportJSON, "%s", dir, 1)), dir)
	if err != nil {
		t.Fatal(err)
	}
	s := res.Summary
	if s.Killed != 2 || s.Lived != 1 || s.NotCovered != 1 || s.TimedOut != 1 || s.NotViable != 2 || s.Skipped != 1 {
		t.Errorf("summary = %+v", s)
	}
	// efficacy: 2 killed of 3 tested; coverage: 4 of 5 that ran or had no test.
	if int(s.Efficacy*100) != 6666 || s.MutantCoverage != 80 {
		t.Errorf("efficacy %v, mutant coverage %v", s.Efficacy, s.MutantCoverage)
	}
	if len(res.Survived) != 1 || res.Survived[0].String() != "src/b.ts:3 ConditionalExpression -> true" {
		t.Errorf("survived = %v", res.Survived)
	}
	if len(res.NoCoverage) != 1 || res.NoCoverage[0].String() != "src/a.ts:9 BlockStatement -> { }" {
		t.Errorf("no coverage = %v", res.NoCoverage)
	}
}

func TestParseReportEdges(t *testing.T) {
	res, err := ParseReport([]byte(`{"files": {}}`), "/p")
	if err != nil || res.Summary.Efficacy != 0 || res.Summary.MutantCoverage != 0 || !res.Summary.Empty() {
		t.Errorf("empty report: %+v %v", res, err)
	}
	if _, err := ParseReport([]byte(`{"files": {"a.ts": {"mutants": [{"status": "Pending"}]}}}`), "/p"); err == nil || !strings.Contains(err.Error(), `"Pending"`) {
		t.Errorf("unknown status: %v", err)
	}
	if _, err := ParseReport([]byte(`{`), "/p"); err == nil {
		t.Error("invalid report accepted")
	}
	if res, _ := ParseReport([]byte(`{"files": {"/elsewhere/a.ts": {"mutants": [{"status": "Survived", "location": {"start": {"line": 1}}}]}}}`), "/p"); res.Survived[0].File != "/elsewhere/a.ts" {
		t.Errorf("file outside the project = %s", res.Survived[0].File)
	}
}

func TestMutantString(t *testing.T) {
	long := strings.Repeat("x", 70)
	m := Mutant{File: "a.ts", Line: 1, Mutator: "StringLiteral", Replacement: long}
	if s := m.String(); !strings.HasSuffix(s, "...") || len(s) != len("a.ts:1 StringLiteral -> ")+60 {
		t.Errorf("long replacement: %q", s)
	}
	exact := strings.Repeat("y", 60)
	if s := (Mutant{File: "a.ts", Line: 1, Mutator: "StringLiteral", Replacement: exact}).String(); s != "a.ts:1 StringLiteral -> "+exact {
		t.Errorf("60-character replacement shortened: %q", s)
	}
	if s := (Mutant{File: "a.ts", Line: 2, Mutator: "BooleanLiteral"}).String(); s != "a.ts:2 BooleanLiteral" {
		t.Errorf("no replacement: %q", s)
	}
}

func TestConfig(t *testing.T) {
	cfg := config.TSMutation{Concurrency: 2, TimeoutFactor: 1.5, TimeoutMS: 5000}
	c := Config(cfg, []string{"src/a.ts"}, "/tmp/r.json")
	data, _ := json.Marshal(c)
	for _, want := range []string{`"testRunner":"vitest"`, `"concurrency":2`, `"timeoutFactor":1.5`, `"timeoutMS":5000`,
		`"mutate":["src/a.ts"]`, `"plugins":["@stryker-mutator/vitest-runner"]`, `"fileName":"/tmp/r.json"`,
		`"break":null`, `"incremental":false`, `"coverageAnalysis":"perTest"`, `"reporters":["json","progress-append-only"]`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("config lacks %s:\n%s", want, data)
		}
	}
	if strings.Contains(string(data), "checkers") {
		t.Errorf("checker without typescript-checker: %s", data)
	}
	cfg.TypescriptChecker = true
	data, _ = json.Marshal(Config(cfg, nil, "r.json"))
	if !strings.Contains(string(data), `"checkers":["typescript"]`) || !strings.Contains(string(data), tools.StrykerTSC) {
		t.Errorf("typescript checker: %s", data)
	}
}

func TestParseDiffAndPatterns(t *testing.T) {
	diff := `diff --git a/src/a.ts b/src/a.ts
--- a/src/a.ts
+++ b/src/a.ts
@@ -3 +3 @@ export function f() {
-  return 1;
+  return 2;
@@ -10,2 +11,3 @@
+x
@@ -20,4 +22,0 @@
diff --git a/src/gone.ts b/src/gone.ts
--- a/src/gone.ts
+++ /dev/null
@@ -1,3 +0,0 @@
diff --git a/src/new.ts b/src/new.ts
--- /dev/null
+++ b/src/new.ts
@@ -0,0 +1,2 @@
`
	ranges := ParseDiff(diff)
	if len(ranges) != 2 || len(ranges["src/a.ts"]) != 2 || ranges["src/a.ts"][1] != (LineRange{11, 13}) || ranges["src/new.ts"][0] != (LineRange{1, 2}) {
		t.Errorf("ranges = %+v", ranges)
	}
	ranges["src/whole.ts"] = []LineRange{{From: 1, To: 0}}
	if got := strings.Join(Patterns(ranges), " "); got != "src/a.ts:3-3 src/a.ts:11-13 src/new.ts:1-2 src/whole.ts" {
		t.Errorf("patterns = %s", got)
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

// newRepo is a git repository whose project lives in app/: the diff must be relative to it.
func newRepo(t *testing.T) (repo, project string) {
	t.Helper()
	repo = t.TempDir()
	project = filepath.Join(repo, "app")
	write(t, project, "src/a.ts", "line1\nline2\nline3\n")
	write(t, project, "src/same.ts", "same\n")
	write(t, project, "src/a.test.ts", "test\n")
	git(t, repo, "init", "-q", "-b", "main")
	git(t, repo, "add", ".")
	git(t, repo, "commit", "-qm", "init")
	return repo, project
}

func TestChanged(t *testing.T) {
	repo, project := newRepo(t)
	t.Setenv("GIT_EXTERNAL_DIFF", "false")
	t.Setenv("GIT_DIFF_OPTS", "--unified=5")
	git(t, repo, "config", "diff.noprefix", "true")
	git(t, repo, "config", "color.diff", "always")
	write(t, project, "src/a.ts", "line1\nchanged\nline3\nadded\n")
	write(t, project, "src/a.test.ts", "changed test\n")
	write(t, project, "src/new.ts", "new\n")
	write(t, project, "src/ignored.ts", "x\n")
	write(t, repo, ".gitignore", "app/src/ignored.ts\n")
	files := []string{"src/a.ts", "src/ignored.ts", "src/new.ts", "src/same.ts"}
	ranges, err := Changed(project, "main", files)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(Patterns(ranges), " "); got != "src/a.ts:2-2 src/a.ts:4-4 src/new.ts" {
		t.Errorf("patterns = %s", got)
	}
	if _, err := Changed(project, "no-such-ref", files); err == nil {
		t.Error("an unknown ref is not an error")
	}
}

// fakeProject installs fake Stryker packages and a stryker that copies its configuration next to
// the project and writes report (with the run's exit code) where the configuration says.
func fakeProject(t *testing.T, dir, report string, code int, version string) {
	t.Helper()
	for _, p := range []string{tools.StrykerCore, tools.StrykerVites, tools.StrykerTSC} {
		write(t, dir, "node_modules/"+p+"/package.json", `{"version": "`+version+`"}`)
	}
	write(t, dir, "report.json", report)
	script := "#!/bin/sh\n" +
		"cp \"$2\" \"$PWD/last-config.json\"\n" +
		"out=$(sed -n 's/.*\"fileName\": \"\\(.*\\)\".*/\\1/p' \"$2\")\n" +
		"echo \"stryker ran $1\"\n" +
		"[ -s \"$PWD/report.json\" ] && cp \"$PWD/report.json\" \"$out\"\n" +
		"exit " + string(rune('0'+code)) + "\n"
	write(t, dir, "node_modules/.bin/stryker", script)
	if err := os.Chmod(filepath.Join(dir, "node_modules/.bin/stryker"), 0o700); err != nil {
		t.Fatal(err)
	}
}

var target = config.MutationPackage{Path: "src", Efficacy: 50}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	fakeProject(t, dir, `{"files": {"src/a.ts": {"mutants": [{"status": "Killed"}, {"status": "Survived", "mutatorName": "M", "location": {"start": {"line": 2}}}]}}}`, 0, tools.Stryker)
	var out bytes.Buffer
	cfg := config.TSMutation{Concurrency: 1, TimeoutFactor: 2, TimeoutMS: 100}
	lockDir := t.TempDir()
	res, err := Run(dir, cfg, target, []string{"src/a.ts", "src/b.ts"}, Options{LockDir: lockDir}, &out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if h, err := lock.ReadHolder(filepath.Join(lockDir, mutation.LockName)); err != nil || h.Package != "stryker src" || h.Dir != dir {
		t.Errorf("holder = %+v, %v", h, err)
	}
	if res.Summary.Killed != 1 || res.Summary.Lived != 1 || len(res.Survived) != 1 {
		t.Errorf("result = %+v", res)
	}
	if !strings.Contains(out.String(), "stryker ran run") || strings.Contains(out.String(), "warning") {
		t.Errorf("output: %s", out.String())
	}
	data, err := os.ReadFile(filepath.Join(dir, "last-config.json"))
	if err != nil || !strings.Contains(string(data), `"src/a.ts",`) || !strings.Contains(string(data), `"concurrency": 1`) {
		t.Errorf("config = %s %v", data, err)
	}
}

func TestRunFailures(t *testing.T) {
	dir := t.TempDir()
	cfg := config.TSMutation{Concurrency: 1, TimeoutFactor: 1}
	if _, err := Run(dir, cfg, target, nil, Options{}, nil); err == nil || !strings.Contains(err.Error(), "src holds no source file") {
		t.Errorf("no files: %v", err)
	}
	if _, err := Run(dir, cfg, target, []string{"src/a.ts"}, Options{LockDir: t.TempDir()}, nil); err == nil || !strings.Contains(err.Error(), "npm install --save-dev") {
		t.Errorf("not installed: %v", err)
	}
	fakeProject(t, dir, "", 1, "10.0.0")
	var out bytes.Buffer
	_, err := Run(dir, cfg, target, []string{"src/a.ts"}, Options{LockDir: t.TempDir()}, &out)
	if err == nil || !strings.Contains(err.Error(), "stryker exited 1 without a report") || !strings.Contains(err.Error(), "stryker ran run") {
		t.Errorf("no report: %v", err)
	}
	if !strings.Contains(out.String(), "warning: @stryker-mutator/vitest-runner 10.0.0 is installed, tsquality is pinned to "+tools.Stryker) {
		t.Errorf("version warning missing: %s", out.String())
	}
}

func TestRunWaitsForTheSharedLock(t *testing.T) {
	dir := t.TempDir()
	fakeProject(t, dir, `{"files": {}}`, 0, tools.Stryker)
	lockDir := t.TempDir()
	held, err := lock.Acquire(lock.Options{Dir: lockDir, Name: mutation.LockName}, lock.Holder{PID: os.Getpid(), Package: "./gremlins"})
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	var out bytes.Buffer
	_, err = Run(dir, config.TSMutation{Concurrency: 1, TimeoutFactor: 1}, target, []string{"src/a.ts"},
		Options{LockDir: lockDir, LockTimeout: 300 * time.Millisecond, Diff: ""}, &out)
	if !errors.Is(err, lock.ErrTimeout) || !strings.Contains(out.String(), "./gremlins") {
		t.Errorf("err = %v\n%s", err, out.String())
	}
}

func TestRunDiff(t *testing.T) {
	_, project := newRepo(t)
	fakeProject(t, project, `{"files": {}}`, 0, tools.Stryker)
	cfg := config.TSMutation{Concurrency: 1, TimeoutFactor: 1, TypescriptChecker: true}
	res, err := Run(project, cfg, target, []string{"src/a.ts", "src/same.ts"}, Options{Diff: "main", LockDir: t.TempDir()}, nil)
	if err != nil || !res.Unchanged {
		t.Errorf("unchanged: %+v %v", res, err)
	}
	if _, err := os.Stat(filepath.Join(project, "last-config.json")); err == nil {
		t.Error("stryker ran with nothing changed")
	}
	write(t, project, "src/a.ts", "line1\nchanged\nline3\n")
	lockDir := t.TempDir()
	res, err = Run(project, cfg, target, []string{"src/a.ts", "src/same.ts"}, Options{Diff: "main", LockDir: lockDir}, nil)
	if err != nil || res.Unchanged {
		t.Fatalf("changed: %+v %v", res, err)
	}
	if h, _ := lock.ReadHolder(filepath.Join(lockDir, mutation.LockName)); h.Package != "stryker src (diff main)" {
		t.Errorf("holder = %+v", h)
	}
	data, _ := os.ReadFile(filepath.Join(project, "last-config.json"))
	if !strings.Contains(string(data), `"src/a.ts:2-2"`) || strings.Contains(string(data), "same.ts") || !strings.Contains(string(data), `"typescript"`) {
		t.Errorf("config = %s", data)
	}
	if _, err := Run(project, cfg, target, []string{"src/a.ts"}, Options{Diff: "nope", LockDir: t.TempDir()}, nil); err == nil {
		t.Error("bad ref accepted")
	}
}

func TestCheckRequiresTheChecker(t *testing.T) {
	dir := t.TempDir()
	fakeProject(t, dir, "", 0, tools.Stryker)
	if err := os.RemoveAll(filepath.Join(dir, "node_modules", tools.StrykerTSC)); err != nil {
		t.Fatal(err)
	}
	if _, err := Check(dir, config.TSMutation{}, &bytes.Buffer{}); err != nil {
		t.Errorf("checker not needed: %v", err)
	}
	_, err := Check(dir, config.TSMutation{TypescriptChecker: true}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), tools.StrykerTSC+" is not installed") || !strings.Contains(err.Error(), tools.StrykerTSC+"@"+tools.Stryker) {
		t.Errorf("checker missing: %v", err)
	}
}

func TestLastLines(t *testing.T) {
	if got := lastLines("a\nb\nc\n", 2); got != "b\nc" {
		t.Errorf("lastLines = %q", got)
	}
	if got := lastLines("a\nb", 5); got != "a\nb" {
		t.Errorf("short = %q", got)
	}
}
