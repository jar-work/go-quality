package mutation

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jar-work/go-quality/internal/config"
	"github.com/jar-work/go-quality/internal/lock"
	"github.com/jar-work/go-quality/internal/tools"
)

const output = `Starting...
Gathering coverage... done in 1.18s
       LIVED CONDITIONALS_BOUNDARY at batch.go:139:41

Mutation testing completed in 38 seconds 83 milliseconds
Killed: 61, Lived: 8, Not covered: 19
Timed out: 2, Not viable: 0, Skipped: 0
Test efficacy: 88.41%
Mutator coverage: 78.41%
`

func TestParseSummary(t *testing.T) {
	s, err := ParseSummary(output)
	if err != nil {
		t.Fatal(err)
	}
	want := Summary{Killed: 61, Lived: 8, NotCovered: 19, TimedOut: 2, Efficacy: 88.41, MutantCoverage: 78.41}
	if s != want {
		t.Errorf("got %+v, want %+v", s, want)
	}
	if _, err := ParseSummary("ERROR: not in a Go module"); err == nil {
		t.Error("parsed a failed run")
	}
}

func TestEvaluate(t *testing.T) {
	pkg := config.MutationPackage{Path: "./p", Efficacy: 85, MutantCoverage: 75}
	cases := []struct {
		name        string
		summary     Summary
		wantProblem string // empty: passes
		wantNote    string
	}{
		{"passes", Summary{Killed: 61, Lived: 8, Efficacy: 88.41, MutantCoverage: 78.41}, "", ""},
		{"below efficacy", Summary{Killed: 50, Lived: 20, Efficacy: 71.4, MutantCoverage: 80}, "efficacy 71.40% < 85%", ""},
		{"below mutant coverage", Summary{Killed: 60, Lived: 1, Efficacy: 98, MutantCoverage: 40}, "mutant coverage", "raise ./p's efficacy"},
		// Tests served from the go test cache: every mutant times out and efficacy reads 0.
		{"cached tests", Summary{TimedOut: 71, NotCovered: 19}, "the run is broken", ""},
		{"no tests", Summary{NotCovered: 40}, "no mutant ran against a test", ""},
		{"well above", Summary{Killed: 66, Efficacy: 100, MutantCoverage: 77.65}, "", "raise ./p's efficacy threshold"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			problems, notes := Evaluate(c.summary, pkg)
			joined := strings.Join(problems, "; ")
			if c.wantProblem == "" && len(problems) > 0 {
				t.Errorf("unexpected problems: %s", joined)
			}
			if c.wantProblem != "" && !strings.Contains(joined, c.wantProblem) {
				t.Errorf("problems %q do not mention %q", joined, c.wantProblem)
			}
			if c.wantNote != "" && !strings.Contains(strings.Join(notes, "; "), c.wantNote) {
				t.Errorf("notes %v do not mention %q", notes, c.wantNote)
			}
		})
	}
}

func TestEvaluateBoundaries(t *testing.T) {
	pkg := config.MutationPackage{Path: "./p", Efficacy: 85, MutantCoverage: 75}
	cases := []struct {
		name         string
		summary      Summary
		wantProblems int
		wantNotes    int
	}{
		{"exactly at both thresholds passes", Summary{Killed: 17, Lived: 3, Efficacy: 85, MutantCoverage: 75}, 0, 0},
		{"just below efficacy", Summary{Killed: 17, Lived: 3, Efficacy: 84.99, MutantCoverage: 75}, 1, 0},
		{"just below mutant coverage", Summary{Killed: 17, Lived: 3, Efficacy: 85, MutantCoverage: 74.99}, 1, 0},
		{"5 points above both suggests raising both", Summary{Killed: 18, Lived: 2, Efficacy: 90, MutantCoverage: 80}, 0, 2},
		{"less than 5 above suggests nothing", Summary{Killed: 18, Lived: 2, Efficacy: 89.99, MutantCoverage: 79.99}, 0, 0},
		// As many timeouts as tested mutants is suspicious but not broken; more is.
		{"timeouts equal to tested mutants", Summary{Killed: 3, Lived: 3, TimedOut: 6, Efficacy: 85, MutantCoverage: 75}, 0, 0},
		{"lived mutants count as tested", Summary{Lived: 6, TimedOut: 6, Efficacy: 85, MutantCoverage: 75}, 0, 0},
		{"only timeouts", Summary{TimedOut: 1, Efficacy: 85, MutantCoverage: 75}, 1, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			problems, notes := Evaluate(c.summary, pkg)
			if len(problems) != c.wantProblems || len(notes) != c.wantNotes {
				t.Errorf("problems %v, notes %v; want %d and %d", problems, notes, c.wantProblems, c.wantNotes)
			}
		})
	}
}

func TestEvaluateMessages(t *testing.T) {
	problems, _ := Evaluate(Summary{Killed: 1, Lived: 1, TimedOut: 71}, config.MutationPackage{Path: "./p"})
	if len(problems) != 1 || !strings.HasPrefix(problems[0], "71 of 73 mutants timed out") {
		t.Errorf("problems = %v", problems)
	}
	_, notes := Evaluate(Summary{Killed: 1, Efficacy: 100, MutantCoverage: 100}, config.MutationPackage{Path: "./p", Efficacy: 80, MutantCoverage: 70})
	if len(notes) != 2 || !strings.Contains(notes[0], "(now 80)") || !strings.Contains(notes[1], "(now 70)") {
		t.Errorf("notes = %v", notes)
	}
}

func TestArgs(t *testing.T) {
	cfg := config.Mutation{Workers: 2, TimeoutCoefficient: 10}
	want := "run " + tools.Gremlins + " unleash --output-statuses l --timeout-coefficient 10 --workers 2 ./internal/p"
	if got := strings.Join(Args(cfg, "./internal/p", ""), " "); got != want {
		t.Errorf("without diff:\n got %s\nwant %s", got, want)
	}
	want = "run " + tools.Gremlins + " unleash --output-statuses l --timeout-coefficient 10 --workers 2 --diff origin/main ./internal/p"
	if got := strings.Join(Args(cfg, "./internal/p", "origin/main"), " "); got != want {
		t.Errorf("with diff:\n got %s\nwant %s", got, want)
	}
	for _, diff := range []string{"", "HEAD~1"} {
		if got := strings.Join(Args(cfg, "./p", diff), " "); strings.Contains(got, "test-cpu") {
			t.Errorf("passes --test-cpu, which reports a false 100%%: %s", got)
		}
	}
	if strings.Join(Env, " ") != "GOFLAGS=-count=1 -p=2" {
		t.Errorf("Env = %v", Env)
	}
}

func TestCommand(t *testing.T) {
	goArgs := []string{"run", "gremlins", "unleash", "./p"}
	cases := []struct {
		goos          string
		hasTaskpolicy bool
		want          string
	}{
		{"darwin", true, "/usr/sbin/taskpolicy -b go run gremlins unleash ./p"},
		{"darwin", false, "go run gremlins unleash ./p"},
		{"linux", true, "go run gremlins unleash ./p"},
		{"linux", false, "go run gremlins unleash ./p"},
	}
	for _, c := range cases {
		name, args := Command(c.goos, c.hasTaskpolicy, goArgs)
		if got := strings.Join(append([]string{name}, args...), " "); got != c.want {
			t.Errorf("%s, taskpolicy %v: got %q, want %q", c.goos, c.hasTaskpolicy, got, c.want)
		}
	}
}

func TestEmpty(t *testing.T) {
	if !(Summary{}).Empty() {
		t.Error("zero summary is not empty")
	}
	for _, s := range []Summary{{Killed: 1}, {Lived: 1}, {NotCovered: 1}, {TimedOut: 1}} {
		if s.Empty() {
			t.Errorf("%+v is empty", s)
		}
	}
}

func TestTarget(t *testing.T) {
	dir, arg, env, err := Target("/repo/mod", "./internal/p", "")
	if err != nil || dir != "/repo/mod" || arg != "./internal/p" || strings.Join(env, " ") != "GOFLAGS=-count=1 -p=2" {
		t.Errorf("without diff: %q %q %q %v", dir, arg, env, err)
	}
	dir, arg, env, err = Target("/repo/mod", "./internal/p", "main")
	want := "GOFLAGS=-count=1 -p=2 GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=diff.relative GIT_CONFIG_VALUE_0=true"
	if err != nil || dir != "/repo/mod/internal/p" || arg != "/repo/mod/internal/p" || strings.Join(env, " ") != want {
		t.Errorf("with diff: %q %q %q %v", dir, arg, env, err)
	}
	if strings.Join(Env, " ") != "GOFLAGS=-count=1 -p=2" {
		t.Errorf("Target changed Env: %v", Env)
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func TestChanged(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	repo := t.TempDir()
	for _, f := range []string{"a/a.go", "b/b.go"} {
		os.MkdirAll(filepath.Join(repo, filepath.Dir(f)), 0o750)
		os.WriteFile(filepath.Join(repo, f), []byte("package x\n"), 0o600)
	}
	git(t, repo, "init", "-q")
	git(t, repo, "add", ".")
	git(t, repo, "commit", "-qm", "base")
	os.WriteFile(filepath.Join(repo, "b", "b.go"), []byte("package x\n\nvar V = 1\n"), 0o600)

	for pkg, want := range map[string]bool{"a": false, "b": true} {
		if got, err := Changed(filepath.Join(repo, pkg), "HEAD"); err != nil || got != want {
			t.Errorf("Changed(%s) = %v, %v; want %v", pkg, got, err, want)
		}
	}
	if _, err := Changed(filepath.Join(repo, "a"), "no-such-ref"); err == nil || !strings.Contains(err.Error(), "git diff --merge-base no-such-ref failed") {
		t.Errorf("bad ref: %v", err)
	}
	if _, err := Changed(filepath.Join(repo, "missing"), "HEAD"); err == nil {
		t.Error("missing directory: no error")
	}
}

// fakeGo puts a `go` on PATH that records how it was called (arguments, directory, GOFLAGS and
// git config from the environment, whether descriptor 3 is open) and prints a gremlins summary.
func fakeGo(t *testing.T) (record string) {
	t.Helper()
	bin := t.TempDir()
	record = filepath.Join(bin, "record")
	script := `#!/bin/sh
{
  echo "args: $*"
  echo "dir: $(pwd)"
  echo "env: $GOFLAGS $GIT_CONFIG_KEY_0=$GIT_CONFIG_VALUE_0"
  if [ -e /dev/fd/3 ]; then echo "lock inherited"; fi
} > ` + record + `
printf 'Killed: 3, Lived: 1, Not covered: 2\nTimed out: 0, Not viable: 0, Skipped: 0\nTest efficacy: 75.00%%\nMutator coverage: 66.67%%\n'
`
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return record
}

func TestRun(t *testing.T) {
	record := fakeGo(t)
	cfg := config.Mutation{Workers: 2, TimeoutCoefficient: 10}
	opts := Options{LockDir: t.TempDir()}
	dir := t.TempDir()

	s, err := Run(dir, cfg, config.MutationPackage{Path: "./p"}, opts, nil)
	want := Summary{Killed: 3, Lived: 1, NotCovered: 2, Efficacy: 75, MutantCoverage: 66.67}
	if err != nil || s != want {
		t.Fatalf("Run = %+v, %v", s, err)
	}
	got, _ := os.ReadFile(record)
	for _, line := range []string{
		"args: run " + tools.Gremlins + " unleash --output-statuses l --timeout-coefficient 10 --workers 2 ./p\n",
		"env: -count=1 -p=2 =\n",
		"lock inherited\n",
	} {
		if !strings.Contains(string(got), line) {
			t.Errorf("fake go lacks %q:\n%s", line, got)
		}
	}
	if h, err := lock.ReadHolder(filepath.Join(opts.LockDir, LockName)); err != nil || h.PID != os.Getpid() || h.Dir != dir || h.Package != "./p" {
		t.Errorf("holder = %+v, %v", h, err)
	}

	// Another process holds the lock: Run gives up after the timeout and runs nothing.
	held, err := lock.Acquire(lock.Options{Dir: opts.LockDir, Name: LockName}, lock.Holder{PID: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	os.Remove(record)
	opts.LockTimeout = 50 * time.Millisecond
	if _, err := Run(dir, cfg, config.MutationPackage{Path: "./p"}, opts, nil); !errors.Is(err, lock.ErrTimeout) {
		t.Errorf("err = %v, want lock.ErrTimeout", err)
	}
	if _, err := os.Stat(record); err == nil {
		t.Error("gremlins ran without the lock")
	}
}

func TestRunWithDiff(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	record := fakeGo(t)
	repo := t.TempDir()
	os.MkdirAll(filepath.Join(repo, "p"), 0o750)
	os.WriteFile(filepath.Join(repo, "p", "p.go"), []byte("package p\n"), 0o600)
	git(t, repo, "init", "-q")
	git(t, repo, "add", ".")
	git(t, repo, "commit", "-qm", "base")
	cfg := config.Mutation{Workers: 1, TimeoutCoefficient: 5}
	opts := Options{Diff: "HEAD", LockDir: t.TempDir()}

	// No change since HEAD: gremlins would mutate everything, so it does not run.
	if s, err := Run(repo, cfg, config.MutationPackage{Path: "./p"}, opts, nil); err != nil || !s.Empty() {
		t.Fatalf("unchanged: %+v, %v", s, err)
	}
	if _, err := os.Stat(record); err == nil {
		t.Fatal("gremlins ran on an unchanged package")
	}

	os.WriteFile(filepath.Join(repo, "p", "p.go"), []byte("package p\n\nvar V = 1\n"), 0o600)
	if s, err := Run(repo, cfg, config.MutationPackage{Path: "./p"}, opts, nil); err != nil || s.Killed != 3 {
		t.Fatalf("changed: %+v, %v", s, err)
	}
	got, _ := os.ReadFile(record)
	pkgDir, _ := filepath.EvalSymlinks(filepath.Join(repo, "p"))
	for _, line := range []string{
		"--workers 1 --diff HEAD " + filepath.Join(repo, "p") + "\n",
		"dir: " + pkgDir + "\n",
		"env: -count=1 -p=2 diff.relative=true\n",
	} {
		if !strings.Contains(string(got), line) {
			t.Errorf("fake go lacks %q:\n%s", line, got)
		}
	}
	if h, _ := lock.ReadHolder(filepath.Join(opts.LockDir, LockName)); h.Package != "./p (diff HEAD)" {
		t.Errorf("holder = %+v", h)
	}

	if _, err := Run(repo, cfg, config.MutationPackage{Path: "./p"}, Options{Diff: "nope", LockDir: opts.LockDir}, nil); err == nil {
		t.Error("bad ref: no error")
	}
}
