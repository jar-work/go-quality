//go:build unix

package mutation

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jar-work/go-quality/internal/config"
	"github.com/jar-work/go-quality/internal/lock"
	"github.com/jar-work/go-quality/internal/tools"
)

func TestTarget(t *testing.T) {
	dir, arg, env, err := Target("/repo/mod", "./internal/p", "", nil)
	if err != nil || dir != "/repo/mod" || arg != "./internal/p" || strings.Join(env, " ") != "GOFLAGS=-count=1 -p=2" {
		t.Errorf("without diff: %q %q %q %v", dir, arg, env, err)
	}
	dir, arg, env, err = Target("/repo/mod", "./internal/p", "main", nil)
	joined := strings.Join(env, " ")
	if err != nil || dir != "/repo/mod/internal/p" || arg != "/repo/mod/internal/p" ||
		!strings.HasPrefix(joined, "GOFLAGS=-count=1 -p=2 GIT_CONFIG_KEY_0=diff.relative GIT_CONFIG_VALUE_0=true ") ||
		!strings.HasSuffix(joined, fmt.Sprintf(" GIT_CONFIG_COUNT=%d", len(gitDiffConfig))) {
		t.Errorf("with diff: %q %q %q %v", dir, arg, env, err)
	}
	if strings.Join(Env, " ") != "GOFLAGS=-count=1 -p=2" {
		t.Errorf("Target changed Env: %v", Env)
	}
}

func TestGitConfigEnv(t *testing.T) {
	pairs := [][2]string{{"a.b", "1"}, {"c.d", "2"}}
	if got := strings.Join(gitConfigEnv([]string{"HOME=/h"}, pairs), " "); got != "GIT_CONFIG_KEY_0=a.b GIT_CONFIG_VALUE_0=1 GIT_CONFIG_KEY_1=c.d GIT_CONFIG_VALUE_1=2 GIT_CONFIG_COUNT=2" {
		t.Errorf("fresh: %s", got)
	}
	// Entries the user already passes through the environment are kept: ours follow them.
	got := strings.Join(gitConfigEnv([]string{"GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=x.y"}, pairs), " ")
	if got != "GIT_CONFIG_KEY_2=a.b GIT_CONFIG_VALUE_2=1 GIT_CONFIG_KEY_3=c.d GIT_CONFIG_VALUE_3=2 GIT_CONFIG_COUNT=4" {
		t.Errorf("after existing entries: %s", got)
	}
}

func TestLowPriorityEnv(t *testing.T) {
	if got := LowPriorityEnv(6, []string{"HOME=/h"}); len(got) != 1 || got[0] != "GOMAXPROCS=6" {
		t.Errorf("6 efficiency cores: %v", got)
	}
	if got := LowPriorityEnv(6, []string{"GOMAXPROCS=3"}); got != nil {
		t.Errorf("overrode the user's GOMAXPROCS: %v", got)
	}
	if got := LowPriorityEnv(0, nil); got != nil {
		t.Errorf("unknown cores: %v", got)
	}
}

func TestSysctlEfficiencyCores(t *testing.T) {
	if _, err := exec.LookPath("sysctl"); err != nil {
		t.Skip("no sysctl")
	}
	out, err := exec.Command("sysctl", "-n", "hw.perflevel1.logicalcpu").Output()
	want := 0
	if err == nil {
		fmt.Sscan(string(out), &want)
	}
	if got := sysctlEfficiencyCores(); got != want {
		t.Errorf("sysctlEfficiencyCores() = %d, sysctl says %d", got, want)
	}
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// newRepo commits files into a new repository.
func newRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	repo := t.TempDir()
	writeFiles(t, repo, files)
	git(t, repo, "init", "-q")
	git(t, repo, "add", ".")
	git(t, repo, "commit", "-qm", "base")
	return repo
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestChanged(t *testing.T) {
	repo := newRepo(t, map[string]string{"a/a.go": "package x\n", "b/b.go": "package x\n"})
	writeFiles(t, repo, map[string]string{"b/b.go": "package x\n\nvar V = 1\n"})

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

func TestUntracked(t *testing.T) {
	repo := newRepo(t, map[string]string{"p/p.go": "package p\n", ".gitignore": "gen.go\n"})
	writeFiles(t, repo, map[string]string{
		"p/new.go":      "package p\n",
		"p/sub/deep.go": "package sub\n",
		"p/new_test.go": "package p\n", // tests hold no mutants
		"p/notes.txt":   "",
		"p/gen.go":      "package p\n", // ignored
		"other/o.go":    "package other\n",
	})
	got, err := Untracked(filepath.Join(repo, "p"))
	if err != nil || strings.Join(got, " ") != "new.go sub/deep.go" {
		t.Errorf("Untracked = %q, %v", got, err)
	}
	if _, err := Untracked(filepath.Join(t.TempDir())); err == nil {
		t.Error("outside a repository: no error")
	}
}

const before = `package p

func F(a, b int) int {
	return a
}
`

// after adds, on separate lines: a comparison (2 mutants), a subtraction (2), an increment
// (1), a call (none), an equality (1) and a unary minus (2).
const after = `package p

func F(a, b int) int {
	if a < b {
		return b - a
	}
	a++
	println(a)
	_ = a == b
	return -a
}
`

func TestExpected(t *testing.T) {
	repo := newRepo(t, map[string]string{"p/p.go": before, "p/sub/s.go": "package sub\n", "p/p_test.go": "package p\n"})
	writeFiles(t, repo, map[string]string{
		"p/p.go":      after,
		"p/sub/s.go":  "package sub\n\nvar X = 1 + 2\n", // a subdirectory is mutated too
		"p/p_test.go": "package p\n\nvar T = 1 + 2\n",   // tests are not
	})
	_, _, env, _ := Target(repo, "./p", "HEAD", nil)
	pkgDir := filepath.Join(repo, "p")
	if n, err := Expected(pkgDir, "HEAD", env); err != nil || n != 9 {
		t.Errorf("Expected = %d, %v; want 8 in p.go + 1 in sub/s.go", n, err)
	}

	// Settings that break gremlins' reading of the diff, in the repository's own config: the
	// forced configuration must undo every one of them.
	for _, kv := range [][2]string{{"diff.noprefix", "true"}, {"diff.mnemonicPrefix", "true"}, {"color.ui", "always"}, {"diff.context", "5"}} {
		git(t, repo, "config", kv[0], kv[1])
	}
	if n, err := Expected(pkgDir, "HEAD", env); err != nil || n != 9 {
		t.Errorf("with hostile git config: %d, %v", n, err)
	}
	out := runGit(t, pkgDir, env, "diff", "--merge-base", "HEAD")
	if !strings.Contains(out, "+++ b/sub/s.go\n") || !strings.Contains(out, "@@ -1,0 +2,2 @@ package sub\n+\n+var X") || strings.Contains(out, "\x1b[") {
		t.Errorf("gremlins' git diff is not relative, prefixed, uncolored and without context:\n%s", out)
	}
	// Without it, Expected refuses the diff instead of letting gremlins match nothing.
	if _, err := Expected(pkgDir, "HEAD", Env); err == nil {
		t.Error("accepted a diff gremlins cannot match")
	}

	if _, err := Expected(pkgDir, "nope", env); err == nil || !strings.Contains(err.Error(), "git diff --merge-base nope failed") {
		t.Errorf("bad ref: %v", err)
	}
}

func runGit(t *testing.T, dir string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	out, _ := cmd.CombinedOutput()
	return string(out)
}

func TestAddedLines(t *testing.T) {
	diff := "diff --git a/x.go b/x.go\n--- a/x.go\n+++ b/x.go\n@@ -1 +1,2 @@\n-a\n+b\n+c\n@@ -9,2 +10,0 @@\n-gone\n@@ -20 +20 @@\n-d\n+e\n" +
		"diff --git a/old.go b/old.go\n--- a/old.go\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n" +
		"diff --git a/sp ace.go b/sp ace.go\n--- \"a/sp ace.go\"\n+++ \"b/sp ace.go\"\n@@ -0,0 +1 @@\n+y\n"
	got, err := addedLines(diff)
	if err != nil || fmt.Sprint(got) != "map[sp ace.go:map[1:true] x.go:map[1:true 2:true 20:true]]" {
		t.Errorf("addedLines = %v, %v", got, err)
	}
	for _, bad := range []string{"+++ x.go\n", "+++ w/x.go\n", "+++ \"b/x\n", "\x1b[1m+++ b/x.go\x1b[m\n"} {
		if _, err := addedLines(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestCountMutants(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.go")
	writeFiles(t, filepath.Dir(path), map[string]string{"p.go": after})
	all := map[int]bool{}
	for l := 1; l <= 12; l++ {
		all[l] = true
	}
	for _, c := range []struct {
		lines map[int]bool
		want  int
	}{{all, 8}, {map[int]bool{4: true}, 2}, {map[int]bool{8: true}, 0}, {map[int]bool{10: true}, 2}, {nil, 0}} {
		if n, err := countMutants(path, c.lines); err != nil || n != c.want {
			t.Errorf("lines %v: %d, %v; want %d", c.lines, n, err, c.want)
		}
	}
	writeFiles(t, filepath.Dir(path), map[string]string{"bad.go": "package p\nfunc {"})
	if n, err := countMutants(filepath.Join(filepath.Dir(path), "bad.go"), all); err != nil || n != 0 {
		t.Errorf("unparsable: %d, %v", n, err)
	}
	if _, err := countMutants(filepath.Join(filepath.Dir(path), "missing.go"), all); err == nil {
		t.Error("missing file: no error")
	}
}

// machine replaces what Run detects about the machine for one test.
func machine(t *testing.T, os string, taskpolicy string, eCores int) {
	t.Helper()
	prevOS, prevTP, prevCores := goos, taskpolicyPath, efficiencyCores
	goos, taskpolicyPath, efficiencyCores = os, taskpolicy, func() int { return eCores }
	t.Cleanup(func() { goos, taskpolicyPath, efficiencyCores = prevOS, prevTP, prevCores })
}

// fakeBin puts on PATH a `go` that records how it was called (arguments, directory, part of
// its environment, whether descriptor 3 is open) and prints a gremlins summary after sleeping
// $FAKE_GO_SLEEP seconds, and returns the record path and the directory, where a fake
// taskpolicy can be written too.
func fakeBin(t *testing.T) (record, bin string) {
	t.Helper()
	bin = t.TempDir()
	record = filepath.Join(bin, "record")
	goScript := `#!/bin/sh
{
  echo "args: $*"
  echo "dir: $(pwd)"
  echo "env: $GOFLAGS $GIT_CONFIG_KEY_0=$GIT_CONFIG_VALUE_0 GOMAXPROCS=$GOMAXPROCS"
  if [ -e /dev/fd/3 ]; then echo "lock inherited"; fi
} >> ` + record + `
sleep "${FAKE_GO_SLEEP:-0}"
echo done >> ` + record + `
printf 'Killed: 3, Lived: 1, Not covered: 2\nTimed out: 0, Not viable: 0, Skipped: 0\nTest efficacy: 75.00%%\nMutator coverage: 66.67%%\n'
`
	// The fake taskpolicy records its own arguments, then runs the rest like the real one.
	taskpolicy := `#!/bin/sh
echo "taskpolicy: $*" >> ` + record + `
shift
exec "$@"
`
	writeFiles(t, bin, map[string]string{"go": goScript, "taskpolicy": taskpolicy})
	for _, f := range []string{"go", "taskpolicy"} {
		os.Chmod(filepath.Join(bin, f), 0o700)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return record, bin
}

func TestRun(t *testing.T) {
	record, bin := fakeBin(t)
	machine(t, "linux", filepath.Join(bin, "taskpolicy"), 6)
	cfg := config.Mutation{Workers: 2, TimeoutCoefficient: 10}
	opts := Options{LockDir: t.TempDir()}
	dir := t.TempDir()

	s, err := Run(dir, cfg, config.MutationPackage{Path: "./p"}, opts, nil)
	want := Summary{Killed: 3, Lived: 1, NotCovered: 2, Efficacy: 75, MutantCoverage: 66.67}
	if err != nil || s != want {
		t.Fatalf("Run = %+v, %v", s, err)
	}
	got, _ := os.ReadFile(record)
	want2 := "args: run " + tools.Gremlins + " unleash --output-statuses l --timeout-coefficient 10 --workers 2 ./p\n" +
		"dir: " + evalSymlinks(t, dir) + "\nenv: -count=1 -p=2 = GOMAXPROCS=\nlock inherited\ndone\n"
	if string(got) != want2 {
		t.Errorf("on linux, gremlins ran as\n%s\nwant\n%s", got, want2)
	}
	if h, err := lock.ReadHolder(filepath.Join(opts.LockDir, LockName)); err != nil || h.PID != os.Getpid() || h.Dir != dir || h.Package != "./p" {
		t.Errorf("holder = %+v, %v", h, err)
	}

	// On macOS with taskpolicy, gremlins runs under taskpolicy -b, sized to the efficiency cores.
	os.Remove(record)
	machine(t, "darwin", filepath.Join(bin, "taskpolicy"), 6)
	if _, err := Run(dir, cfg, config.MutationPackage{Path: "./p"}, opts, nil); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(record)
	if !strings.HasPrefix(string(got), "taskpolicy: -b go run "+tools.Gremlins+" unleash ") || !strings.Contains(string(got), "GOMAXPROCS=6\nlock inherited\n") {
		t.Errorf("on darwin, gremlins ran as\n%s", got)
	}
	os.Remove(record)
	machine(t, "darwin", filepath.Join(bin, "no-taskpolicy"), 6)
	if _, err := Run(dir, cfg, config.MutationPackage{Path: "./p"}, opts, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ = os.ReadFile(record); strings.Contains(string(got), "taskpolicy") || strings.Contains(string(got), "GOMAXPROCS=6") {
		t.Errorf("without taskpolicy, gremlins ran as\n%s", got)
	}

	// Another process holds the lock: Run gives up after the timeout and runs nothing.
	held, err := lock.Acquire(lock.Options{Dir: opts.LockDir, Name: LockName}, lock.Holder{PID: os.Getpid()})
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

func evalSymlinks(t *testing.T, path string) string {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func TestRunWithoutAnyLockFile(t *testing.T) {
	record, _ := fakeBin(t)
	machine(t, "linux", "/nonexistent", 0)
	file := filepath.Join(t.TempDir(), "file")
	writeFiles(t, filepath.Dir(file), map[string]string{"file": ""})
	var out bytes.Buffer
	s, err := Run(t.TempDir(), config.Mutation{Workers: 1}, config.MutationPackage{Path: "./p"}, Options{LockDir: filepath.Join(file, "locks")}, &out)
	if err != nil || s.Killed != 3 {
		t.Fatalf("Run = %+v, %v", s, err)
	}
	got, _ := os.ReadFile(record)
	if !strings.Contains(out.String(), "running without the machine-wide mutation lock") || strings.Contains(string(got), "lock inherited") {
		t.Errorf("output %q, record %q", out.String(), got)
	}
}

func TestRunWithDiff(t *testing.T) {
	record, _ := fakeBin(t)
	machine(t, "linux", "/nonexistent", 0)
	repo := newRepo(t, map[string]string{"p/p.go": before, "q/q.go": "package q\n"})
	cfg := config.Mutation{Workers: 1, TimeoutCoefficient: 5}
	opts := Options{Diff: "HEAD", LockDir: t.TempDir()}
	p := config.MutationPackage{Path: "./p"}

	// No change since HEAD: gremlins would mutate everything, so it does not run.
	if s, err := Run(repo, cfg, p, opts, nil); err != nil || s != (Summary{Unchanged: true}) {
		t.Fatalf("unchanged: %+v, %v", s, err)
	}
	if _, err := os.Stat(record); err == nil {
		t.Fatal("gremlins ran on an unchanged package")
	}

	// A new file git does not track: git diff cannot see it, so Run refuses instead of passing.
	writeFiles(t, repo, map[string]string{"p/refund.go": "package p\n\nfunc R(a int) int { return -a }\n"})
	if _, err := Run(repo, cfg, p, opts, nil); err == nil || !strings.Contains(err.Error(), "untracked Go files refund.go: --diff cannot see them; git add them") {
		t.Fatalf("untracked: %v", err)
	}
	git(t, repo, "add", "-N", "p/refund.go")

	writeFiles(t, repo, map[string]string{"p/p.go": after})
	s, err := Run(repo, cfg, p, opts, nil)
	if err != nil || s.Killed != 3 || s.Expected != 10 || s.Unchanged {
		t.Fatalf("changed: %+v, %v; want 8 expected in p.go and 2 in refund.go", s, err)
	}
	got, _ := os.ReadFile(record)
	for _, line := range []string{
		"--workers 1 --diff HEAD " + filepath.Join(repo, "p") + "\n",
		"dir: " + evalSymlinks(t, filepath.Join(repo, "p")) + "\n",
		"env: -count=1 -p=2 diff.relative=true",
	} {
		if !strings.Contains(string(got), line) {
			t.Errorf("fake go lacks %q:\n%s", line, got)
		}
	}
	if h, _ := lock.ReadHolder(filepath.Join(opts.LockDir, LockName)); h.Package != "./p (diff HEAD)" {
		t.Errorf("holder = %+v", h)
	}

	if _, err := Run(repo, cfg, p, Options{Diff: "nope", LockDir: opts.LockDir}, nil); err == nil {
		t.Error("bad ref: no error")
	}
}

// TestHelperRun is not a test: TestLockOutlivesAKilledRun runs it in a child process that
// mutates with a fake gremlins and is killed meanwhile.
func TestHelperRun(t *testing.T) {
	lockDir := os.Getenv("GOQUALITY_TEST_RUN_LOCK")
	if lockDir == "" {
		t.Skip("helper process")
	}
	machine(t, "linux", "/nonexistent", 0)
	Run(t.TempDir(), config.Mutation{Workers: 1}, config.MutationPackage{Path: "./p"}, Options{LockDir: lockDir}, nil)
	os.Exit(0)
}

// When goquality is killed, gremlins and its tests go on: the lock must stay held until they
// finish, and only then be free.
func TestLockOutlivesAKilledRun(t *testing.T) {
	record, _ := fakeBin(t)
	lockDir := t.TempDir()
	child := exec.Command(os.Args[0], "-test.run=^TestHelperRun$")
	child.Env = append(os.Environ(), "GOQUALITY_TEST_RUN_LOCK="+lockDir, "FAKE_GO_SLEEP=2")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer child.Process.Kill()
	waitFor(t, func() bool { b, _ := os.ReadFile(record); return strings.Contains(string(b), "lock inherited") })

	child.Process.Signal(syscall.SIGKILL)
	child.Wait()
	o := lock.Options{Dir: lockDir, Name: LockName, Timeout: 200 * time.Millisecond}
	if _, err := lock.Acquire(o, lock.Holder{}); !errors.Is(err, lock.ErrTimeout) {
		t.Fatalf("the lock was free while the killed run's gremlins still ran: %v", err)
	}
	if b, _ := os.ReadFile(record); strings.Contains(string(b), "done") {
		t.Fatal("the fake gremlins finished too early for the test to mean anything")
	}

	o.Timeout = 10 * time.Second
	l, err := lock.Acquire(o, lock.Holder{})
	if err != nil {
		t.Fatalf("the lock was not freed after the fake gremlins exited: %v", err)
	}
	l.Release()
	if b, _ := os.ReadFile(record); !strings.Contains(string(b), "done") {
		t.Error("acquired before the fake gremlins finished")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatal("timed out")
}
