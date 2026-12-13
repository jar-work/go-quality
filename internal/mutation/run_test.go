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
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jar-work/go-quality/internal/config"
	"github.com/jar-work/go-quality/internal/lock"
	"github.com/jar-work/go-quality/internal/tools"
)

func TestTarget(t *testing.T) {
	dir, arg, err := Target("/repo/mod", "./internal/p", "")
	if err != nil || dir != "/repo/mod" || arg != "./internal/p" {
		t.Errorf("without diff: %q %q %v", dir, arg, err)
	}
	dir, arg, err = Target("/repo/mod", "./internal/p", "main")
	if err != nil || dir != "/repo/mod/internal/p" || arg != "/repo/mod/internal/p" {
		t.Errorf("with diff: %q %q %v", dir, arg, err)
	}
}

func TestGitEnv(t *testing.T) {
	env := strings.Join(gitEnv(nil), " ")
	for _, want := range []string{"GIT_CONFIG_KEY_0=diff.relative GIT_CONFIG_VALUE_0=true", "=diff.interHunkContext GIT_CONFIG_VALUE_", "GIT_DIFF_OPTS="} {
		if !strings.Contains(env, want) {
			t.Errorf("gitEnv lacks %q: %s", want, env)
		}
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
	env := gitEnv(os.Environ())
	pkgDir := filepath.Join(repo, "p")
	if n, err := Expected(pkgDir, "HEAD", env); err != nil || n != 9 {
		t.Errorf("Expected = %d, %v; want 9: 8 in p.go and 1 in sub/s.go", n, err)
	}
	hostile(t, repo)
	if n, err := Expected(pkgDir, "HEAD", gitEnv(os.Environ())); err != nil || n != 9 {
		t.Errorf("with hostile git settings: %d, %v", n, err)
	}
	// Without the forced configuration, Expected refuses the diff instead of letting gremlins
	// match nothing.
	if _, err := Expected(pkgDir, "HEAD", Env); err == nil {
		t.Error("accepted a diff gremlins cannot match")
	}
	if _, err := Expected(pkgDir, "nope", env); err == nil || !strings.Contains(err.Error(), "git diff --merge-base nope failed") {
		t.Errorf("bad ref: %v", err)
	}
}

// hostile sets, in repo's own config and in the environment, every git setting that breaks
// gremlins' reading of its diff: no prefixes, color, context lines, an external diff tool.
func hostile(t *testing.T, repo string) {
	t.Helper()
	tool := filepath.Join(t.TempDir(), "difftool")
	writeFiles(t, filepath.Dir(tool), map[string]string{"difftool": "#!/bin/sh\necho EXTERNAL\n"})
	os.Chmod(tool, 0o700)
	for _, kv := range [][2]string{
		{"diff.noprefix", "true"}, {"diff.mnemonicPrefix", "true"}, {"color.ui", "always"},
		{"diff.context", "5"}, {"diff.interHunkContext", "5"}, {"diff.external", tool},
	} {
		git(t, repo, "config", kv[0], kv[1])
	}
	t.Setenv("GIT_DIFF_OPTS", "--unified=3")
	t.Setenv("GIT_EXTERNAL_DIFF", tool)
}

// gremlins runs `git diff --merge-base <ref>` from the package directory: through the wrapper it
// must get a diff it can read, whatever the user's settings, while every other git command
// (the tests' own) is left alone.
func TestGitWrapper(t *testing.T) {
	repo := newRepo(t, map[string]string{"p/p.go": before, "p/two.go": "package p\n\nvar A = 1\nvar B = 2\nvar C = 3\nvar D = 4\n", "p/sub/s.go": "package sub\n"})
	writeFiles(t, repo, map[string]string{
		"p/two.go":   "package p\n\nvar A = 10\nvar B = 2\nvar C = 3\nvar D = 40\n", // two changes 3 lines apart
		"p/sub/s.go": "package sub\n\nvar X = 1 + 2\n",
	})
	hostile(t, repo)
	bin := t.TempDir()
	if err := writeGitWrapper(bin, "HEAD", os.Environ()); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(bin, "git")
	pkgDir := filepath.Join(repo, "p")
	run := func(args ...string) string {
		cmd := exec.Command(wrapper, args...)
		cmd.Dir = pkgDir
		out, _ := cmd.CombinedOutput()
		return string(out)
	}

	diff := run("diff", "--merge-base", "HEAD")
	for _, want := range []string{"+++ b/sub/s.go\n", "+++ b/two.go\n", "@@ -3 +3 @@", "@@ -6 +6 @@", "@@ -1,0 +2,2 @@"} {
		if !strings.Contains(diff, want) {
			t.Errorf("gremlins' diff lacks %q:\n%s", want, diff)
		}
	}
	if strings.Contains(diff, "EXTERNAL") || strings.Contains(diff, "\x1b[") {
		t.Errorf("gremlins' diff went through the external tool or is colored:\n%s", diff)
	}
	// Any other command is the real git with the user's settings.
	if got := run("config", "--get", "diff.noprefix"); got != "true\n" {
		t.Errorf("git config through the wrapper = %q", got)
	}
	if got := run("diff", "--merge-base", "HEAD~0"); !strings.Contains(got, "EXTERNAL") {
		t.Errorf("another ref got the forced settings:\n%s", got)
	}
	if got := run("diff", "--merge-base", "HEAD", "--", "two.go"); !strings.Contains(got, "EXTERNAL") {
		t.Errorf("other arguments got the forced settings:\n%s", got)
	}

	// A ref with shell metacharacters is quoted, not run.
	if err := writeGitWrapper(bin, "x'; touch pwned; '", nil); err != nil {
		t.Fatal(err)
	}
	run("status")
	if _, err := os.Stat(filepath.Join(pkgDir, "pwned")); err == nil {
		t.Error("the ref was run as shell code")
	}
}

func TestAddedLines(t *testing.T) {
	diff := "diff --git a/x.go b/x.go\n--- a/x.go\n+++ b/x.go\n@@ -1 +1,2 @@\n-a\n+b\n+c\n@@ -9,2 +10,0 @@\n-gone\n-gone too\n@@ -20 +20 @@\n-d\n+e\n" +
		// Context lines are not added lines, and an added line starting with "++" is no header.
		"diff --git a/c.go b/c.go\n--- a/c.go\n+++ b/c.go\n@@ -10,4 +10,7 @@\n x\n+y\n x\n x\n+++ z\n+\\ w\n\\ No newline at end of file\n x\n" +
		"diff --git a/old.go b/old.go\n--- a/old.go\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n" +
		"diff --git a/sp ace.go b/sp ace.go\n--- \"a/sp ace.go\"\n+++ \"b/sp ace.go\"\n@@ -0,0 +1 @@\n+y\n"
	got, err := addedLines(diff)
	if err != nil || fmt.Sprint(got) != "map[c.go:map[11:true 14:true 15:true] sp ace.go:map[1:true] x.go:map[1:true 2:true 20:true]]" {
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
  if [ -n "$FAKE_GO_DIFF" ]; then
    git diff --merge-base "$FAKE_GO_DIFF" | grep -E '^(\+\+\+|@@)' | sed 's/^/gremlins diff: /'
    echo "test git: diff.noprefix=$(git config --get diff.noprefix) GIT_CONFIG_COUNT=$GIT_CONFIG_COUNT"
    echo "path: ${PATH%%:*}"
  fi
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
	// A goquality mutation run of this package sets GOMAXPROCS for its children; unset it so
	// Run decides it here as on a user's machine (t.Setenv restores it afterwards).
	t.Setenv("GOMAXPROCS", "")
	os.Unsetenv("GOMAXPROCS")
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

// Without a lock file, Run fails rather than mutate unserialized.
func TestRunWithoutALockFile(t *testing.T) {
	record, _ := fakeBin(t)
	machine(t, "linux", "/nonexistent", 0)
	file := filepath.Join(t.TempDir(), "file")
	writeFiles(t, filepath.Dir(file), map[string]string{"file": ""})
	_, err := Run(t.TempDir(), config.Mutation{Workers: 1}, config.MutationPackage{Path: "./p"}, Options{LockDir: filepath.Join(file, "locks")}, nil)
	if err == nil || !strings.Contains(err.Error(), "cannot create the lock file") {
		t.Errorf("err = %v", err)
	}
	if _, err := os.Stat(record); err == nil {
		t.Error("gremlins ran without the lock")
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
	hostile(t, repo)
	t.Setenv("FAKE_GO_DIFF", "HEAD")
	s, err := Run(repo, cfg, p, opts, nil)
	if err != nil || s.Killed != 3 || s.Expected != 10 || s.Unchanged {
		t.Fatalf("changed: %+v, %v; want 8 expected in p.go and 2 in refund.go", s, err)
	}
	got, _ := os.ReadFile(record)
	for _, line := range []string{
		"--workers 1 --diff HEAD " + filepath.Join(repo, "p") + "\n",
		"dir: " + evalSymlinks(t, filepath.Join(repo, "p")) + "\n",
		// gremlins' own git diff reads right despite the hostile settings...
		"gremlins diff: +++ b/p.go\ngremlins diff: @@ -4 +4,7 @@",
		"gremlins diff: +++ b/refund.go\n",
		// ...while go test and the tests' git commands see none of the forced configuration.
		"env: -count=1 -p=2 = GOMAXPROCS=\n",
		"test git: diff.noprefix=true GIT_CONFIG_COUNT=\n",
	} {
		if !strings.Contains(string(got), line) {
			t.Errorf("fake go lacks %q:\n%s", line, got)
		}
	}
	// The wrapper lives only as long as the run.
	if _, path, ok := strings.Cut(string(got), "path: "); !ok || !strings.Contains(path, "goquality-git-") {
		t.Errorf("no git wrapper on PATH:\n%s", got)
	} else if _, err := os.Stat(strings.TrimSpace(strings.Split(path, "\n")[0])); err == nil {
		t.Errorf("the git wrapper %s was left behind", path)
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

// syncBuffer lets Run write while the test reads.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// The wait for the lock can take hours: the tree gremlins will mutate is checked after it.
func TestDiffIsCheckedAfterTheWait(t *testing.T) {
	record, _ := fakeBin(t)
	machine(t, "linux", "/nonexistent", 0)
	repo := newRepo(t, map[string]string{"p/p.go": before})
	writeFiles(t, repo, map[string]string{"p/p.go": after})
	lockDir := t.TempDir()
	held, err := lock.Acquire(lock.Options{Dir: lockDir, Name: LockName}, lock.Holder{PID: os.Getpid()})
	if err != nil {
		t.Fatal(err)
	}
	var out syncBuffer
	done := make(chan error, 1)
	go func() {
		_, err := Run(repo, config.Mutation{Workers: 1}, config.MutationPackage{Path: "./p"}, Options{Diff: "HEAD", LockDir: lockDir}, &out)
		done <- err
	}()
	waitFor(t, func() bool { return strings.Contains(out.String(), "is held by") })
	writeFiles(t, repo, map[string]string{"p/late.go": "package p\n"})
	held.Release()
	if err := <-done; err == nil || !strings.Contains(err.Error(), "untracked Go files late.go") {
		t.Errorf("err = %v", err)
	}
	if _, err := os.Stat(record); err == nil {
		t.Error("gremlins ran on a tree that changed during the wait")
	}
}
