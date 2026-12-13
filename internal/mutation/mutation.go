// Package mutation runs gremlins on one package at a time and judges its result against that
// package's own thresholds.
package mutation

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jar-work/go-quality/internal/config"
	"github.com/jar-work/go-quality/internal/execx"
	"github.com/jar-work/go-quality/internal/lock"
	"github.com/jar-work/go-quality/internal/tools"
)

// Summary is the result of mutating one package: gremlins' counts and scores, plus what Run
// found out about a diff.
type Summary struct {
	Killed, Lived, NotCovered, TimedOut, NotViable, Skipped int
	Efficacy, MutantCoverage                                float64 // percentages

	// Unchanged: with a diff, nothing changed under the package since the ref, so gremlins did
	// not run.
	Unchanged bool
	// Expected is how many mutants gremlins must create on the lines changed since the ref.
	Expected int
}

// Empty reports a run that found no mutant at all, as when --diff selects no changed code.
func (s Summary) Empty() bool {
	return s.Killed+s.Lived+s.NotCovered+s.TimedOut == 0
}

// Mutants counts the mutants gremlins created and did not skip.
func (s Summary) Mutants() int {
	return s.Killed + s.Lived + s.NotCovered + s.TimedOut + s.NotViable
}

// Options are settings of one invocation that do not come from .quality.yaml.
type Options struct {
	Diff        string        // mutate only the lines changed since this git ref
	LockTimeout time.Duration // how long to wait for another run to finish; 0 waits forever
	LockDir     string        // directory of the lock file; empty means lock.DefaultDir()
}

// LockName is the machine-wide lock every mutation run takes, one package at a time.
const LockName = "mutation.lock"

// Taskpolicy runs a program with background QoS on macOS: efficiency cores only and throttled
// I/O, inherited by every child.
const Taskpolicy = "/usr/sbin/taskpolicy"

// Env is added to gremlins' environment. gremlins sizes each mutant's timeout from how long the
// tests take; tests served from the cache take ~0s and every mutant then times out. -p=2 caps
// how many packages go builds and tests at once.
var Env = []string{"GOFLAGS=-count=1 -p=2"}

// The machine Run adapts to; tests replace them.
var (
	goos            = runtime.GOOS
	taskpolicyPath  = Taskpolicy
	efficiencyCores = sysctlEfficiencyCores
)

// Run mutates pkg and returns gremlins' summary. Surviving mutants stream to out as they are
// found. It first takes the machine-wide mutation lock, so runs from different sessions or
// checkouts never overlap.
//
// With opts.Diff it refuses untracked Go files (gremlins cannot see them), does not run
// gremlins on a package with no change since the ref (Summary.Unchanged), and records in
// Summary.Expected how many mutants the changed lines must produce.
func Run(dir string, cfg config.Mutation, pkg config.MutationPackage, opts Options, out io.Writer) (Summary, error) {
	if out == nil {
		out = io.Discard
	}
	cmdDir, arg, err := Target(dir, pkg.Path, opts.Diff)
	if err != nil {
		return Summary{}, err
	}
	if opts.Diff != "" {
		// Before waiting for the lock: fail fast on untracked files, and do not wait at all
		// for a package with nothing to mutate.
		changed, err := checkDiff(cmdDir, opts.Diff)
		if err != nil || !changed {
			return Summary{Unchanged: err == nil}, err
		}
	}
	env := slices.Clone(Env)
	name, args := Command(goos, HasTaskpolicy(), Args(cfg, arg, opts.Diff))
	if name != "go" {
		env = append(env, LowPriorityEnv(efficiencyCores(), os.Environ())...)
	}
	holder := lock.Holder{PID: os.Getpid(), Dir: dir, Package: pkg.Path}
	if opts.Diff != "" {
		holder.Package += " (diff " + opts.Diff + ")"
	}
	files, release, err := acquire(opts, holder, out)
	if err != nil {
		return Summary{}, err
	}
	defer release()
	var expected int
	if opts.Diff != "" {
		// After the wait, which may be long: the tree gremlins mutates is the one checked.
		var cleanup func()
		if expected, env, cleanup, err = prepareDiff(cmdDir, opts.Diff, env); err != nil {
			return Summary{}, err
		}
		defer cleanup()
	}
	// gremlins inherits the locked files: if goquality dies, the lock stays held until gremlins
	// and its test processes exit too.
	output, _, err := execx.RunInheriting(files, cmdDir, env, out, name, args...)
	if err != nil {
		return Summary{}, err
	}
	s, err := ParseSummary(output)
	s.Expected = expected
	return s, err
}

// checkDiff refuses untracked Go files under pkgDir and reports whether anything changed there
// since ref.
func checkDiff(pkgDir, ref string) (bool, error) {
	untracked, err := Untracked(pkgDir)
	if err == nil && len(untracked) > 0 {
		err = fmt.Errorf("untracked Go files %s: --diff cannot see them; git add them (git add -N is enough) or run without --diff",
			strings.Join(untracked, ", "))
	}
	if err != nil {
		return false, err
	}
	return Changed(pkgDir, ref)
}

// prepareDiff checks the package again, counts the mutants its changed lines must produce, and
// returns gremlins' environment with the git wrapper first on PATH.
func prepareDiff(pkgDir, ref string, env []string) (expected int, withGit []string, cleanup func(), err error) {
	if _, err = checkDiff(pkgDir, ref); err != nil {
		return 0, nil, nil, err
	}
	if expected, err = Expected(pkgDir, ref, gitEnv(os.Environ())); err != nil {
		return 0, nil, nil, err
	}
	wrapperDir, err := os.MkdirTemp("", "goquality-git-")
	if err == nil {
		err = writeGitWrapper(wrapperDir, ref, os.Environ())
	}
	cleanup = func() { _ = os.RemoveAll(wrapperDir) }
	if err != nil {
		cleanup()
		return 0, nil, nil, err
	}
	path := "PATH=" + wrapperDir + string(os.PathListSeparator) + os.Getenv("PATH")
	return expected, append(env, path), cleanup, nil
}

// acquire takes the mutation lock and returns the files gremlins must inherit to keep it.
func acquire(opts Options, holder lock.Holder, out io.Writer) ([]*os.File, func(), error) {
	l, err := lock.Acquire(lock.Options{Dir: opts.LockDir, Name: LockName, Timeout: opts.LockTimeout, Out: out}, holder)
	if err != nil {
		return nil, nil, err
	}
	return []*os.File{l.File}, func() { _ = l.Release() }, nil
}

// Target returns the directory gremlins runs in and its package argument.
//
// gremlins v0.6.0 matches the file names of `git diff` (relative to the repository root)
// against file names relative to the mutated package, so with --diff on a package no mutant
// ever matched: all were SKIPPED and the run passed. With a diff, gremlins therefore runs from
// the package directory (where it runs git diff), gets the package as an absolute path, and
// finds first on its PATH a git wrapper that makes that diff relative to the package (see
// writeGitWrapper).
func Target(dir, pkgPath, diff string) (cmdDir, arg string, err error) {
	if diff == "" {
		return dir, pkgPath, nil
	}
	abs, err := filepath.Abs(filepath.Join(dir, pkgPath))
	return abs, abs, err
}

// Args are the arguments of `go` that run gremlins on path.
func Args(cfg config.Mutation, path, diff string) []string {
	// Do not pass --test-cpu: gremlins v0.6.0 hands it to the test binary as a raw "-cpu" flag,
	// the binary exits 2, and every mutant is reported KILLED: a false 100%.
	args := []string{"run", tools.Gremlins, "unleash",
		"--output-statuses", "l",
		"--timeout-coefficient", strconv.Itoa(cfg.TimeoutCoefficient),
		"--workers", strconv.Itoa(cfg.Workers),
	}
	if diff != "" {
		args = append(args, "--diff", diff)
	}
	return append(args, path)
}

// Command runs `go goArgs`, under taskpolicy -b on macOS when it is installed, so a heavy run
// leaves the performance cores to the user.
func Command(goos string, hasTaskpolicy bool, goArgs []string) (name string, args []string) {
	return Background(goos, hasTaskpolicy, "go", goArgs)
}

// Background runs program with args under taskpolicy -b on macOS when it is installed, and
// unchanged elsewhere.
func Background(goos string, hasTaskpolicy bool, program string, args []string) (string, []string) {
	if goos == "darwin" && hasTaskpolicy {
		return taskpolicyPath, append([]string{"-b", program}, args...)
	}
	return program, args
}

// HasTaskpolicy reports whether taskpolicy is installed.
func HasTaskpolicy() bool {
	_, err := os.Stat(taskpolicyPath)
	return err == nil
}

// EfficiencyCores is the number of efficiency cores of an Apple silicon Mac, 0 if unknown.
func EfficiencyCores() int { return efficiencyCores() }

// LowPriorityEnv sizes Go's parallelism to the efficiency cores taskpolicy -b confines the run
// to; Go would otherwise start one thread per core of the machine. It keeps a GOMAXPROCS the
// user set, and does nothing when the number of efficiency cores is unknown.
func LowPriorityEnv(eCores int, environ []string) []string {
	for _, kv := range environ {
		if strings.HasPrefix(kv, "GOMAXPROCS=") {
			return nil
		}
	}
	if eCores < 1 {
		return nil
	}
	return []string{"GOMAXPROCS=" + strconv.Itoa(eCores)}
}

// sysctlEfficiencyCores reads the number of efficiency cores of an Apple silicon Mac, 0 if
// unknown (an Intel Mac has no perflevel1).
func sysctlEfficiencyCores() int {
	output, code, err := execx.Run("", nil, nil, "sysctl", "-n", "hw.perflevel1.logicalcpu")
	n, convErr := strconv.Atoi(strings.TrimSpace(output))
	if err != nil || code != 0 || convErr != nil {
		return 0
	}
	return n
}

var (
	countsRe   = regexp.MustCompile(`Killed: (\d+), Lived: (\d+), Not covered: (\d+)`)
	timedOutRe = regexp.MustCompile(`Timed out: (\d+), Not viable: (\d+), Skipped: (\d+)`)
	efficacyRe = regexp.MustCompile(`Test efficacy: ([\d.]+)%`)
	mcoverRe   = regexp.MustCompile(`Mutator coverage: ([\d.]+)%`)
)

func ParseSummary(output string) (Summary, error) {
	counts := countsRe.FindStringSubmatch(output)
	timedOut := timedOutRe.FindStringSubmatch(output)
	efficacy := efficacyRe.FindStringSubmatch(output)
	mcover := mcoverRe.FindStringSubmatch(output)
	if counts == nil || timedOut == nil || efficacy == nil || mcover == nil {
		return Summary{}, fmt.Errorf("could not parse gremlins output")
	}
	var s Summary
	s.Killed, _ = strconv.Atoi(counts[1])
	s.Lived, _ = strconv.Atoi(counts[2])
	s.NotCovered, _ = strconv.Atoi(counts[3])
	s.TimedOut, _ = strconv.Atoi(timedOut[1])
	s.NotViable, _ = strconv.Atoi(timedOut[2])
	s.Skipped, _ = strconv.Atoi(timedOut[3])
	s.Efficacy, _ = strconv.ParseFloat(efficacy[1], 64)
	s.MutantCoverage, _ = strconv.ParseFloat(mcover[1], 64)
	return s, nil
}

// Evaluate returns the reasons a run fails (none means it passed) and suggestions that do not
// fail it. gremlins v0.6.0 exits 0 even below its own --threshold-* flags, so thresholds are
// enforced here.
func Evaluate(s Summary, pkg config.MutationPackage) (problems, suggestions []string) {
	tested := s.Killed + s.Lived
	switch {
	case tested == 0 && s.TimedOut == 0:
		problems = append(problems, "no mutant ran against a test: no test covers the mutated code, or the run is broken")
	case s.TimedOut > tested:
		problems = append(problems, fmt.Sprintf("%d of %d mutants timed out: the run is broken (cached tests or too short a timeout), not strict",
			s.TimedOut, tested+s.TimedOut))
	}
	if s.Efficacy < pkg.Efficacy {
		problems = append(problems, fmt.Sprintf("efficacy %.2f%% < %g%%", s.Efficacy, pkg.Efficacy))
	} else if s.Efficacy >= pkg.Efficacy+5 {
		suggestions = append(suggestions, fmt.Sprintf("efficacy is %.2f%%: raise %s's efficacy threshold (now %g) to keep it there", s.Efficacy, pkg.Path, pkg.Efficacy))
	}
	if s.MutantCoverage < pkg.MutantCoverage {
		problems = append(problems, fmt.Sprintf("mutant coverage %.2f%% < %g%%", s.MutantCoverage, pkg.MutantCoverage))
	} else if s.MutantCoverage >= pkg.MutantCoverage+5 {
		suggestions = append(suggestions, fmt.Sprintf("mutant coverage is %.2f%%: raise %s's mutant-coverage threshold (now %g)", s.MutantCoverage, pkg.Path, pkg.MutantCoverage))
	}
	return problems, suggestions
}
