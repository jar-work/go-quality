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

type Summary struct {
	Killed, Lived, NotCovered, TimedOut int
	Efficacy, MutantCoverage            float64 // percentages
}

// Empty reports a run that found no mutant at all, as when --diff selects no changed code.
func (s Summary) Empty() bool {
	return s.Killed+s.Lived+s.NotCovered+s.TimedOut == 0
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

// Run mutates pkg and returns gremlins' summary. Surviving mutants stream to out as they are
// found. It first takes the machine-wide mutation lock, so runs from different sessions or
// checkouts take turns package by package instead of overloading the machine. With
// opts.Diff, a package with no change since that ref is not run at all and returns an empty
// summary.
func Run(dir string, cfg config.Mutation, pkg config.MutationPackage, opts Options, out io.Writer) (Summary, error) {
	cmdDir, arg, env, err := Target(dir, pkg.Path, opts.Diff)
	if err != nil {
		return Summary{}, err
	}
	if opts.Diff != "" {
		changed, err := Changed(cmdDir, opts.Diff)
		if err != nil || !changed {
			return Summary{}, err
		}
	}
	holder := lock.Holder{PID: os.Getpid(), Dir: dir, Package: pkg.Path}
	if opts.Diff != "" {
		holder.Package += " (diff " + opts.Diff + ")"
	}
	l, err := lock.Acquire(lock.Options{Dir: opts.LockDir, Name: LockName, Timeout: opts.LockTimeout, Out: out}, holder)
	if err != nil {
		return Summary{}, err
	}
	defer l.Release()
	_, statErr := os.Stat(Taskpolicy)
	name, args := Command(runtime.GOOS, statErr == nil, Args(cfg, arg, opts.Diff))
	// gremlins inherits the locked file: if goquality dies, the lock stays held until gremlins
	// and its test processes exit too.
	output, _, err := execx.RunInheriting([]*os.File{l.File}, cmdDir, env, out, name, args...)
	if err != nil {
		return Summary{}, err
	}
	return ParseSummary(output)
}

// relativeDiff makes git print diff paths relative to the directory it runs in.
var relativeDiff = []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=diff.relative", "GIT_CONFIG_VALUE_0=true"}

// Target returns the directory gremlins runs in, its package argument and the environment it
// needs on top of the current one.
//
// gremlins v0.6.0 matches the file names of `git diff` (relative to the repository root)
// against file names relative to the mutated package, so with --diff on a package no mutant
// ever matched: all were SKIPPED and the run passed. With a diff, gremlins therefore runs from
// the package directory (where it runs git diff) with git's diff.relative set, so git prints
// names relative to the package, and gets the package as an absolute path.
func Target(dir, pkgPath, diff string) (cmdDir, arg string, env []string, err error) {
	if diff == "" {
		return dir, pkgPath, Env, nil
	}
	abs, err := filepath.Abs(filepath.Join(dir, pkgPath))
	return abs, abs, append(slices.Clone(Env), relativeDiff...), err
}

// Changed reports whether git sees changes under pkgDir since the merge base with ref, as
// gremlins --diff does. It matters because gremlins mutates every line when the diff is empty.
func Changed(pkgDir, ref string) (bool, error) {
	output, code, err := execx.Run(pkgDir, nil, nil, "git", "diff", "--merge-base", "--quiet", ref, "--", ".")
	switch {
	case err != nil:
		return false, err
	case code > 1:
		return false, fmt.Errorf("git diff --merge-base %s failed: %s", ref, strings.TrimSpace(output))
	}
	return code == 1, nil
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
	if goos == "darwin" && hasTaskpolicy {
		return Taskpolicy, append([]string{"-b", "go"}, goArgs...)
	}
	return "go", goArgs
}

var (
	countsRe   = regexp.MustCompile(`Killed: (\d+), Lived: (\d+), Not covered: (\d+)`)
	timedOutRe = regexp.MustCompile(`Timed out: (\d+)`)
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
