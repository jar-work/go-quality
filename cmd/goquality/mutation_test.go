package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/jar-work/go-quality/internal/config"
	"github.com/jar-work/go-quality/internal/lock"
	"github.com/jar-work/go-quality/internal/mutation"
)

type mutationCall struct {
	pkg  config.MutationPackage
	opts mutation.Options
}

// fakeMutation replaces gremlins: it records each call and returns the summary set for the
// package's path (a zero summary when none is set).
func fakeMutation(t *testing.T, summaries map[string]mutation.Summary, err error) *[]mutationCall {
	t.Helper()
	var calls []mutationCall
	previous := runMutation
	runMutation = func(_ string, _ config.Mutation, pkg config.MutationPackage, opts mutation.Options, _ io.Writer) (mutation.Summary, error) {
		calls = append(calls, mutationCall{pkg, opts})
		return summaries[pkg.Path], err
	}
	t.Cleanup(func() { runMutation = previous })
	return &calls
}

const mutationConfig = offlineConfig + "mutation:\n  packages:\n    - {path: ./internal/a, efficacy: 90, mutant-coverage: 50}\n    - {path: ./internal/b, efficacy: 80, mutant-coverage: 50}\n"

var (
	good = mutation.Summary{Killed: 19, Lived: 1, Efficacy: 95, MutantCoverage: 80}
	weak = mutation.Summary{Killed: 5, Lived: 5, Efficacy: 50, MutantCoverage: 80}
)

func TestMutationPkgAndDiffReachGremlins(t *testing.T) {
	dir := newModule(t, mutationConfig)
	calls := fakeMutation(t, map[string]mutation.Summary{"./internal/a": good, "./other": weak}, nil)

	out, err := runIn(t, dir, "mutation", "--pkg", "internal/a", "--pkg", "./other", "--pkg", "example.com/sample/internal/a/",
		"--diff", "origin/main", "--lock-timeout", "2m")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	opts := mutation.Options{Diff: "origin/main", LockTimeout: 2 * time.Minute}
	want := []mutationCall{
		{config.MutationPackage{Path: "./internal/a", Efficacy: 90, MutantCoverage: 50}, opts},
		{config.MutationPackage{Path: "./other"}, opts},
	}
	if fmt.Sprint(*calls) != fmt.Sprint(want) {
		t.Fatalf("calls:\n got %+v\nwant %+v", *calls, want)
	}
	for _, want := range []string{
		"-- ./other (builds",
		"   report only: ./other is not in .quality.yaml, so its thresholds are not enforced",
		"   report only: efficacy 50.00%, mutant coverage 80.00% (killed 5, lived 5, not covered 0, timed out 0); add ./other to .quality.yaml to enforce thresholds",
		"Mutation: ok",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "report only: ./internal/a") {
		t.Errorf("a configured package was reported only:\n%s", out)
	}
}

func TestMutationPkgKeepsThresholds(t *testing.T) {
	dir := newModule(t, mutationConfig)
	calls := fakeMutation(t, map[string]mutation.Summary{"./internal/b": weak}, nil)
	out, err := runIn(t, dir, "mutation", "--pkg", "./internal/b")
	if !errors.Is(err, errFailed) || !strings.Contains(out, "FAILED: efficacy 50.00% < 80%") || !strings.Contains(out, "Mutation: FAILED") {
		t.Errorf("err = %v\n%s", err, out)
	}
	if len(*calls) != 1 || (*calls)[0].opts != (mutation.Options{}) {
		t.Errorf("calls = %+v", *calls)
	}
}

func TestMutationWithoutPkgRunsEveryConfiguredPackage(t *testing.T) {
	dir := newModule(t, mutationConfig)
	calls := fakeMutation(t, map[string]mutation.Summary{"./internal/a": good, "./internal/b": good}, nil)
	if out, err := runIn(t, dir, "mutation"); err != nil || len(*calls) != 2 || (*calls)[1].pkg.Path != "./internal/b" {
		t.Errorf("err = %v, calls = %+v\n%s", err, *calls, out)
	}
}

func TestReportOnlyWarnsButPasses(t *testing.T) {
	dir := newModule(t, mutationConfig)
	fakeMutation(t, map[string]mutation.Summary{"./untested": {NotCovered: 7}}, nil)
	out, err := runIn(t, dir, "mutation", "--pkg", "untested")
	if err != nil || !strings.Contains(out, "   warning: no mutant ran against a test") || !strings.Contains(out, "Mutation: ok") {
		t.Errorf("err = %v\n%s", err, out)
	}
}

func TestDiffWithNoChangedCodePasses(t *testing.T) {
	dir := newModule(t, mutationConfig)
	fakeMutation(t, nil, nil) // every package: no mutant at all
	out, err := runIn(t, dir, "mutation", "--diff", "HEAD")
	if err != nil || strings.Count(out, "no mutants in the lines changed since HEAD: nothing to check") != 2 {
		t.Errorf("err = %v\n%s", err, out)
	}
	// Without --diff, a run with no mutant is broken, not clean.
	if out, err := runIn(t, dir, "mutation"); !errors.Is(err, errFailed) {
		t.Errorf("empty run without --diff passed:\n%s", out)
	}
}

func TestCheckPassesLockTimeoutToMutation(t *testing.T) {
	dir := newModule(t, mutationConfig)
	calls := fakeMutation(t, map[string]mutation.Summary{"./internal/a": good, "./internal/b": good}, nil)
	out, err := runIn(t, dir, "check", "--skip", "arch,security,test,crap,specs", "--lock-timeout", "90s")
	if err != nil || len(*calls) != 2 || (*calls)[0].opts != (mutation.Options{LockTimeout: 90 * time.Second}) {
		t.Errorf("err = %v, calls = %+v\n%s", err, *calls, out)
	}
}

func TestLockTimeoutError(t *testing.T) {
	dir := newModule(t, mutationConfig)
	fakeMutation(t, nil, fmt.Errorf("%w /cache/mutation.lock after 1m0s: it is held by pid 7", lock.ErrTimeout))
	_, err := runIn(t, dir, "mutation", "--lock-timeout", "1m")
	if err == nil || !strings.Contains(err.Error(), "./internal/a: timed out waiting for the lock /cache/mutation.lock after 1m0s: it is held by pid 7 (run it again later, or raise --lock-timeout)") {
		t.Errorf("err = %v", err)
	}
	fakeMutation(t, nil, errors.New("go: not found"))
	if _, err := runIn(t, dir, "mutation"); err == nil || err.Error() != "./internal/a: go: not found" {
		t.Errorf("err = %v", err)
	}
}

func TestMutationFlags(t *testing.T) {
	dir := newModule(t, mutationConfig)
	calls := fakeMutation(t, nil, nil)
	out, err := runIn(t, dir, "mutation", "--help")
	if err != nil {
		t.Fatalf("--help: %v", err)
	}
	for _, want := range []string{"-pkg", "-diff", "-lock-timeout"} {
		if !strings.Contains(out, want) {
			t.Errorf("help lacks %s:\n%s", want, out)
		}
	}
	for _, args := range [][]string{{"mutation", "extra"}, {"mutation", "--lock-timeout", "soon"}, {"mutation", "--nope"}, {"crap", "extra"}} {
		if _, err := runIn(t, dir, args...); err == nil || errors.Is(err, errFailed) {
			t.Errorf("%v: err = %v", args, err)
		}
	}
	if len(*calls) != 0 {
		t.Errorf("mutation ran on bad flags: %+v", *calls)
	}
	if out, _ := runIn(t, dir, "help"); !strings.Contains(out, "--pkg <path>") || !strings.Contains(out, "Never run gremlins directly") {
		t.Errorf("usage:\n%s", out)
	}
}

func TestPackagePath(t *testing.T) {
	for name, want := range map[string]string{
		"internal/a":                    "./internal/a",
		"./internal/a/":                 "./internal/a",
		"example.com/sample/internal/a": "./internal/a",
		"example.com/sample":            ".",
		".":                             ".",
		"./":                            ".",
		"../sibling":                    "../sibling",
		"/abs/path":                     "/abs/path",
		"example.com/samplex":           "./example.com/samplex",
	} {
		if got := packagePath("example.com/sample", name); got != want {
			t.Errorf("packagePath(%q) = %q, want %q", name, got, want)
		}
	}
}
