package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
// package's path (a zero summary when none is set), and err for every package.
func fakeMutation(t *testing.T, summaries map[string]mutation.Summary, err error) *[]mutationCall {
	t.Helper()
	return fakeMutationErrs(t, summaries, map[string]error{"*": err})
}

// fakeMutationErrs is fakeMutation with an error per package path ("*" for any other).
func fakeMutationErrs(t *testing.T, summaries map[string]mutation.Summary, errs map[string]error) *[]mutationCall {
	t.Helper()
	var calls []mutationCall
	previous := runMutation
	runMutation = func(_ string, _ config.Mutation, pkg config.MutationPackage, opts mutation.Options, _ io.Writer) (mutation.Summary, error) {
		calls = append(calls, mutationCall{pkg, opts})
		err, ok := errs[pkg.Path]
		if !ok {
			err = errs["*"]
		}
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

// newMutationModule is newModule with the directories of the configured packages, an
// unconfigured ./other and an untested ./untested.
func newMutationModule(t *testing.T) string {
	t.Helper()
	dir := newModule(t, mutationConfig)
	for _, d := range []string{"internal/a", "internal/b", "other", "untested"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestMutationPkgAndDiffReachGremlins(t *testing.T) {
	dir := newMutationModule(t)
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
	dir := newMutationModule(t)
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
	dir := newMutationModule(t)
	calls := fakeMutation(t, map[string]mutation.Summary{"./internal/a": good, "./internal/b": good}, nil)
	if out, err := runIn(t, dir, "mutation"); err != nil || len(*calls) != 2 || (*calls)[1].pkg.Path != "./internal/b" {
		t.Errorf("err = %v, calls = %+v\n%s", err, *calls, out)
	}
}

func TestReportOnlyWarnsButPasses(t *testing.T) {
	dir := newMutationModule(t)
	fakeMutation(t, map[string]mutation.Summary{"./untested": {NotCovered: 7}}, nil)
	out, err := runIn(t, dir, "mutation", "--pkg", "untested")
	if err != nil || !strings.Contains(out, "   warning: no mutant ran against a test") {
		t.Errorf("err = %v\n%s", err, out)
	}
	// Nothing was judged: the verdict must not read as a pass.
	if !strings.Contains(out, "Mutation: report only (not judged)") || strings.Contains(out, "Mutation: ok") {
		t.Errorf("verdict:\n%s", out)
	}
}

func TestDiffOutcomes(t *testing.T) {
	dir := newMutationModule(t)
	cases := []struct {
		name    string
		summary mutation.Summary
		pkg     string
		want    string
		failed  bool
	}{
		{"unchanged package", mutation.Summary{Unchanged: true}, "./internal/a", "   no change under ./internal/a since HEAD: not mutated", false},
		{"changes without mutable code", mutation.Summary{Skipped: 4}, "./internal/a", "   no mutable code in the lines changed since HEAD: nothing to check", false},
		// The changed lines hold mutants gremlins did not create: the diff did not reach it.
		{"all skipped", mutation.Summary{Skipped: 6, Expected: 2}, "./internal/a", "   FAILED: gremlins created 0 of the 2 mutants on the lines changed since HEAD", true},
		{"some missed", mutation.Summary{Killed: 3, NotViable: 1, Efficacy: 100, MutantCoverage: 100, Expected: 6}, "./internal/a", "   FAILED: gremlins created 4 of the 6 mutants", true},
		{"all created", mutation.Summary{Killed: 3, NotViable: 1, Efficacy: 100, MutantCoverage: 100, Expected: 4}, "./internal/a", "Mutation: ok", false},
		{"report only warns", mutation.Summary{Skipped: 6, Expected: 2}, "./other", "   warning: gremlins created 0 of the 2 mutants", false},
		// "a: " + s: its one mutant does not compile, so there is nothing a test could catch.
		{"only not viable", mutation.Summary{NotViable: 1, Skipped: 5, Expected: 1}, "./internal/a", "   the mutants on the lines changed since HEAD do not compile (not viable): nothing to check", false},
		{"not viable and missed", mutation.Summary{NotViable: 1, Skipped: 5, Expected: 3}, "./internal/a", "   FAILED: gremlins created 1 of the 3 mutants", true},
		{"more than expected warns", mutation.Summary{Killed: 5, Efficacy: 100, MutantCoverage: 100, Expected: 3}, "./internal/a",
			"   warning: gremlins created 5 mutants where the lines changed since HEAD hold 3: a .gremlins.yaml enables extra mutators", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fakeMutation(t, map[string]mutation.Summary{c.pkg: c.summary}, nil)
			out, err := runIn(t, dir, "mutation", "--diff", "HEAD", "--pkg", c.pkg)
			if !strings.Contains(out, c.want) || errors.Is(err, errFailed) != c.failed {
				t.Errorf("err = %v, want failed %v; output lacks %q:\n%s", err, c.failed, c.want, out)
			}
		})
	}
	// Without --diff, a run with no mutant is broken, not clean.
	fakeMutation(t, nil, nil)
	if out, err := runIn(t, dir, "mutation"); !errors.Is(err, errFailed) {
		t.Errorf("empty run without --diff passed:\n%s", out)
	}
}

// A package that cannot run (untracked files with --diff, a git error) fails, and the other
// packages still run.
func TestMutationErrorFailsThePackageAndGoesOn(t *testing.T) {
	dir := newMutationModule(t)
	calls := fakeMutationErrs(t, map[string]mutation.Summary{"./internal/b": good},
		map[string]error{"./internal/a": errors.New("untracked Go files new.go: --diff cannot see them")})
	out, err := runIn(t, dir, "mutation", "--diff", "HEAD")
	if !errors.Is(err, errFailed) || len(*calls) != 2 || !strings.Contains(out, "   FAILED: untracked Go files new.go") || !strings.Contains(out, "Mutation: FAILED") {
		t.Errorf("err = %v, calls %d\n%s", err, len(*calls), out)
	}
}

func TestCheckPassesLockTimeoutToMutation(t *testing.T) {
	dir := newMutationModule(t)
	calls := fakeMutation(t, map[string]mutation.Summary{"./internal/a": good, "./internal/b": good}, nil)
	out, err := runIn(t, dir, "check", "--skip", "arch,security,test,crap,specs", "--lock-timeout", "90s")
	if err != nil || len(*calls) != 2 || (*calls)[0].opts != (mutation.Options{LockTimeout: 90 * time.Second}) {
		t.Errorf("err = %v, calls = %+v\n%s", err, *calls, out)
	}
}

func TestLockTimeoutError(t *testing.T) {
	dir := newMutationModule(t)
	timeout := fmt.Errorf("%w /cache/mutation.lock after 1m0s: it is held by pid 7", lock.ErrTimeout)
	// ./internal/a runs and fails; ./internal/b times out: both outcomes are reported.
	fakeMutationErrs(t, map[string]mutation.Summary{"./internal/a": weak}, map[string]error{"./internal/b": timeout})
	out, err := runIn(t, dir, "mutation", "--lock-timeout", "1m")
	if err == nil || !strings.Contains(err.Error(), "./internal/b: timed out waiting for the lock /cache/mutation.lock after 1m0s: it is held by pid 7 (run it again later, or raise --lock-timeout)") {
		t.Errorf("err = %v", err)
	}
	for _, want := range []string{"FAILED: efficacy 50.00% < 90%", "   not run: ./internal/b\n", "Mutation: FAILED"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestMutationFlags(t *testing.T) {
	dir := newMutationModule(t)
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
	for _, cmd := range []string{"arch", "security", "test", "specs"} {
		if out, err := runIn(t, dir, cmd, "-h"); err != nil || !strings.Contains(out, "Usage of "+cmd) {
			t.Errorf("%s -h: %v\n%s", cmd, err, out)
		}
	}
	for _, args := range [][]string{{"mutation", "extra"}, {"mutation", "--lock-timeout", "soon"}, {"mutation", "--nope"}, {"crap", "extra"}, {"arch", "extra"}} {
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
	dir := t.TempDir()
	for name, want := range map[string]string{
		"internal/a":                        "./internal/a",
		"./internal/a/":                     "./internal/a",
		"example.com/sample/internal/a":     "./internal/a",
		"example.com/sample":                ".",
		".":                                 ".",
		"./":                                ".",
		"example.com/samplex":               "./example.com/samplex",
		filepath.Join(dir, "internal", "a"): "./internal/a",
		dir:                                 ".",
	} {
		if got, err := packagePath("example.com/sample", dir, name); err != nil || got != want {
			t.Errorf("packagePath(%q) = %q, %v; want %q", name, got, err, want)
		}
	}
	for _, name := range []string{"./internal/...", "...", "../sibling", "/elsewhere/pkg", "internal/../../x"} {
		if got, err := packagePath("example.com/sample", dir, name); err == nil {
			t.Errorf("packagePath(%q) = %q, want an error", name, got)
		}
	}
}

// Naming a configured package by any spelling keeps its thresholds; names that would mutate it
// in report-only mode are refused.
func TestPkgCannotHideConfiguredPackages(t *testing.T) {
	dir := newMutationModule(t)
	fakeMutation(t, map[string]mutation.Summary{"./internal/b": weak}, nil)
	out, err := runIn(t, dir, "mutation", "--pkg", filepath.Join(dir, "internal", "b"))
	if !errors.Is(err, errFailed) || !strings.Contains(out, "FAILED: efficacy 50.00% < 80%") || strings.Contains(out, "report only") {
		t.Errorf("absolute path: %v\n%s", err, out)
	}
	for _, c := range []struct{ pkg, want string }{
		{"./internal", "--pkg ./internal contains configured packages (./internal/a, ./internal/b): name them with --pkg"},
		{".", "--pkg . contains configured packages"},
		{"./internal/...", "patterns are not supported"},
		{"./missing", "--pkg ./missing: not a directory of the module"},
		{"sample.go", "--pkg ./sample.go: not a directory of the module"},
		{"../x", "outside the module"},
	} {
		calls := fakeMutation(t, nil, nil)
		if _, err := runIn(t, dir, "mutation", "--pkg", c.pkg); err == nil || !strings.Contains(err.Error(), c.want) || len(*calls) > 0 {
			t.Errorf("--pkg %s: err = %v, %d runs; want %q", c.pkg, err, len(*calls), c.want)
		}
	}
}
