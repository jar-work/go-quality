package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/jar-work/go-quality/internal/config"
	"github.com/jar-work/go-quality/internal/lock"
	"github.com/jar-work/go-quality/internal/mutation"
	"github.com/jar-work/go-quality/internal/mutmut"
	"github.com/jar-work/go-quality/internal/pyanalysis"
	"github.com/jar-work/go-quality/internal/shared"
	"github.com/jar-work/go-quality/internal/tssource"
)

// runMutmut mutates one target; tests replace it to see what would reach mutmut.
var runMutmut = mutmut.Run

// mutationTarget is a directory or file to mutate. One named with --target that is not in
// .quality.yaml has no thresholds: its run is reported, not judged.
type mutationTarget struct {
	cfg        config.MutationPackage
	path       string // cfg.Path relative to the project, slash-separated
	reportOnly bool
}

// mutationTargets returns the configured targets, or only those named (by --target) when any are.
// A named path that is not configured but contains configured targets is refused: mutating it
// in report-only mode would hide their failures.
func mutationTargets(cfg config.PyMutation, dir string, named []string) ([]mutationTarget, error) {
	var configured []mutationTarget
	for _, t := range cfg.Targets {
		path, err := projectPath(dir, t.Path)
		if err != nil {
			return nil, fmt.Errorf("%s: mutation target %w", config.FileName, err)
		}
		configured = append(configured, mutationTarget{cfg: t, path: path})
	}
	if len(named) == 0 {
		return configured, nil
	}
	var targets []mutationTarget
	seen := map[string]bool{}
	for _, name := range named {
		path, err := projectPath(dir, name)
		if err != nil {
			return nil, fmt.Errorf("--target %w", err)
		}
		if seen[path] {
			continue
		}
		seen[path] = true
		t, err := namedTarget(configured, dir, path)
		if err != nil {
			return nil, err
		}
		targets = append(targets, t)
	}
	return targets, nil
}

func namedTarget(configured []mutationTarget, dir, path string) (mutationTarget, error) {
	var inside []string
	for _, c := range configured {
		switch {
		case c.path == path:
			return c, nil
		case path == "." || strings.HasPrefix(c.path, path+"/"):
			inside = append(inside, c.path)
		}
	}
	if len(inside) > 0 {
		return mutationTarget{}, fmt.Errorf("--target %s contains configured targets (%s): name them with --target so their thresholds apply",
			path, strings.Join(inside, ", "))
	}
	if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(path))); err != nil {
		return mutationTarget{}, fmt.Errorf("--target %s: not a file or directory of the project", path)
	}
	return mutationTarget{cfg: config.MutationPackage{Path: path}, path: path, reportOnly: true}, nil
}

func (g *gate) mutation(named []string, opts mutmut.Options) error {
	targets, err := mutationTargets(g.cfg.Mutation, g.dir, named)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		fmt.Fprintln(g.out, "Mutation: no targets configured (skipped)")
		return nil
	}
	py, err := g.tool("mutmut")
	if err == nil {
		_, err = g.tool("pytest")
	}
	if err != nil {
		return err
	}
	sources, err := g.sources()
	if err != nil {
		return err
	}
	analysis, err := g.analyzed()
	if err != nil {
		return err
	}
	failed, judged := false, false
	for i, t := range targets {
		fmt.Fprintf(g.out, "-- %s (tests every mutant, this takes a few minutes)\n", t.path)
		if t.reportOnly {
			fmt.Fprintf(g.out, "   report only: %s is not in %s, so its thresholds are not enforced\n", t.path, config.FileName)
		}
		judged = judged || !t.reportOnly
		files := tssource.Under(sources, t.path)
		subset := map[string]pyanalysis.File{}
		for _, f := range files {
			subset[f] = analysis.Files[f]
		}
		res, err := runMutmut(g.dir, py, g.cfg.Mutation, t.cfg, files, subset, opts, g.out)
		if errors.Is(err, lock.ErrTimeout) {
			// Report what already ran, then the timeout.
			for _, rest := range targets[i:] {
				fmt.Fprintf(g.out, "   not run: %s\n", rest.path)
			}
			fmt.Fprintln(g.out, "Mutation: FAILED")
			return fmt.Errorf("%s: %w (run it again later, or raise --lock-timeout)", t.path, err)
		}
		if err != nil {
			fmt.Fprintln(g.out, "   FAILED:", err)
			failed = true
			continue
		}
		failed = reportTarget(g.out, res, t, opts.Diff) || failed
	}
	if !failed && !judged {
		fmt.Fprintln(g.out, "Mutation: report only (not judged)")
		return nil
	}
	return shared.Verdict(g.out, "Mutation", failed)
}

// reportTarget prints one target's run and returns whether it failed. A report-only target
// never fails: what would have failed it is shown as a warning.
func reportTarget(out io.Writer, res mutmut.Result, t mutationTarget, diff string) bool {
	s := res.Summary
	if diff != "" && res.Unchanged {
		fmt.Fprintf(out, "   no change under %s since %s: not mutated\n", t.path, diff)
		return false
	}
	for _, n := range res.NotMutated {
		fmt.Fprintln(out, "   "+n)
	}
	if diff != "" && s.Empty() && len(res.Problems) == 0 {
		fmt.Fprintf(out, "   no function mutmut mutates changed since %s: nothing to check\n", diff)
		return false
	}
	for _, m := range res.Survived {
		fmt.Fprintln(out, "   SURVIVED     ", m)
	}
	for _, u := range mutmut.Uncovered(res.NoCoverage) {
		fmt.Fprintln(out, "   NO COVERAGE  ", u)
	}
	for _, w := range res.Warnings {
		fmt.Fprintln(out, "   warning:", w)
	}
	fmt.Fprintf(out, "   killed %d, survived %d, no coverage %d, timed out %d, caught by type check %d, skipped %d: efficacy %.2f%%, mutant coverage %.2f%%\n",
		s.Killed, s.Lived, s.NotCovered, s.TimedOut, s.NotViable, s.Skipped, s.Efficacy, s.MutantCoverage)
	problems := res.Problems
	var suggestions []string
	if !res.Nothing {
		// Thresholds judge mutants; with none to run their verdict would blame the tests.
		var evaluated []string
		evaluated, suggestions = mutation.Evaluate(s, t.cfg)
		problems = append(problems, evaluated...)
	}
	if t.reportOnly {
		for _, p := range problems {
			fmt.Fprintln(out, "   warning:", p)
		}
		fmt.Fprintf(out, "   report only: add %s to %s to enforce thresholds\n", t.path, config.FileName)
		return false
	}
	for _, p := range problems {
		fmt.Fprintln(out, "   FAILED:", p)
	}
	for _, sg := range suggestions {
		fmt.Fprintln(out, "   note:", sg)
	}
	if len(problems) > 0 {
		fmt.Fprintln(out, "   SURVIVED mutants are behaviors no test verifies; NO COVERAGE ones are code no test runs.")
	}
	return len(problems) > 0
}
