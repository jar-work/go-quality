package main

import (
	"fmt"
	"io"

	"github.com/jar-work/go-quality/internal/config"
	"github.com/jar-work/go-quality/internal/crap"
	"github.com/jar-work/go-quality/internal/findings"
	"github.com/jar-work/go-quality/internal/mutation"
)

// reportFindings prints findings missing from the baseline and baseline entries no longer found.
// It returns whether the check passed.
func reportFindings(out io.Writer, name string, found []findings.Finding, baseline map[string]int, baselinePath string) bool {
	unexpected, fixed := findings.Compare(found, baseline)
	for _, f := range unexpected {
		fmt.Fprintln(out, "NEW  ", f.Text)
	}
	for _, key := range fixed {
		fmt.Fprintf(out, "FIXED  %s: remove it from %s\n", key, baselinePath)
	}
	if len(unexpected) > 0 {
		fmt.Fprintf(out, "%s: new findings. Fix them; do not add them to the baseline.\n", name)
		return false
	}
	fmt.Fprintf(out, "%s: ok\n", name)
	return true
}

func reportGitleaks(out io.Writer, ok bool) {
	if ok {
		fmt.Fprintln(out, "gitleaks: ok")
		return
	}
	fmt.Fprintln(out, "gitleaks: a secret was committed. Remove it, rotate it, and never add it to the baseline.")
}

// reportCrap prints a CRAP report. withImproved adds the hint to record improvements, which an
// update has just done.
func reportCrap(out io.Writer, r crap.Report, withImproved bool) {
	for _, line := range r.New {
		fmt.Fprintln(out, "NEW       ", line)
	}
	for _, line := range r.Worse {
		fmt.Fprintln(out, "WORSE     ", line)
	}
	if withImproved {
		for _, line := range r.Improved {
			fmt.Fprintln(out, "IMPROVED  ", line+": record it with goquality crap --update-baseline")
		}
	}
	if r.Failed() {
		fmt.Fprintln(out, "Simplify these functions or add tests. The baseline cannot absorb new or worse entries.")
	}
}

// reportMutation prints why a package's run failed and how to tighten its thresholds. It returns
// whether the run failed.
func reportMutation(out io.Writer, s mutation.Summary, pkg config.MutationPackage) bool {
	problems, suggestions := mutation.Evaluate(s, pkg)
	for _, p := range problems {
		fmt.Fprintln(out, "   FAILED:", p)
	}
	for _, s := range suggestions {
		fmt.Fprintln(out, "   note:", s)
	}
	if len(problems) > 0 {
		fmt.Fprintln(out, "   LIVED mutants are behaviors no test verifies.")
	}
	return len(problems) > 0
}

// reportTarget judges one package's run and returns whether it failed. A report-only package
// (not in .quality.yaml) never fails: what would have failed it is shown as a warning.
//
// With a diff, a package that did not change since the ref was not mutated and passes, and so
// does one whose changed lines hold no mutable code. A run that produced fewer mutants than the
// changed lines hold means the diff did not reach gremlins: it fails, or warns when report-only.
func reportTarget(out io.Writer, s mutation.Summary, t mutationTarget, diff string) bool {
	diffFailed := false
	if diff != "" {
		done, failed := reportDiff(out, s, t, diff)
		if done {
			return failed
		}
		diffFailed = failed
	}
	if !t.reportOnly {
		return reportMutation(out, s, t.pkg) || diffFailed
	}
	problems, _ := mutation.Evaluate(s, t.pkg)
	for _, p := range problems {
		fmt.Fprintln(out, "   warning:", p)
	}
	fmt.Fprintf(out, "   report only: efficacy %.2f%%, mutant coverage %.2f%% (killed %d, lived %d, not covered %d, timed out %d); add %s to %s to enforce thresholds\n",
		s.Efficacy, s.MutantCoverage, s.Killed, s.Lived, s.NotCovered, s.TimedOut, t.pkg.Path, config.FileName)
	return false
}

// reportDiff handles the outcomes particular to --diff. done means the package's verdict is
// settled; otherwise failed is added to the usual evaluation.
func reportDiff(out io.Writer, s mutation.Summary, t mutationTarget, diff string) (done, failed bool) {
	switch {
	case s.Unchanged:
		fmt.Fprintf(out, "   no change under %s since %s: not mutated\n", t.pkg.Path, diff)
		return true, false
	case s.Mutants() < s.Expected:
		label := "FAILED:"
		if t.reportOnly {
			label = "warning:"
		}
		fmt.Fprintf(out, "   %s gremlins created %d of the %d mutants on the lines changed since %s: --diff did not reach the rest, "+
			"or a .gremlins.yaml disables default mutators or excludes files (exclude-files); run without --diff\n",
			label, s.Mutants(), s.Expected, diff)
		return false, !t.reportOnly
	case s.Mutants() > s.Expected:
		// Not a failure: a .gremlins.yaml may enable extra mutators. Mutating outside the diff
		// costs time, but every mutant is still judged.
		fmt.Fprintf(out, "   warning: gremlins created %d mutants where the lines changed since %s hold %d: "+
			"a .gremlins.yaml enables extra mutators, or gremlins mutated outside the diff\n", s.Mutants(), diff, s.Expected)
	}
	switch {
	case s.Empty() && s.Expected == 0:
		fmt.Fprintf(out, "   no mutable code in the lines changed since %s: nothing to check\n", diff)
		return true, false
	case s.Empty() && s.NotViable > 0:
		// "a: " + s, say: its only mutant (-) does not compile. No test can tell it apart.
		fmt.Fprintf(out, "   the mutants on the lines changed since %s do not compile (not viable): nothing to check\n", diff)
		return true, false
	}
	return false, false
}
