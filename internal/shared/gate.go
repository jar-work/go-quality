// Package shared holds what goquality and tsquality share around their checks: running steps,
// verdicts, flag parsing, reports against baselines, the CRAP baseline workflow and the
// language-independent security checks (gitleaks, hadolint, trivy, dockerignore).
package shared

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
)

// ErrFailed marks a check that ran and failed, as opposed to one that could not run.
var ErrFailed = errors.New("failed")

// ErrHelp stops a command after it printed its flags for -h.
var ErrHelp = errors.New("help shown")

// Verdict prints "<name>: ok" or "<name>: FAILED" and returns ErrFailed for the latter.
func Verdict(out io.Writer, name string, failed bool) error {
	if failed {
		fmt.Fprintf(out, "%s: FAILED\n", name)
		return ErrFailed
	}
	fmt.Fprintf(out, "%s: ok\n", name)
	return nil
}

// ParseFlags parses a command's flags. After -h it returns ErrHelp, which callers turn into
// success.
func ParseFlags(out io.Writer, fs *flag.FlagSet, args []string) error {
	fs.SetOutput(out)
	err := fs.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return ErrHelp
	case err != nil:
		return err
	case fs.NArg() > 0:
		return fmt.Errorf("unexpected arguments %v", fs.Args())
	}
	return nil
}

// NoFlags runs a command that takes no flags or arguments, answering -h like the others.
func NoFlags(out io.Writer, name string, check func() error) func([]string) error {
	return func(args []string) error {
		if err := ParseFlags(out, flag.NewFlagSet(name, flag.ContinueOnError), args); err != nil {
			return err
		}
		return check()
	}
}

// StringList is a repeatable string flag.
type StringList []string

func (l *StringList) String() string     { return strings.Join(*l, ",") }
func (l *StringList) Set(v string) error { *l = append(*l, v); return nil }

// Step is one check of a `check` run.
type Step struct {
	Name string
	Run  func() error
	// After names a step whose failure skips this one, as crap reads what test produced;
	// Reason says why in the output ("tests failed").
	After, Reason string
	// NotRun, when set, also skips this step when After is in the skip list, and says why
	// ("tests not run"): what After would have produced may be stale.
	NotRun string
}

// RunSteps runs every step not in skip, even after one fails, so a single run shows all that
// needs fixing. It prints the overall verdict and returns ErrFailed when any step failed.
func RunSteps(out io.Writer, steps []Step, skip []string) error {
	var failed []string
	for _, step := range steps {
		notRun := step.NotRun != "" && slices.Contains(skip, step.After)
		switch {
		case slices.Contains(skip, step.Name):
			fmt.Fprintf(out, "\n== %s (skipped)\n", step.Name)
		case step.After != "" && slices.Contains(failed, step.After):
			fmt.Fprintf(out, "\n== %s (skipped: %s)\n", step.Name, step.Reason)
		case notRun:
			fmt.Fprintf(out, "\n== %s (skipped: %s)\n", step.Name, step.NotRun)
		default:
			fmt.Fprintf(out, "\n== %s\n", step.Name)
			if err := step.Run(); err != nil {
				if !errors.Is(err, ErrFailed) {
					fmt.Fprintln(out, "error:", err)
				}
				failed = append(failed, step.Name)
			}
		}
	}
	if len(failed) > 0 {
		fmt.Fprintf(out, "\nQuality: FAILED (%s)\n", strings.Join(failed, ", "))
		return ErrFailed
	}
	fmt.Fprintln(out, "\nQuality: ok")
	return nil
}
