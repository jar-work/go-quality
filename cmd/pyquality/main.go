// Command pyquality runs a Python project's quality gate: formatting, lint, type checking,
// suppressions, security checks, tests with coverage, coverage of the changed lines, CRAP and
// mutation testing. Run it from the project root (where pyproject.toml or requirements.txt is);
// it reads .quality.yaml and runs the tools from the project's virtualenv.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/jar-work/go-quality/internal/config"
	"github.com/jar-work/go-quality/internal/mutmut"
	"github.com/jar-work/go-quality/internal/pyanalysis"
	"github.com/jar-work/go-quality/internal/python"
	"github.com/jar-work/go-quality/internal/shared"
)

const usage = `usage: pyquality <command> [flags]

commands:
  check         run every check below, in this order (--skip lint,security,... to leave some out;
                  --diff <ref> for coverage and mutation; --lock-timeout as in mutation)
  format        ruff format --check: the code is formatted as ruff formats it
  lint          ruff check with the project's configuration, against the baseline
  typecheck     mypy with the project's configuration on source.include, against the baseline
  suppressions  # type: ignore, # noqa, # pragma: no cover, # nosec, # pragma: no mutate,
                # pyright: ignore, # mypy: ignore-errors, # mypy: disable-error-code, explicit
                Any and typing.cast in the source, against the baseline
                  (lint, typecheck and suppressions take these two flags)
                  --update-baseline  record what was fixed; refuses to add entries
                  --init-baseline    create the baseline when adopting pyquality (fails if one exists)
  security      osv-scanner on the packages installed in the virtualenv, ruff's security rules
                (S) whatever the project's configuration says, gitleaks, hadolint, trivy and
                Dockerfiles that copy the whole build context
  test          pytest under coverage (data in the virtualenv's .cache/pyquality)
  coverage      share of the lines changed since --diff <ref> that the tests ran, against
                coverage.changed-lines (runs the tests first); without --diff only the total
  crap          CRAP per function against the baseline (runs the tests first)
                  --update-baseline  record improvements; refuses to add or raise entries
                  --init-baseline    create the baseline when adopting pyquality (fails if one exists)
  mutation      mutmut on each configured target, against its own thresholds, in a copy of the
                project. One mutation runs at a time on the machine (Go, TypeScript or Python):
                runs from other sessions wait for a global lock. Tests marked "db" never run.
                  --target <path>       only this directory or file (repeatable); one not in
                                        .quality.yaml is reported without failing on thresholds
                  --diff <ref>          only the functions changed since this git ref (and
                                        untracked files)
                  --lock-timeout <dur>  give up after waiting this long for the lock (default 0:
                                        wait forever), e.g. 30m

The tools run as <python> -m <tool>, with python: from .quality.yaml (default .venv/bin/python).
Never run mutmut directly: use pyquality mutation --target/--diff.
`

// errFailed marks a check that ran and failed, as opposed to one that could not run.
var errFailed = shared.ErrFailed

type gate struct {
	dir string
	cfg config.Py
	out io.Writer

	// Read once per run, by the first check that needs them.
	python   string
	packages *python.Packages
	analysis *pyanalysis.Result
	warned   map[string]bool
}

func main() {
	dir, err := os.Getwd()
	if err == nil {
		err = run(dir, os.Args[1:], os.Stdout)
	}
	if err != nil {
		if !errors.Is(err, errFailed) {
			fmt.Fprintln(os.Stderr, "pyquality:", err)
		}
		os.Exit(1)
	}
}

func run(dir string, args []string, out io.Writer) error {
	if len(args) == 0 || slices.Contains([]string{"help", "-h", "--help"}, args[0]) {
		fmt.Fprint(out, usage)
		return nil
	}
	if err := config.PyProjectRoot(dir); err != nil {
		return err
	}
	cfg, err := config.LoadPy(dir)
	if err != nil {
		return err
	}
	g := &gate{dir: dir, cfg: cfg, out: out, warned: map[string]bool{}}

	commands := map[string]func([]string) error{
		"check":        g.checkCommand,
		"format":       shared.NoFlags(out, "format", g.format),
		"lint":         g.baselineCommand("lint", g.lintBaseline, g.lintFindings, g.lint),
		"typecheck":    g.baselineCommand("typecheck", g.typecheckBaseline, g.typecheckFindings, g.typecheck),
		"suppressions": g.baselineCommand("suppressions", g.suppressionsBaseline, g.suppressionFindings, g.suppressions),
		"security":     shared.NoFlags(out, "security", g.security),
		"test":         shared.NoFlags(out, "test", g.test),
		"coverage":     g.coverageCommand,
		"crap":         g.crapCommand,
		"mutation":     g.mutationCommand,
	}
	command, ok := commands[args[0]]
	if !ok {
		return fmt.Errorf("unknown command %q\n\n%s", args[0], usage)
	}
	if err := command(args[1:]); !errors.Is(err, shared.ErrHelp) {
		return err
	}
	return nil
}

func (g *gate) parseFlags(fs *flag.FlagSet, args []string) error {
	return shared.ParseFlags(g.out, fs, args)
}

func (g *gate) checkCommand(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	skip := fs.String("skip", "", "comma-separated checks to leave out")
	diff := fs.String("diff", "", "coverage and mutation: only what changed since this git ref")
	lockTimeout := fs.Duration("lock-timeout", 0, "mutation: give up after waiting this long for the global lock (0 waits forever)")
	if err := g.parseFlags(fs, args); err != nil {
		return err
	}
	if err := checkDiff(fs, *diff); err != nil {
		return err
	}
	opts := mutmut.Options{Diff: *diff, LockTimeout: *lockTimeout}
	return shared.RunSteps(g.out, []shared.Step{
		{Name: "format", Run: g.format},
		{Name: "lint", Run: g.lint},
		{Name: "typecheck", Run: g.typecheck},
		{Name: "suppressions", Run: g.suppressions},
		{Name: "security", Run: g.security},
		{Name: "test", Run: g.test},
		// Both read the report the tests write: with test skipped it may be stale.
		{Name: "coverage", Run: func() error { return g.coverage(*diff) }, After: "test", Reason: "tests failed", NotRun: "tests not run"},
		{Name: "crap", Run: g.crap, After: "test", Reason: "tests failed", NotRun: "tests not run"},
		{Name: "mutation", Run: func() error { return g.mutation(nil, opts) }},
	}, strings.Split(*skip, ","))
}

// checkDiff refuses a --diff given with an empty value: from an unset shell variable, it would
// turn a check of the changed lines into a run that measures none of them and passes.
func checkDiff(fs *flag.FlagSet, diff string) error {
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == "diff" })
	if given && strings.TrimSpace(diff) == "" {
		return errors.New("--diff needs a ref")
	}
	return nil
}

// baselineFlags parses --update-baseline and --init-baseline, which exclude each other.
func (g *gate) baselineFlags(name string, args []string) (update, initialize bool, err error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	u := fs.Bool("update-baseline", false, "record improvements in the baseline")
	i := fs.Bool("init-baseline", false, "create the baseline from the current code")
	if err := g.parseFlags(fs, args); err != nil {
		return false, false, err
	}
	if *u && *i {
		return false, false, errors.New("--update-baseline and --init-baseline exclude each other")
	}
	return *u, *i, nil
}

// baselineCommand runs a check whose baseline is generated from the code: lint, typecheck and
// suppressions.
func (g *gate) baselineCommand(name string, baseline func() shared.Baseline, found func() (findingList, error), check func() error) func([]string) error {
	return func(args []string) error {
		update, initialize, err := g.baselineFlags(name, args)
		if err != nil || (!update && !initialize) {
			if err != nil {
				return err
			}
			return check()
		}
		f, err := found()
		if err != nil {
			return err
		}
		if initialize {
			return baseline().Init(f)
		}
		return baseline().Update(f)
	}
}

func (g *gate) crapCommand(args []string) error {
	update, initialize, err := g.baselineFlags("crap", args)
	if err != nil {
		return err
	}
	if err := g.test(); err != nil {
		return err
	}
	switch {
	case initialize:
		return g.crapWith(shared.Crap.Init)
	case update:
		return g.crapWith(shared.Crap.Update)
	}
	return g.crap()
}

func (g *gate) coverageCommand(args []string) error {
	fs := flag.NewFlagSet("coverage", flag.ContinueOnError)
	diff := fs.String("diff", "", "measure the lines changed since this git ref, and untracked files")
	if err := g.parseFlags(fs, args); err != nil {
		return err
	}
	if err := checkDiff(fs, *diff); err != nil {
		return err
	}
	if err := g.test(); err != nil {
		return err
	}
	return g.coverage(*diff)
}

func (g *gate) mutationCommand(args []string) error {
	fs := flag.NewFlagSet("mutation", flag.ContinueOnError)
	var targets shared.StringList
	fs.Var(&targets, "target", "mutate only this directory or file (repeatable); one not in .quality.yaml is reported without failing on thresholds")
	diff := fs.String("diff", "", "mutate only the functions changed since this git ref, and untracked files")
	lockTimeout := fs.Duration("lock-timeout", 0, "give up after waiting this long for the global mutation lock (0 waits forever)")
	if err := g.parseFlags(fs, args); err != nil {
		return err
	}
	if err := checkDiff(fs, *diff); err != nil {
		return err
	}
	return g.mutation(targets, mutmut.Options{Diff: *diff, LockTimeout: *lockTimeout})
}
