// Command tsquality runs a TypeScript project's quality gate: type checking, suppressions,
// security checks, tests with coverage, CRAP and mutation testing. Run it from the project root
// (where package.json is); it reads .quality.yaml.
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
	"github.com/jar-work/go-quality/internal/shared"
	"github.com/jar-work/go-quality/internal/stryker"
	"github.com/jar-work/go-quality/internal/tsanalysis"
)

const usage = `usage: tsquality <command> [flags]

commands:
  check         run every check below, in this order (--skip typecheck,security,... to leave some
                  out; --lock-timeout as in mutation)
  typecheck     tsc -b --noEmit with the project's TypeScript
  suppressions  explicit any, double casts (as unknown as), @ts-ignore, @ts-expect-error,
                @ts-nocheck and eslint-disable in the source, against the baseline
                  --update-baseline  record removed suppressions; refuses to add entries
                  --init-baseline    create the baseline when adopting tsquality (fails if one exists)
  security      osv-scanner on the lockfile, unsafe code patterns, gitleaks, hadolint, trivy and
                Dockerfiles that copy the whole build context
  test          vitest run with coverage (writes ` + coverFile + `)
  crap          CRAP per function against the baseline (runs the tests first)
                  --update-baseline  record improvements; refuses to add or raise entries
                  --init-baseline    create the baseline when adopting tsquality (fails if one exists)
  mutation      Stryker on each configured target, against its own thresholds. One mutation runs
                at a time on the machine (Go or TypeScript): runs from other sessions wait for a
                global lock.
                  --target <path>       only this directory or file (repeatable); one not in
                                        .quality.yaml is reported without failing on thresholds
                  --diff <ref>          only the lines changed since this git ref (and untracked files)
                  --lock-timeout <dur>  give up after waiting this long for the lock (default 0:
                                        wait forever), e.g. 30m

Never run Stryker directly: use tsquality mutation --target/--diff.
`

// errFailed marks a check that ran and failed, as opposed to one that could not run.
var errFailed = shared.ErrFailed

type gate struct {
	dir string
	cfg config.TS
	out io.Writer

	analysis *tsanalysis.Result // read once per run, by the first check that needs it
}

func main() {
	dir, err := os.Getwd()
	if err == nil {
		err = run(dir, os.Args[1:], os.Stdout)
	}
	if err != nil {
		if !errors.Is(err, errFailed) {
			fmt.Fprintln(os.Stderr, "tsquality:", err)
		}
		os.Exit(1)
	}
}

func run(dir string, args []string, out io.Writer) error {
	if len(args) == 0 || slices.Contains([]string{"help", "-h", "--help"}, args[0]) {
		fmt.Fprint(out, usage)
		return nil
	}
	if err := config.ProjectRoot(dir); err != nil {
		return err
	}
	cfg, err := config.LoadTS(dir)
	if err != nil {
		return err
	}
	g := &gate{dir: dir, cfg: cfg, out: out}

	commands := map[string]func([]string) error{
		"check":        g.checkCommand,
		"typecheck":    shared.NoFlags(out, "typecheck", g.typecheck),
		"suppressions": g.suppressionsCommand,
		"security":     shared.NoFlags(out, "security", g.security),
		"test":         shared.NoFlags(out, "test", g.test),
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
	lockTimeout := fs.Duration("lock-timeout", 0, "mutation: give up after waiting this long for the global lock (0 waits forever)")
	if err := g.parseFlags(fs, args); err != nil {
		return err
	}
	opts := stryker.Options{LockTimeout: *lockTimeout}
	return shared.RunSteps(g.out, []shared.Step{
		{Name: "typecheck", Run: g.typecheck},
		{Name: "suppressions", Run: g.suppressions},
		{Name: "security", Run: g.security},
		{Name: "test", Run: g.test},
		{Name: "crap", Run: g.crap, After: "test", Reason: "tests failed"},
		{Name: "mutation", Run: func() error { return g.mutation(nil, opts) }},
	}, strings.Split(*skip, ","))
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

func (g *gate) suppressionsCommand(args []string) error {
	update, initialize, err := g.baselineFlags("suppressions", args)
	if err != nil {
		return err
	}
	switch {
	case initialize:
		return g.initSuppressions()
	case update:
		return g.updateSuppressions()
	}
	return g.suppressions()
}

func (g *gate) mutationCommand(args []string) error {
	fs := flag.NewFlagSet("mutation", flag.ContinueOnError)
	var targets shared.StringList
	fs.Var(&targets, "target", "mutate only this directory or file (repeatable); one not in .quality.yaml is reported without failing on thresholds")
	diff := fs.String("diff", "", "mutate only the lines changed since this git ref, and untracked files")
	lockTimeout := fs.Duration("lock-timeout", 0, "give up after waiting this long for the global mutation lock (0 waits forever)")
	if err := g.parseFlags(fs, args); err != nil {
		return err
	}
	return g.mutation(targets, stryker.Options{Diff: *diff, LockTimeout: *lockTimeout})
}
