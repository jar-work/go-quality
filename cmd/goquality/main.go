// Command goquality runs a Go module's quality gate: architecture rules, security checks, tests,
// CRAP, acceptance specs and mutation testing. Run it from the module root; it reads .quality.yaml.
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
	"github.com/jar-work/go-quality/internal/mutation"
	"github.com/jar-work/go-quality/internal/shared"
)

const usage = `usage: goquality <command> [flags]

commands:
  check      run every check below, in this order (--skip arch,security,... to leave some out;
               --lock-timeout as in mutation)
  arch       import rules and inline SQL
  security   govulncheck, gosec and gitleaks
  test       go test with coverage (writes coverage.out)
  crap       CRAP per function against the baseline (runs the tests first)
               --update-baseline  record improvements; refuses to add or raise entries
               --init-baseline    create the baseline when adopting goquality (fails if one exists)
  specs      Gherkin specs under the specs dir, when there are .feature files
  mutation   gremlins on each configured package, against its own thresholds. One mutation
             runs at a time on the machine: runs from other sessions wait for a global lock.
               --pkg <path>          only this package (repeatable); one not in .quality.yaml is
                                     reported without failing on thresholds
               --diff <ref>          only the lines changed since this git ref
               --lock-timeout <dur>  give up after waiting this long for the lock (default 0:
                                     wait forever), e.g. 30m

Never run gremlins directly: use goquality mutation --pkg/--diff.
`

// errFailed marks a check that ran and failed, as opposed to one that could not run.
var errFailed = shared.ErrFailed

type gate struct {
	dir, module string
	cfg         config.Config
	out         io.Writer
}

func main() {
	dir, err := os.Getwd()
	if err == nil {
		err = run(dir, os.Args[1:], os.Stdout)
	}
	if err != nil {
		if !errors.Is(err, errFailed) {
			fmt.Fprintln(os.Stderr, "goquality:", err)
		}
		os.Exit(1)
	}
}

func run(dir string, args []string, out io.Writer) error {
	if len(args) == 0 || slices.Contains([]string{"help", "-h", "--help"}, args[0]) {
		fmt.Fprint(out, usage)
		return nil
	}
	module, err := config.ModulePath(dir)
	if err != nil {
		return err
	}
	cfg, err := config.Load(dir)
	if err != nil {
		return err
	}
	g := &gate{dir: dir, module: module, cfg: cfg, out: out}

	commands := map[string]func([]string) error{
		"check":    g.checkCommand,
		"crap":     g.crapCommand,
		"arch":     shared.NoFlags(out, "arch", g.arch),
		"security": shared.NoFlags(out, "security", g.security),
		"test":     shared.NoFlags(out, "test", g.test),
		"specs":    shared.NoFlags(out, "specs", g.specs),
		"mutation": g.mutationCommand,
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
	return g.check(strings.Split(*skip, ","), mutation.Options{LockTimeout: *lockTimeout})
}

func (g *gate) mutationCommand(args []string) error {
	fs := flag.NewFlagSet("mutation", flag.ContinueOnError)
	var pkgs shared.StringList
	fs.Var(&pkgs, "pkg", "mutate only this package (repeatable); one not in .quality.yaml is reported without failing on thresholds")
	diff := fs.String("diff", "", "mutate only the lines changed since this git ref (gremlins --diff)")
	lockTimeout := fs.Duration("lock-timeout", 0, "give up after waiting this long for the global mutation lock (0 waits forever)")
	if err := g.parseFlags(fs, args); err != nil {
		return err
	}
	return g.mutation(pkgs, mutation.Options{Diff: *diff, LockTimeout: *lockTimeout})
}

func (g *gate) crapCommand(args []string) error {
	fs := flag.NewFlagSet("crap", flag.ContinueOnError)
	update := fs.Bool("update-baseline", false, "record improvements in the baseline")
	initialize := fs.Bool("init-baseline", false, "create the baseline from the current code")
	if err := g.parseFlags(fs, args); err != nil {
		return err
	}
	if err := g.test(); err != nil {
		return err
	}
	switch {
	case *initialize:
		return g.crapWith(shared.Crap.Init)
	case *update:
		return g.crapWith(shared.Crap.Update)
	}
	return g.crap()
}

func (g *gate) check(skip []string, mutationOpts mutation.Options) error {
	return shared.RunSteps(g.out, []shared.Step{
		{Name: "arch", Run: g.arch},
		{Name: "security", Run: g.security},
		{Name: "test", Run: g.test},
		{Name: "crap", Run: g.crap, After: "test", Reason: "tests failed"},
		{Name: "specs", Run: g.specs},
		{Name: "mutation", Run: func() error { return g.mutation(nil, mutationOpts) }},
	}, skip)
}

func verdict(out io.Writer, name string, failed bool) error {
	return shared.Verdict(out, name, failed)
}
