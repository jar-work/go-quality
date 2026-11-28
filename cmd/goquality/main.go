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
var errFailed = errors.New("failed")

// errHelp stops a command after it printed its flags for -h.
var errHelp = errors.New("help shown")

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
		"arch":     g.noFlags("arch", g.arch),
		"security": g.noFlags("security", g.security),
		"test":     g.noFlags("test", g.test),
		"specs":    g.noFlags("specs", g.specs),
		"mutation": g.mutationCommand,
	}
	command, ok := commands[args[0]]
	if !ok {
		return fmt.Errorf("unknown command %q\n\n%s", args[0], usage)
	}
	if err := command(args[1:]); !errors.Is(err, errHelp) {
		return err
	}
	return nil
}

// parseFlags parses a command's flags. After -h it returns errHelp, which run turns into success.
func (g *gate) parseFlags(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(g.out)
	err := fs.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return errHelp
	case err != nil:
		return err
	case fs.NArg() > 0:
		return fmt.Errorf("unexpected arguments %v", fs.Args())
	}
	return nil
}

// noFlags runs a command that takes no flags or arguments, answering -h like the others.
func (g *gate) noFlags(name string, check func() error) func([]string) error {
	return func(args []string) error {
		if err := g.parseFlags(flag.NewFlagSet(name, flag.ContinueOnError), args); err != nil {
			return err
		}
		return check()
	}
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

// stringList is a repeatable string flag.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

func (g *gate) mutationCommand(args []string) error {
	fs := flag.NewFlagSet("mutation", flag.ContinueOnError)
	var pkgs stringList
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
		return g.initCrapBaseline()
	case *update:
		return g.updateCrapBaseline()
	}
	return g.crap()
}

func (g *gate) check(skip []string, mutationOpts mutation.Options) error {
	steps := []struct {
		name string
		run  func() error
	}{
		{"arch", g.arch},
		{"security", g.security},
		{"test", g.test},
		{"crap", g.crap},
		{"specs", g.specs},
		{"mutation", func() error { return g.mutation(nil, mutationOpts) }},
	}
	var failed []string
	for _, step := range steps {
		switch {
		case slices.Contains(skip, step.name):
			fmt.Fprintf(g.out, "\n== %s (skipped)\n", step.name)
		case step.name == "crap" && slices.Contains(failed, "test"):
			fmt.Fprintln(g.out, "\n== crap (skipped: tests failed)")
		default:
			fmt.Fprintf(g.out, "\n== %s\n", step.name)
			if err := step.run(); err != nil {
				if !errors.Is(err, errFailed) {
					fmt.Fprintln(g.out, "error:", err)
				}
				failed = append(failed, step.name)
			}
		}
	}
	if len(failed) > 0 {
		fmt.Fprintf(g.out, "\nQuality: FAILED (%s)\n", strings.Join(failed, ", "))
		return errFailed
	}
	fmt.Fprintln(g.out, "\nQuality: ok")
	return nil
}

func verdict(out io.Writer, name string, failed bool) error {
	if failed {
		fmt.Fprintf(out, "%s: FAILED\n", name)
		return errFailed
	}
	fmt.Fprintf(out, "%s: ok\n", name)
	return nil
}
