package main

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/jar-work/go-quality/internal/arch"
	"github.com/jar-work/go-quality/internal/config"
	"github.com/jar-work/go-quality/internal/crap"
	"github.com/jar-work/go-quality/internal/execx"
	"github.com/jar-work/go-quality/internal/lock"
	"github.com/jar-work/go-quality/internal/mutation"
	"github.com/jar-work/go-quality/internal/security"
	"github.com/jar-work/go-quality/internal/shared"

	"golang.org/x/tools/cover"
)

const coverFile = "coverage.out"

func (g *gate) arch() error {
	pkgs, err := arch.Packages(g.dir)
	if err != nil {
		return err
	}
	violations, err := arch.CheckDeps(pkgs, g.cfg.Arch.Rules, g.module)
	if err != nil {
		return err
	}
	for _, v := range violations {
		fmt.Fprintln(g.out, "DEPENDENCY  ", v)
	}
	sqlFailed, err := g.inlineSQL()
	if err != nil {
		return err
	}
	return verdict(g.out, "Architecture", len(violations) > 0 || sqlFailed)
}

func (g *gate) inlineSQL() (bool, error) {
	sql := g.cfg.Arch.InlineSQL
	if sql == nil {
		return false, nil
	}
	found, fixed, err := arch.InlineSQL(g.dir, *sql)
	for _, f := range found {
		fmt.Fprintln(g.out, "INLINE SQL  ", f, "(move the query to a .sql file)")
	}
	for _, f := range fixed {
		fmt.Fprintf(g.out, "FIXED        %s has no inline SQL left: remove it from %s\n", f, sql.Baseline)
	}
	return len(found) > 0, err
}

// security runs every enabled security check, even after one fails, so a single run shows all
// that needs fixing.
func (g *gate) security() error {
	sh := g.shared()
	sec := g.cfg.Security
	return shared.RunAll(g.out, "Security", []func() (bool, error){
		g.govulncheck,
		g.gosec,
		func() (bool, error) { return sh.Gitleaks(sec.Gitleaks) },
		func() (bool, error) { return sh.Hadolint(sec.Hadolint) },
		func() (bool, error) { return sh.Trivy(sec.Trivy) },
		func() (bool, error) { return sh.Dockerignore(sec.Dockerignore) },
	})
}

func (g *gate) shared() shared.Checks { return shared.Checks{Dir: g.dir, Out: g.out} }

func (g *gate) govulncheck() (bool, error) {
	if g.cfg.Security.Govulncheck.Disabled {
		return true, nil
	}
	fmt.Fprintln(g.out, "-- govulncheck")
	ok, err := security.Govulncheck(g.dir, g.out)
	if err == nil && !ok {
		fmt.Fprintln(g.out, "Vulnerable dependencies: upgrade them to the 'Fixed in' versions above.")
	}
	return ok, err
}

func (g *gate) gosec() (bool, error) {
	cfg := g.cfg.Security.Gosec
	if cfg.Disabled {
		return true, nil
	}
	fmt.Fprintln(g.out, "-- gosec")
	findings, err := security.Gosec(g.dir)
	if err != nil {
		return false, err
	}
	return g.shared().Compare("gosec", findings, cfg.Baseline)
}

func (g *gate) test() error {
	_, code, err := execx.Run(g.dir, nil, g.out, "go", "test", "-coverprofile="+coverFile, "./...")
	if err != nil {
		return err
	}
	return verdict(g.out, "Tests", code != 0)
}

// analyzeCrap scores the module's functions from the last test run.
func (g *gate) analyzeCrap() ([]crap.Func, error) {
	profiles, err := cover.ParseProfiles(filepath.Join(g.dir, coverFile))
	if err != nil {
		return nil, fmt.Errorf("reading %s (run the tests first): %w", coverFile, err)
	}
	return crap.Analyze(g.dir, g.module, profiles)
}

func (g *gate) crapGate() shared.Crap {
	return shared.Crap{Dir: g.dir, Cfg: g.cfg.Crap, Out: g.out, UpdateHint: "goquality crap --update-baseline"}
}

// crapWith analyzes the last test run and hands the scores to one of shared.Crap's workflows.
func (g *gate) crapWith(workflow func(shared.Crap, []crap.Func) error) error {
	funcs, err := g.analyzeCrap()
	if err != nil {
		return err
	}
	return workflow(g.crapGate(), funcs)
}

func (g *gate) crap() error { return g.crapWith(shared.Crap.Check) }

func (g *gate) specs() error {
	dir := filepath.Join(g.dir, g.cfg.Specs.Dir)
	features, _ := filepath.Glob(filepath.Join(dir, "*.feature"))
	nested, _ := filepath.Glob(filepath.Join(dir, "*", "*.feature"))
	if len(features)+len(nested) == 0 {
		fmt.Fprintf(g.out, "Specs: no .feature files under %s/ yet (skipped)\n", g.cfg.Specs.Dir)
		return nil
	}
	_, code, err := execx.Run(g.dir, nil, g.out, "go", "test", "./"+filepath.ToSlash(g.cfg.Specs.Dir)+"/...")
	if err != nil {
		return err
	}
	return verdict(g.out, "Specs", code != 0)
}

// runMutation runs gremlins on one package; tests replace it to see what would reach gremlins.
var runMutation = mutation.Run

// mutationTarget is a package to mutate. A package named with --pkg that is not in .quality.yaml
// has no thresholds: its run is reported, not judged.
type mutationTarget struct {
	pkg        config.MutationPackage
	reportOnly bool
}

// mutationTargets returns the configured packages, or only those named (by --pkg) when any are.
// A named package must be a directory of the module; one that is not configured but contains
// configured packages is refused, because mutating it in report-only mode would hide their
// failures.
func mutationTargets(cfg config.Mutation, module, dir string, named []string) ([]mutationTarget, error) {
	if len(named) == 0 {
		targets := make([]mutationTarget, len(cfg.Packages))
		for i, p := range cfg.Packages {
			targets[i] = mutationTarget{pkg: p}
		}
		return targets, nil
	}
	var targets []mutationTarget
	seen := map[string]bool{}
	for _, name := range named {
		path, err := packagePath(module, dir, name)
		if err != nil {
			return nil, err
		}
		if seen[path] {
			continue
		}
		seen[path] = true
		t, err := namedTarget(cfg, module, dir, path)
		if err != nil {
			return nil, err
		}
		targets = append(targets, t)
	}
	return targets, nil
}

func namedTarget(cfg config.Mutation, module, dir, path string) (mutationTarget, error) {
	var inside []string
	for _, p := range cfg.Packages {
		configured, err := packagePath(module, dir, p.Path)
		switch {
		case err != nil:
			continue
		case configured == path:
			return mutationTarget{pkg: p}, nil
		case path == "." || strings.HasPrefix(configured, path+"/"):
			inside = append(inside, configured)
		}
	}
	if len(inside) > 0 {
		return mutationTarget{}, fmt.Errorf("--pkg %s contains configured packages (%s): name them with --pkg so their thresholds apply",
			path, strings.Join(inside, ", "))
	}
	if fi, err := os.Stat(filepath.Join(dir, path)); err != nil || !fi.IsDir() {
		return mutationTarget{}, fmt.Errorf("--pkg %s: not a directory of the module", path)
	}
	return mutationTarget{pkg: config.MutationPackage{Path: path}, reportOnly: true}, nil
}

// packagePath turns a directory, an absolute path or an import path into the ./relative form
// gremlins and .quality.yaml use: internal/a, ./internal/a/, $PWD/internal/a and
// <module>/internal/a are all ./internal/a. Patterns (./...) and paths outside the module are
// refused.
func packagePath(module, dir, name string) (string, error) {
	if name == "..." || strings.HasSuffix(name, "/...") {
		return "", fmt.Errorf("--pkg %s: patterns are not supported, name each package", name)
	}
	if filepath.IsAbs(name) {
		rel, err := filepath.Rel(resolve(dir), resolve(name))
		if err != nil {
			return "", err
		}
		name = rel
	}
	name = filepath.ToSlash(name)
	if name == module {
		return ".", nil
	}
	if rest, ok := strings.CutPrefix(name, module+"/"); ok {
		name = rest
	}
	name = path.Clean(name)
	switch {
	case name == ".":
		return ".", nil
	case name == ".." || strings.HasPrefix(name, "../"):
		return "", fmt.Errorf("--pkg %s: outside the module", name)
	}
	return "./" + name, nil
}

// resolve follows the symlinks in the longest existing part of path (/tmp is /private/tmp on
// macOS), so paths that do not exist yet compare like those that do.
func resolve(path string) string {
	path = filepath.Clean(path)
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	parent := filepath.Dir(path)
	if parent == path {
		return path
	}
	return filepath.Join(resolve(parent), filepath.Base(path))
}

func (g *gate) mutation(named []string, opts mutation.Options) error {
	targets, err := mutationTargets(g.cfg.Mutation, g.module, g.dir, named)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		fmt.Fprintln(g.out, "Mutation: no packages configured (skipped)")
		return nil
	}
	failed, judged := false, false
	for i, t := range targets {
		fmt.Fprintf(g.out, "-- %s (builds and tests every mutant, this takes a few minutes)\n", t.pkg.Path)
		if t.reportOnly {
			fmt.Fprintf(g.out, "   report only: %s is not in %s, so its thresholds are not enforced\n", t.pkg.Path, config.FileName)
		}
		judged = judged || !t.reportOnly
		summary, err := runMutation(g.dir, g.cfg.Mutation, t.pkg, opts, g.out)
		if errors.Is(err, lock.ErrTimeout) {
			// Report what already ran, then the timeout.
			for _, rest := range targets[i:] {
				fmt.Fprintf(g.out, "   not run: %s\n", rest.pkg.Path)
			}
			fmt.Fprintln(g.out, "Mutation: FAILED")
			return fmt.Errorf("%s: %w (run it again later, or raise --lock-timeout)", t.pkg.Path, err)
		}
		if err != nil {
			fmt.Fprintln(g.out, "   FAILED:", err)
			failed = true
			continue
		}
		failed = reportTarget(g.out, summary, t, opts.Diff) || failed
	}
	if !failed && !judged {
		fmt.Fprintln(g.out, "Mutation: report only (not judged)")
		return nil
	}
	return verdict(g.out, "Mutation", failed)
}
