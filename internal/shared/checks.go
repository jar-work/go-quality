package shared

import (
	"fmt"
	"io"
	"path/filepath"

	"github.com/jar-work/go-quality/internal/config"
	"github.com/jar-work/go-quality/internal/container"
	"github.com/jar-work/go-quality/internal/crap"
	"github.com/jar-work/go-quality/internal/findings"
	"github.com/jar-work/go-quality/internal/security"
	"github.com/jar-work/go-quality/internal/tools"
)

// Checks runs the checks that do not depend on the language, from the project directory Dir.
// Each check returns whether it passed; an error means it could not run.
type Checks struct {
	Dir string
	Out io.Writer
}

// Compare reports findings against the baseline at path (relative to Dir) and returns whether
// the check passed.
func (s Checks) Compare(name string, found []findings.Finding, path string) (bool, error) {
	baseline, err := findings.ReadBaseline(filepath.Join(s.Dir, path))
	if err != nil {
		return false, err
	}
	return ReportFindings(s.Out, name, found, baseline, path), nil
}

// RequireBinary fails when b is missing and prints a warning when its version is not the
// pinned one.
func (s Checks) RequireBinary(b tools.Binary) error {
	warning, err := b.Check()
	if warning != "" {
		fmt.Fprintln(s.Out, "warning:", warning)
	}
	return err
}

func (s Checks) Gitleaks(cfg config.Baselined) (bool, error) {
	if cfg.Disabled {
		return true, nil
	}
	fmt.Fprintln(s.Out, "-- gitleaks")
	ok, err := security.Gitleaks(s.Dir, cfg.Baseline, s.Out)
	if err == nil {
		ReportGitleaks(s.Out, ok)
	}
	return ok, err
}

func (s Checks) Hadolint(cfg config.Hadolint) (bool, error) {
	if cfg.Disabled {
		return true, nil
	}
	fmt.Fprintln(s.Out, "-- hadolint")
	if err := s.RequireBinary(tools.Hadolint); err != nil {
		return false, err
	}
	files, err := container.Dockerfiles(s.Dir)
	if err != nil {
		return false, err
	}
	found, err := container.Hadolint(s.Dir, files, cfg.Level)
	if err != nil {
		return false, err
	}
	return s.Compare("hadolint", found, cfg.Baseline)
}

func (s Checks) Trivy(cfg config.Trivy) (bool, error) {
	if cfg.Disabled {
		return true, nil
	}
	fmt.Fprintln(s.Out, "-- trivy")
	if err := s.RequireBinary(tools.Trivy); err != nil {
		return false, err
	}
	var found []findings.Finding
	for _, target := range cfg.Targets {
		f, err := container.Trivy(s.Dir, target.Path, target.HelmValues, cfg.Severities)
		if err != nil {
			return false, err
		}
		found = append(found, f...)
	}
	return s.Compare("trivy", found, cfg.Baseline)
}

func (s Checks) Dockerignore(cfg config.Baselined) (bool, error) {
	if cfg.Disabled {
		return true, nil
	}
	fmt.Fprintln(s.Out, "-- dockerignore")
	files, err := container.Dockerfiles(s.Dir)
	if err != nil {
		return false, err
	}
	found, err := container.Dockerignore(s.Dir, files)
	if err != nil {
		return false, err
	}
	return s.Compare("dockerignore", found, cfg.Baseline)
}

// RunAll runs every check, even after one fails, so a single run shows all that needs fixing,
// and prints the verdict under name.
func RunAll(out io.Writer, name string, checks []func() (bool, error)) error {
	failed := false
	for _, check := range checks {
		ok, err := check()
		if err != nil {
			return err
		}
		failed = failed || !ok
	}
	return Verdict(out, name, failed)
}

// Crap compares scored functions with the CRAP baseline. Its methods are the three ways a
// command uses it: check, update (only shrinks) and init (only when adopting the gate).
type Crap struct {
	Dir        string
	Cfg        config.Crap
	Out        io.Writer
	UpdateHint string // the command that records improvements, e.g. "goquality crap --update-baseline"
}

func (c Crap) baseline() (crap.Baseline, bool, error) {
	return crap.ReadBaseline(filepath.Join(c.Dir, c.Cfg.Baseline))
}

// Check fails on functions above the maximum that the baseline does not allow.
func (c Crap) Check(funcs []crap.Func) error {
	base, _, err := c.baseline()
	if err != nil {
		return err
	}
	report := crap.Check(funcs, base, c.Cfg.Max)
	ReportCrap(c.Out, report, c.UpdateHint)
	return Verdict(c.Out, "CRAP", report.Failed())
}

// Update records improvements; it refuses to add or raise entries.
func (c Crap) Update(funcs []crap.Func) error {
	base, _, err := c.baseline()
	if err != nil {
		return err
	}
	next, report := crap.Ratchet(funcs, base, c.Cfg.Max)
	ReportCrap(c.Out, report, "")
	if report.Failed() {
		return Verdict(c.Out, "CRAP", true)
	}
	if err := crap.WriteBaseline(filepath.Join(c.Dir, c.Cfg.Baseline), next, c.Cfg.Max); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "Baseline updated: %d functions above CRAP %g (was %d)\n", len(next), c.Cfg.Max, len(base))
	return nil
}

// Init creates the baseline from today's code; it refuses when one exists.
func (c Crap) Init(funcs []crap.Func) error {
	_, exists, err := c.baseline()
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("%s already exists: use --update-baseline, which only lets it shrink", c.Cfg.Baseline)
	}
	base := crap.Init(funcs, c.Cfg.Max)
	if err := crap.WriteBaseline(filepath.Join(c.Dir, c.Cfg.Baseline), base, c.Cfg.Max); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "Baseline created: %d functions above CRAP %g\n", len(base), c.Cfg.Max)
	return nil
}
