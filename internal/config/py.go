package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// Py is the .quality.yaml of a Python project, read by pyquality. It shares the CRAP, source
// selection and container settings with the other languages; the rest is particular to Python.
type Py struct {
	// Python is the interpreter of the project's virtualenv, relative to the project root. The
	// tools run as `<python> -m <tool>` so they import the project and its dependencies.
	Python       string     `yaml:"python"`
	Source       Source     `yaml:"source"`
	Format       Check      `yaml:"format"`
	Lint         Baselined  `yaml:"lint"`
	Typecheck    Baselined  `yaml:"typecheck"`
	Suppressions Baselined  `yaml:"suppressions"`
	Coverage     PyCoverage `yaml:"coverage"`
	Crap         Crap       `yaml:"crap"`
	Mutation     PyMutation `yaml:"mutation"`
	Security     PySecurity `yaml:"security"`
}

// PyCoverage sets how much of the code changed since --diff's ref the tests must run.
type PyCoverage struct {
	// ChangedLines is the share, in %, of the changed executable lines that the tests ran.
	ChangedLines float64 `yaml:"changed-lines"`
}

// PyMutation runs mutmut. Workers caps its parallel children: its default (one per CPU) can
// exhaust a laptop's memory.
type PyMutation struct {
	Workers int `yaml:"workers"`
	// TimeoutMultiplier and TimeoutConstant size each mutant's timeout from the time its tests
	// took, as mutmut's timeout_multiplier and timeout_constant do.
	TimeoutMultiplier float64 `yaml:"timeout-multiplier"`
	TimeoutConstant   float64 `yaml:"timeout-constant"`
	// ProcessIsolation is how mutmut starts each mutant's process: fork, forkserver or spawn.
	ProcessIsolation string `yaml:"process-isolation"`
	// Targets are directories or files, each with its own thresholds.
	Targets []MutationPackage `yaml:"targets"`
}

type PySecurity struct {
	// OSV checks the packages installed in the virtualenv for known vulnerabilities (osv-scanner).
	OSV Baselined `yaml:"osv"`
	// Code reports unsafe patterns in the source: ruff's flake8-bandit rules (S).
	Code         Baselined `yaml:"code"`
	Gitleaks     Baselined `yaml:"gitleaks"`
	Hadolint     Hadolint  `yaml:"hadolint"`
	Trivy        Trivy     `yaml:"trivy"`
	Dockerignore Baselined `yaml:"dockerignore"`
}

// ProcessIsolations are the values mutmut accepts for process_isolation.
var ProcessIsolations = []string{"fork", "forkserver", "spawn"}

// DefaultPy is the configuration of a project without .quality.yaml.
func DefaultPy() Py {
	base := Default()
	return Py{
		Python:       ".venv/bin/python",
		Source:       Source{Include: []string{"src"}},
		Lint:         Baselined{Baseline: "quality/ruff-baseline.txt"},
		Typecheck:    Baselined{Baseline: "quality/mypy-baseline.txt"},
		Suppressions: Baselined{Baseline: "quality/suppressions-baseline.txt"},
		Coverage:     PyCoverage{ChangedLines: 80},
		Crap:         base.Crap,
		Mutation:     PyMutation{Workers: 2, TimeoutMultiplier: 15, TimeoutConstant: 1, ProcessIsolation: "fork"},
		Security: PySecurity{
			OSV:          Baselined{Baseline: "quality/osv-baseline.txt"},
			Code:         Baselined{Baseline: "quality/code-security-baseline.txt"},
			Gitleaks:     base.Security.Gitleaks,
			Hadolint:     base.Security.Hadolint,
			Trivy:        base.Security.Trivy,
			Dockerignore: base.Security.Dockerignore,
		},
	}
}

// LoadPy reads dir/.quality.yaml over the Python defaults. Unknown keys are an error, as in
// Load: Go and TypeScript settings (gosec, mutation.packages, concurrency...) are refused here.
func LoadPy(dir string) (Py, error) {
	cfg := DefaultPy()
	if err := decode(dir, &cfg); err != nil {
		return cfg, err
	}
	return cfg, cfg.validate()
}

func (c Py) validate() error {
	if c.Python == "" {
		return fmt.Errorf("%s: python must name the project's interpreter", FileName)
	}
	if len(c.Source.Include) == 0 {
		return fmt.Errorf("%s: source.include needs at least one directory", FileName)
	}
	if c.Coverage.ChangedLines < 0 || c.Coverage.ChangedLines > 100 {
		return fmt.Errorf("%s: coverage.changed-lines must be between 0 and 100", FileName)
	}
	m := c.Mutation
	if m.Workers < 1 {
		return fmt.Errorf("%s: mutation.workers must be at least 1", FileName)
	}
	if m.TimeoutMultiplier <= 0 || m.TimeoutConstant < 0 {
		return fmt.Errorf("%s: mutation.timeout-multiplier must be positive and timeout-constant not negative", FileName)
	}
	if !slices.Contains(ProcessIsolations, m.ProcessIsolation) {
		return fmt.Errorf("%s: mutation.process-isolation must be fork, forkserver or spawn", FileName)
	}
	if err := validateTargets("mutation target", m.Targets); err != nil {
		return err
	}
	return validateContainers(c.Security.Hadolint, c.Security.Trivy)
}

// PyProjectRoot fails unless dir holds a pyproject.toml or a requirements.txt: pyquality runs
// from a project root.
func PyProjectRoot(dir string) error {
	for _, name := range []string{"pyproject.toml", "requirements.txt"} {
		_, err := os.Stat(filepath.Join(dir, name))
		if err == nil {
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return fmt.Errorf("run pyquality from a project root: no pyproject.toml or requirements.txt in %s", dir)
}
