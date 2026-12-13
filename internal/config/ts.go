package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// TS is the .quality.yaml of a TypeScript project, read by tsquality. It shares the CRAP and
// container settings with Go modules; the rest is particular to TypeScript.
type TS struct {
	Source       Source     `yaml:"source"`
	Typecheck    Check      `yaml:"typecheck"`
	Suppressions Baselined  `yaml:"suppressions"`
	Crap         Crap       `yaml:"crap"`
	Mutation     TSMutation `yaml:"mutation"`
	Security     TSSecurity `yaml:"security"`
}

// Source selects the files tsquality analyzes (CRAP, suppressions, code security) and mutates.
// Paths are relative to the project root; exclude adds glob patterns (with **) to the
// built-in exclusions: tests, stories, declaration files, __tests__ and __mocks__.
type Source struct {
	Include []string `yaml:"include"`
	Exclude []string `yaml:"exclude"`
}

// TSMutation runs Stryker. Concurrency caps its parallel test runners: its default (one per
// CPU, minus one) can exhaust a laptop's memory.
type TSMutation struct {
	Concurrency int `yaml:"concurrency"`
	// TimeoutFactor and TimeoutMS size each mutant's timeout from the initial test run, as
	// Stryker's timeoutFactor and timeoutMS do.
	TimeoutFactor float64 `yaml:"timeout-factor"`
	TimeoutMS     int     `yaml:"timeout-ms"`
	// TypescriptChecker discards mutants that do not type-check (Stryker's typescript checker).
	// Slower, but without it such mutants run and may survive.
	TypescriptChecker bool `yaml:"typescript-checker"`
	// Targets are directories or files, each with its own thresholds.
	Targets []MutationPackage `yaml:"targets"`
}

type TSSecurity struct {
	// OSV checks the lockfile for vulnerable dependencies (osv-scanner).
	OSV Baselined `yaml:"osv"`
	// Code reports unsafe patterns in the source: raw HTML, eval, secrets in VITE_ variables...
	Code         Baselined `yaml:"code"`
	Gitleaks     Baselined `yaml:"gitleaks"`
	Hadolint     Hadolint  `yaml:"hadolint"`
	Trivy        Trivy     `yaml:"trivy"`
	Dockerignore Baselined `yaml:"dockerignore"`
}

// DefaultTS is the configuration of a project without .quality.yaml.
func DefaultTS() TS {
	base := Default()
	return TS{
		Source:       Source{Include: []string{"src"}},
		Suppressions: Baselined{Baseline: "quality/suppressions-baseline.txt"},
		Crap:         base.Crap,
		Mutation:     TSMutation{Concurrency: 2, TimeoutFactor: 1.5, TimeoutMS: 5000},
		Security: TSSecurity{
			OSV:          Baselined{Baseline: "quality/osv-baseline.txt"},
			Code:         Baselined{Baseline: "quality/code-security-baseline.txt"},
			Gitleaks:     base.Security.Gitleaks,
			Hadolint:     base.Security.Hadolint,
			Trivy:        base.Security.Trivy,
			Dockerignore: base.Security.Dockerignore,
		},
	}
}

// LoadTS reads dir/.quality.yaml over the TypeScript defaults. Unknown keys are an error, as in
// Load: a Go module's settings (gosec, mutation.packages...) are refused here.
func LoadTS(dir string) (TS, error) {
	cfg := DefaultTS()
	if err := decode(dir, &cfg); err != nil {
		return cfg, err
	}
	return cfg, cfg.validate()
}

func (c TS) validate() error {
	if len(c.Source.Include) == 0 {
		return fmt.Errorf("%s: source.include needs at least one directory", FileName)
	}
	m := c.Mutation
	if m.Concurrency < 1 {
		return fmt.Errorf("%s: mutation.concurrency must be at least 1", FileName)
	}
	if m.TimeoutFactor <= 0 || m.TimeoutMS < 0 {
		return fmt.Errorf("%s: mutation.timeout-factor must be positive and timeout-ms not negative", FileName)
	}
	if err := validateTargets("mutation target", m.Targets); err != nil {
		return err
	}
	return validateContainers(c.Security.Hadolint, c.Security.Trivy)
}

// ProjectRoot fails unless dir holds a package.json: tsquality runs from a project root.
func ProjectRoot(dir string) error {
	_, err := os.Stat(filepath.Join(dir, "package.json"))
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("run tsquality from a project root: no package.json in %s", dir)
	}
	return err
}
