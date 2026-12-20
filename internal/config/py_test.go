package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadPyDefaults(t *testing.T) {
	cfg, err := LoadPy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := cfg.Mutation
	if cfg.Python != ".venv/bin/python" || strings.Join(cfg.Source.Include, ",") != "src" || cfg.Format.Disabled ||
		cfg.Lint.Baseline != "quality/ruff-baseline.txt" || cfg.Typecheck.Baseline != "quality/mypy-baseline.txt" ||
		cfg.Suppressions.Baseline != "quality/suppressions-baseline.txt" || cfg.Coverage.ChangedLines != 80 ||
		cfg.Crap.Max != 30 || cfg.Crap.Baseline != "quality/crap-baseline.txt" ||
		m.Workers != 2 || m.TimeoutMultiplier != 15 || m.TimeoutConstant != 1 || m.ProcessIsolation != "fork" || len(m.Targets) != 0 ||
		cfg.Security.OSV.Baseline != "quality/osv-baseline.txt" || cfg.Security.Code.Baseline != "quality/code-security-baseline.txt" ||
		cfg.Security.Gitleaks.Baseline != "quality/gitleaks-baseline.txt" || cfg.Security.Hadolint.Level != "warning" ||
		cfg.Security.Trivy.Targets[0].Path != "." || cfg.Security.Dockerignore.Baseline != "quality/dockerignore-baseline.txt" {
		t.Errorf("defaults = %+v", cfg)
	}
}

func TestLoadPyOverrides(t *testing.T) {
	dir := t.TempDir()
	content := "python: venv/bin/python3\nsource:\n  include: [app]\n  exclude: ['app/legacy/**']\nformat: {disabled: true}\n" +
		"lint: {baseline: q/ruff.txt}\ncoverage: {changed-lines: 90}\ncrap: {max: 20}\n" +
		"mutation:\n  workers: 1\n  timeout-multiplier: 5\n  timeout-constant: 0\n  process-isolation: spawn\n  targets:\n    - {path: app/variants.py, efficacy: 100, mutant-coverage: 80}\n" +
		"security:\n  osv: {disabled: true}\n  trivy: {targets: [{path: charts, helm-values: [charts/values/prod.yaml]}]}\n"
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadPy(dir)
	if err != nil {
		t.Fatal(err)
	}
	m := cfg.Mutation
	if cfg.Python != "venv/bin/python3" || strings.Join(cfg.Source.Include, ",") != "app" || cfg.Source.Exclude[0] != "app/legacy/**" ||
		!cfg.Format.Disabled || cfg.Lint.Baseline != "q/ruff.txt" || cfg.Typecheck.Baseline != "quality/mypy-baseline.txt" ||
		cfg.Coverage.ChangedLines != 90 || cfg.Crap.Max != 20 || m.Workers != 1 || m.TimeoutMultiplier != 5 || m.TimeoutConstant != 0 ||
		m.ProcessIsolation != "spawn" || m.Targets[0].MutantCoverage != 80 || !cfg.Security.OSV.Disabled ||
		cfg.Security.Trivy.Targets[0].HelmValues[0] != "charts/values/prod.yaml" {
		t.Errorf("cfg = %+v", cfg)
	}
}

func TestLoadPyRejectsMistakes(t *testing.T) {
	for name, content := range map[string]string{
		"a Go setting":              "security:\n  gosec: {disabled: true}\n",
		"Go mutation packages":      "mutation:\n  packages: []\n",
		"a TypeScript setting":      "mutation:\n  concurrency: 2\n",
		"no python":                 "python: ''\n",
		"no include":                "source:\n  include: []\n",
		"changed lines above 100":   "coverage: {changed-lines: 101}\n",
		"negative changed lines":    "coverage: {changed-lines: -1}\n",
		"no workers":                "mutation:\n  workers: 0\n",
		"zero timeout multiplier":   "mutation:\n  timeout-multiplier: 0\n",
		"negative timeout":          "mutation:\n  timeout-constant: -1\n",
		"unknown process isolation": "mutation:\n  process-isolation: thread\n",
		"target without path":       "mutation:\n  targets:\n    - {efficacy: 50}\n",
		"threshold above 100":       "mutation:\n  targets:\n    - {path: app, efficacy: 101}\n",
		"unknown trivy severity":    "security:\n  trivy: {severities: [SEVERE]}\n",
		"bad hadolint level":        "security:\n  hadolint: {level: loud}\n",
		"unknown key":               "lint: {baseline: x, select: [S]}\n",
		"not yaml":                  "crap: [\n",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, FileName), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPy(dir); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadPyAcceptsBoundaries(t *testing.T) {
	dir := t.TempDir()
	content := "coverage: {changed-lines: 0}\nmutation:\n  workers: 1\n  timeout-multiplier: 0.1\n  timeout-constant: 0\n  process-isolation: forkserver\n" +
		"  targets:\n    - {path: a, efficacy: 0, mutant-coverage: 100}\n"
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPy(dir); err != nil {
		t.Errorf("boundary values refused: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte("coverage: {changed-lines: 100}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPy(dir); err != nil {
		t.Errorf("100%% refused: %v", err)
	}
}

func TestPyProjectRoot(t *testing.T) {
	for _, name := range []string{"pyproject.toml", "requirements.txt"} {
		dir := t.TempDir()
		if err := PyProjectRoot(dir); err == nil || !strings.Contains(err.Error(), "no pyproject.toml or requirements.txt") {
			t.Errorf("empty directory: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := PyProjectRoot(dir); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := PyProjectRoot(file); err == nil || strings.Contains(err.Error(), "no pyproject.toml") {
		t.Errorf("a file as directory: %v", err)
	}
}
