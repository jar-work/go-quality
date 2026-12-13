package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadTSDefaults(t *testing.T) {
	cfg, err := LoadTS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.Source.Include, ",") != "src" || cfg.Crap.Max != 30 || cfg.Crap.Baseline != "quality/crap-baseline.txt" ||
		cfg.Suppressions.Baseline != "quality/suppressions-baseline.txt" || cfg.Typecheck.Disabled || cfg.Suppressions.Disabled ||
		cfg.Mutation.Concurrency != 2 || cfg.Mutation.TimeoutFactor != 1.5 || cfg.Mutation.TimeoutMS != 5000 || cfg.Mutation.TypescriptChecker ||
		cfg.Security.OSV.Baseline != "quality/osv-baseline.txt" || cfg.Security.Code.Baseline != "quality/code-security-baseline.txt" ||
		cfg.Security.Gitleaks.Baseline != "quality/gitleaks-baseline.txt" || cfg.Security.Hadolint.Level != "warning" ||
		cfg.Security.Trivy.Targets[0].Path != "." || cfg.Security.Dockerignore.Baseline != "quality/dockerignore-baseline.txt" {
		t.Errorf("defaults = %+v", cfg)
	}
}

func TestLoadTSOverrides(t *testing.T) {
	dir := t.TempDir()
	content := "source:\n  include: [src, lib]\n  exclude: ['src/test/**']\ncrap: {max: 20}\nmutation:\n  concurrency: 1\n  typescript-checker: true\n  targets:\n    - {path: src/utils, efficacy: 100, mutant-coverage: 80}\nsecurity:\n  osv: {disabled: true}\n"
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadTS(dir)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.Source.Include, ",") != "src,lib" || cfg.Source.Exclude[0] != "src/test/**" || cfg.Crap.Max != 20 ||
		cfg.Crap.Baseline != "quality/crap-baseline.txt" || cfg.Mutation.Concurrency != 1 || !cfg.Mutation.TypescriptChecker ||
		cfg.Mutation.Targets[0].MutantCoverage != 80 || !cfg.Security.OSV.Disabled || cfg.Mutation.TimeoutFactor != 1.5 {
		t.Errorf("cfg = %+v", cfg)
	}
}

func TestLoadTSRejectsMistakes(t *testing.T) {
	for name, content := range map[string]string{
		"a Go setting":           "security:\n  gosec: {disabled: true}\n",
		"Go mutation packages":   "mutation:\n  packages: []\n",
		"no include":             "source:\n  include: []\n",
		"no concurrency":         "mutation:\n  concurrency: 0\n",
		"zero timeout factor":    "mutation:\n  timeout-factor: 0\n",
		"negative timeout":       "mutation:\n  timeout-ms: -1\n",
		"target without path":    "mutation:\n  targets:\n    - {efficacy: 50}\n",
		"threshold above 100":    "mutation:\n  targets:\n    - {path: src, mutant-coverage: 101}\n",
		"unknown trivy severity": "security:\n  trivy: {severities: [SEVERE]}\n",
		"bad hadolint level":     "security:\n  hadolint: {level: loud}\n",
		"not yaml":               "crap: [\n",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, FileName), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadTS(dir); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadTSAcceptsBoundaries(t *testing.T) {
	dir := t.TempDir()
	content := "mutation:\n  concurrency: 1\n  timeout-ms: 0\n  timeout-factor: 0.1\n  targets:\n    - {path: a, efficacy: 0, mutant-coverage: 100}\n    - {path: b, efficacy: 100, mutant-coverage: 0}\n"
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTS(dir); err != nil {
		t.Errorf("boundary values refused: %v", err)
	}
}

func TestProjectRoot(t *testing.T) {
	dir := t.TempDir()
	if err := ProjectRoot(dir); err == nil || !strings.Contains(err.Error(), "no package.json") {
		t.Errorf("no package.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ProjectRoot(dir); err != nil {
		t.Errorf("project root: %v", err)
	}
}
