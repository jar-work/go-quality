// Package pytools runs ruff and mypy from a Python project's virtualenv and turns what they
// report into findings, recorded in baselines as "<rule> <file>": ruff's rule code, mypy's error
// code.
package pytools

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jar-work/go-quality/internal/execx"
	"github.com/jar-work/go-quality/internal/findings"
)

// Format runs `ruff format --check --diff` on the project, printing the changes it would make,
// and reports whether nothing needs formatting.
func Format(python, dir string, out io.Writer) (bool, error) {
	output, code, err := execx.Run(dir, nil, out, python, "-m", "ruff", "format", "--check", "--diff", "--no-cache", ".")
	switch {
	case err != nil:
		return false, err
	case code == 0:
		return true, nil
	case code == 1:
		return false, nil
	}
	return false, fmt.Errorf("ruff format exited %d: %s", code, strings.TrimSpace(output))
}

// Lint runs `ruff check` on the project with its own configuration.
func Lint(python, dir string) ([]findings.Finding, error) {
	return ruff(python, dir, ".")
}

// SecurityArgs select ruff's flake8-bandit rules (S) whatever the project's configuration
// selects or ignores: a project cannot switch the security rules off in its ruff settings.
var SecurityArgs = []string{"--select", "S",
	"--config", "lint.extend-select = []", "--config", "lint.ignore = []",
	"--config", "lint.per-file-ignores = {}", "--config", "lint.extend-per-file-ignores = {}"}

// Security runs ruff's security rules on files (relative to dir).
func Security(python, dir string, files []string) ([]findings.Finding, error) {
	if len(files) == 0 {
		return nil, nil
	}
	found, err := ruff(python, dir, slices.Concat(SecurityArgs, files)...)
	var kept []findings.Finding
	for _, f := range found {
		if strings.HasPrefix(f.Rule, "S") {
			kept = append(kept, f)
		}
	}
	return kept, err
}

func ruff(python, dir string, args ...string) ([]findings.Finding, error) {
	all := append([]string{"-m", "ruff", "check", "--output-format", "json", "--no-cache", "--exit-zero"}, args...)
	stdout, stderr, code, err := execx.Output(dir, nil, python, all...)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("ruff check exited %d: %s", code, strings.TrimSpace(stderr+stdout))
	}
	return ParseRuff(stdout, dir)
}

type ruffFinding struct {
	Code     *string `json:"code"`
	Message  string  `json:"message"`
	Filename string  `json:"filename"`
	Location struct {
		Row int `json:"row"`
	} `json:"location"`
}

// ParseRuff reads `ruff check --output-format json`. File names are made relative to dir. A
// syntax error, which has no rule code, is rule "syntax-error".
func ParseRuff(output, dir string) ([]findings.Finding, error) {
	var raw []ruffFinding
	if err := json.Unmarshal([]byte(output), &raw); err != nil {
		return nil, fmt.Errorf("reading ruff's output: %w", err)
	}
	found := make([]findings.Finding, 0, len(raw))
	for _, r := range raw {
		rule := "syntax-error"
		if r.Code != nil && *r.Code != "" {
			rule = *r.Code
		}
		file := Relative(dir, r.Filename)
		found = append(found, findings.Finding{Rule: rule, File: file,
			Text: fmt.Sprintf("%s:%d: %s %s", file, r.Location.Row, rule, oneLine(r.Message))})
	}
	return found, nil
}

// Mypy type-checks targets (relative to dir) with the project's mypy configuration, keeping its
// cache in cacheDir.
func Mypy(python, dir, cacheDir string, targets []string) ([]findings.Finding, error) {
	args := append([]string{"-m", "mypy", "-O", "json", "--cache-dir", cacheDir, "--no-error-summary", "--no-color-output", "--no-pretty"}, targets...)
	stdout, stderr, code, err := execx.Output(dir, nil, python, args...)
	if err != nil {
		return nil, err
	}
	// 0: no errors; 1: errors found. 2 is a crash or a usage error.
	if code != 0 && code != 1 {
		return nil, fmt.Errorf("mypy exited %d: %s", code, strings.TrimSpace(stderr+stdout))
	}
	return ParseMypy(stdout, dir)
}

type mypyError struct {
	File     string  `json:"file"`
	Line     int     `json:"line"`
	Message  string  `json:"message"`
	Code     *string `json:"code"`
	Severity string  `json:"severity"`
}

// ParseMypy reads mypy's JSON output, one object per line. Notes are left out; an error without
// a code is rule "error".
func ParseMypy(output, dir string) ([]findings.Finding, error) {
	var found []findings.Finding
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var e mypyError
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, fmt.Errorf("reading mypy's output: %w", err)
		}
		if e.Severity != "error" {
			continue
		}
		rule := "error"
		if e.Code != nil && *e.Code != "" {
			rule = *e.Code
		}
		file := Relative(dir, e.File)
		found = append(found, findings.Finding{Rule: rule, File: file,
			Text: fmt.Sprintf("%s:%d: [%s] %s", file, e.Line, rule, oneLine(e.Message))})
	}
	return found, nil
}

// Relative makes an absolute path relative to dir, slash-separated; others are only cleaned.
func Relative(dir, path string) string {
	if !filepath.IsAbs(path) {
		return filepath.ToSlash(filepath.Clean(path))
	}
	if rel, err := filepath.Rel(resolve(dir), resolve(path)); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(path)
}

// resolve follows the symlinks of the longest existing part of path (/tmp is /private/tmp on
// macOS), so the tools' paths and the project directory compare equal.
func resolve(path string) string {
	path = filepath.Clean(path)
	if r, err := filepath.EvalSymlinks(path); err == nil {
		return r
	}
	parent := filepath.Dir(path)
	if parent == path {
		return path
	}
	return filepath.Join(resolve(parent), filepath.Base(path))
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
