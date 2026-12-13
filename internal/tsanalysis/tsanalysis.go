// Package tsanalysis runs tsquality's analyzer (analyzer.js, embedded) on a TypeScript project:
// per file, the outermost functions with their cyclomatic complexity and range, the
// suppressions and the unsafe patterns. The analyzer parses with a pinned TypeScript that
// tsanalysis installs once in the user's cache, whatever TypeScript the project uses.
package tsanalysis

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jar-work/go-quality/internal/execx"
	"github.com/jar-work/go-quality/internal/tools"
)

//go:embed analyzer.js
var analyzerJS []byte

// TypeScriptEnv points at an installed typescript package directory, to use instead of the
// pinned one in the cache (offline machines, tests).
const TypeScriptEnv = "TSQUALITY_TYPESCRIPT"

// Pos is a position in a file: line from 1, column from 0 (as in Istanbul's coverage).
type Pos struct {
	Line   int `json:"line"`
	Column int `json:"column"`
}

// Before reports whether p comes before q.
func (p Pos) Before(q Pos) bool {
	return p.Line < q.Line || (p.Line == q.Line && p.Column < q.Column)
}

// Function is an outermost function: functions nested in it count toward its complexity.
type Function struct {
	Name       string `json:"name"`
	Start      Pos    `json:"start"`
	End        Pos    `json:"end"`
	Complexity int    `json:"complexity"`
}

// Mark is a suppression or an unsafe pattern found on a line.
type Mark struct {
	Rule string `json:"rule"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

type File struct {
	Functions    []Function `json:"functions"`
	Suppressions []Mark     `json:"suppressions"`
	Security     []Mark     `json:"security"`
}

// Result maps each analyzed file (relative to the project) to what was found in it.
type Result struct {
	TypeScript string          `json:"typescript"`
	Files      map[string]File `json:"files"`
}

// Analyze runs the analyzer on files (source code) and configs (bundler configurations, checked
// for production source maps), both relative to dir.
func Analyze(dir string, files, configs []string) (Result, error) {
	tsDir, err := TypeScript()
	if err != nil {
		return Result{}, err
	}
	script, err := os.CreateTemp("", "tsquality-analyzer-*.js")
	if err != nil {
		return Result{}, err
	}
	defer os.Remove(script.Name())
	if _, err := script.Write(analyzerJS); err != nil {
		return Result{}, errors.Join(err, script.Close())
	}
	if err := script.Close(); err != nil {
		return Result{}, err
	}
	input, err := json.Marshal(map[string][]string{"files": files, "configs": configs})
	if err != nil {
		return Result{}, err
	}
	stdout, stderr, code, err := execx.Output(dir, strings.NewReader(string(input)), "node", script.Name(), tsDir, dir)
	if err != nil {
		return Result{}, fmt.Errorf("running node (tsquality needs Node.js): %w", err)
	}
	if code != 0 {
		return Result{}, fmt.Errorf("analyzer failed: %s", strings.TrimSpace(stderr))
	}
	return Parse(stdout)
}

// Parse reads the analyzer's output.
func Parse(output string) (Result, error) {
	var r Result
	if err := json.Unmarshal([]byte(output), &r); err != nil {
		return r, fmt.Errorf("reading the analyzer's output: %w", err)
	}
	return r, nil
}

// TypeScript returns the directory of the typescript package the analyzer loads: $TSQUALITY_TYPESCRIPT,
// or the pinned version in the cache, installed with npm on first use.
func TypeScript() (string, error) {
	if dir := os.Getenv(TypeScriptEnv); dir != "" {
		return dir, nil
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("locating the cache for TypeScript %s (or set %s): %w", tools.TypeScript, TypeScriptEnv, err)
	}
	return Install(filepath.Join(cache, "goquality"), tools.TypeScript)
}

// Install makes sure typescript@version is installed under cacheDir and returns its package
// directory. It installs into a temporary directory and renames it into place, so a concurrent
// run never sees half an installation.
func Install(cacheDir, version string) (string, error) {
	final := filepath.Join(cacheDir, "typescript-"+version)
	pkg := filepath.Join(final, "node_modules", "typescript")
	if _, err := os.Stat(filepath.Join(pkg, "package.json")); err == nil {
		return pkg, nil
	}
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(cacheDir, ".typescript-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	out, code, err := execx.Run(tmp, nil, nil, "npm", "install", "--prefix", tmp, "--no-save", "--no-package-lock",
		"--no-audit", "--no-fund", "--ignore-scripts", "typescript@"+version)
	if err != nil || code != 0 {
		return "", fmt.Errorf("installing typescript@%s for tsquality's analyzer (or set %s): %v %s", version, TypeScriptEnv, err, out)
	}
	// A concurrent run may have renamed its own installation into place first: what counts is
	// that one is there.
	renameErr := os.Rename(tmp, final)
	if _, err := os.Stat(filepath.Join(pkg, "package.json")); err != nil {
		return "", errors.Join(renameErr, err)
	}
	return pkg, nil
}
