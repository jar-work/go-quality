// Package tscrap scores the functions of a TypeScript project for CRAP: complexity from
// tsquality's analyzer, statement coverage from the Istanbul JSON report (coverage-final.json)
// that Vitest writes.
package tscrap

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jar-work/go-quality/internal/crap"
	"github.com/jar-work/go-quality/internal/tsanalysis"
)

// Range is a span of a file, as Istanbul records it. An end column may be null (end of line).
type Range struct {
	Start tsanalysis.Pos `json:"start"`
	End   struct {
		Line   int  `json:"line"`
		Column *int `json:"column"`
	} `json:"end"`
}

type fn struct {
	Name string `json:"name"`
	Loc  Range  `json:"loc"`
}

// FileCoverage is one file of coverage-final.json.
type FileCoverage struct {
	Path         string           `json:"path"`
	StatementMap map[string]Range `json:"statementMap"`
	S            map[string]int   `json:"s"`
	FnMap        map[string]fn    `json:"fnMap"`
	F            map[string]int   `json:"f"`
}

// Coverage maps files, relative to the project, to their coverage.
type Coverage map[string]FileCoverage

// ReadCoverage reads an Istanbul coverage-final.json and makes its absolute paths relative to
// dir. Files outside dir are dropped.
func ReadCoverage(path, dir string) (Coverage, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("reading %s (run the tests first): %w", path, err)
	}
	var raw map[string]FileCoverage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	root := resolve(dir)
	cov := Coverage{}
	for key, fc := range raw {
		p := fc.Path
		if p == "" {
			p = key
		}
		rel, err := filepath.Rel(root, resolve(p))
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		cov[filepath.ToSlash(rel)] = fc
	}
	return cov, nil
}

// resolve follows the symlinks of the longest existing part of path (/tmp is /private/tmp on
// macOS), so paths from Vitest and from the working directory compare equal.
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

// Funcs scores every function the analyzer found. A file missing from the coverage counts as
// 0% covered.
func Funcs(analysis tsanalysis.Result, cov Coverage) []crap.Func {
	var funcs []crap.Func
	for _, file := range slices.Sorted(maps.Keys(analysis.Files)) {
		fc, ok := cov[file]
		for _, fn := range analysis.Files[file].Functions {
			c := 0.0
			if ok {
				c = FunctionCoverage(fc, fn)
			}
			funcs = append(funcs, crap.Func{Key: file + ":" + fn.Name, Complexity: fn.Complexity, Coverage: c})
		}
	}
	return funcs
}

// FunctionCoverage is the share of the statements inside fn that ran. A function without
// statements of its own (an arrow that returns an expression, in some reports) is covered when
// Istanbul's function counter for it is.
func FunctionCoverage(fc FileCoverage, fn tsanalysis.Function) float64 {
	var covered, total int
	for id, r := range fc.StatementMap {
		if !inside(r.Start, fn) {
			continue
		}
		total++
		if fc.S[id] > 0 {
			covered++
		}
	}
	if total > 0 {
		return float64(covered) / float64(total)
	}
	for id, f := range fc.FnMap {
		if inside(f.Loc.Start, fn) && fc.F[id] > 0 {
			return 1
		}
	}
	return 0
}

func inside(p tsanalysis.Pos, fn tsanalysis.Function) bool {
	return !p.Before(fn.Start) && p.Before(fn.End)
}
