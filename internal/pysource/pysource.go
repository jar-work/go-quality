// Package pysource selects the source files of a Python project that pyquality analyzes and
// mutates: the .py files under the included directories, minus tests and the configured
// exclusions. Patterns are globs as tssource compiles them (** spans directories).
package pysource

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/jar-work/go-quality/internal/tssource"
)

// DefaultExclude is always excluded: tests and pytest's configuration files.
var DefaultExclude = []string{"**/tests/**", "**/test_*.py", "**/*_test.py", "**/conftest.py"}

// skippedDirs are never walked, nor are hidden directories (.venv, .git...).
var skippedDirs = []string{"__pycache__", "venv", "node_modules", "build", "dist", "mutants"}

// Select returns the .py files under include (directories or files relative to dir), as
// slash-separated paths relative to dir, sorted. A pattern of exclude or DefaultExclude that
// matches a file leaves it out. An include path that does not exist is an error: a typo would
// otherwise analyze nothing.
func Select(dir string, include, exclude []string) ([]string, error) {
	var matchers []*regexp.Regexp
	for _, p := range append(slices.Clone(DefaultExclude), exclude...) {
		re, err := tssource.Compile(p)
		if err != nil {
			return nil, err
		}
		matchers = append(matchers, re)
	}
	seen := map[string]bool{}
	var files []string
	for _, inc := range include {
		root := filepath.Join(dir, filepath.FromSlash(inc))
		if _, err := os.Stat(root); err != nil {
			return nil, fmt.Errorf("source.include %s: %w", inc, err)
		}
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if path != root && skipDir(d.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			rel, err := filepath.Rel(dir, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if !seen[rel] && strings.HasSuffix(rel, ".py") && !slices.ContainsFunc(matchers, func(re *regexp.Regexp) bool { return re.MatchString(rel) }) {
				seen[rel] = true
				files = append(files, rel)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	slices.Sort(files)
	return files, nil
}

func skipDir(name string) bool {
	return strings.HasPrefix(name, ".") || slices.Contains(skippedDirs, name)
}
