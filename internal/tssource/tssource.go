// Package tssource selects the source files of a TypeScript project that tsquality analyzes and
// mutates: the TypeScript and JavaScript files under the included directories, minus tests,
// stories, declaration files and the configured exclusions.
package tssource

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Extensions are the files analyzed.
var Extensions = []string{".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}

// DefaultExclude is always excluded: tests and what only tests or tooling use.
var DefaultExclude = []string{
	"**/*.test.*", "**/*.spec.*", "**/*.stories.*", "**/*.d.ts", "**/*.d.mts", "**/*.d.cts",
	"**/__tests__/**", "**/__mocks__/**",
}

// skippedDirs are never walked.
var skippedDirs = []string{"node_modules", "dist", "build", "coverage"}

// Select returns the source files under include (directories or files relative to dir), as
// slash-separated paths relative to dir, sorted. A pattern of exclude or DefaultExclude that
// matches a file leaves it out. An include path that does not exist is an error: a typo
// would otherwise analyze nothing.
func Select(dir string, include, exclude []string) ([]string, error) {
	matchers, err := compileAll(append(slices.Clone(DefaultExclude), exclude...))
	if err != nil {
		return nil, err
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
			if !seen[rel] && IsSource(rel) && !matchAny(matchers, rel) {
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

// IsSource reports whether path has one of Extensions.
func IsSource(path string) bool {
	return slices.Contains(Extensions, filepath.Ext(path))
}

// Filter keeps the files of selected that are in paths.
func Filter(selected, paths []string) []string {
	var kept []string
	for _, p := range paths {
		if slices.Contains(selected, p) {
			kept = append(kept, p)
		}
	}
	return kept
}

// Under keeps the files of selected that are target or inside it (a directory).
func Under(selected []string, target string) []string {
	target = strings.TrimSuffix(filepath.ToSlash(filepath.Clean(target)), "/")
	var kept []string
	for _, f := range selected {
		if target == "." || f == target || strings.HasPrefix(f, target+"/") {
			kept = append(kept, f)
		}
	}
	return kept
}

func compileAll(patterns []string) ([]*regexp.Regexp, error) {
	matchers := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		re, err := Compile(p)
		if err != nil {
			return nil, err
		}
		matchers = append(matchers, re)
	}
	return matchers, nil
}

func matchAny(matchers []*regexp.Regexp, path string) bool {
	for _, re := range matchers {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}

// Compile turns a glob into a regular expression over slash-separated relative paths: ** matches
// any number of directories (including none), * and ? anything but a slash.
func Compile(glob string) (*regexp.Regexp, error) {
	if glob == "" {
		return nil, errors.New("source.exclude: empty pattern")
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(glob); i++ {
		c := glob[i]
		switch {
		case strings.HasPrefix(glob[i:], "**/"):
			b.WriteString("(?:.*/)?")
			i += 2
		case strings.HasPrefix(glob[i:], "**"):
			b.WriteString(".*")
			i++
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}
