// Package changedlines measures how much of the code changed since a git ref the tests ran: the
// changed lines that coverage.py considers executable (run or missed), from its JSON report.
package changedlines

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/jar-work/go-quality/internal/gitdiff"
)

// FileLines is what coverage.py recorded for one file: the executable lines that ran and those
// that did not. Lines excluded from measurement (# pragma: no cover) are in neither.
type FileLines struct {
	Executed []int `json:"executed_lines"`
	Missing  []int `json:"missing_lines"`
}

// Coverage maps files, relative to the project, to their lines.
type Coverage map[string]FileLines

// ReadCoverage reads the report `coverage json` writes. Paths are made relative to dir; files
// outside it are dropped.
func ReadCoverage(path, dir string) (Coverage, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("reading %s (run the tests first): %w", path, err)
	}
	var report struct {
		Files map[string]FileLines `json:"files"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	cov := Coverage{}
	for name, lines := range report.Files {
		rel := filepath.Clean(filepath.FromSlash(name))
		if filepath.IsAbs(rel) {
			r, err := filepath.Rel(resolve(dir), resolve(rel))
			if err != nil {
				continue
			}
			rel = r
		}
		if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		cov[filepath.ToSlash(rel)] = lines
	}
	return cov, nil
}

// resolve follows the symlinks of the longest existing part of path (/tmp is /private/tmp on
// macOS).
func resolve(path string) string {
	if r, err := filepath.EvalSymlinks(path); err == nil {
		return r
	}
	parent := filepath.Dir(path)
	if parent == path {
		return path
	}
	return filepath.Join(resolve(parent), filepath.Base(path))
}

// Covered reports whether line ran (ok is false when it is not executable).
func (f FileLines) Covered(line int) (covered, ok bool) {
	if slices.Contains(f.Executed, line) {
		return true, true
	}
	return false, slices.Contains(f.Missing, line)
}

// Result is the coverage of the changed lines.
type Result struct {
	Executable, Covered int
	// Uncovered lists the changed executable lines no test ran, per file.
	Uncovered map[string][]int
	// Unmeasured are changed files coverage.py has no data for (an omit setting, say): their
	// changed lines of code count as not covered.
	Unmeasured []string
}

// Percent is the share of the changed executable lines that ran; 100 when none changed.
func (r Result) Percent() float64 {
	if r.Executable == 0 {
		return 100
	}
	return 100 * float64(r.Covered) / float64(r.Executable)
}

// Measure counts, among the changed lines of each file (relative to dir), the executable ones
// and those the tests ran. statements holds, per file, the statements that span several lines
// as [first, last]: coverage.py records them under their first line, so a change on any of their
// lines counts as a change of that first line.
func Measure(dir string, cov Coverage, changed map[string][]gitdiff.LineRange, statements map[string][][2]int) (Result, error) {
	r := Result{Uncovered: map[string][]int{}}
	for _, file := range slices.Sorted(maps.Keys(changed)) {
		last := map[int]int{}
		for _, s := range statements[file] {
			last[s[0]] = s[1]
		}
		lines, measured := cov[file]
		var candidates []int
		if measured {
			candidates = slices.Concat(lines.Executed, lines.Missing)
		} else {
			code, err := codeLines(filepath.Join(dir, filepath.FromSlash(file)))
			if err != nil {
				return Result{}, err
			}
			candidates = code
			r.Unmeasured = append(r.Unmeasured, file)
		}
		slices.Sort(candidates)
		for _, line := range slices.Compact(candidates) {
			if !changedIn(changed[file], line, max(line, last[line])) {
				continue
			}
			r.Executable++
			if covered, _ := lines.Covered(line); covered {
				r.Covered++
			} else {
				r.Uncovered[file] = append(r.Uncovered[file], line)
			}
		}
	}
	return r, nil
}

// changedIn reports whether a line from first to last changed.
func changedIn(ranges []gitdiff.LineRange, first, last int) bool {
	for line := first; line <= last; line++ {
		if gitdiff.Contains(ranges, line) {
			return true
		}
	}
	return false
}

// codeLines are the lines of a file that are neither blank nor only a comment.
func codeLines(path string) ([]int, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	var lines []int
	for i, text := range strings.Split(string(data), "\n") {
		text = strings.TrimSpace(text)
		if text != "" && !strings.HasPrefix(text, "#") {
			lines = append(lines, i+1)
		}
	}
	return lines, nil
}

// Ranges writes sorted line numbers as ranges of consecutive lines: "3-5, 9".
func Ranges(lines []int) string {
	var parts []string
	for i := 0; i < len(lines); {
		j := i
		for j+1 < len(lines) && lines[j+1] == lines[j]+1 {
			j++
		}
		part := strconv.Itoa(lines[i])
		if j > i {
			part += "-" + strconv.Itoa(lines[j])
		}
		parts = append(parts, part)
		i = j + 1
	}
	return strings.Join(parts, ", ")
}
