package changedlines

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jar-work/go-quality/internal/gitdiff"
)

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Recorded from coverage 7.18.0 (trimmed).
const reportJSON = `{"meta": {"version": "7.18.0"}, "files": {
  "app/a.py": {"executed_lines": [1, 2, 4], "summary": {"covered_lines": 3}, "missing_lines": [5, 7], "excluded_lines": [6]},
  "PROJECT/app/b.py": {"executed_lines": [1], "missing_lines": []},
  "/elsewhere/c.py": {"executed_lines": [1], "missing_lines": [2]},
  "../d.py": {"executed_lines": [1], "missing_lines": []}},
  "totals": {"percent_covered": 71.4}}`

func TestReadCoverage(t *testing.T) {
	dir := t.TempDir()
	path := write(t, dir, "coverage.json", strings.Replace(reportJSON, "PROJECT", dir, 1))
	cov, err := ReadCoverage(path, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cov) != 2 || len(cov["app/a.py"].Executed) != 3 || len(cov["app/a.py"].Missing) != 2 || len(cov["app/b.py"].Executed) != 1 {
		t.Errorf("coverage = %+v", cov)
	}
	if _, err := ReadCoverage(filepath.Join(dir, "none.json"), dir); err == nil || !strings.Contains(err.Error(), "run the tests first") {
		t.Errorf("missing report: %v", err)
	}
	if _, err := ReadCoverage(write(t, dir, "bad.json", "{"), dir); err == nil {
		t.Error("invalid report accepted")
	}
}

func TestCovered(t *testing.T) {
	f := FileLines{Executed: []int{1}, Missing: []int{2}}
	for line, want := range map[int][2]bool{1: {true, true}, 2: {false, true}, 3: {false, false}} {
		if c, ok := f.Covered(line); c != want[0] || ok != want[1] {
			t.Errorf("line %d: %v %v", line, c, ok)
		}
	}
}

func TestMeasure(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "app/omitted.py", "# a comment\n\nx = 1\n  # indented comment\ny = 2\n")
	cov := Coverage{
		"app/a.py": {Executed: []int{1, 2, 4}, Missing: []int{5, 7}},
		"app/b.py": {Executed: []int{1, 3}, Missing: []int{2}},
	}
	r, err := Measure(dir, cov, map[string][]gitdiff.LineRange{
		"app/a.py":       {{From: 2, To: 3}, {From: 5, To: 6}}, // 2 ran, 3 is not executable, 5 missed, 6 excluded
		"app/b.py":       {{From: 1, To: 0}},                   // untracked: every executable line counts
		"app/omitted.py": {{From: 1, To: 5}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Executable != 7 || r.Covered != 3 {
		t.Errorf("executable %d, covered %d", r.Executable, r.Covered)
	}
	if got := r.Uncovered["app/a.py"]; len(got) != 1 || got[0] != 5 {
		t.Errorf("uncovered a = %v", got)
	}
	if Ranges(r.Uncovered["app/omitted.py"]) != "3, 5" || Ranges(r.Uncovered["app/b.py"]) != "2" {
		t.Errorf("uncovered = %v", r.Uncovered)
	}
	if len(r.Unmeasured) != 1 || r.Unmeasured[0] != "app/omitted.py" {
		t.Errorf("unmeasured = %v", r.Unmeasured)
	}
	if p := r.Percent(); p < 42.85 || p > 42.86 {
		t.Errorf("percent = %v", p)
	}
	if _, err := Measure(dir, cov, map[string][]gitdiff.LineRange{"app/gone.py": {{From: 1, To: 1}}}, nil); err == nil {
		t.Error("an unreadable unmeasured file is not an error")
	}
	empty, err := Measure(dir, cov, nil, nil)
	if err != nil || empty.Executable != 0 || empty.Percent() != 100 {
		t.Errorf("nothing changed: %+v %v", empty, err)
	}
	full, _ := Measure(dir, cov, map[string][]gitdiff.LineRange{"app/a.py": {{From: 1, To: 2}}}, nil)
	if full.Percent() != 100 || full.Covered != 2 {
		t.Errorf("all covered: %+v", full)
	}
	// coverage.py records a multi-line statement under its first line: a change on a later line
	// of the statement counts as its first line, run or not.
	statements := map[string][][2]int{"app/a.py": {{2, 3}, {5, 6}}, "app/b.py": {{1, 2}}}
	spans, _ := Measure(dir, cov, map[string][]gitdiff.LineRange{
		"app/a.py": {{From: 3, To: 3}, {From: 6, To: 6}}, // the second lines of 2 (ran) and 5 (missed)
		"app/b.py": {{From: 3, To: 3}},                   // a one-line statement: no span reaches it
	}, statements)
	if spans.Executable != 3 || spans.Covered != 2 || Ranges(spans.Uncovered["app/a.py"]) != "5" {
		t.Errorf("multi-line statements: %+v", spans)
	}
}

func TestRanges(t *testing.T) {
	for want, lines := range map[string][]int{"": nil, "3": {3}, "3-5": {3, 4, 5}, "1, 3-4, 9": {1, 3, 4, 9}, "1-2, 4": {1, 2, 4}} {
		if got := Ranges(lines); got != want {
			t.Errorf("Ranges(%v) = %q, want %q", lines, got, want)
		}
	}
}
