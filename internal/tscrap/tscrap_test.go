package tscrap

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/jar-work/go-quality/internal/tsanalysis"
)

// coverage of src/a.ts: f spans lines 1-5 with three statements (two ran); g spans lines 7-7
// with no statement of its own and its function counter at 1; h (8-8) has a counter at 0.
const coverageJSON = `{
  "%[1]s/src/a.ts": {
    "path": "%[1]s/src/a.ts",
    "statementMap": {
      "0": {"start": {"line": 2, "column": 2}, "end": {"line": 2, "column": null}},
      "1": {"start": {"line": 3, "column": 2}, "end": {"line": 3, "column": 10}},
      "2": {"start": {"line": 4, "column": 2}, "end": {"line": 4, "column": 10}},
      "3": {"start": {"line": 6, "column": 0}, "end": {"line": 6, "column": 10}}
    },
    "s": {"0": 1, "1": 0, "2": 4, "3": 1},
    "fnMap": {
      "0": {"name": "g", "loc": {"start": {"line": 7, "column": 10}, "end": {"line": 7, "column": 20}}},
      "1": {"name": "h", "loc": {"start": {"line": 8, "column": 10}, "end": {"line": 8, "column": 20}}}
    },
    "f": {"0": 1, "1": 0}
  },
  "/elsewhere/b.ts": {"path": "/elsewhere/b.ts", "statementMap": {}, "s": {}, "fnMap": {}, "f": {}}
}`

func function(name string, from, to tsanalysis.Pos, c int) tsanalysis.Function {
	return tsanalysis.Function{Name: name, Start: from, End: to, Complexity: c}
}

func TestReadCoverageAndFuncs(t *testing.T) {
	dir := t.TempDir()
	report := filepath.Join(dir, "coverage-final.json")
	if err := os.WriteFile(report, []byte(strings.ReplaceAll(coverageJSON, "%[1]s", dir)), 0o600); err != nil {
		t.Fatal(err)
	}
	cov, err := ReadCoverage(report, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cov) != 1 || cov["src/a.ts"].S["2"] != 4 {
		t.Fatalf("coverage = %+v", cov)
	}
	analysis := tsanalysis.Result{Files: map[string]tsanalysis.File{
		"src/a.ts": {Functions: []tsanalysis.Function{
			function("f", tsanalysis.Pos{Line: 1, Column: 0}, tsanalysis.Pos{Line: 5, Column: 1}, 4),
			function("g", tsanalysis.Pos{Line: 7, Column: 10}, tsanalysis.Pos{Line: 7, Column: 20}, 1),
			function("h", tsanalysis.Pos{Line: 8, Column: 10}, tsanalysis.Pos{Line: 8, Column: 20}, 1),
		}},
		"src/untested.ts": {Functions: []tsanalysis.Function{function("u", tsanalysis.Pos{Line: 1}, tsanalysis.Pos{Line: 3}, 2)}},
	}}
	funcs := Funcs(analysis, cov)
	var got []string
	for _, f := range funcs {
		got = append(got, f.Key+"="+strconv.FormatFloat(f.Coverage, 'f', -1, 64)[:min(5, len(strconv.FormatFloat(f.Coverage, 'f', -1, 64)))])
	}
	if want := "src/a.ts:f=0.666,src/a.ts:g=1,src/a.ts:h=0,src/untested.ts:u=0"; strings.Join(got, ",") != want {
		t.Errorf("funcs = %v, want %s", got, want)
	}
	if funcs[0].Complexity != 4 {
		t.Errorf("complexity = %d", funcs[0].Complexity)
	}
}

func TestFunctionCoverageBoundaries(t *testing.T) {
	fc := FileCoverage{
		StatementMap: map[string]Range{
			"before": {Start: tsanalysis.Pos{Line: 2, Column: 4}},
			"first":  {Start: tsanalysis.Pos{Line: 2, Column: 5}},
			"last":   {Start: tsanalysis.Pos{Line: 4, Column: 0}},
			"after":  {Start: tsanalysis.Pos{Line: 4, Column: 1}},
		},
		S: map[string]int{"before": 1, "first": 1, "last": 0, "after": 1},
	}
	f := function("f", tsanalysis.Pos{Line: 2, Column: 5}, tsanalysis.Pos{Line: 4, Column: 1}, 1)
	if c := FunctionCoverage(fc, f); c != 0.5 {
		t.Errorf("coverage = %v, want 0.5 (start included, end excluded)", c)
	}
	if c := FunctionCoverage(FileCoverage{}, f); c != 0 {
		t.Errorf("no statements, no counters = %v", c)
	}
}

func TestReadCoverageErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReadCoverage(filepath.Join(dir, "missing.json"), dir); err == nil || !strings.Contains(err.Error(), "run the tests first") {
		t.Errorf("missing: %v", err)
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCoverage(bad, dir); err == nil {
		t.Error("invalid JSON accepted")
	}
}

func TestReadCoverageUsesKeyWithoutPath(t *testing.T) {
	dir := t.TempDir()
	report := filepath.Join(dir, "c.json")
	content := `{"` + filepath.Join(dir, "src", "k.ts") + `": {"statementMap": {}, "s": {}, "fnMap": {}, "f": {}}}`
	if err := os.WriteFile(report, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cov, err := ReadCoverage(report, dir)
	if _, ok := cov["src/k.ts"]; err != nil || !ok {
		t.Errorf("coverage = %v %v", cov, err)
	}
}
