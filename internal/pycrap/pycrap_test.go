package pycrap

import (
	"testing"

	"github.com/jar-work/go-quality/internal/changedlines"
	"github.com/jar-work/go-quality/internal/pyanalysis"
)

func TestFuncs(t *testing.T) {
	analysis := pyanalysis.Result{Files: map[string]pyanalysis.File{
		"app/b.py": {Functions: []pyanalysis.Function{{Name: "untested", Start: 1, End: 3, Body: 2, Complexity: 4}}},
		"app/a.py": {Functions: []pyanalysis.Function{
			// decorated: lines 1-2 are the decorator and def, which ran at import.
			{Name: "half", Start: 1, End: 5, Body: 3, Complexity: 2},
			{Name: "Class.full", Start: 7, End: 8, Body: 8, Complexity: 1},
			{Name: "empty", Start: 10, End: 11, Body: 11, Complexity: 1},
		}},
	}}
	cov := changedlines.Coverage{"app/a.py": {Executed: []int{1, 2, 3, 7, 8}, Missing: []int{5}}}
	funcs := Funcs(analysis, cov)
	want := map[string]float64{"app/a.py:half": 0.5, "app/a.py:Class.full": 1, "app/a.py:empty": 0, "app/b.py:untested": 0}
	if len(funcs) != len(want) || funcs[0].Key != "app/a.py:half" || funcs[3].Key != "app/b.py:untested" {
		t.Fatalf("funcs = %+v", funcs)
	}
	for _, f := range funcs {
		if f.Coverage != want[f.Key] {
			t.Errorf("%s: coverage %v, want %v", f.Key, f.Coverage, want[f.Key])
		}
	}
	if funcs[3].Complexity != 4 || funcs[0].Complexity != 2 {
		t.Errorf("complexity lost: %+v", funcs)
	}
}
