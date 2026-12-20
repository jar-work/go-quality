// Package pycrap scores the functions of a Python project for CRAP: complexity from pyquality's
// analyzer, statement coverage from coverage.py's JSON report.
package pycrap

import (
	"maps"
	"slices"

	"github.com/jar-work/go-quality/internal/changedlines"
	"github.com/jar-work/go-quality/internal/crap"
	"github.com/jar-work/go-quality/internal/pyanalysis"
)

// Funcs scores every function the analyzer found. A file missing from the coverage counts as 0%
// covered.
func Funcs(analysis pyanalysis.Result, cov changedlines.Coverage) []crap.Func {
	var funcs []crap.Func
	for _, file := range slices.Sorted(maps.Keys(analysis.Files)) {
		lines := cov[file]
		for _, fn := range analysis.Files[file].Functions {
			funcs = append(funcs, crap.Func{Key: file + ":" + fn.Name, Complexity: fn.Complexity, Coverage: FunctionCoverage(lines, fn)})
		}
	}
	return funcs
}

// FunctionCoverage is the share of the executable lines of fn's body that ran. The def line and
// decorators run when the module is imported, so they do not count.
func FunctionCoverage(lines changedlines.FileLines, fn pyanalysis.Function) float64 {
	var covered, total int
	for line := fn.Body; line <= fn.End; line++ {
		ran, executable := lines.Covered(line)
		if !executable {
			continue
		}
		total++
		if ran {
			covered++
		}
	}
	if total == 0 {
		return 0
	}
	return float64(covered) / float64(total)
}
