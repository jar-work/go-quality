// Package pyanalysis runs pyquality's analyzer (analyzer.py, embedded) with a Python project's
// interpreter: per file, the outermost functions with their range, cyclomatic complexity and
// mutmut's view of them, and the comments and constructs that switch a check off. The analyzer
// only uses the standard library, so it runs with whatever the project's virtualenv holds.
package pyanalysis

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/jar-work/go-quality/internal/execx"
)

//go:embed analyzer.py
var analyzerPy []byte

// Function is an outermost function: functions nested in it count toward its complexity.
type Function struct {
	Name       string `json:"name"`  // qualified: f, Class.method, Class.Inner.method; #2... for a repeated name
	Start      int    `json:"start"` // first line, decorators included
	End        int    `json:"end"`
	Body       int    `json:"body"` // first line of the body
	Complexity int    `json:"complexity"`
	// Key is mutmut's name for the function (x_f, xǁClassǁmethod), empty when mutmut never
	// mutates it (a function nested in a statement, a method of a nested class).
	Key string `json:"key"`
	// Skip says why mutmut does not mutate a function that has a key: decorated, a Protocol
	// class... Empty when it does.
	Skip string `json:"skip"`
	// Mutable: mutmut creates at least one mutant in the body, pragmas aside.
	Mutable bool `json:"mutable"`
	// Pragma: a "pragma: no mutate" comment in the function, or a standalone one before it in
	// its class or module, may leave it without mutants.
	Pragma bool `json:"pragma"`
}

// MayMutate reports whether mutmut may create mutants in the function.
func (f Function) MayMutate() bool { return f.Key != "" && f.Skip == "" && (f.Mutable || f.Pragma) }

// MustMutate reports whether mutmut must create mutants in the function: when it does not, the
// names do not match and a run would check nothing.
func (f Function) MustMutate() bool { return f.Key != "" && f.Skip == "" && f.Mutable && !f.Pragma }

// Mark is a suppression found on a line.
type Mark struct {
	Rule string `json:"rule"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

type File struct {
	Functions    []Function `json:"functions"`
	Suppressions []Mark     `json:"suppressions"`
	// Statements are the statements, compound statement headers and decorators that span
	// several lines, as [first, last]: coverage.py records them under their first line.
	Statements [][2]int `json:"statements"`
	Error      string   `json:"error"`
}

// Result maps each analyzed file (relative to the project) to what was found in it.
type Result struct {
	Python string          `json:"python"`
	Files  map[string]File `json:"files"`
}

// Analyze runs the analyzer with python on files (relative to dir). A file that does not parse
// is an error.
func Analyze(python, dir string, files []string) (Result, error) {
	script, err := os.CreateTemp("", "pyquality-analyzer-*.py")
	if err != nil {
		return Result{}, err
	}
	defer os.Remove(script.Name())
	if _, err := script.Write(analyzerPy); err != nil {
		return Result{}, errors.Join(err, script.Close())
	}
	if err := script.Close(); err != nil {
		return Result{}, err
	}
	if files == nil {
		files = []string{}
	}
	input, err := json.Marshal(map[string][]string{"files": files})
	if err != nil {
		return Result{}, err
	}
	stdout, stderr, code, err := execx.Output(dir, strings.NewReader(string(input)), python, "-I", script.Name(), dir)
	if err != nil {
		return Result{}, fmt.Errorf("running %s: %w", python, err)
	}
	if code != 0 {
		return Result{}, fmt.Errorf("analyzer failed: %s", strings.TrimSpace(stderr))
	}
	return Parse(stdout)
}

// Parse reads the analyzer's output. Files the analyzer could not parse make it fail.
func Parse(output string) (Result, error) {
	var r Result
	if err := json.Unmarshal([]byte(output), &r); err != nil {
		return r, fmt.Errorf("reading the analyzer's output: %w", err)
	}
	var broken []string
	for _, file := range slices.Sorted(maps.Keys(r.Files)) {
		if e := r.Files[file].Error; e != "" {
			broken = append(broken, file+": "+e)
		}
	}
	if len(broken) > 0 {
		return r, fmt.Errorf("cannot parse %s", strings.Join(broken, "; "))
	}
	return r, nil
}

// Enclosing returns the function of fns whose lines contain line.
func Enclosing(fns []Function, line int) (Function, bool) {
	for _, f := range fns {
		if line >= f.Start && line <= f.End {
			return f, true
		}
	}
	return Function{}, false
}
