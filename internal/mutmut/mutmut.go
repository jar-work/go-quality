// Package mutmut runs mutmut on one target of a Python project at a time and turns its results
// into the same summary gremlins' and Stryker's runs produce, so all are judged by
// mutation.Evaluate.
//
// It protects the machine and the worktree like the other mutation runs: it takes the same
// machine-wide lock (one mutation run at a time, whatever the language), runs mutmut under
// taskpolicy -b on macOS, always passes --max-children (mutmut's default is one per CPU), and runs
// it in a copy of the project, so no mutants/ directory or configuration is ever written to the
// worktree.
//
// mutmut never mutates module-level code, decorated functions (except @staticmethod and
// @classmethod), methods of nested classes or Protocol classes: Run reports what of the target
// it leaves alone. With a diff it selects the changed functions by their mutmut names, and fails
// a target when mutmut created no mutant for a function that has mutable code: a name that does
// not match would otherwise pass a run that checked nothing.
package mutmut

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jar-work/go-quality/internal/changedlines"
	"github.com/jar-work/go-quality/internal/config"
	"github.com/jar-work/go-quality/internal/execx"
	"github.com/jar-work/go-quality/internal/gitdiff"
	"github.com/jar-work/go-quality/internal/lock"
	"github.com/jar-work/go-quality/internal/mutation"
	"github.com/jar-work/go-quality/internal/pyanalysis"
)

// Options are settings of one invocation that do not come from .quality.yaml.
type Options struct {
	Diff        string        // mutate only the functions changed since this git ref
	LockTimeout time.Duration // how long to wait for another run to finish; 0 waits forever
	LockDir     string        // directory of the lock file; empty means lock.DefaultDir()
}

// ExcludedMarker marks the tests mutation never runs: tests that need a database or other
// services are slow, and they belong to the gate, not to every mutant.
const ExcludedMarker = "db"

// NoTestsMessage is how mutmut 3.10.0 says that no test runs any of the mutated functions.
const NoTestsMessage = "could not find any test case for any mutant"

// ShownChanges is how many surviving or uncovered mutants get their change shown (one `mutmut
// show` each); the rest are listed by line.
const ShownChanges = 20

// Mutant is a mutant worth showing: one that survived or that no test covers.
type Mutant struct {
	Name     string // mutmut's: app.variants.x_pick__mutmut_3
	File     string
	Line     int
	Function string // the analyzer's name: pick, Class.method
	Change   string // "a + b -> a - b", when known
}

func (m Mutant) String() string {
	text := fmt.Sprintf("%s:%d %s", m.File, m.Line, m.Function)
	if m.Change != "" {
		return text + ": " + m.Change
	}
	return text + " (" + m.Name + ")"
}

// Result is one target's run.
type Result struct {
	Summary              mutation.Summary
	Survived, NoCoverage []Mutant
	// Unchanged: with a diff, none of the target's files changed since the ref, so mutmut did
	// not run.
	Unchanged bool
	// NotMutated lists what of the target (with a diff, of what changed) mutmut leaves alone.
	NotMutated []string
	// Nothing: without a diff, the target has no function mutmut mutates, so mutmut did not
	// run; Problems says so.
	Nothing bool
	// Problems fail the target: mutants that crashed or were not checked, functions mutmut
	// created no mutant for.
	Problems []string
	// Warnings do not: suspicious mutants.
	Warnings []string
}

// selection is what a run mutates and checks.
type selection struct {
	globs      []string            // mutant names to run; none runs every mutant of the target
	prefixes   []string            // with globs, the mutants counted
	required   map[string][]string // per file, the mutmut keys that must have mutants
	names      map[string]string   // per file and key, the analyzer's function name
	notMutated []string
}

// Run mutates the files of target (relative to dir) with python's mutmut and returns the result.
// analysis holds the analyzer's view of those files. With opts.Diff it mutates only the
// functions changed since the merge base with that ref, and whole files git does not track yet.
func Run(dir, python string, cfg config.PyMutation, target config.MutationPackage, files []string, analysis map[string]pyanalysis.File, opts Options, out io.Writer) (Result, error) {
	if out == nil {
		out = io.Discard
	}
	if len(files) == 0 {
		return Result{}, fmt.Errorf("%s holds no source file to mutate", target.Path)
	}
	if err := CheckProjectConfig(dir); err != nil {
		return Result{}, err
	}
	var ranges map[string][]gitdiff.LineRange
	if opts.Diff != "" {
		var err error
		if ranges, err = gitdiff.Changed(dir, opts.Diff, files); err != nil {
			return Result{}, err
		}
		if len(ranges) == 0 {
			return Result{Unchanged: true}, nil
		}
	}
	sel, err := selectFunctions(dir, files, analysis, ranges)
	if err != nil {
		return Result{}, err
	}
	// Nothing mutmut would mutate: running it would only fail ("no mutant matches").
	if opts.Diff != "" && len(sel.globs) == 0 {
		return Result{NotMutated: sel.notMutated}, nil
	}
	if opts.Diff == "" && !anyMayMutate(files, analysis) {
		return Result{NotMutated: sel.notMutated, Nothing: true, Problems: []string{fmt.Sprintf(
			"%s has no function mutmut mutates (decorated, or nothing to mutate; module-level code is never mutated): remove it from mutation.targets",
			target.Path)}}, nil
	}
	// The run mutates the tree as it is now, whatever changes while it waits for the lock: the
	// selection above was made from it.
	copyDir, err := os.MkdirTemp("", "pyquality-mutmut-")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(copyDir)
	entries, err := Snapshot(dir, copyDir, python)
	if err != nil {
		return Result{}, err
	}
	if err := WriteConfig(copyDir, cfg, files, entries); err != nil {
		return Result{}, err
	}
	holder := lock.Holder{PID: os.Getpid(), Dir: dir, Package: "mutmut " + target.Path}
	if opts.Diff != "" {
		holder.Package += " (diff " + opts.Diff + ")"
	}
	l, err := lock.Acquire(lock.Options{Dir: opts.LockDir, Name: mutation.LockName, Timeout: opts.LockTimeout, Out: out}, holder)
	if err != nil {
		return Result{}, err
	}
	defer l.Release()
	name, args := mutation.Background(runtime.GOOS, mutation.HasTaskpolicy(), python, Args(cfg, sel.globs))
	// mutmut inherits the locked file: if pyquality dies, the lock stays held until mutmut and
	// the children it forked exit too.
	w := &statusFilter{out: out}
	output, code, err := execx.RunInheriting([]*os.File{l.File}, copyDir, nil, w, name, args...)
	w.Flush()
	if err != nil {
		return Result{}, err
	}
	// When no test runs any mutated function, mutmut stops before testing a single mutant: every
	// mutant then has no coverage.
	noTests := code == 1 && strings.Contains(output, NoTestsMessage)
	if code != 0 && !noTests {
		return Result{}, fmt.Errorf("mutmut exited %d: %s", code, lastLines(clean(output), 15))
	}
	metas := map[string]Meta{}
	for _, f := range files {
		m, err := ReadMeta(filepath.Join(copyDir, "mutants", filepath.FromSlash(f)+".meta"))
		if err != nil {
			return Result{}, err
		}
		metas[f] = m
	}
	res := summarize(metas, sel, noTests)
	res.NotMutated = sel.notMutated
	show(python, copyDir, res.Survived)
	return res, nil
}

func anyMayMutate(files []string, analysis map[string]pyanalysis.File) bool {
	for _, f := range files {
		if slices.ContainsFunc(analysis[f].Functions, pyanalysis.Function.MayMutate) {
			return true
		}
	}
	return false
}

// Args are the arguments of python that run mutmut on globs (every mutant when there are none).
// --max-children is always passed: mutmut's default is one child per CPU.
func Args(cfg config.PyMutation, globs []string) []string {
	return append([]string{"-m", "mutmut", "run", "--max-children", strconv.Itoa(cfg.Workers)}, globs...)
}

// CheckProjectConfig refuses a project that configures mutmut itself: [tool.mutmut] in
// pyproject.toml would override the configuration pyquality writes, and pyquality alone decides
// what is mutated and how.
func CheckProjectConfig(dir string) error {
	for file, header := range map[string]string{"pyproject.toml": "[tool.mutmut", "setup.cfg": "[mutmut]"} {
		data, err := os.ReadFile(filepath.Clean(filepath.Join(dir, file)))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), header) {
				return fmt.Errorf("%s configures mutmut (%s): remove it; pyquality writes mutmut's configuration from .quality.yaml", file, strings.TrimSpace(line))
			}
		}
	}
	return nil
}

// selectFunctions decides what to mutate. Without ranges, every function of files; with them,
// the functions that contain a changed line.
func selectFunctions(dir string, files []string, analysis map[string]pyanalysis.File, ranges map[string][]gitdiff.LineRange) (selection, error) {
	sel := selection{required: map[string][]string{}, names: map[string]string{}}
	skipped := map[string]int{}
	for _, file := range files {
		fileRanges, changed := ranges[file]
		if ranges != nil && !changed {
			continue
		}
		fns := analysis[file].Functions
		for _, fn := range fns {
			sel.names[file+" "+fn.Key] = fn.Name
			if ranges != nil && !touches(fileRanges, fn) {
				continue
			}
			switch {
			case fn.Key == "" || fn.Skip != "":
				reason := fn.Skip
				if fn.Key == "" {
					reason = "only module-level functions and methods of module-level classes are mutated"
				}
				if ranges == nil {
					skipped[reason]++
					continue
				}
				sel.notMutated = append(sel.notMutated, fmt.Sprintf("%s:%s: %s", file, fn.Name, explain(reason)))
			case !fn.MayMutate():
				if ranges != nil {
					sel.notMutated = append(sel.notMutated, fmt.Sprintf("%s:%s: no code mutmut mutates", file, fn.Name))
				}
			default:
				if fn.MustMutate() {
					sel.required[file] = append(sel.required[file], fn.Key)
				}
				if ranges != nil {
					prefix := MutantPrefix(file, fn.Key)
					sel.prefixes = append(sel.prefixes, prefix)
					sel.globs = append(sel.globs, prefix+"*")
				}
			}
		}
		if ranges != nil {
			lines, err := moduleLevel(filepath.Join(dir, filepath.FromSlash(file)), fileRanges, fns)
			if err != nil {
				return selection{}, err
			}
			if len(lines) > 0 {
				sel.notMutated = append(sel.notMutated, fmt.Sprintf("%s:%s: module-level code, which mutmut does not mutate", file, changedlines.Ranges(lines)))
			}
		}
	}
	for _, reason := range slices.Sorted(maps.Keys(skipped)) {
		noun := "functions"
		if skipped[reason] == 1 {
			noun = "function"
		}
		sel.notMutated = append(sel.notMutated, fmt.Sprintf("%d %s: %s", skipped[reason], noun, explain(reason)))
	}
	return sel, nil
}

func explain(reason string) string {
	switch reason {
	case "decorated":
		return "not mutated: mutmut skips decorated functions (keep the logic in a plain function the handler calls)"
	case "only module-level functions and methods of module-level classes are mutated":
		return "not mutated: mutmut only mutates module-level functions and methods of module-level classes"
	}
	return "not mutated: " + reason
}

func touches(ranges []gitdiff.LineRange, fn pyanalysis.Function) bool {
	for line := fn.Start; line <= fn.End; line++ {
		if gitdiff.Contains(ranges, line) {
			return true
		}
	}
	return false
}

// moduleLevel returns the changed lines of code (not blank, not only a comment) outside every
// function.
func moduleLevel(path string, ranges []gitdiff.LineRange, fns []pyanalysis.Function) ([]int, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	var lines []int
	for i, text := range strings.Split(string(data), "\n") {
		n := i + 1
		text = strings.TrimSpace(text)
		if text == "" || strings.HasPrefix(text, "#") || !gitdiff.Contains(ranges, n) {
			continue
		}
		if _, inside := pyanalysis.Enclosing(fns, n); !inside {
			lines = append(lines, n)
		}
	}
	return lines, nil
}

// Module is the module name mutmut gives a file: its path without .py, dots for slashes, and no
// leading "src.".
func Module(file string) string {
	return strings.TrimPrefix(strings.ReplaceAll(strings.TrimSuffix(file, ".py"), "/", "."), "src.")
}

// MutantPrefix is the start of the names of the mutants of a function: app.variants.x_pick__mutmut_
// (mutmut drops ".__init__" from the names of a package's own functions).
func MutantPrefix(file, key string) string {
	return strings.ReplaceAll(Module(file)+"."+key+"__mutmut_", ".__init__.", ".")
}

// Snapshot copies the files git lists in dir (tracked and untracked, not ignored) to copyDir,
// leaving out the virtualenv of python and any mutants/ directory. It returns the top-level
// entries copied.
func Snapshot(dir, copyDir, python string) ([]string, error) {
	out, code, err := execx.Run(dir, nil, nil, "git", "-c", "core.quotePath=false", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	if err != nil || code != 0 {
		return nil, fmt.Errorf("pyquality mutation copies the files git lists, and git ls-files failed: %v %s", err, strings.TrimSpace(out))
	}
	venv := ""
	if rel, err := filepath.Rel(dir, filepath.Dir(filepath.Dir(python))); err == nil && !strings.HasPrefix(rel, "..") && rel != "." {
		venv = filepath.ToSlash(rel)
	}
	// Both trees are opened as roots: a listed name cannot reach outside either.
	src, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	dst, err := os.OpenRoot(copyDir)
	if err != nil {
		return nil, err
	}
	defer dst.Close()
	top := map[string]bool{}
	for _, f := range strings.Split(out, "\x00") {
		if f == "" || f == "mutants" || strings.HasPrefix(f, "mutants/") || (venv != "" && (f == venv || strings.HasPrefix(f, venv+"/"))) {
			continue
		}
		copied, err := copyEntry(src, dst, filepath.FromSlash(f))
		if err != nil {
			return nil, err
		}
		if copied {
			top[strings.SplitN(f, "/", 2)[0]] = true
		}
	}
	return slices.Sorted(maps.Keys(top)), nil
}

// copyEntry copies a file or a symbolic link. A file git lists but that was deleted is skipped.
func copyEntry(src, dst *os.Root, name string) (bool, error) {
	fi, err := src.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := dst.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		return false, err
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		target, err := src.Readlink(name)
		if err != nil {
			return false, err
		}
		return true, dst.Symlink(target, name)
	case !fi.Mode().IsRegular():
		return false, nil // a submodule, a socket...
	}
	data, err := src.ReadFile(name)
	if err != nil {
		return false, err
	}
	return true, dst.WriteFile(name, data, fi.Mode().Perm())
}

// WriteConfig adds mutmut's configuration to the copy's setup.cfg: what to mutate (files), the
// other top-level entries to copy next to it, the tests to leave out and the timeouts.
func WriteConfig(copyDir string, cfg config.PyMutation, files, entries []string) error {
	var sources []string
	for _, f := range files {
		top := strings.SplitN(f, "/", 2)[0]
		if !slices.Contains(sources, top) {
			sources = append(sources, top)
		}
	}
	var also []string
	for _, e := range entries {
		if !slices.Contains(sources, e) {
			also = append(also, e)
		}
	}
	var b strings.Builder
	b.WriteString("\n[mutmut]\n")
	list := func(key string, values []string) {
		if len(values) == 0 {
			return
		}
		b.WriteString(key + " =\n")
		for _, v := range values {
			b.WriteString("    " + v + "\n")
		}
	}
	list("source_paths", sources)
	list("only_mutate", files)
	list("also_copy", also)
	list("pytest_add_cli_args", []string{"-m", "not " + ExcludedMarker})
	fmt.Fprintf(&b, "timeout_multiplier = %s\n", strconv.FormatFloat(cfg.TimeoutMultiplier, 'f', -1, 64))
	fmt.Fprintf(&b, "timeout_constant = %s\n", strconv.FormatFloat(cfg.TimeoutConstant, 'f', -1, 64))
	fmt.Fprintf(&b, "process_isolation = %s\n", cfg.ProcessIsolation)
	// The copy has no .git: change detection would only warn.
	b.WriteString("use_git_change_detection = false\n")
	root, err := os.OpenRoot(copyDir)
	if err != nil {
		return err
	}
	defer root.Close()
	existing, err := root.ReadFile("setup.cfg")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return root.WriteFile("setup.cfg", append(existing, b.String()...), 0o600)
}

// Meta is what mutmut records per source file, in mutants/<file>.meta.
type Meta struct {
	// ExitCodeByKey maps a mutant's name to the exit code of its test run (nil: not run).
	ExitCodeByKey map[string]*int `json:"exit_code_by_key"`
	// HashByFunctionName has one entry per function mutmut created mutants for, by key (x_pick).
	HashByFunctionName map[string]string `json:"hash_by_function_name"`
	// SourceSpanByKey is where each mutant is: start line, start column, end line, end column.
	SourceSpanByKey map[string][]int `json:"source_span_by_key"`
}

// ReadMeta reads a .meta file. A missing one is empty: mutmut writes none for a file it created
// no mutant in.
func ReadMeta(path string) (Meta, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if errors.Is(err, os.ErrNotExist) {
		return Meta{}, nil
	}
	if err != nil {
		return Meta{}, err
	}
	var m Meta
	if err := json.Unmarshal(data, &m); err != nil {
		return Meta{}, fmt.Errorf("reading %s: %w", filepath.Base(path), err)
	}
	return m, nil
}

// Status is mutmut's name for an exit code (mutmut 3.10.0, stats.py).
func Status(code *int) string {
	if code == nil {
		return "not checked"
	}
	switch *code {
	case 1, 3:
		return "killed"
	case 0:
		return "survived"
	case 5, 33:
		return "no tests"
	case 2:
		return "check was interrupted by user"
	case 34:
		return "skipped"
	case 36, -24, 24, 152, 255:
		return "timeout"
	case 37:
		return "caught by type check"
	case -11, -9:
		return "segfault"
	}
	return "suspicious"
}

// summarize counts the mutants of the selection. Survived maps to Lived, "no tests" to
// NotCovered, "caught by type check" to NotViable. Efficacy and mutant coverage are computed as
// for gremlins: killed / (killed + survived), and covered mutants / all mutants that ran or had
// no test.
func summarize(metas map[string]Meta, sel selection, noTests bool) Result {
	var res Result
	s := &res.Summary
	bad := map[string]int{}
	suspicious := 0
	for _, file := range slices.Sorted(maps.Keys(metas)) {
		m := metas[file]
		for _, name := range slices.Sorted(maps.Keys(m.ExitCodeByKey)) {
			if len(sel.prefixes) > 0 && !slices.ContainsFunc(sel.prefixes, func(p string) bool { return strings.HasPrefix(name, p) }) {
				continue
			}
			mutant := Mutant{Name: name, File: file, Function: functionName(sel, file, name)}
			if span := m.SourceSpanByKey[name]; len(span) > 0 {
				mutant.Line = span[0]
			}
			status := Status(m.ExitCodeByKey[name])
			if noTests {
				status = "no tests"
			}
			switch status {
			case "killed":
				s.Killed++
			case "survived":
				s.Lived++
				res.Survived = append(res.Survived, mutant)
			case "no tests":
				s.NotCovered++
				res.NoCoverage = append(res.NoCoverage, mutant)
			case "timeout":
				s.TimedOut++
			case "caught by type check":
				s.NotViable++
			case "skipped":
				s.Skipped++
			case "suspicious":
				suspicious++
			default:
				bad[status]++
			}
		}
		for _, key := range sel.required[file] {
			if _, ok := m.HashByFunctionName[key]; !ok {
				res.Problems = append(res.Problems, fmt.Sprintf("mutmut created no mutant in %s:%s (%s), which has code it mutates: the names do not match, so it was not checked",
					file, sel.names[file+" "+key], key))
			}
		}
	}
	for _, status := range slices.Sorted(maps.Keys(bad)) {
		res.Problems = append(res.Problems, fmt.Sprintf("%d mutants %s: the run is broken, not strict (a segfault on every mutant is a fork problem: try process-isolation: forkserver)",
			bad[status], statusText(status)))
	}
	if suspicious > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("%d suspicious mutants: their test run ended in an unexpected way", suspicious))
	}
	slices.SortStableFunc(res.Survived, compareMutants)
	slices.SortStableFunc(res.NoCoverage, compareMutants)
	if tested := s.Killed + s.Lived; tested > 0 {
		s.Efficacy = 100 * float64(s.Killed) / float64(tested)
	}
	if all := s.Killed + s.Lived + s.TimedOut + s.NotCovered; all > 0 {
		s.MutantCoverage = 100 * float64(s.Killed+s.Lived+s.TimedOut) / float64(all)
	}
	return res
}

// compareMutants orders mutants by file, line and mutmut's number (x_f__mutmut_2 before
// x_f__mutmut_10).
func compareMutants(a, b Mutant) int {
	return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(number(a.Name), number(b.Name)), cmp.Compare(a.Name, b.Name))
}

func number(name string) int {
	n, _ := strconv.Atoi(name[strings.LastIndex(name, "_")+1:])
	return n
}

// Uncovered groups the mutants no test covers by function: no test runs any of them, so one line
// per function says it.
func Uncovered(mutants []Mutant) []string {
	type group struct {
		file, function string
		from, to, n    int
	}
	var groups []*group
	byKey := map[string]*group{}
	for _, m := range mutants {
		key := m.File + " " + m.Function
		g, ok := byKey[key]
		if !ok {
			g = &group{file: m.File, function: m.Function, from: m.Line, to: m.Line}
			byKey[key] = g
			groups = append(groups, g)
		}
		g.from, g.to, g.n = min(g.from, m.Line), max(g.to, m.Line), g.n+1
	}
	var lines []string
	for _, g := range groups {
		where := strconv.Itoa(g.from)
		if g.to > g.from {
			where += "-" + strconv.Itoa(g.to)
		}
		noun := "mutants"
		if g.n == 1 {
			noun = "mutant"
		}
		lines = append(lines, fmt.Sprintf("%s:%s %s: %d %s", g.file, where, g.function, g.n, noun))
	}
	return lines
}

func statusText(status string) string {
	switch status {
	case "segfault":
		return "crashed (segfault)"
	case "check was interrupted by user":
		return "were interrupted"
	}
	return "were " + status
}

func functionName(sel selection, file, name string) string {
	key, _, _ := strings.Cut(name, "__mutmut_")
	key = key[strings.LastIndex(key, ".")+1:] // after the module
	if n, ok := sel.names[file+" "+key]; ok {
		return n
	}
	return key
}

// show fills in the change of the first ShownChanges mutants with `mutmut show`.
func show(python, copyDir string, mutants []Mutant) {
	for i := range mutants[:min(len(mutants), ShownChanges)] {
		output, code, err := execx.Run(copyDir, nil, nil, python, "-m", "mutmut", "show", mutants[i].Name)
		if err == nil && code == 0 {
			mutants[i].Change = Change(output)
		}
	}
}

// Change reads the first changed line out of `mutmut show`'s diff: "before -> after".
func Change(diff string) string {
	var before, after string
	for _, line := range strings.Split(diff, "\n") {
		switch {
		case strings.HasPrefix(line, "---") || strings.HasPrefix(line, "+++"):
		case isDef(line):
		case strings.HasPrefix(line, "-") && before == "":
			before = oneLine(line[1:])
		case strings.HasPrefix(line, "+") && after == "":
			after = oneLine(line[1:])
		}
	}
	if before == "" && after == "" {
		return ""
	}
	return before + " -> " + after
}

func isDef(line string) bool {
	text := strings.TrimSpace(line[min(1, len(line)):])
	return (strings.HasPrefix(line, "-") || strings.HasPrefix(line, "+")) &&
		(strings.HasPrefix(text, "def ") || strings.HasPrefix(text, "async def "))
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 60 {
		return s[:57] + "..."
	}
	return s
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}

// statusFilter passes mutmut's output on line by line, keeping of each line only what follows
// its last carriage return: mutmut redraws a status line with \r ten times a second.
type statusFilter struct {
	out io.Writer
	buf bytes.Buffer
}

func (w *statusFilter) Write(p []byte) (int, error) {
	w.buf.Write(p)
	for {
		i := bytes.IndexByte(w.buf.Bytes(), '\n')
		if i < 0 {
			return len(p), nil
		}
		line := w.buf.Next(i + 1)
		w.emit(string(line[:i]))
	}
}

// Flush writes what is left after the last newline.
func (w *statusFilter) Flush() {
	w.emit(w.buf.String())
	w.buf.Reset()
}

// clean applies statusFilter to a whole output.
func clean(output string) string {
	var b strings.Builder
	w := &statusFilter{out: &b}
	_, _ = w.Write([]byte(output))
	w.Flush()
	return b.String()
}

func (w *statusFilter) emit(line string) {
	if i := strings.LastIndexByte(line, '\r'); i >= 0 {
		line = line[i+1:]
	}
	if strings.TrimSpace(line) != "" {
		fmt.Fprintln(w.out, line)
	}
}
