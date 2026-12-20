// Package stryker runs Stryker (with its Vitest runner) on one target of a TypeScript project at
// a time and turns its JSON report into the same summary gremlins' runs produce, so both are
// judged by mutation.Evaluate.
//
// It protects the machine like goquality's gremlins runs: it takes the same machine-wide lock
// (one mutation run at a time, Go or TypeScript), runs Stryker under taskpolicy -b on macOS,
// and caps Stryker's concurrency.
package stryker

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/jar-work/go-quality/internal/config"
	"github.com/jar-work/go-quality/internal/execx"
	"github.com/jar-work/go-quality/internal/gitdiff"
	"github.com/jar-work/go-quality/internal/lock"
	"github.com/jar-work/go-quality/internal/mutation"
	"github.com/jar-work/go-quality/internal/node"
	"github.com/jar-work/go-quality/internal/tools"
)

// Options are settings of one invocation that do not come from .quality.yaml.
type Options struct {
	Diff        string        // mutate only the lines changed since this git ref
	LockTimeout time.Duration // how long to wait for another run to finish; 0 waits forever
	LockDir     string        // directory of the lock file; empty means lock.DefaultDir()
}

// Mutant is a mutant worth showing: one that survived or that no test covers.
type Mutant struct {
	File, Mutator, Replacement, Status string
	Line                               int
}

func (m Mutant) String() string {
	text := fmt.Sprintf("%s:%d %s", m.File, m.Line, m.Mutator)
	if m.Replacement != "" {
		text += " -> " + oneLine(m.Replacement)
	}
	return text
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 60 {
		return s[:57] + "..."
	}
	return s
}

// Result is one target's run.
type Result struct {
	Summary              mutation.Summary
	Survived, NoCoverage []Mutant
	// Unchanged: with a diff, none of the target's files changed since the ref, so Stryker did
	// not run.
	Unchanged bool
}

// Run mutates files (the target's source files, relative to dir) and returns the result. With
// opts.Diff it mutates only the lines changed since the merge base with that ref, and whole
// files that git does not track yet.
func Run(dir string, cfg config.TSMutation, target config.MutationPackage, files []string, opts Options, out io.Writer) (Result, error) {
	if out == nil {
		out = io.Discard
	}
	if len(files) == 0 {
		return Result{}, fmt.Errorf("%s holds no source file to mutate", target.Path)
	}
	mutate := files
	if opts.Diff != "" {
		ranges, err := gitdiff.Changed(dir, opts.Diff, files)
		if err != nil {
			return Result{}, err
		}
		if len(ranges) == 0 {
			return Result{Unchanged: true}, nil
		}
		mutate = Patterns(ranges)
	}
	bin, err := Check(dir, cfg, out)
	if err != nil {
		return Result{}, err
	}
	tmp, err := os.MkdirTemp("", "tsquality-stryker-")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(tmp)
	reportPath := filepath.Join(tmp, "mutation.json")
	configPath := filepath.Join(tmp, "stryker.config.json")
	if err := writeJSON(configPath, Config(cfg, mutate, reportPath)); err != nil {
		return Result{}, err
	}
	holder := lock.Holder{PID: os.Getpid(), Dir: dir, Package: "stryker " + target.Path}
	if opts.Diff != "" {
		holder.Package += " (diff " + opts.Diff + ")"
	}
	l, err := lock.Acquire(lock.Options{Dir: opts.LockDir, Name: mutation.LockName, Timeout: opts.LockTimeout, Out: out}, holder)
	if err != nil {
		return Result{}, err
	}
	defer l.Release()
	name, args := mutation.Background(runtime.GOOS, mutation.HasTaskpolicy(), bin, []string{"run", configPath})
	// Stryker inherits the locked file: if tsquality dies, the lock stays held until Stryker
	// and the test runners it started exit too.
	output, code, err := execx.RunInheriting([]*os.File{l.File}, dir, nil, out, name, args...)
	if err != nil {
		return Result{}, err
	}
	data, err := os.ReadFile(filepath.Clean(reportPath))
	if err != nil {
		return Result{}, fmt.Errorf("stryker exited %d without a report: %s", code, lastLines(output, 15))
	}
	return ParseReport(data, dir)
}

// Check finds the project's Stryker and the plugins the configuration needs. It warns when
// Stryker's version is not the pinned one.
func Check(dir string, cfg config.TSMutation, out io.Writer) (string, error) {
	install := fmt.Sprintf("npm install --save-dev %s@%s %s@%s", tools.StrykerCore, tools.Stryker, tools.StrykerVites, tools.Stryker)
	if cfg.TypescriptChecker {
		install += fmt.Sprintf(" %s@%s", tools.StrykerTSC, tools.Stryker)
	}
	bin, err := node.Bin(dir, "stryker")
	if err != nil {
		return "", fmt.Errorf("stryker is not installed in the project: %s", install)
	}
	plugins := []string{tools.StrykerVites}
	if cfg.TypescriptChecker {
		plugins = append(plugins, tools.StrykerTSC)
	}
	for _, p := range append(plugins, tools.StrykerCore) {
		v, ok := node.Version(dir, p)
		if !ok {
			return "", fmt.Errorf("%s is not installed in the project: %s", p, install)
		}
		if v != tools.Stryker {
			fmt.Fprintf(out, "warning: %s %s is installed, tsquality is pinned to %s: results may differ from CI\n", p, v, tools.Stryker)
		}
	}
	return bin, nil
}

// Config is the Stryker configuration of one run. The project's own Stryker configuration, if
// any, is not read: thresholds and safety settings come from .quality.yaml.
func Config(cfg config.TSMutation, mutate []string, reportPath string) map[string]any {
	plugins := []string{tools.StrykerVites}
	c := map[string]any{
		"testRunner":         "vitest",
		"mutate":             mutate,
		"concurrency":        cfg.Concurrency,
		"timeoutFactor":      cfg.TimeoutFactor,
		"timeoutMS":          cfg.TimeoutMS,
		"coverageAnalysis":   "perTest",
		"reporters":          []string{"json", "progress-append-only"},
		"jsonReporter":       map[string]any{"fileName": reportPath},
		"thresholds":         map[string]any{"high": 100, "low": 0, "break": nil},
		"incremental":        false,
		"fileLogLevel":       "off",
		"allowConsoleColors": false,
	}
	if cfg.TypescriptChecker {
		plugins = append(plugins, tools.StrykerTSC)
		c["checkers"] = []string{"typescript"}
	}
	c["plugins"] = plugins
	return c
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}

type report struct {
	Files map[string]struct {
		Mutants []struct {
			MutatorName string `json:"mutatorName"`
			Replacement string `json:"replacement"`
			Status      string `json:"status"`
			Location    struct {
				Start struct {
					Line int `json:"line"`
				} `json:"start"`
			} `json:"location"`
		} `json:"mutants"`
	} `json:"files"`
}

// ParseReport reads Stryker's JSON report (mutation-testing-report-schema). Statuses map to
// gremlins' summary: Survived is LIVED, NoCoverage NOT COVERED, CompileError and RuntimeError
// NOT VIABLE, Ignored SKIPPED. Efficacy and mutant coverage are computed as gremlins does:
// killed / (killed + survived), and covered mutants / all mutants that ran or had no test.
func ParseReport(data []byte, dir string) (Result, error) {
	var r report
	if err := json.Unmarshal(data, &r); err != nil {
		return Result{}, fmt.Errorf("reading Stryker's report: %w", err)
	}
	var res Result
	s := &res.Summary
	for _, file := range slices.Sorted(maps.Keys(r.Files)) {
		name := relative(file, dir)
		for _, m := range r.Files[file].Mutants {
			mutant := Mutant{File: name, Line: m.Location.Start.Line, Mutator: m.MutatorName, Replacement: m.Replacement, Status: m.Status}
			switch m.Status {
			case "Killed":
				s.Killed++
			case "Survived":
				s.Lived++
				res.Survived = append(res.Survived, mutant)
			case "NoCoverage":
				s.NotCovered++
				res.NoCoverage = append(res.NoCoverage, mutant)
			case "Timeout":
				s.TimedOut++
			case "CompileError", "RuntimeError":
				s.NotViable++
			case "Ignored":
				s.Skipped++
			default:
				return Result{}, fmt.Errorf("stryker report: unknown mutant status %q in %s", m.Status, name)
			}
		}
	}
	if tested := s.Killed + s.Lived; tested > 0 {
		s.Efficacy = 100 * float64(s.Killed) / float64(tested)
	}
	if all := s.Killed + s.Lived + s.TimedOut + s.NotCovered; all > 0 {
		s.MutantCoverage = 100 * float64(s.Killed+s.Lived+s.TimedOut) / float64(all)
	}
	return res, nil
}

func relative(file, dir string) string {
	if !filepath.IsAbs(file) {
		return filepath.ToSlash(file)
	}
	if rel, err := filepath.Rel(dir, file); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return file
}
