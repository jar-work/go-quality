package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jar-work/go-quality/internal/config"
	"github.com/jar-work/go-quality/internal/findings"
	"github.com/jar-work/go-quality/internal/lock"
	"github.com/jar-work/go-quality/internal/mutation"
	"github.com/jar-work/go-quality/internal/stryker"
	"github.com/jar-work/go-quality/internal/tsanalysis"
)

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func executable(t *testing.T, dir, name, content string) {
	t.Helper()
	write(t, dir, name, content)
	if err := os.Chmod(filepath.Join(dir, filepath.FromSlash(name)), 0o700); err != nil {
		t.Fatal(err)
	}
}

const offlineConfig = "security:\n  osv: {disabled: true}\n  gitleaks: {disabled: true}\n  hadolint: {disabled: true}\n  trivy: {disabled: true}\n"

// sample.ts: tested() is covered by the fake coverage, complex() is not.
const sampleTS = `export function tested(x: number): number {
  return x > 0 ? 1 : -1;
}

export function complex(a: number, b: number): string {
  if (a > 0 && b > 0) return "both";
  if (a > 0 || b > 0) return "one";
  for (let i = 0; i < a; i++) {
    if (i === b) return "found";
  }
  return "none";
}
`

// fakeCoverage covers tested() (line 2) and nothing of complex().
const fakeCoverage = `{"PROJECT/src/sample.ts": {"path": "PROJECT/src/sample.ts",
  "statementMap": {"0": {"start": {"line": 2, "column": 2}, "end": {"line": 2, "column": 24}},
                   "1": {"start": {"line": 6, "column": 2}, "end": {"line": 6, "column": 30}}},
  "s": {"0": 3, "1": 0}, "fnMap": {}, "f": {}}}`

// newProject writes a project with fake tsc and vitest: each exits with the code in tsc-exit or
// vitest-exit (0 when missing); vitest writes fake-coverage.json where it is told to.
func newProject(t *testing.T, cfg string) string {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, "package.json", `{"name": "sample"}`)
	write(t, dir, ".quality.yaml", cfg)
	write(t, dir, "src/sample.ts", sampleTS)
	write(t, dir, "src/sample.test.ts", "test\n")
	write(t, dir, "fake-coverage.json", fakeCoverage)
	write(t, dir, "node_modules/vitest/package.json", `{"version": "5.0.5"}`)
	write(t, dir, "node_modules/@vitest/coverage-v8/package.json", `{"version": "5.0.5"}`)
	executable(t, dir, "node_modules/.bin/tsc", "#!/bin/sh\necho \"tsc $*\"\nexit $(cat tsc-exit 2>/dev/null || echo 0)\n")
	executable(t, dir, "node_modules/.bin/vitest", "#!/bin/sh\necho \"vitest $*\"\n"+
		"for a in \"$@\"; do case $a in --coverage.reportsDirectory=*) d=${a#*=};; esac; done\n"+
		"mkdir -p \"$d\" && sed \"s#PROJECT#$PWD#g\" fake-coverage.json > \"$d/coverage-final.json\"\n"+
		"exit $(cat vitest-exit 2>/dev/null || echo 0)\n")
	return dir
}

// fakeAnalysis replaces the analyzer with the facts of sample.ts plus extra marks.
func fakeAnalysis(t *testing.T, suppressions, security []tsanalysis.Mark) *int {
	t.Helper()
	calls := 0
	previous := analyze
	analyze = func(dir string, files, configs []string) (tsanalysis.Result, error) {
		calls++
		if strings.Join(files, ",") != "src/sample.ts" {
			t.Errorf("analyzed files %v", files)
		}
		return tsanalysis.Result{Files: map[string]tsanalysis.File{"src/sample.ts": {
			Functions: []tsanalysis.Function{
				{Name: "tested", Start: tsanalysis.Pos{Line: 1}, End: tsanalysis.Pos{Line: 3, Column: 1}, Complexity: 2},
				{Name: "complex", Start: tsanalysis.Pos{Line: 5}, End: tsanalysis.Pos{Line: 12, Column: 1}, Complexity: 8},
			},
			Suppressions: suppressions,
			Security:     security,
		}}}, nil
	}
	t.Cleanup(func() { analyze = previous })
	return &calls
}

func runIn(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(dir, args, &out)
	return out.String(), err
}

func contains(t *testing.T, out string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestCheckPassesOnACleanProject(t *testing.T) {
	calls := fakeAnalysis(t, nil, nil)
	dir := newProject(t, offlineConfig+"crap:\n  max: 100\n")
	out, err := runIn(t, dir, "check")
	if err != nil {
		t.Fatalf("check failed: %v\n%s", err, out)
	}
	contains(t, out, "tsc -b --noEmit", "Typecheck: ok", "Suppressions: ok", "code: ok", "Security: ok",
		"vitest run --coverage.enabled --coverage.reporter=json --coverage.reportsDirectory="+coverDir,
		"Tests: ok", "CRAP: ok", "Mutation: no targets configured", "Quality: ok")
	if *calls != 1 {
		t.Errorf("the analyzer ran %d times in one check", *calls)
	}
}

func TestCheckReportsEveryFailure(t *testing.T) {
	fakeAnalysis(t,
		[]tsanalysis.Mark{{Rule: "any", Line: 1, Text: "x: any"}},
		[]tsanalysis.Mark{{Rule: "eval", Line: 6, Text: "eval(x)"}})
	dir := newProject(t, offlineConfig+"crap:\n  max: 10\n")
	write(t, dir, "tsc-exit", "2")
	write(t, dir, ".env", "VITE_CLIENT_SECRET=s\n")
	out, err := runIn(t, dir, "check", "--skip", "mutation")
	if !errors.Is(err, errFailed) {
		t.Fatalf("err = %v\n%s", err, out)
	}
	contains(t, out,
		"Typecheck: FAILED",
		"NEW   src/sample.ts:1: any: x: any",
		"Type the value, fix the rule or the code",
		"NEW   src/sample.ts:6: eval: eval(x)",
		"NEW   .env:1: public-env-secret: VITE_CLIENT_SECRET",
		"NEW        src/sample.ts:complex: CRAP 72.0 > 10 (complexity 8, coverage 0.0%)",
		"== mutation (skipped)",
		"Quality: FAILED (typecheck, suppressions, security, crap)")
	if strings.Contains(out, "sample.ts:tested") {
		t.Errorf("the covered function is reported:\n%s", out)
	}
}

func TestCrapSkippedWhenTestsFail(t *testing.T) {
	fakeAnalysis(t, nil, nil)
	dir := newProject(t, offlineConfig)
	write(t, dir, "vitest-exit", "1")
	out, err := runIn(t, dir, "check", "--skip", "typecheck,suppressions,security,mutation")
	if !errors.Is(err, errFailed) {
		t.Fatalf("err = %v", err)
	}
	contains(t, out, "Tests: FAILED", "== crap (skipped: tests failed)")
}

func TestTestNeedsVitestAndACoverageProvider(t *testing.T) {
	dir := newProject(t, offlineConfig)
	if err := os.RemoveAll(filepath.Join(dir, "node_modules/@vitest/coverage-v8")); err != nil {
		t.Fatal(err)
	}
	if _, err := runIn(t, dir, "test"); err == nil || !strings.Contains(err.Error(), "npm install --save-dev @vitest/coverage-v8@5.0.5") {
		t.Errorf("no provider: %v", err)
	}
	write(t, dir, "node_modules/@vitest/coverage-istanbul/package.json", `{"version": "5.0.5"}`)
	if out, err := runIn(t, dir, "test"); err != nil {
		t.Errorf("istanbul provider refused: %v\n%s", err, out)
	}
	if err := os.Remove(filepath.Join(dir, "node_modules/.bin/vitest")); err != nil {
		t.Fatal(err)
	}
	if _, err := runIn(t, dir, "test"); err == nil || !strings.Contains(err.Error(), "Vitest") {
		t.Errorf("no vitest: %v", err)
	}
}

func TestTypecheckNeedsTypeScriptAndCanBeDisabled(t *testing.T) {
	dir := newProject(t, offlineConfig+"typecheck: {disabled: true}\n")
	if out, err := runIn(t, dir, "typecheck"); err != nil || out != "Typecheck: disabled\n" {
		t.Errorf("disabled: %v %q", err, out)
	}
	write(t, dir, ".quality.yaml", offlineConfig)
	if err := os.Remove(filepath.Join(dir, "node_modules/.bin/tsc")); err != nil {
		t.Fatal(err)
	}
	if _, err := runIn(t, dir, "typecheck"); err == nil || !strings.Contains(err.Error(), "typescript is not installed") {
		t.Errorf("no tsc: %v", err)
	}
}

func TestCrapBaselineLifecycle(t *testing.T) {
	fakeAnalysis(t, nil, nil)
	dir := newProject(t, offlineConfig+"crap:\n  max: 10\n")
	baseline := filepath.Join(dir, "quality", "crap-baseline.txt")
	if out, err := runIn(t, dir, "crap", "--update-baseline"); !errors.Is(err, errFailed) || !strings.Contains(out, "NEW") {
		t.Fatalf("update created entries from nothing: %v\n%s", err, out)
	}
	if out, err := runIn(t, dir, "crap", "--init-baseline"); err != nil || !strings.Contains(out, "Baseline created: 1 functions above CRAP 10") {
		t.Fatalf("init: %v\n%s", err, out)
	}
	if out, err := runIn(t, dir, "crap"); err != nil {
		t.Fatalf("check after init: %v\n%s", err, out)
	}
	data, _ := os.ReadFile(baseline)
	if !strings.Contains(string(data), "72.0 src/sample.ts:complex") {
		t.Errorf("baseline = %s", data)
	}
	// complex() fully covered: the update removes it.
	write(t, dir, "fake-coverage.json", strings.Replace(fakeCoverage, `"1": 0`, `"1": 1`, 1))
	if out, err := runIn(t, dir, "crap"); err != nil || !strings.Contains(out, "IMPROVED   src/sample.ts:complex no longer exceeds CRAP 10: record it with tsquality crap --update-baseline") {
		t.Fatalf("improvement: %v\n%s", err, out)
	}
	if out, err := runIn(t, dir, "crap", "--update-baseline"); err != nil || !strings.Contains(out, "Baseline updated: 0 functions above CRAP 10 (was 1)") {
		t.Fatalf("update: %v\n%s", err, out)
	}
	if _, err := runIn(t, dir, "crap", "--update-baseline", "--init-baseline"); err == nil || !strings.Contains(err.Error(), "exclude each other") {
		t.Errorf("both flags: %v", err)
	}
	write(t, dir, "vitest-exit", "1")
	if out, err := runIn(t, dir, "crap"); !errors.Is(err, errFailed) || strings.Contains(out, "CRAP") {
		t.Errorf("crap after failing tests: %v\n%s", err, out)
	}
}

func TestSuppressionsBaselineLifecycle(t *testing.T) {
	two := []tsanalysis.Mark{{Rule: "any", Line: 1, Text: "a"}, {Rule: "any", Line: 2, Text: "b"}}
	fakeAnalysis(t, two, nil)
	dir := newProject(t, offlineConfig)
	baseline := filepath.Join(dir, "quality", "suppressions-baseline.txt")
	if out, err := runIn(t, dir, "suppressions", "--update-baseline"); !errors.Is(err, errFailed) || !strings.Contains(out, "cannot absorb") {
		t.Fatalf("update absorbed new entries: %v\n%s", err, out)
	}
	if _, err := os.Stat(baseline); err == nil {
		t.Fatal("a refused update wrote the baseline")
	}
	if out, err := runIn(t, dir, "suppressions", "--init-baseline"); err != nil || !strings.Contains(out, "Baseline created: 2 suppressions") {
		t.Fatalf("init: %v\n%s", err, out)
	}
	if _, err := runIn(t, dir, "suppressions", "--init-baseline"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("second init: %v", err)
	}
	if out, err := runIn(t, dir, "suppressions"); err != nil || !strings.Contains(out, "Suppressions: ok") {
		t.Fatalf("check after init: %v\n%s", err, out)
	}
	fakeAnalysis(t, two[:1], nil)
	if out, err := runIn(t, dir, "suppressions"); err != nil || !strings.Contains(out, "FIXED  any src/sample.ts") {
		t.Fatalf("fixed not reported: %v\n%s", err, out)
	}
	if out, err := runIn(t, dir, "suppressions", "--update-baseline"); err != nil || !strings.Contains(out, "Baseline updated: 1 suppressions (was 2)") {
		t.Fatalf("update: %v\n%s", err, out)
	}
	counts, _ := findings.ReadBaseline(baseline)
	if counts["any src/sample.ts"] != 1 {
		t.Errorf("baseline = %v", counts)
	}
	write(t, dir, ".quality.yaml", offlineConfig+"suppressions: {disabled: true}\n")
	fakeAnalysis(t, append(two, two...), nil)
	if out, err := runIn(t, dir, "suppressions"); err != nil || out != "Suppressions: disabled\n" {
		t.Errorf("disabled: %v %q", err, out)
	}
}

func TestSecurityOSV(t *testing.T) {
	fakeAnalysis(t, nil, nil)
	cfg := "security:\n  gitleaks: {disabled: true}\n  hadolint: {disabled: true}\n  trivy: {disabled: true}\n  code: {disabled: true}\n"
	dir := newProject(t, cfg)
	previous := scanOSV
	t.Cleanup(func() { scanOSV = previous })
	var scanned string
	scanOSV = func(_, lockfile string) ([]findings.Finding, error) {
		scanned = lockfile
		return []findings.Finding{{Rule: "GHSA-1", File: "axios", Text: "axios@1.0.0: GHSA-1 [fixed in 1.2.0]"}}, nil
	}
	if _, err := runIn(t, dir, "security"); err == nil || !strings.Contains(err.Error(), "no lockfile") {
		t.Errorf("no lockfile: %v", err)
	}
	write(t, dir, "package-lock.json", "{}")
	out, err := runIn(t, dir, "security")
	if !errors.Is(err, errFailed) || scanned != "package-lock.json" {
		t.Fatalf("err = %v, scanned %q\n%s", err, scanned, out)
	}
	contains(t, out, "-- osv-scanner", "NEW   axios@1.0.0: GHSA-1 [fixed in 1.2.0]", "upgrade them to the fixed versions")
	write(t, dir, "quality/osv-baseline.txt", "# no fix for the build tool yet\nGHSA-1 axios\n")
	if out, err := runIn(t, dir, "security"); err != nil || !strings.Contains(out, "osv-scanner: ok") {
		t.Errorf("baselined: %v\n%s", err, out)
	}
	scanOSV = func(string, string) ([]findings.Finding, error) { return nil, errors.New("offline") }
	if _, err := runIn(t, dir, "security"); err == nil || !strings.Contains(err.Error(), "offline") {
		t.Errorf("scan error: %v", err)
	}
}

func TestSecurityChecksDockerfiles(t *testing.T) {
	fakeAnalysis(t, nil, nil)
	dir := newProject(t, offlineConfig)
	write(t, dir, "Dockerfile", "FROM node:24-alpine\nCOPY . /app\nUSER node\n")
	out, err := runIn(t, dir, "security")
	if !errors.Is(err, errFailed) {
		t.Fatalf("err = %v\n%s", err, out)
	}
	contains(t, out, "GQ001", "dockerignore: new findings")
}

func TestViteConfigsReachTheAnalyzer(t *testing.T) {
	dir := newProject(t, offlineConfig)
	write(t, dir, "vite.config.ts", "export default {}\n")
	write(t, dir, "vite.config.mjs", "export default {}\n")
	previous := analyze
	t.Cleanup(func() { analyze = previous })
	var got []string
	analyze = func(_ string, _, configs []string) (tsanalysis.Result, error) {
		got = configs
		return tsanalysis.Result{Files: map[string]tsanalysis.File{"vite.config.ts": {Security: []tsanalysis.Mark{{Rule: "production-sourcemap", Line: 1, Text: "sourcemap: true"}}}}}, nil
	}
	out, err := runIn(t, dir, "security")
	if !errors.Is(err, errFailed) || strings.Join(got, ",") != "vite.config.ts,vite.config.mjs" {
		t.Errorf("configs = %v, err = %v\n%s", got, err, out)
	}
	contains(t, out, "NEW   vite.config.ts:1: production-sourcemap: sourcemap: true")
	analyze = func(string, []string, []string) (tsanalysis.Result, error) {
		return tsanalysis.Result{}, errors.New("no node")
	}
	if _, err := runIn(t, dir, "security"); err == nil || !strings.Contains(err.Error(), "no node") {
		t.Errorf("analyzer error: %v", err)
	}
}

func TestRunArguments(t *testing.T) {
	dir := newProject(t, offlineConfig)
	if out, err := runIn(t, dir); err != nil || !strings.Contains(out, "usage: tsquality") {
		t.Errorf("no command: %v\n%s", err, out)
	}
	if out, err := runIn(t, dir, "mutation", "-h"); err != nil || !strings.Contains(out, "-target") {
		t.Errorf("-h: %v\n%s", err, out)
	}
	if _, err := runIn(t, dir, "lint"); err == nil || !strings.Contains(err.Error(), `unknown command "lint"`) {
		t.Errorf("unknown command: %v", err)
	}
	if _, err := runIn(t, dir, "test", "extra"); err == nil {
		t.Error("accepted extra arguments")
	}
	for _, args := range [][]string{{"check", "--nope"}, {"crap", "--nope"}, {"suppressions", "--nope"}, {"mutation", "--nope"}} {
		if _, err := runIn(t, dir, args...); err == nil {
			t.Errorf("%v accepted an unknown flag", args)
		}
	}
	if _, err := runIn(t, t.TempDir(), "check"); err == nil || !strings.Contains(err.Error(), "project root") {
		t.Errorf("outside a project: %v", err)
	}
	write(t, dir, ".quality.yaml", "security:\n  gosec: {disabled: true}\n")
	if _, err := runIn(t, dir, "check"); err == nil {
		t.Error("accepted a Go setting")
	}
	write(t, dir, ".quality.yaml", offlineConfig+"source:\n  include: [lib]\n")
	if _, err := runIn(t, dir, "suppressions"); err == nil || !strings.Contains(err.Error(), "source.include lib") {
		t.Errorf("missing source dir: %v", err)
	}
}

// The real analyzer, end to end, when node and the pinned TypeScript are available.
func TestCheckWithTheRealAnalyzer(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not installed")
	}
	if _, err := tsanalysis.TypeScript(); err != nil {
		t.Skipf("TypeScript for the analyzer: %v", err)
	}
	dir := newProject(t, offlineConfig+"crap:\n  max: 10\n")
	out, err := runIn(t, dir, "check", "--skip", "typecheck,mutation")
	if !errors.Is(err, errFailed) {
		t.Fatalf("err = %v\n%s", err, out)
	}
	// if, &&, if, ||, for, if: complexity 7.
	contains(t, out, "Suppressions: ok", "NEW        src/sample.ts:complex: CRAP 56.0 > 10 (complexity 7, coverage 0.0%)", "Quality: FAILED (crap)")
}

type strykerCall struct {
	target config.MutationPackage
	files  []string
	opts   stryker.Options
}

// fakeStryker replaces Stryker: it records each call and returns the result set for the target's
// path, and the error set for it ("*" for any other).
func fakeStryker(t *testing.T, results map[string]stryker.Result, errs map[string]error) *[]strykerCall {
	t.Helper()
	var calls []strykerCall
	previous := runStryker
	runStryker = func(_ string, _ config.TSMutation, target config.MutationPackage, files []string, opts stryker.Options, _ io.Writer) (stryker.Result, error) {
		calls = append(calls, strykerCall{target, files, opts})
		err, ok := errs[target.Path]
		if !ok {
			err = errs["*"]
		}
		return results[target.Path], err
	}
	t.Cleanup(func() { runStryker = previous })
	return &calls
}

const mutationConfig = offlineConfig + "mutation:\n  targets:\n    - {path: src/a, efficacy: 90, mutant-coverage: 50}\n    - {path: ./src/b.ts, efficacy: 80, mutant-coverage: 50}\n"

var (
	good = stryker.Result{Summary: mutation.Summary{Killed: 19, Lived: 1, Efficacy: 95, MutantCoverage: 80}}
	weak = stryker.Result{
		Summary:    mutation.Summary{Killed: 5, Lived: 5, NotCovered: 2, Efficacy: 50, MutantCoverage: 80},
		Survived:   []stryker.Mutant{{File: "src/a/x.ts", Line: 3, Mutator: "ConditionalExpression", Replacement: "true"}},
		NoCoverage: []stryker.Mutant{{File: "src/a/x.ts", Line: 9, Mutator: "BlockStatement"}},
	}
)

func newMutationProject(t *testing.T) string {
	t.Helper()
	dir := newProject(t, mutationConfig)
	write(t, dir, "src/a/x.ts", "export const x = 1;\n")
	write(t, dir, "src/a/x.test.ts", "test\n")
	write(t, dir, "src/b.ts", "export const b = 1;\n")
	write(t, dir, "src/other/o.ts", "export const o = 1;\n")
	return dir
}

func TestMutationRunsEveryConfiguredTarget(t *testing.T) {
	calls := fakeStryker(t, map[string]stryker.Result{"src/a": weak, "./src/b.ts": good}, nil)
	dir := newMutationProject(t)
	out, err := runIn(t, dir, "mutation")
	if !errors.Is(err, errFailed) {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if len(*calls) != 2 || strings.Join((*calls)[0].files, ",") != "src/a/x.ts" || strings.Join((*calls)[1].files, ",") != "src/b.ts" {
		t.Errorf("calls = %+v", *calls)
	}
	contains(t, out,
		"-- src/a (tests every mutant",
		"SURVIVED      src/a/x.ts:3 ConditionalExpression -> true",
		"NO COVERAGE   src/a/x.ts:9 BlockStatement",
		"killed 5, survived 5, no coverage 2, timed out 0, not viable 0, ignored 0: efficacy 50.00%, mutant coverage 80.00%",
		"FAILED: efficacy 50.00% < 90%",
		"SURVIVED mutants are behaviors no test verifies",
		"-- src/b.ts",
		"note: efficacy is 95.00%: raise ./src/b.ts's efficacy threshold (now 80)",
		"Mutation: FAILED")
}

func TestMutationTargetKeepsThresholdsAndReportsOthers(t *testing.T) {
	calls := fakeStryker(t, map[string]stryker.Result{"src/other": {Summary: mutation.Summary{TimedOut: 0, NotViable: 1}}, "./src/b.ts": good}, nil)
	dir := newMutationProject(t)
	out, err := runIn(t, dir, "mutation", "--target", dir+"/src/other", "--target", "src/other/", "--lock-timeout", "1m")
	if err != nil {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if len(*calls) != 1 || (*calls)[0].opts.LockTimeout != time.Minute || (*calls)[0].target.Path != "src/other" {
		t.Errorf("calls = %+v", *calls)
	}
	// An empty run would fail a judged target: here it only warns.
	contains(t, out, "report only: src/other is not in .quality.yaml", "warning: no mutant ran against a test",
		"report only: add src/other to .quality.yaml", "Mutation: report only (not judged)")

	*calls = nil
	if out, err := runIn(t, dir, "mutation", "--target", "src/b.ts"); err != nil || (*calls)[0].target.Efficacy != 80 {
		t.Errorf("configured target lost its thresholds: %v %+v\n%s", err, *calls, out)
	}
}

func TestMutationTargetErrors(t *testing.T) {
	fakeStryker(t, nil, nil)
	dir := newMutationProject(t)
	for args, want := range map[string]string{
		"src":      "contains configured targets (src/a, src/b.ts)",
		".":        "contains configured targets",
		"../x":     "outside the project",
		"src/nope": "not a file or directory of the project",
	} {
		if _, err := runIn(t, dir, "mutation", "--target", args); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("--target %s: %v", args, err)
		}
	}
	write(t, dir, ".quality.yaml", offlineConfig+"mutation:\n  targets:\n    - {path: ../outside}\n")
	if _, err := runIn(t, dir, "mutation"); err == nil || !strings.Contains(err.Error(), "outside the project") {
		t.Errorf("configured outside: %v", err)
	}
}

func TestMutationDiffOutcomes(t *testing.T) {
	calls := fakeStryker(t, map[string]stryker.Result{
		"src/a":      {Unchanged: true},
		"./src/b.ts": {},
	}, nil)
	dir := newMutationProject(t)
	out, err := runIn(t, dir, "mutation", "--diff", "main")
	if err != nil {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if len(*calls) != 2 || (*calls)[0].opts.Diff != "main" || (*calls)[1].opts.Diff != "main" {
		t.Errorf("--diff did not reach Stryker: %+v", *calls)
	}
	contains(t, out, "no change under src/a since main: not mutated", "no mutable code in the lines changed since main: nothing to check", "Mutation: ok")
	if _, err := runIn(t, dir, "mutation"); !errors.Is(err, errFailed) {
		t.Errorf("an empty run without --diff passed: %v", err)
	}
}

func TestMutationErrorFailsTheTargetAndGoesOn(t *testing.T) {
	calls := fakeStryker(t, map[string]stryker.Result{"./src/b.ts": good}, map[string]error{"src/a": errors.New("initial test run failed")})
	dir := newMutationProject(t)
	out, err := runIn(t, dir, "mutation")
	if !errors.Is(err, errFailed) || len(*calls) != 2 {
		t.Fatalf("err = %v, %d calls\n%s", err, len(*calls), out)
	}
	contains(t, out, "FAILED: initial test run failed", "Mutation: FAILED")
}

func TestMutationLockTimeout(t *testing.T) {
	timeout := fmtErr{lock.ErrTimeout}
	calls := fakeStryker(t, nil, map[string]error{"*": timeout})
	dir := newMutationProject(t)
	out, err := runIn(t, dir, "check", "--skip", "typecheck,suppressions,security,test,crap", "--lock-timeout", "2m")
	if !errors.Is(err, errFailed) || len(*calls) != 1 || (*calls)[0].opts.LockTimeout != 2*time.Minute {
		t.Fatalf("err = %v, calls %+v\n%s", err, *calls, out)
	}
	contains(t, out, "not run: src/a", "not run: src/b.ts", "raise --lock-timeout")
}

type fmtErr struct{ err error }

func (e fmtErr) Error() string { return "waiting: " + e.err.Error() }
func (e fmtErr) Unwrap() error { return e.err }

func TestProjectPath(t *testing.T) {
	dir := t.TempDir()
	for name, want := range map[string]string{
		"src/a":            "src/a",
		"./src/a/":         "src/a",
		dir + "/src/a":     "src/a",
		dir:                ".",
		".":                ".",
		"src/../lib":       "lib",
		dir + "/new/inner": "new/inner",
	} {
		if got, err := projectPath(dir, name); err != nil || got != want {
			t.Errorf("projectPath(%s) = %s %v, want %s", name, got, err, want)
		}
	}
	for _, name := range []string{"..", "../x", "/elsewhere"} {
		if _, err := projectPath(dir, name); err == nil {
			t.Errorf("projectPath(%s) accepted", name)
		}
	}
}
