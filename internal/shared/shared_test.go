package shared

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jar-work/go-quality/internal/config"
	"github.com/jar-work/go-quality/internal/crap"
	"github.com/jar-work/go-quality/internal/findings"
)

func TestVerdict(t *testing.T) {
	var out bytes.Buffer
	if err := Verdict(&out, "Tests", false); err != nil || out.String() != "Tests: ok\n" {
		t.Errorf("ok: %v %q", err, out.String())
	}
	out.Reset()
	if err := Verdict(&out, "Tests", true); !errors.Is(err, ErrFailed) || out.String() != "Tests: FAILED\n" {
		t.Errorf("failed: %v %q", err, out.String())
	}
}

func TestParseFlags(t *testing.T) {
	var out bytes.Buffer
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	n := fs.Int("n", 0, "a number")
	if err := ParseFlags(&out, fs, []string{"-n", "3"}); err != nil || *n != 3 {
		t.Errorf("parse: %v %d", err, *n)
	}
	if err := ParseFlags(&out, flag.NewFlagSet("x", flag.ContinueOnError), []string{"-h"}); !errors.Is(err, ErrHelp) {
		t.Errorf("-h: %v", err)
	}
	if err := ParseFlags(&out, flag.NewFlagSet("x", flag.ContinueOnError), []string{"--nope"}); err == nil || errors.Is(err, ErrHelp) {
		t.Errorf("unknown flag: %v", err)
	}
	if err := ParseFlags(&out, flag.NewFlagSet("x", flag.ContinueOnError), []string{"extra"}); err == nil || !strings.Contains(err.Error(), "unexpected arguments [extra]") {
		t.Errorf("extra argument: %v", err)
	}
}

func TestNoFlags(t *testing.T) {
	var out bytes.Buffer
	ran := 0
	cmd := NoFlags(&out, "test", func() error { ran++; return nil })
	if err := cmd(nil); err != nil || ran != 1 {
		t.Errorf("run: %v %d", err, ran)
	}
	if err := cmd([]string{"x"}); err == nil || ran != 1 {
		t.Errorf("ran with an argument: %v %d", err, ran)
	}
}

func TestStringList(t *testing.T) {
	var l StringList
	_ = l.Set("a")
	_ = l.Set("b")
	if l.String() != "a,b" || len(l) != 2 {
		t.Errorf("list = %q", l.String())
	}
}

func TestRunSteps(t *testing.T) {
	var out bytes.Buffer
	var ran []string
	step := func(name string, err error) Step {
		return Step{Name: name, Run: func() error { ran = append(ran, name); return err }}
	}
	crapStep := step("crap", nil)
	crapStep.After, crapStep.Reason = "test", "tests failed"
	err := RunSteps(&out, []Step{
		step("arch", errors.New("boom")),
		step("security", nil),
		step("test", ErrFailed),
		crapStep,
		step("mutation", nil),
	}, []string{"security"})
	if !errors.Is(err, ErrFailed) {
		t.Fatalf("err = %v", err)
	}
	if strings.Join(ran, ",") != "arch,test,mutation" {
		t.Errorf("ran %v", ran)
	}
	for _, want := range []string{"== arch\nerror: boom\n", "== security (skipped)", "== crap (skipped: tests failed)", "Quality: FAILED (arch, test)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "error: failed") {
		t.Errorf("a failed check is reported as an error:\n%s", out.String())
	}

	// A step that reads what a skipped step produces is skipped only when it says why.
	out.Reset()
	ran = nil
	coverage := step("coverage", nil)
	coverage.After, coverage.Reason, coverage.NotRun = "test", "tests failed", "tests not run"
	crapStep.Run = func() error { ran = append(ran, "crap"); return nil }
	if err := RunSteps(&out, []Step{step("test", nil), coverage, crapStep}, []string{"test"}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(ran, ",") != "crap" || !strings.Contains(out.String(), "== coverage (skipped: tests not run)") {
		t.Errorf("ran %v:\n%s", ran, out.String())
	}

	out.Reset()
	if err := RunSteps(&out, []Step{step("crap", nil)}, nil); err != nil || !strings.HasSuffix(out.String(), "\nQuality: ok\n") {
		t.Errorf("passing run: %v\n%s", err, out.String())
	}
}

func TestReportFindings(t *testing.T) {
	var out bytes.Buffer
	found := []findings.Finding{{Rule: "G401", File: "a.go", Text: "a.go:5: weak crypto (Rule:G401"}}
	if ReportFindings(&out, "gosec", found, map[string]int{"G104 main.go": 1}, "quality/gosec.txt") {
		t.Error("gosec passed with a new finding")
	}
	for _, want := range []string{"NEW   a.go:5: weak crypto", "FIXED  G104 main.go: remove it from quality/gosec.txt", "gosec: new findings"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	out.Reset()
	if !ReportFindings(&out, "dockerfiles", nil, nil, "") || out.String() != "dockerfiles: ok\n" {
		t.Errorf("no findings: %q", out.String())
	}
	out.Reset()
	if !ReportFindings(&out, "x", nil, map[string]int{"R f": 1}, "b.txt") || !strings.Contains(out.String(), "FIXED  R f") || !strings.Contains(out.String(), "x: ok") {
		t.Errorf("only fixed entries must pass: %q", out.String())
	}
}

func TestReportGitleaks(t *testing.T) {
	var out bytes.Buffer
	ReportGitleaks(&out, false)
	if !strings.Contains(out.String(), "rotate it") {
		t.Errorf("gitleaks output: %s", out.String())
	}
	out.Reset()
	ReportGitleaks(&out, true)
	if out.String() != "gitleaks: ok\n" {
		t.Errorf("gitleaks ok: %q", out.String())
	}
}

func TestReportCrap(t *testing.T) {
	var out bytes.Buffer
	r := crap.Report{New: []string{"a"}, Worse: []string{"b"}, Improved: []string{"c"}}
	ReportCrap(&out, r, "tool crap --update-baseline")
	for _, want := range []string{"NEW        a\n", "WORSE      b\n", "IMPROVED   c: record it with tool crap --update-baseline\n", "Simplify these functions"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	out.Reset()
	ReportCrap(&out, crap.Report{Improved: []string{"c"}}, "")
	if out.String() != "" {
		t.Errorf("an update must not repeat improvements, nor ask to simplify: %q", out.String())
	}
}

func TestRunAll(t *testing.T) {
	var out bytes.Buffer
	calls := 0
	pass := func() (bool, error) { calls++; return true, nil }
	fail := func() (bool, error) { calls++; return false, nil }
	if err := RunAll(&out, "Security", []func() (bool, error){fail, pass}); !errors.Is(err, ErrFailed) || calls != 2 {
		t.Errorf("a failure stops the others or passes: %v %d", err, calls)
	}
	if err := RunAll(&out, "Security", []func() (bool, error){pass, pass}); err != nil {
		t.Errorf("all passed: %v", err)
	}
	boom := errors.New("boom")
	if err := RunAll(&out, "Security", []func() (bool, error){func() (bool, error) { return false, boom }}); !errors.Is(err, boom) {
		t.Errorf("error not returned: %v", err)
	}
}

func TestDisabledChecksPass(t *testing.T) {
	var out bytes.Buffer
	c := Checks{Dir: t.TempDir(), Out: &out}
	for name, check := range map[string]func() (bool, error){
		"gitleaks":     func() (bool, error) { return c.Gitleaks(config.Baselined{Disabled: true}) },
		"hadolint":     func() (bool, error) { return c.Hadolint(config.Hadolint{Disabled: true}) },
		"trivy":        func() (bool, error) { return c.Trivy(config.Trivy{Disabled: true}) },
		"dockerignore": func() (bool, error) { return c.Dockerignore(config.Baselined{Disabled: true}) },
	} {
		if ok, err := check(); !ok || err != nil {
			t.Errorf("%s disabled: %v %v", name, ok, err)
		}
	}
	if out.String() != "" {
		t.Errorf("disabled checks printed: %q", out.String())
	}
}

func TestDockerignoreAndCompare(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM alpine:3.24\nCOPY . /app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	c := Checks{Dir: dir, Out: &out}
	if ok, err := c.Dockerignore(config.Baselined{Baseline: "b.txt"}); ok || err != nil {
		t.Errorf("COPY . without .dockerignore passed: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "-- dockerignore\n") || !strings.Contains(out.String(), "GQ001") {
		t.Errorf("output: %s", out.String())
	}
	if err := os.WriteFile(filepath.Join(dir, "b.txt"), []byte("GQ001 Dockerfile\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := c.Dockerignore(config.Baselined{Baseline: "b.txt"}); !ok || err != nil {
		t.Errorf("baselined finding failed: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "bad"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Compare("x", nil, "bad"); err == nil {
		t.Error("an unreadable baseline is not an error")
	}
}

func TestCrapWorkflows(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	c := Crap{Dir: dir, Cfg: config.Crap{Max: 10, Baseline: "quality/crap.txt"}, Out: &out, UpdateHint: "tool crap --update-baseline"}
	complex := []crap.Func{{Key: "a.ts:f", Complexity: 5}, {Key: "a.ts:g", Complexity: 2, Coverage: 1}}

	if err := c.Check(complex); !errors.Is(err, ErrFailed) || !strings.Contains(out.String(), "NEW        a.ts:f: CRAP 30.0 > 10") {
		t.Fatalf("check: %v\n%s", err, out.String())
	}
	out.Reset()
	if err := c.Update(complex); !errors.Is(err, ErrFailed) {
		t.Fatalf("update absorbed a new entry: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "quality/crap.txt")); err == nil {
		t.Fatal("a refused update wrote the baseline")
	}
	out.Reset()
	if err := c.Init(complex); err != nil || !strings.Contains(out.String(), "Baseline created: 1 functions above CRAP 10") {
		t.Fatalf("init: %v\n%s", err, out.String())
	}
	if err := c.Init(complex); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("second init: %v", err)
	}
	out.Reset()
	if err := c.Check(complex); err != nil {
		t.Errorf("check after init: %v\n%s", err, out.String())
	}
	tested := []crap.Func{{Key: "a.ts:f", Complexity: 5, Coverage: 1}}
	out.Reset()
	if err := c.Check(tested); err != nil || !strings.Contains(out.String(), "IMPROVED   a.ts:f no longer exceeds CRAP 10: record it with tool crap --update-baseline") {
		t.Errorf("improvement: %v\n%s", err, out.String())
	}
	out.Reset()
	if err := c.Update(tested); err != nil || !strings.Contains(out.String(), "Baseline updated: 0 functions above CRAP 10 (was 1)") {
		t.Errorf("update: %v\n%s", err, out.String())
	}
	base, _, err := crap.ReadBaseline(filepath.Join(dir, "quality/crap.txt"))
	if err != nil || len(base) != 0 {
		t.Errorf("baseline after update: %v %v", base, err)
	}
}

func TestCrapUnreadableBaseline(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "b.txt"), []byte("not a score\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := Crap{Dir: dir, Cfg: config.Crap{Max: 10, Baseline: "b.txt"}, Out: &bytes.Buffer{}}
	for name, run := range map[string]func([]crap.Func) error{"check": c.Check, "update": c.Update, "init": c.Init} {
		if err := run(nil); err == nil || errors.Is(err, ErrFailed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
