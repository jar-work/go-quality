//go:build unix

package shared

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jar-work/go-quality/internal/config"
	"github.com/jar-work/go-quality/internal/crap"
	"github.com/jar-work/go-quality/internal/tools"
)

// fakeTools puts on PATH a hadolint, a trivy and a go (standing in for `go run gitleaks`) that
// answer like the real ones. FAKE_BAD makes hadolint print invalid JSON and trivy fail;
// FAKE_LEAK makes gitleaks report a leak.
func fakeTools(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	scripts := map[string]string{
		"hadolint": `[ "$1" = --version ] && { echo "Haskell Dockerfile Linter ` + tools.Hadolint.Version + `"; exit 0; }
[ -n "$FAKE_BAD" ] && { echo "not json"; exit 0; }
echo '[{"code":"DL3006","file":"Dockerfile","level":"warning","line":1,"message":"Always tag the version"}]'`,
		"trivy": `[ "$1" = --version ] && { echo "Version: ` + tools.Trivy.Version + `"; exit 0; }
[ -n "$FAKE_BAD" ] && { echo "boom"; exit 2; }
echo '{"Results":[{"Target":"Dockerfile","Misconfigurations":[{"ID":"DS-0002","Title":"Runs as root","Severity":"HIGH","Status":"FAIL"}]}]}'`,
		"go": `[ -n "$FAKE_LEAK" ] && { echo "leak found"; exit 1; }
exit 0`,
	}
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	// Only the fakes, git and the shell: nothing else of the machine's PATH leaks in.
	t.Setenv("PATH", bin+string(os.PathListSeparator)+filepath.Dir(git)+string(os.PathListSeparator)+"/bin:/usr/bin")
	t.Setenv("FAKE_BAD", "")
	t.Setenv("FAKE_LEAK", "")
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRequireBinary(t *testing.T) {
	fakeTools(t)
	var out bytes.Buffer
	c := Checks{Dir: t.TempDir(), Out: &out}
	if err := c.RequireBinary(tools.Hadolint); err != nil || out.String() != "" {
		t.Errorf("pinned version: %v %q", err, out.String())
	}
	if err := c.RequireBinary(tools.Binary{Name: "trivy", Version: "9.9.9"}); err != nil || !strings.HasPrefix(out.String(), "warning: ") {
		t.Errorf("other version: %v %q", err, out.String())
	}
	if err := c.RequireBinary(tools.Binary{Name: "no-such-tool", Install: "brew install it"}); err == nil || !strings.Contains(err.Error(), "brew install it") {
		t.Errorf("missing tool: %v", err)
	}
}

func TestHadolint(t *testing.T) {
	fakeTools(t)
	dir := t.TempDir()
	var out bytes.Buffer
	c := Checks{Dir: dir, Out: &out}
	cfg := config.Hadolint{Level: "warning", Baseline: "b.txt"}

	if ok, err := c.Hadolint(cfg); !ok || err != nil || out.String() != "-- hadolint\nhadolint: ok\n" {
		t.Errorf("no Dockerfile: %v %v %q", ok, err, out.String())
	}
	writeFile(t, dir, "Dockerfile", "FROM alpine\n")
	out.Reset()
	if ok, err := c.Hadolint(cfg); ok || err != nil || !strings.Contains(out.String(), "NEW   Dockerfile:1: DL3006 (warning)") {
		t.Errorf("finding: %v %v\n%s", ok, err, out.String())
	}
	writeFile(t, dir, "b.txt", "DL3006 Dockerfile\n")
	if ok, err := c.Hadolint(cfg); !ok || err != nil {
		t.Errorf("baselined: %v %v", ok, err)
	}
	t.Setenv("FAKE_BAD", "1")
	if _, err := c.Hadolint(cfg); err == nil || !strings.Contains(err.Error(), "could not parse hadolint output") {
		t.Errorf("bad output: %v", err)
	}
	if _, err := (Checks{Dir: filepath.Join(dir, "missing"), Out: &out}).Hadolint(cfg); err == nil {
		t.Error("a missing directory is not an error")
	}
	t.Setenv("PATH", t.TempDir())
	if _, err := c.Hadolint(cfg); err == nil || !strings.Contains(err.Error(), "hadolint is not installed") {
		t.Errorf("not installed: %v", err)
	}
}

func TestTrivy(t *testing.T) {
	fakeTools(t)
	dir := t.TempDir()
	var out bytes.Buffer
	c := Checks{Dir: dir, Out: &out}
	cfg := config.Trivy{Severities: []string{"HIGH"}, Targets: []config.TrivyTarget{{Path: "."}}, Baseline: "b.txt"}

	if ok, err := c.Trivy(cfg); ok || err != nil || !strings.HasPrefix(out.String(), "-- trivy\n") || !strings.Contains(out.String(), "NEW   Dockerfile:0: DS-0002 (HIGH)") {
		t.Errorf("finding: %v %v\n%s", ok, err, out.String())
	}
	writeFile(t, dir, "b.txt", "DS-0002 Dockerfile\n")
	if ok, err := c.Trivy(cfg); !ok || err != nil {
		t.Errorf("baselined: %v %v", ok, err)
	}
	t.Setenv("FAKE_BAD", "1")
	if _, err := c.Trivy(cfg); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("trivy failing: %v", err)
	}
	t.Setenv("PATH", t.TempDir())
	if _, err := c.Trivy(cfg); err == nil || !strings.Contains(err.Error(), "trivy is not installed") {
		t.Errorf("not installed: %v", err)
	}
}

func TestGitleaks(t *testing.T) {
	fakeTools(t)
	dir := t.TempDir()
	var out bytes.Buffer
	c := Checks{Dir: dir, Out: &out}
	if _, err := c.Gitleaks(config.Baselined{}); err == nil || !strings.Contains(err.Error(), "needs a git repository") || out.String() != "-- gitleaks\n" {
		t.Errorf("outside git: %v %q", err, out.String())
	}
	if b, err := exec.Command("git", "init", "-q", dir).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, b)
	}
	out.Reset()
	if ok, err := c.Gitleaks(config.Baselined{}); !ok || err != nil || !strings.Contains(out.String(), "gitleaks: ok") {
		t.Errorf("clean: %v %v %q", ok, err, out.String())
	}
	t.Setenv("FAKE_LEAK", "1")
	out.Reset()
	if ok, err := c.Gitleaks(config.Baselined{}); ok || err != nil || !strings.Contains(out.String(), "leak found") {
		t.Errorf("leak: %v %v %q", ok, err, out.String())
	}
}

func TestDockerignoreErrors(t *testing.T) {
	if _, err := (Checks{Dir: filepath.Join(t.TempDir(), "missing"), Out: &bytes.Buffer{}}).Dockerignore(config.Baselined{}); err == nil {
		t.Error("a missing directory is not an error")
	}
	dir := t.TempDir()
	writeFile(t, dir, "Dockerfile", "FROM alpine:3.24\n")
	if err := os.Chmod(filepath.Join(dir, "Dockerfile"), 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := (Checks{Dir: dir, Out: &bytes.Buffer{}}).Dockerignore(config.Baselined{}); err == nil {
		t.Error("an unreadable Dockerfile is not an error")
	}
}

// A baseline that cannot be written is an error, both when creating and when updating it.
func TestCrapBaselineNotWritable(t *testing.T) {
	dir := t.TempDir()
	ro := filepath.Join(dir, "ro")
	writeFile(t, dir, "ro/crap.txt", "")
	if err := os.Chmod(filepath.Join(ro, "crap.txt"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(ro, 0o700) })
	funcs := []crap.Func{{Key: "a.ts:f", Complexity: 1, Coverage: 1}}

	update := Crap{Dir: dir, Cfg: config.Crap{Max: 10, Baseline: "ro/crap.txt"}, Out: &bytes.Buffer{}}
	if err := update.Update(funcs); err == nil {
		t.Error("update wrote nothing and reported no error")
	}
	initial := Crap{Dir: dir, Cfg: config.Crap{Max: 10, Baseline: "ro/new.txt"}, Out: &bytes.Buffer{}}
	if err := initial.Init(funcs); err == nil {
		t.Error("init wrote nothing and reported no error")
	}
}
