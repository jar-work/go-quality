package shared

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jar-work/go-quality/internal/findings"
)

func TestBaselineWorkflow(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	b := Baseline{Dir: dir, Path: "quality/lint.txt", Name: "Lint", Kind: "lint findings", Header: "Generated.\nOnly shrinks.", Out: &out}
	two := []findings.Finding{{Rule: "F401", File: "a.py", Text: "a.py:1: F401"}, {Rule: "F401", File: "a.py", Text: "a.py:2: F401"}}

	if ok, err := b.Check(two); ok || err != nil || !strings.Contains(out.String(), "NEW   a.py:1: F401") {
		t.Fatalf("check without baseline: %v %v\n%s", ok, err, out.String())
	}
	out.Reset()
	if err := b.Update(two); !errors.Is(err, ErrFailed) || !strings.Contains(out.String(), "cannot absorb new lint findings") || !strings.Contains(out.String(), "Lint: FAILED") {
		t.Fatalf("update absorbed: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "quality/lint.txt")); err == nil {
		t.Fatal("a refused update wrote the baseline")
	}
	out.Reset()
	if err := b.Init(two); err != nil || out.String() != "Baseline created: 2 lint findings\n" {
		t.Fatalf("init: %v %q", err, out.String())
	}
	data, _ := os.ReadFile(filepath.Join(dir, "quality/lint.txt"))
	if string(data) != "# Generated.\n# Only shrinks.\nF401 a.py\nF401 a.py\n" {
		t.Errorf("baseline = %q", data)
	}
	if err := b.Init(two); err == nil || !strings.Contains(err.Error(), "quality/lint.txt already exists") {
		t.Errorf("second init: %v", err)
	}
	out.Reset()
	if ok, err := b.Check(two[:1]); !ok || err != nil || !strings.Contains(out.String(), "FIXED  F401 a.py: remove it from quality/lint.txt") {
		t.Errorf("fixed: %v %v\n%s", ok, err, out.String())
	}
	out.Reset()
	if err := b.Update(two[:1]); err != nil || out.String() != "Baseline updated: 1 lint findings (was 2)\n" {
		t.Errorf("update: %v %q", err, out.String())
	}
	counts, _ := findings.ReadBaseline(filepath.Join(dir, "quality/lint.txt"))
	if counts["F401 a.py"] != 1 {
		t.Errorf("baseline = %v", counts)
	}
}

func TestBaselineErrors(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "bad.txt", "one two three\n")
	b := Baseline{Dir: dir, Path: "bad.txt", Out: &bytes.Buffer{}}
	if err := b.Update(nil); err == nil || errors.Is(err, ErrFailed) {
		t.Errorf("unreadable baseline: %v", err)
	}
	if _, err := b.Check(nil); err == nil {
		t.Error("check of an unreadable baseline")
	}
	writeFile(t, dir, "ro/x.txt", "R f\n")
	if err := os.Chmod(filepath.Join(dir, "ro", "x.txt"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "ro"), 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(filepath.Join(dir, "ro"), 0o700) })
	ro := Baseline{Dir: dir, Path: "ro/x.txt", Out: &bytes.Buffer{}}
	if err := ro.Update(nil); err == nil {
		t.Error("an update that cannot write reported no error")
	}
	if err := (Baseline{Dir: dir, Path: "ro/new.txt", Out: &bytes.Buffer{}}).Init(nil); err == nil {
		t.Error("an init that cannot write reported no error")
	}
}
