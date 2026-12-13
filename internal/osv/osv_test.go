package osv

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/jar-work/go-quality/internal/tools"
)

const reportJSON = `{"results": [{"source": {"path": "/p/package-lock.json"}, "packages": [
  {"package": {"name": "axios", "version": "1.18.1"},
   "vulnerabilities": [
     {"id": "GHSA-bbbb", "summary": "Header injection", "affected": [
        {"package": {"name": "axios"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.20.0"}]}]},
        {"package": {"name": "axios"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.34.0"}, {"fixed": "1.20.0"}]}]},
        {"package": {"name": "other"}, "ranges": [{"events": [{"fixed": "9.9.9"}]}]}]},
     {"id": "GHSA-aaaa", "summary": "", "affected": []}],
   "groups": [
     {"ids": ["GHSA-bbbb"], "aliases": ["CVE-2026-1", "GHSA-bbbb"], "max_severity": "8.2"},
     {"ids": ["PYSEC-x", "GHSA-aaaa"], "aliases": [], "max_severity": ""},
     {"ids": [], "aliases": ["CVE-2026-9"]}]}]}]}`

func TestParse(t *testing.T) {
	found, err := Parse([]byte(reportJSON))
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 2 {
		t.Fatalf("found = %+v", found)
	}
	if f := found[0]; f.Key() != "GHSA-bbbb axios" ||
		f.Text != "axios@1.18.1: GHSA-bbbb (CVE-2026-1) severity 8.2: Header injection [fixed in 1.20.0, 0.34.0]" {
		t.Errorf("first = %+v", f)
	}
	if f := found[1]; f.Key() != "GHSA-aaaa axios" || f.Text != "axios@1.18.1: GHSA-aaaa" {
		t.Errorf("second = %+v", f)
	}
	if _, err := Parse([]byte("{")); err == nil {
		t.Error("invalid report accepted")
	}
	if found, err := Parse([]byte(`{"results": []}`)); err != nil || len(found) != 0 {
		t.Errorf("empty report: %v %v", found, err)
	}
}

func TestLockfile(t *testing.T) {
	dir := t.TempDir()
	if _, err := Lockfile(dir); err == nil || !strings.Contains(err.Error(), "no lockfile") {
		t.Errorf("no lockfile: %v", err)
	}
	for _, name := range []string{"yarn.lock", "pnpm-lock.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if name, err := Lockfile(dir); err != nil || name != "pnpm-lock.yaml" {
		t.Errorf("lockfile = %s %v", name, err)
	}
}

// fakeGo puts first on PATH a go that records its arguments and environment, prints a line,
// copies report (when not empty) to the --output-file it is given, and exits with code.
func fakeGo(t *testing.T, report string, code int) string {
	t.Helper()
	bin := t.TempDir()
	if report != "" {
		if err := os.WriteFile(filepath.Join(bin, "report.json"), []byte(report), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := "#!/bin/sh\n" +
		"echo \"$@\" > \"" + bin + "/args\"\necho \"$GOTOOLCHAIN\" > \"" + bin + "/toolchain\"\n" +
		"echo 'scanning'\n" +
		"while [ $# -gt 0 ]; do [ \"$1\" = --output-file ] && out=$2; shift; done\n" +
		"[ -f \"" + bin + "/report.json\" ] && cp \"" + bin + "/report.json\" \"$out\"\n" +
		"exit " + strconv.Itoa(code) + "\n"
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return bin
}

func TestScan(t *testing.T) {
	bin := fakeGo(t, reportJSON, 1)
	found, err := Scan(t.TempDir(), "package-lock.json")
	if err != nil || len(found) != 2 {
		t.Fatalf("Scan = %v %v", found, err)
	}
	args, _ := os.ReadFile(filepath.Join(bin, "args"))
	for _, want := range []string{"run " + tools.OSVScanner + " scan source --lockfile package-lock.json --format json --output-file ", "--verbosity error"} {
		if !strings.Contains(string(args), want) {
			t.Errorf("args lack %q: %s", want, args)
		}
	}
	if tc, _ := os.ReadFile(filepath.Join(bin, "toolchain")); strings.TrimSpace(string(tc)) != "auto" {
		t.Errorf("GOTOOLCHAIN = %q", tc)
	}

	fakeGo(t, `{"results": []}`, 0)
	if found, err := Scan(t.TempDir(), "package-lock.json"); err != nil || len(found) != 0 {
		t.Errorf("clean scan = %v %v", found, err)
	}
	fakeGo(t, reportJSON, 127)
	if _, err := Scan(t.TempDir(), "package-lock.json"); err == nil || !strings.Contains(err.Error(), "osv-scanner exited 127: scanning") {
		t.Errorf("scanner failure: %v", err)
	}
	fakeGo(t, "", 0)
	if _, err := Scan(t.TempDir(), "package-lock.json"); err == nil || !strings.Contains(err.Error(), "wrote no report") {
		t.Errorf("no report: %v", err)
	}
	fakeGo(t, "{", 1)
	if _, err := Scan(t.TempDir(), "package-lock.json"); err == nil {
		t.Error("invalid report accepted")
	}
}
