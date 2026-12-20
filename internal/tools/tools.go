// Package tools pins the external tools goquality, tsquality and pyquality run.
//
// The Go tools are invoked with `go run pkg@version`: upgrading one here upgrades it in every
// repository on its next goquality release. hadolint and trivy are not Go programs, so they must
// be installed (brew, or their GitHub Actions in CI); goquality warns when their version differs.
package tools

import (
	"fmt"
	"os/exec"
	"regexp"
	"strings"

	"github.com/jar-work/go-quality/internal/execx"
)

const (
	Gremlins    = "github.com/go-gremlins/gremlins/cmd/gremlins@v0.6.0"
	Gosec       = "github.com/securego/gosec/v2/cmd/gosec@v2.30.0"
	Govulncheck = "golang.org/x/vuln/cmd/govulncheck@v1.8.0"
	Gitleaks    = "github.com/zricethezav/gitleaks/v8@v8.30.1"
	// OSVScanner needs a newer Go than goquality: it runs with GOTOOLCHAIN=auto.
	OSVScanner = "github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.7.1"
)

// tsquality's tools. TypeScript is only the parser of tsquality's analyzer, installed once in
// the user's cache (the project's own TypeScript may be 7, which has no JavaScript API). Stryker
// must be a devDependency of the project, since it loads the project's Vitest: tsquality warns
// when its version differs.
const (
	TypeScript   = "6.0.3"
	Stryker      = "10.1.1"
	StrykerCore  = "@stryker-mutator/core"
	StrykerVites = "@stryker-mutator/vitest-runner"
	StrykerTSC   = "@stryker-mutator/typescript-checker"
)

// pyquality's tools. They import the project and its dependencies (pytest, coverage, mypy, mutmut)
// or read its configuration (ruff), so they are pinned in the project's requirements-dev.txt and
// run from its virtualenv: pyquality warns when an installed version differs.
var Python = []PythonPackage{
	{Name: "ruff", Version: "0.17.8"},
	{Name: "mypy", Version: "2.5.0"},
	{Name: "pytest", Version: "9.2.0"},
	{Name: "coverage", Version: "7.18.0"},
	{Name: "mutmut", Version: "3.10.0"},
}

// PythonPackage is a package pinned in a project's requirements-dev.txt.
type PythonPackage struct {
	Name, Version string
}

// Pin is the requirements line that installs the pinned version.
func (p PythonPackage) Pin() string { return p.Name + "==" + p.Version }

// PythonPin returns the pinned package called name.
func PythonPin(name string) (PythonPackage, bool) {
	for _, p := range Python {
		if p.Name == name {
			return p, true
		}
	}
	return PythonPackage{}, false
}

// Binary is an external tool that must be on PATH.
type Binary struct {
	Name, Version, Install string
}

var (
	Hadolint = Binary{Name: "hadolint", Version: "2.15.1", Install: "brew install hadolint (CI: hadolint/hadolint-action)"}
	Trivy    = Binary{Name: "trivy", Version: "0.75.0", Install: "brew install trivy (CI: aquasecurity/setup-trivy)"}
)

var versionRe = regexp.MustCompile(`\d+\.\d+\.\d+`)

// Check fails when the binary is missing. When its version differs from the pinned one it
// returns a warning instead: results may differ from CI, but the check can still run.
func (b Binary) Check() (warning string, err error) {
	if _, err := exec.LookPath(b.Name); err != nil {
		return "", fmt.Errorf("%s is not installed: %s", b.Name, b.Install)
	}
	out, code, err := execx.Run("", nil, nil, b.Name, "--version")
	if err != nil || code != 0 {
		return "", fmt.Errorf("%s --version failed: %v %s", b.Name, err, out)
	}
	return VersionWarning(b, out), nil
}

// VersionWarning compares a `--version` output with the pinned version.
func VersionWarning(b Binary, versionOutput string) string {
	got := versionRe.FindString(versionOutput)
	if got == b.Version {
		return ""
	}
	if got == "" {
		got = strings.TrimSpace(versionOutput)
	}
	return fmt.Sprintf("%s %s is installed, go-quality is pinned to %s: results may differ from CI", b.Name, got, b.Version)
}
