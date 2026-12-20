// Package python finds what a Python project has installed: the interpreter of its virtualenv
// and the packages installed there. The project's own interpreter is used, never one from PATH or
// $VIRTUAL_ENV: a shell may still have another checkout's virtualenv active.
package python

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jar-work/go-quality/internal/execx"
)

// VenvHint says how to create the virtualenv pyquality expects.
const VenvHint = "create it with python3 -m venv .venv, then install the project's requirements and requirements-dev.txt into it (.venv/bin/pip install -r requirements.txt -r requirements-dev.txt)"

// Interpreter returns the absolute path of the interpreter at rel (relative to dir, or
// absolute). It must exist: the tools import the project and its dependencies through it.
func Interpreter(dir, rel string) (string, error) {
	path := filepath.FromSlash(rel)
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(abs)
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("no Python interpreter at %s: %s, or set python: in .quality.yaml", rel, VenvHint)
	}
	if err != nil {
		return "", err
	}
	if fi.IsDir() {
		return "", fmt.Errorf("%s is a directory, not a Python interpreter", rel)
	}
	return abs, nil
}

// Dist is an installed package.
type Dist struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// listScript prints the packages installed for the interpreter, as JSON. -I keeps the
// project's directory and PYTHON* variables out of sys.path.
const listScript = `import importlib.metadata as m, json, sys
seen = {}
for d in m.distributions():
    name = d.metadata["Name"]
    if name and name.lower() not in seen:
        seen[name.lower()] = {"name": name, "version": d.version}
json.dump({"python": "%d.%d.%d" % sys.version_info[:3], "dists": sorted(seen.values(), key=lambda d: d["name"].lower())}, sys.stdout)
`

// Packages is what an interpreter has installed.
type Packages struct {
	Python string `json:"python"` // its version
	Dists  []Dist `json:"dists"`  // sorted by name, case ignored
}

// Installed lists the packages installed for python, the first of each name on its path.
func Installed(python string) (Packages, error) {
	stdout, stderr, code, err := execx.Output("", nil, python, "-I", "-c", listScript)
	if err != nil {
		return Packages{}, fmt.Errorf("running %s: %w", python, err)
	}
	if code != 0 {
		return Packages{}, fmt.Errorf("listing the packages of %s: %s", python, strings.TrimSpace(stderr))
	}
	var p Packages
	if err := json.Unmarshal([]byte(stdout), &p); err != nil {
		return Packages{}, fmt.Errorf("listing the packages of %s: %w", python, err)
	}
	return p, nil
}

// Version returns the installed version of the package name. Names compare as PyPI compares
// them: case, "-", "_" and "." do not matter.
func (p Packages) Version(name string) (string, bool) {
	i := slices.IndexFunc(p.Dists, func(d Dist) bool { return Normalize(d.Name) == Normalize(name) })
	if i < 0 {
		return "", false
	}
	return p.Dists[i].Version, true
}

// Normalize is a package name as PEP 503 compares it.
func Normalize(name string) string {
	name = strings.ToLower(name)
	return strings.NewReplacer("_", "-", ".", "-").Replace(name)
}

// Requirements is a requirements.txt pinning every installed package, which osv-scanner reads.
// pip is left out: python -m venv installs it in every virtualenv, the project does not depend on
// it, and its advisories would be every repository's on every machine.
func (p Packages) Requirements() string {
	var b strings.Builder
	for _, d := range p.Dists {
		if Normalize(d.Name) == "pip" {
			continue
		}
		fmt.Fprintf(&b, "%s==%s\n", d.Name, d.Version)
	}
	return b.String()
}
