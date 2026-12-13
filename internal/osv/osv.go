// Package osv checks a lockfile for vulnerable dependencies with osv-scanner. Each finding is one
// vulnerability (its aliases grouped) in one package, recorded in a baseline as "<id> <package>".
package osv

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jar-work/go-quality/internal/execx"
	"github.com/jar-work/go-quality/internal/findings"
	"github.com/jar-work/go-quality/internal/tools"
)

// Lockfiles are looked for in this order; the first one found is scanned.
var Lockfiles = []string{"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"}

// Lockfile returns the first of Lockfiles in dir.
func Lockfile(dir string) (string, error) {
	for _, name := range Lockfiles {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return name, nil
		}
	}
	return "", fmt.Errorf("no lockfile in %s (%s): commit one, so the dependencies checked are those installed",
		dir, strings.Join(Lockfiles, ", "))
}

// Scan runs the pinned osv-scanner on the lockfile (relative to dir) and returns a finding per
// vulnerability and package. It needs the network, as govulncheck does.
func Scan(dir, lockfile string) ([]findings.Finding, error) {
	tmp, err := os.MkdirTemp("", "tsquality-osv-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	report := filepath.Join(tmp, "osv.json")
	// osv-scanner needs a newer Go than the one goquality may be pinned to: let go pick it.
	out, code, err := execx.Run(dir, []string{"GOTOOLCHAIN=auto"}, nil, "go", "run", tools.OSVScanner,
		"scan", "source", "--lockfile", lockfile, "--format", "json", "--output-file", report, "--verbosity", "error")
	if err != nil {
		return nil, err
	}
	// 0: nothing found; 1: vulnerabilities found. Anything else is a failure to scan.
	if code != 0 && code != 1 {
		return nil, fmt.Errorf("osv-scanner exited %d: %s", code, strings.TrimSpace(out))
	}
	data, err := os.ReadFile(filepath.Clean(report))
	if err != nil {
		return nil, fmt.Errorf("osv-scanner wrote no report: %w: %s", err, strings.TrimSpace(out))
	}
	return Parse(data)
}

type report struct {
	Results []struct {
		Packages []struct {
			Package struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"package"`
			Vulnerabilities []vuln `json:"vulnerabilities"`
			Groups          []struct {
				IDs         []string `json:"ids"`
				Aliases     []string `json:"aliases"`
				MaxSeverity string   `json:"max_severity"`
			} `json:"groups"`
		} `json:"packages"`
	} `json:"results"`
}

type vuln struct {
	ID       string `json:"id"`
	Summary  string `json:"summary"`
	Affected []struct {
		Package struct {
			Name string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// Parse reads osv-scanner's JSON report. A group of aliases is one finding, named by its first
// id; the text says the installed version, the severity (CVSS) and the versions that fix it.
func Parse(data []byte) ([]findings.Finding, error) {
	var r report
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("reading osv-scanner's report: %w", err)
	}
	var found []findings.Finding
	for _, res := range r.Results {
		for _, p := range res.Packages {
			for _, g := range p.Groups {
				if len(g.IDs) == 0 {
					continue
				}
				ids := slices.Sorted(slices.Values(g.IDs))
				id := ids[0]
				v := find(p.Vulnerabilities, ids)
				text := fmt.Sprintf("%s@%s: %s", p.Package.Name, p.Package.Version, id)
				if others := otherAliases(g.Aliases, id); len(others) > 0 {
					text += " (" + strings.Join(others, ", ") + ")"
				}
				if g.MaxSeverity != "" {
					text += " severity " + g.MaxSeverity
				}
				if v.Summary != "" {
					text += ": " + v.Summary
				}
				if fixed := Fixed(v, p.Package.Name); len(fixed) > 0 {
					text += " [fixed in " + strings.Join(fixed, ", ") + "]"
				}
				found = append(found, findings.Finding{Rule: id, File: p.Package.Name, Text: text})
			}
		}
	}
	return found, nil
}

func find(vulns []vuln, ids []string) vuln {
	for _, v := range vulns {
		if slices.Contains(ids, v.ID) {
			return v
		}
	}
	return vuln{}
}

func otherAliases(aliases []string, id string) []string {
	var others []string
	for _, a := range slices.Sorted(slices.Values(aliases)) {
		if a != id {
			others = append(others, a)
		}
	}
	return others
}

// Fixed lists the versions of pkg that fix v, in the order the advisory gives them.
func Fixed(v vuln, pkg string) []string {
	var fixed []string
	for _, a := range v.Affected {
		if a.Package.Name != pkg {
			continue
		}
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if f := e["fixed"]; f != "" && !slices.Contains(fixed, f) {
					fixed = append(fixed, f)
				}
			}
		}
	}
	return fixed
}
