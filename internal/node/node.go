// Package node finds what a Node.js project has installed: its command-line tools under
// node_modules/.bin and the versions of its packages. Like Node, it looks in the project's
// node_modules and then in those of its parent directories (workspaces hoist them there).
package node

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Bin returns the path of node_modules/.bin/<name> in dir or the nearest parent that has it.
func Bin(dir, name string) (string, error) {
	path, ok := find(dir, filepath.Join("node_modules", ".bin", name))
	if !ok {
		return "", fmt.Errorf("%s is not in node_modules/.bin: install the project's dependencies (npm ci)", name)
	}
	return path, nil
}

// Version returns the version of the installed package pkg ("@scope/name" or "name").
func Version(dir, pkg string) (string, bool) {
	path, ok := find(dir, filepath.Join("node_modules", filepath.FromSlash(pkg), "package.json"))
	if !ok {
		return "", false
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "", false
	}
	var p struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(data, &p) != nil || p.Version == "" {
		return "", false
	}
	return p.Version, true
}

// find looks for rel under dir and each of its parents.
func find(dir, rel string) (string, bool) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", false
	}
	for {
		path := filepath.Join(abs, rel)
		if _, err := os.Stat(path); err == nil {
			return path, true
		}
		parent := filepath.Dir(abs)
		if parent == abs {
			return "", false
		}
		abs = parent
	}
}
