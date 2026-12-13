package tsanalysis

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// PublicEnv matches variables that bundlers inline into the JavaScript sent to the browser
// (VITE_, REACT_APP_, NEXT_PUBLIC_...) and whose name says they hold a secret. analyzer.js uses
// the same expression on the code.
var PublicEnv = regexp.MustCompile(`(?i)^(VITE_|REACT_APP_|NEXT_PUBLIC_|PUBLIC_|EXPO_PUBLIC_)\w*(SECRET|PASSWORD|PASSWD|PRIVATE|CREDENTIAL)`)

// EnvFiles are the .env files in dir: .env and .env.* (.env.local, .env.production...).
func EnvFiles(dir string) ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(dir, ".env*"))
	if err != nil {
		return nil, err
	}
	var files []string
	for _, m := range matches {
		name := filepath.Base(m)
		if fi, err := os.Stat(m); err == nil && !fi.IsDir() && (name == ".env" || strings.HasPrefix(name, ".env.")) {
			files = append(files, name)
		}
	}
	slices.Sort(files)
	return files, nil
}

// PublicEnvSecrets reports the lines of a .env file (relative to dir) that give a value to a
// public variable named like a secret: the bundler would publish it.
func PublicEnvSecrets(dir, file string) ([]Mark, error) {
	f, err := os.Open(filepath.Clean(filepath.Join(dir, file)))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var marks []Mark
	scanner := bufio.NewScanner(f)
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(scanner.Text()), "export "))
		name, value, ok := strings.Cut(text, "=")
		name = strings.TrimSpace(name)
		if ok && strings.Trim(strings.TrimSpace(value), `"'`) != "" && PublicEnv.MatchString(name) {
			marks = append(marks, Mark{Rule: "public-env-secret", Line: line, Text: name})
		}
	}
	return marks, scanner.Err()
}
