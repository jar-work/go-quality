package mutation

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/jar-work/go-quality/internal/execx"
)

// gitDiffConfig is forced on every git command gremlins runs with --diff. gremlins v0.6.0 parses
// `git diff --merge-base <ref>` with go-gitdiff and matches the file names against names
// relative to the mutated package, and the line ranges against mutant positions:
//   - diff.relative makes the names relative to the package directory gremlins runs in;
//   - the prefix settings keep the a/ b/ prefixes go-gitdiff strips (with diff.noprefix it
//     strips the first directory instead, and nothing in a subdirectory matches);
//   - color would hide every file from go-gitdiff, an empty diff, and gremlins mutates all;
//   - diff.context=0 makes each fragment exactly the added lines: gremlins takes the lines
//     after a fragment's leading context, so with context it misses later additions.
var gitDiffConfig = [][2]string{
	{"diff.relative", "true"},
	{"diff.noprefix", "false"},
	{"diff.mnemonicPrefix", "false"},
	{"diff.srcPrefix", "a/"},
	{"diff.dstPrefix", "b/"},
	{"diff.context", "0"},
	{"color.diff", "false"},
	{"color.ui", "false"},
}

// gitConfigEnv sets git configuration through GIT_CONFIG_COUNT/KEY_n/VALUE_n, after any
// entries already in environ so they are kept.
func gitConfigEnv(environ []string, pairs [][2]string) []string {
	n := 0
	for _, kv := range environ {
		if v, ok := strings.CutPrefix(kv, "GIT_CONFIG_COUNT="); ok {
			n, _ = strconv.Atoi(v)
		}
	}
	var env []string
	for i, p := range pairs {
		env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", n+i, p[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", n+i, p[1]))
	}
	return append(env, fmt.Sprintf("GIT_CONFIG_COUNT=%d", n+len(pairs)))
}

// goSources selects the files gremlins mutates: Go files that are not tests.
var goSources = []string{"--", "*.go", ":!*_test.go"}

// Untracked lists the Go source files under pkgDir that git does not track. `git diff` does
// not show them, so gremlins --diff would never mutate them.
func Untracked(pkgDir string) ([]string, error) {
	args := append([]string{"ls-files", "--others", "--exclude-standard"}, goSources...)
	output, code, err := execx.Run(pkgDir, nil, nil, "git", args...)
	if err == nil && code != 0 {
		err = fmt.Errorf("git ls-files failed: %s", strings.TrimSpace(output))
	}
	return strings.Fields(output), err
}

// Changed reports whether git sees changes under pkgDir since the merge base with ref, as
// gremlins --diff does. It matters because gremlins mutates every line when the diff is empty.
func Changed(pkgDir, ref string) (bool, error) {
	output, code, err := execx.Run(pkgDir, nil, nil, "git", "diff", "--merge-base", "--quiet", ref, "--", ".")
	switch {
	case err != nil:
		return false, err
	case code > 1:
		return false, fmt.Errorf("git diff --merge-base %s failed: %s", ref, strings.TrimSpace(output))
	}
	return code == 1, nil
}

// mutantsPerToken is how many mutants gremlins v0.6.0 creates, with its default mutators, on
// each operator of a binary or unary expression or an inc/dec statement.
var mutantsPerToken = map[token.Token]int{
	token.ADD: 1, token.MUL: 1, token.QUO: 1, token.REM: 1, // arithmetic base
	token.SUB: 2,                                           // arithmetic base and invert negatives
	token.LSS: 2, token.LEQ: 2, token.GTR: 2, token.GEQ: 2, // boundary and negation
	token.EQL: 1, token.NEQ: 1, // negation
	token.INC: 1, token.DEC: 1,
}

var hunkRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@`)

// Expected counts the mutants gremlins must create on the Go source lines added under pkgDir
// since ref, running git with env, the environment gremlins gets. It fails when the diff names
// a file that is not under pkgDir: gremlins would then match nothing.
func Expected(pkgDir, ref string, env []string) (int, error) {
	args := append([]string{"diff", "--merge-base", ref}, goSources...)
	output, code, err := execx.Run(pkgDir, env, nil, "git", args...)
	if err == nil && code != 0 {
		err = fmt.Errorf("git diff --merge-base %s failed: %s", ref, strings.TrimSpace(output))
	}
	if err != nil {
		return 0, err
	}
	lines, err := addedLines(output)
	if err != nil {
		return 0, err
	}
	total := 0
	for name, added := range lines {
		n, err := countMutants(filepath.Join(pkgDir, name), added)
		if err != nil {
			return 0, fmt.Errorf("git diff names %s, which is not a file under %s, so gremlins would match nothing: %w", name, pkgDir, err)
		}
		total += n
	}
	return total, nil
}

// addedLines reads a git diff without context and returns the added line numbers per file.
func addedLines(diff string) (map[string]map[int]bool, error) {
	if strings.Contains(diff, "\x1b[") {
		return nil, fmt.Errorf("git diff output is colored: gremlins cannot read it")
	}
	files := map[string]map[int]bool{}
	var current map[int]bool
	scanner := bufio.NewScanner(strings.NewReader(diff))
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if header, ok := strings.CutPrefix(line, "+++ "); ok {
			name, err := newName(header)
			if err != nil {
				return nil, err
			}
			current = nil
			if name != "" {
				current = map[int]bool{}
				files[name] = current
			}
			continue
		}
		m := hunkRe.FindStringSubmatch(line)
		if m == nil || current == nil {
			continue
		}
		start, _ := strconv.Atoi(m[1])
		count := 1
		if m[2] != "" {
			count, _ = strconv.Atoi(m[2])
		}
		for l := start; l < start+count; l++ {
			current[l] = true
		}
	}
	return files, scanner.Err()
}

// newName returns the file name of a "+++" header, "" for a deleted file.
func newName(header string) (string, error) {
	if header == "/dev/null" {
		return "", nil
	}
	if strings.HasPrefix(header, `"`) {
		unquoted, err := strconv.Unquote(header)
		if err != nil {
			return "", fmt.Errorf("unreadable git diff header %q", header)
		}
		header = unquoted
	}
	name, ok := strings.CutPrefix(header, "b/")
	if !ok {
		return "", fmt.Errorf("git diff header %q lacks the b/ prefix gremlins strips", header)
	}
	return name, nil
}

// countMutants counts gremlins' mutants on the given lines of a Go file, finding them as
// gremlins does: the operator of each binary and unary expression and inc/dec statement.
func countMutants(path string, lines map[int]bool) (int, error) {
	src, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return 0, err
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		return 0, nil // gremlins skips files it cannot parse
	}
	total := 0
	ast.Inspect(file, func(n ast.Node) bool {
		tok, pos := token.ILLEGAL, token.NoPos
		switch n := n.(type) {
		case *ast.BinaryExpr:
			tok, pos = n.Op, n.OpPos
		case *ast.UnaryExpr:
			tok, pos = n.Op, n.OpPos
		case *ast.IncDecStmt:
			tok, pos = n.Tok, n.TokPos
		}
		if pos.IsValid() && lines[fset.Position(pos).Line] {
			total += mutantsPerToken[tok]
		}
		return true
	})
	return total, nil
}
