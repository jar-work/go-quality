package stryker

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jar-work/go-quality/internal/execx"
)

// LineRange is a span of lines, both ends included.
type LineRange struct{ From, To int }

// gitEnv keeps the user's environment from changing the diff git prints: GIT_DIFF_OPTS could
// add context lines, an external diff tool would print nothing parseable.
var gitEnv = []string{"GIT_DIFF_OPTS=", "GIT_EXTERNAL_DIFF="}

// Changed returns, for each of files (relative to dir) that changed since the merge base with
// ref, the lines added or modified; a file git does not track yet is changed as a whole
// (range 1 to 0 stands for "every line"). Files with nothing added are left out.
func Changed(dir, ref string, files []string) (map[string][]LineRange, error) {
	args := append([]string{"-c", "core.quotePath=false", "diff", "--no-ext-diff", "--no-color", "--no-renames", "-U0",
		"--src-prefix=a/", "--dst-prefix=b/", "--relative", "--merge-base", ref, "--"}, files...)
	out, code, err := execx.Run(dir, gitEnv, nil, "git", args...)
	if err != nil || code != 0 {
		return nil, fmt.Errorf("git diff --merge-base %s: %v %s", ref, err, strings.TrimSpace(out))
	}
	ranges := ParseDiff(out)
	untracked, code, err := execx.Run(dir, nil, nil, "git", append([]string{"-c", "core.quotePath=false", "ls-files", "--others", "--exclude-standard", "--"}, files...)...)
	if err != nil || code != 0 {
		return nil, fmt.Errorf("git ls-files: %v %s", err, strings.TrimSpace(untracked))
	}
	for _, f := range strings.Split(strings.TrimSpace(untracked), "\n") {
		if f != "" && slices.Contains(files, f) {
			ranges[f] = []LineRange{{From: 1, To: 0}}
		}
	}
	return ranges, nil
}

var hunkRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@`)

// ParseDiff reads a unified diff with no context lines (-U0) and returns the added lines per
// file, as named after "+++ b/". Deleted files and pure deletions add nothing.
func ParseDiff(diff string) map[string][]LineRange {
	ranges := map[string][]LineRange{}
	current := ""
	for _, line := range strings.Split(diff, "\n") {
		if name, ok := strings.CutPrefix(line, "+++ "); ok {
			current = strings.TrimPrefix(name, "b/")
			if name == "/dev/null" {
				current = ""
			}
			continue
		}
		m := hunkRe.FindStringSubmatch(line)
		if m == nil || current == "" {
			continue
		}
		start, _ := strconv.Atoi(m[1])
		count := 1
		if m[2] != "" {
			count, _ = strconv.Atoi(m[2])
		}
		if count > 0 {
			ranges[current] = append(ranges[current], LineRange{From: start, To: start + count - 1})
		}
	}
	return ranges
}

// Patterns turns changed ranges into Stryker's mutate patterns: "file:from-to" per range, or the
// file alone when it changed as a whole.
func Patterns(ranges map[string][]LineRange) []string {
	var patterns []string
	for _, file := range slices.Sorted(maps.Keys(ranges)) {
		for _, r := range ranges[file] {
			if r.To < r.From {
				patterns = append(patterns, file)
				continue
			}
			patterns = append(patterns, fmt.Sprintf("%s:%d-%d", file, r.From, r.To))
		}
	}
	return patterns
}
