package stryker

import (
	"fmt"
	"maps"
	"slices"

	"github.com/jar-work/go-quality/internal/gitdiff"
)

// Patterns turns changed ranges into Stryker's mutate patterns: "file:from-to" per range, or the
// file alone when it changed as a whole.
func Patterns(ranges map[string][]gitdiff.LineRange) []string {
	var patterns []string
	for _, file := range slices.Sorted(maps.Keys(ranges)) {
		for _, r := range ranges[file] {
			if r.Whole() {
				patterns = append(patterns, file)
				continue
			}
			patterns = append(patterns, fmt.Sprintf("%s:%d-%d", file, r.From, r.To))
		}
	}
	return patterns
}
