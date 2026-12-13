package shared

import (
	"fmt"
	"io"

	"github.com/jar-work/go-quality/internal/crap"
	"github.com/jar-work/go-quality/internal/findings"
)

// ReportFindings prints findings missing from the baseline and baseline entries no longer
// found. It returns whether the check passed.
func ReportFindings(out io.Writer, name string, found []findings.Finding, baseline map[string]int, baselinePath string) bool {
	unexpected, fixed := findings.Compare(found, baseline)
	for _, f := range unexpected {
		fmt.Fprintln(out, "NEW  ", f.Text)
	}
	for _, key := range fixed {
		fmt.Fprintf(out, "FIXED  %s: remove it from %s\n", key, baselinePath)
	}
	if len(unexpected) > 0 {
		fmt.Fprintf(out, "%s: new findings. Fix them; do not add them to the baseline.\n", name)
		return false
	}
	fmt.Fprintf(out, "%s: ok\n", name)
	return true
}

// ReportGitleaks prints gitleaks' verdict.
func ReportGitleaks(out io.Writer, ok bool) {
	if ok {
		fmt.Fprintln(out, "gitleaks: ok")
		return
	}
	fmt.Fprintln(out, "gitleaks: a secret was committed. Remove it, rotate it, and never add it to the baseline.")
}

// ReportCrap prints a CRAP report. updateHint, when not empty, is the command that records
// improvements; an update that has just recorded them passes "".
func ReportCrap(out io.Writer, r crap.Report, updateHint string) {
	for _, line := range r.New {
		fmt.Fprintln(out, "NEW       ", line)
	}
	for _, line := range r.Worse {
		fmt.Fprintln(out, "WORSE     ", line)
	}
	if updateHint != "" {
		for _, line := range r.Improved {
			fmt.Fprintln(out, "IMPROVED  ", line+": record it with "+updateHint)
		}
	}
	if r.Failed() {
		fmt.Fprintln(out, "Simplify these functions or add tests. The baseline cannot absorb new or worse entries.")
	}
}
