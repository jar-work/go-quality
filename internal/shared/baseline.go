package shared

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/jar-work/go-quality/internal/findings"
)

// Baseline is the workflow of a baseline generated from the code (suppressions, lint and type
// errors): check against it, create it when adopting the gate, update it only to shrink.
type Baseline struct {
	Dir    string
	Path   string // relative to Dir
	Name   string // the check's name in verdicts: "Lint"
	Kind   string // what is counted: "lint findings"
	Header string // the file's header comment
	Out    io.Writer
}

// Check reports found against the baseline and returns whether nothing new was found.
func (b Baseline) Check(found []findings.Finding) (bool, error) {
	return Checks{Dir: b.Dir, Out: b.Out}.Compare(b.Name, found, b.Path)
}

// Init creates the baseline from found; it refuses when one exists.
func (b Baseline) Init(found []findings.Finding) error {
	path := filepath.Join(b.Dir, b.Path)
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s already exists: use --update-baseline, which only lets it shrink", b.Path)
	}
	if err := findings.WriteBaseline(path, b.Header, found); err != nil {
		return err
	}
	fmt.Fprintf(b.Out, "Baseline created: %d %s\n", len(found), b.Kind)
	return nil
}

// Update records what was fixed; it refuses to add entries.
func (b Baseline) Update(found []findings.Finding) error {
	path := filepath.Join(b.Dir, b.Path)
	baseline, err := findings.ReadBaseline(path)
	if err != nil {
		return err
	}
	unexpected, _ := findings.Compare(found, baseline)
	if len(unexpected) > 0 {
		for _, f := range unexpected {
			fmt.Fprintln(b.Out, "NEW  ", f.Text)
		}
		fmt.Fprintf(b.Out, "The baseline cannot absorb new %s.\n", b.Kind)
		return Verdict(b.Out, b.Name, true)
	}
	if err := findings.WriteBaseline(path, b.Header, found); err != nil {
		return err
	}
	was := 0
	for _, n := range baseline {
		was += n
	}
	fmt.Fprintf(b.Out, "Baseline updated: %d %s (was %d)\n", len(found), b.Kind, was)
	return nil
}
