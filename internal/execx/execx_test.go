package execx

import (
	"bytes"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	var out bytes.Buffer
	output, code, err := Run(t.TempDir(), []string{"X=1"}, &out, "sh", "-c", "echo out $X; echo err >&2; exit 3")
	if err != nil || code != 3 || output != out.String() || !strings.Contains(output, "out 1") || !strings.Contains(output, "err") {
		t.Errorf("Run = %q %d %v (streamed %q)", output, code, err, out.String())
	}
	if _, _, err := Run("", nil, nil, "/nonexistent/command"); err == nil {
		t.Error("a command that cannot start is not an error")
	}
}

func TestOutput(t *testing.T) {
	stdout, stderr, code, err := Output(t.TempDir(), strings.NewReader("in"), "sh", "-c", "cat; echo warn >&2; exit 2")
	if err != nil || code != 2 || stdout != "in" || stderr != "warn\n" {
		t.Errorf("Output = %q %q %d %v", stdout, stderr, code, err)
	}
}
