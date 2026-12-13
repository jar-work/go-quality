// Package execx runs external commands, streaming their output while keeping a copy to parse.
package execx

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
)

// Run executes name with args in dir. Output goes to out (if not nil) as it is produced and is
// also returned. A non-zero exit is reported through exitCode, not err; err is for failing to
// start the command at all.
func Run(dir string, env []string, out io.Writer, name string, args ...string) (output string, exitCode int, err error) {
	return RunInheriting(nil, dir, env, out, name, args...)
}

// RunInheriting is Run with extra open files passed to the command (as descriptors 3, 4, ...).
// A child that inherits a locked file keeps the lock held for as long as it runs.
func RunInheriting(files []*os.File, dir string, env []string, out io.Writer, name string, args ...string) (output string, exitCode int, err error) {
	var buf bytes.Buffer
	w := io.Writer(&buf)
	if out != nil {
		w = io.MultiWriter(&buf, out)
	}
	exitCode, err = run(command{dir: dir, env: env, stdout: w, stderr: w, files: files}, name, args)
	return buf.String(), exitCode, err
}

// Output runs name with stdin as its input and returns its standard output and standard error
// apart, for a command whose output is data (JSON) and whose errors are not.
func Output(dir string, stdin io.Reader, name string, args ...string) (stdout, stderr string, exitCode int, err error) {
	var out, errOut bytes.Buffer
	exitCode, err = run(command{dir: dir, stdin: stdin, stdout: &out, stderr: &errOut}, name, args)
	return out.String(), errOut.String(), exitCode, err
}

type command struct {
	dir            string
	env            []string
	stdin          io.Reader
	stdout, stderr io.Writer
	files          []*os.File
}

func run(c command, name string, args []string) (int, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = c.dir
	cmd.Env = append(os.Environ(), c.env...)
	cmd.Stdin = c.stdin
	cmd.Stdout = c.stdout
	cmd.Stderr = c.stderr
	cmd.ExtraFiles = c.files
	err := cmd.Run()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 0, err
}
