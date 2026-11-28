// Package lock serializes heavy work across every goquality process of a user: one mutation run
// at a time on the machine, whatever session, directory or checkout it comes from.
//
// It uses flock(2) on a file in the user's cache directory. The kernel releases the lock when the
// last descriptor of the holder closes, including when the process dies, so no stale lock can be
// left behind. A small JSON file next to the lock says who holds it; it is informative only.
package lock

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// DirEnv overrides the directory of the lock file (os.UserCacheDir()/goquality by default).
const DirEnv = "GOQUALITY_LOCK_DIR"

// Holder describes the process that holds the lock.
type Holder struct {
	PID     int       `json:"pid"`
	Dir     string    `json:"dir"`
	Package string    `json:"package"`
	Since   time.Time `json:"since"`
}

// Options controls how Acquire waits.
type Options struct {
	Dir      string        // directory of the lock file; empty means DefaultDir()
	Name     string        // lock file name, e.g. "mutation.lock"
	Timeout  time.Duration // how long to wait; 0 waits forever
	Remind   time.Duration // how often to repeat the waiting message; 0 means a minute
	Poll     time.Duration // how often to retry; 0 means 250ms
	Out      io.Writer     // where waiting messages go; nil discards them
	Now      func() time.Time
	Interval func(time.Duration) // sleeps between retries; nil means time.Sleep
}

// ErrTimeout is returned when Options.Timeout passes before the lock is free.
var ErrTimeout = errors.New("timed out waiting for the lock")

// Lock is a held lock. File is the locked file: a child process that inherits it keeps the lock
// held until it exits too.
type Lock struct {
	File *os.File
}

// DefaultDir is $GOQUALITY_LOCK_DIR, or goquality under the user's cache directory.
func DefaultDir() (string, error) {
	if dir := os.Getenv(DirEnv); dir != "" {
		return dir, nil
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("locating the lock directory (set %s): %w", DirEnv, err)
	}
	return filepath.Join(cache, "goquality"), nil
}

// Acquire takes the lock, waiting while another process holds it. While waiting it prints who
// holds it once, then a reminder every Options.Remind; once it has the lock it prints how long
// it waited.
func Acquire(opts Options, me Holder) (*Lock, error) {
	opts = withDefaults(opts)
	dir := opts.Dir
	if dir == "" {
		var err error
		if dir, err = DefaultDir(); err != nil {
			return nil, err
		}
	}
	path := filepath.Clean(filepath.Join(dir, opts.Name))
	err := os.MkdirAll(dir, 0o700)
	var f *os.File
	if err == nil {
		f, err = os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	}
	if err != nil {
		return nil, fmt.Errorf("cannot create the lock file %s (set %s to a writable directory): %w", path, DirEnv, err)
	}
	start := opts.Now()
	waited, err := wait(opts, f, path, start)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if waited {
		fmt.Fprintf(opts.Out, "lock: acquired %s after waiting %s\n", path, opts.Now().Sub(start).Round(time.Second))
	}
	me.Since = opts.Now()
	// The holder file only informs whoever waits next: failing to write it must not fail the run.
	_ = writeHolder(path+".info", me)
	return &Lock{File: f}, nil
}

func withDefaults(opts Options) Options {
	if opts.Remind <= 0 {
		opts.Remind = time.Minute
	}
	if opts.Poll <= 0 {
		opts.Poll = 250 * time.Millisecond
	}
	if opts.Out == nil {
		opts.Out = io.Discard
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Interval == nil {
		opts.Interval = time.Sleep
	}
	return opts
}

// wait retries a non-blocking flock on f until it succeeds, reporting progress to opts.Out,
// and reports whether it had to wait.
func wait(opts Options, f *os.File, path string, start time.Time) (bool, error) {
	lastNote := opts.Now()
	for waited := false; ; waited = true {
		ok, err := tryLock(f)
		if err != nil {
			return waited, err
		}
		elapsed := opts.Now().Sub(start)
		switch {
		case ok:
			return waited, nil
		case !waited:
			fmt.Fprintf(opts.Out, "lock: %s is held by %s; waiting for it (one mutation run at a time on this machine)\n",
				path, describe(path, opts.Now()))
		case opts.Timeout > 0 && elapsed >= opts.Timeout:
			return waited, fmt.Errorf("%w %s after %s: it is held by %s", ErrTimeout, path, opts.Timeout, describe(path, opts.Now()))
		case opts.Now().Sub(lastNote) >= opts.Remind:
			lastNote = opts.Now()
			fmt.Fprintf(opts.Out, "lock: still waiting after %s; held by %s\n", elapsed.Round(time.Second), describe(path, opts.Now()))
		}
		opts.Interval(opts.Poll)
	}
}

// Release frees the lock. A child that inherited the file keeps it held until it exits.
func (l *Lock) Release() error {
	return l.File.Close()
}

// writeHolder replaces the holder file atomically, so a waiting process never reads half of it.
func writeHolder(path string, h Holder) error {
	data, err := json.Marshal(h)
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d", path, h.PID)
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadHolder reads the informative file next to the lock at lockPath. It may describe a
// previous holder: it is written after the lock is taken and never removed.
func ReadHolder(lockPath string) (Holder, error) {
	var h Holder
	data, err := os.ReadFile(filepath.Clean(lockPath + ".info"))
	if err == nil {
		err = json.Unmarshal(data, &h)
	}
	return h, err
}

func describe(lockPath string, now time.Time) string {
	h, err := ReadHolder(lockPath)
	if err != nil || h.PID == 0 {
		return "another process (no holder information)"
	}
	text := fmt.Sprintf("pid %d (dir %s, package %s, since %s, %s ago)",
		h.PID, h.Dir, h.Package, h.Since.Format("15:04:05"), now.Sub(h.Since).Round(time.Second))
	if !alive(h.PID) {
		// The holder was killed, but gremlins and the tests it started inherited the lock.
		text += "; that process has exited and processes it started (gremlins, go test) still hold the lock: see lsof " + lockPath
	}
	return text
}
