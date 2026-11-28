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
	"runtime"
	"strings"
	"time"
)

// DirEnv overrides the directory of the lock file (os.UserCacheDir()/goquality by default).
const DirEnv = "GOQUALITY_LOCK_DIR"

// ErrUnavailable is returned when no lock file can be created at all, as in a sandbox with no
// writable home or temporary directory. Callers may choose to run unlocked.
var ErrUnavailable = errors.New("cannot create a lock file")

// Holder describes the process that holds the lock.
type Holder struct {
	PID     int       `json:"pid"`
	Dir     string    `json:"dir"`
	Package string    `json:"package"`
	Since   time.Time `json:"since"`
}

// Options controls how Acquire waits.
type Options struct {
	Dirs     []string      // directories of the lock files, in locking order; empty means Dirs()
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

// Lock is a held lock. Files are the locked files: a child process that inherits them keeps
// the lock held until it exits too.
type Lock struct {
	Files []*os.File
}

// fallbackRoot holds the lock directory every process of the user can reach, whatever its home
// or $TMPDIR (which a sandbox may set per session). Tests replace it.
var fallbackRoot = func() string {
	if runtime.GOOS == "windows" {
		return os.TempDir()
	}
	return "/tmp"
}

// Dirs lists the lock directories, in locking order: $GOQUALITY_LOCK_DIR alone when set;
// otherwise goquality under the user's cache directory, then /tmp/goquality-<uid>.
//
// A run locks every one it can open. A process that cannot use the cache directory (no home,
// a read-only one, a sandbox) still meets every other run at the /tmp lock, and the fixed order
// rules out deadlocks: nobody holds the /tmp lock while waiting for the cache one.
func Dirs() []string {
	if dir := os.Getenv(DirEnv); dir != "" {
		return []string{dir}
	}
	fallback := filepath.Join(fallbackRoot(), fmt.Sprintf("goquality-%d", os.Getuid()))
	if cache, err := os.UserCacheDir(); err == nil {
		return []string{filepath.Join(cache, "goquality"), fallback}
	}
	return []string{fallback}
}

// Acquire takes the lock, waiting while another process holds it. While waiting it prints who
// holds it once, then a reminder every Options.Remind; once it has the lock it prints how long
// it waited.
func Acquire(opts Options, me Holder) (*Lock, error) {
	opts = withDefaults(opts)
	dirs := opts.Dirs
	if len(dirs) == 0 {
		dirs = Dirs()
	}
	files, paths, err := open(dirs, opts.Name, opts.Out)
	if err != nil {
		return nil, err
	}
	l := &Lock{Files: files}
	start := opts.Now()
	waited := false
	for i, f := range files {
		w, err := wait(opts, f, paths[i], start)
		if err != nil {
			_ = l.Release()
			return nil, err
		}
		waited = waited || w
	}
	if waited {
		fmt.Fprintf(opts.Out, "lock: acquired %s after waiting %s\n", strings.Join(paths, " and "), opts.Now().Sub(start).Round(time.Second))
	}
	me.Since = opts.Now()
	for _, path := range paths {
		// The holder file only informs whoever waits next: failing to write it (a read-only
		// directory) must not fail the run.
		_ = writeHolder(path+".info", me)
	}
	return l, nil
}

// open opens the lock file in every directory it can, read-only where it exists but cannot be
// written (flock does not need write access), and says which ones it could not use.
func open(dirs []string, name string, out io.Writer) ([]*os.File, []string, error) {
	var files []*os.File
	var paths []string
	var errs []error
	for _, dir := range dirs {
		path := filepath.Clean(filepath.Join(dir, name))
		f, err := openFile(dir, path)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		files, paths = append(files, f), append(paths, path)
	}
	if len(files) == 0 {
		return nil, nil, fmt.Errorf("%w: %w", ErrUnavailable, errors.Join(errs...))
	}
	if len(errs) > 0 {
		fmt.Fprintf(out, "lock: %v; locking only %s, so this run is serialized only with runs that lock it too\n",
			errors.Join(errs...), strings.Join(paths, " and "))
	}
	return files, paths, nil
}

func openFile(dir, path string) (*os.File, error) {
	err := os.MkdirAll(dir, 0o700)
	if err == nil {
		var f *os.File
		if f, err = os.OpenFile(filepath.Clean(path), os.O_RDWR|os.O_CREATE, 0o600); err == nil {
			return f, nil
		}
	}
	if f, roErr := os.Open(filepath.Clean(path)); roErr == nil {
		return f, nil
	}
	return nil, err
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

// wait retries a non-blocking flock on f until it succeeds, reporting progress to opts.Out.
// The timeout counts from start, when Acquire began, across all the files.
// It reports whether it had to wait.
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

// Release frees the lock. A child that inherited the files keeps it held until it exits.
func (l *Lock) Release() error {
	var errs []error
	for _, f := range l.Files {
		errs = append(errs, f.Close())
	}
	return errors.Join(errs...)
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
