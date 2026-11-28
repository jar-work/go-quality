//go:build unix

package lock

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// syncBuffer lets a waiting goroutine write while the test reads.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func opts(dir string) Options {
	return Options{Dir: dir, Name: "mutation.lock", Poll: 5 * time.Millisecond}
}

func TestSecondAcquireWaitsForTheFirst(t *testing.T) {
	dir := t.TempDir()
	first, err := Acquire(opts(dir), Holder{PID: os.Getpid(), Dir: "/work/a", Package: "./internal/a"})
	if err != nil {
		t.Fatal(err)
	}

	var out syncBuffer
	got := make(chan error, 1)
	go func() {
		o := opts(dir)
		o.Out = &out
		second, err := Acquire(o, Holder{PID: os.Getpid(), Dir: "/work/b", Package: "./internal/b"})
		if err == nil {
			err = second.Release()
		}
		got <- err
	}()

	select {
	case err := <-got:
		t.Fatalf("second acquire returned while the first held the lock: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := first.Release(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second acquire did not get the lock after the first released it")
	}

	text := out.String()
	for _, want := range []string{
		filepath.Join(dir, "mutation.lock") + " is held by pid " + fmt.Sprint(os.Getpid()) + " (dir /work/a, package ./internal/a, since ",
		"waiting for it",
		"lock: acquired " + filepath.Join(dir, "mutation.lock") + " after waiting ",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}
	if h, err := ReadHolder(filepath.Join(dir, "mutation.lock")); err != nil || h.Package != "./internal/b" || h.Dir != "/work/b" {
		t.Errorf("holder after the second acquire = %+v, %v", h, err)
	}
}

func TestAcquireWithoutContentionIsSilent(t *testing.T) {
	var out bytes.Buffer
	o := opts(t.TempDir())
	o.Out = &out
	now := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	o.Now = func() time.Time { return now }
	l, err := Acquire(o, Holder{PID: 42, Dir: "/w", Package: "./p"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	if out.Len() != 0 {
		t.Errorf("printed without waiting: %q", out.String())
	}
	h, err := ReadHolder(filepath.Join(o.Dir, o.Name))
	if err != nil || h != (Holder{PID: 42, Dir: "/w", Package: "./p", Since: now}) {
		t.Errorf("holder = %+v, %v", h, err)
	}
}

// fakeClock advances by step on every sleep, so reminders and timeouts are exact.
type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time           { return c.now }
func (c *fakeClock) Sleep(step time.Duration) { c.now = c.now.Add(step) }

func TestWaitingRemindsAndTimesOut(t *testing.T) {
	dir := t.TempDir()
	holder, err := Acquire(opts(dir), Holder{PID: 777, Dir: "/work/a", Package: "./internal/a"})
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Release()

	clock := &fakeClock{now: time.Now()}
	var out bytes.Buffer
	o := opts(dir)
	o.Out, o.Now, o.Interval = &out, clock.Now, clock.Sleep
	o.Poll, o.Remind, o.Timeout = 30*time.Second, time.Minute, 150*time.Second
	_, err = Acquire(o, Holder{PID: 1, Package: "./internal/b"})

	if !errors.Is(err, ErrTimeout) || !strings.Contains(err.Error(), "after 2m30s: it is held by pid 777 (dir /work/a, package ./internal/a") {
		t.Fatalf("err = %v", err)
	}
	text := out.String()
	if n := strings.Count(text, "is held by pid 777"); n != 1 {
		t.Errorf("holder announced %d times, want once:\n%s", n, text)
	}
	// Polled at 0s, 30s, ... 150s: reminders at 60s and 120s, timeout at 150s.
	if !strings.Contains(text, "lock: still waiting after 1m0s; held by pid 777") ||
		!strings.Contains(text, "lock: still waiting after 2m0s; held by pid 777") ||
		strings.Count(text, "still waiting") != 2 {
		t.Errorf("reminders:\n%s", text)
	}
}

func TestTimeoutWithRealClock(t *testing.T) {
	dir := t.TempDir()
	holder, err := Acquire(opts(dir), Holder{PID: os.Getpid(), Package: "./a"})
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Release()
	o := opts(dir)
	o.Timeout = 100 * time.Millisecond
	start := time.Now()
	if _, err := Acquire(o, Holder{}); !errors.Is(err, ErrTimeout) {
		t.Fatalf("err = %v, want ErrTimeout", err)
	}
	if waited := time.Since(start); waited < 100*time.Millisecond || waited > 3*time.Second {
		t.Errorf("waited %s for a 100ms timeout", waited)
	}
}

func TestUnknownHolder(t *testing.T) {
	dir := t.TempDir()
	holder, err := Acquire(opts(dir), Holder{PID: 9})
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Release()
	os.Remove(filepath.Join(dir, "mutation.lock.info"))
	o := opts(dir)
	o.Timeout = 20 * time.Millisecond
	if _, err := Acquire(o, Holder{}); err == nil || !strings.Contains(err.Error(), "held by another process (no holder information)") {
		t.Errorf("err = %v", err)
	}
}

// TestHelperHoldsLock is not a test: TestLockIsReleasedWhenTheHolderDies runs it in a child
// process that takes the lock and sleeps until it is killed.
func TestHelperHoldsLock(t *testing.T) {
	dir := os.Getenv("GOQUALITY_TEST_HOLD_LOCK")
	if dir == "" {
		t.Skip("helper process")
	}
	if _, err := Acquire(opts(dir), Holder{PID: os.Getpid(), Package: "./child"}); err != nil {
		fmt.Println("error:", err)
		os.Exit(1)
	}
	fmt.Println("locked")
	time.Sleep(time.Minute)
	os.Exit(0)
}

func TestLockIsReleasedWhenTheHolderDies(t *testing.T) {
	dir := t.TempDir()
	child := exec.Command(os.Args[0], "-test.run=^TestHelperHoldsLock$")
	child.Env = append(os.Environ(), "GOQUALITY_TEST_HOLD_LOCK="+dir)
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer child.Process.Kill()
	if line, _ := bufio.NewReader(stdout).ReadString('\n'); line != "locked\n" {
		t.Fatalf("child: %q", line)
	}

	o := opts(dir)
	o.Timeout = 100 * time.Millisecond
	_, err = Acquire(o, Holder{})
	if !errors.Is(err, ErrTimeout) || !strings.Contains(err.Error(), fmt.Sprintf("pid %d (dir , package ./child", child.Process.Pid)) {
		t.Fatalf("acquired while the child held the lock, or wrong holder: %v", err)
	}

	// SIGKILL: the child cannot clean up, the kernel releases the flock.
	child.Process.Signal(syscall.SIGKILL)
	child.Wait()
	o.Timeout = 5 * time.Second
	l, err := Acquire(o, Holder{})
	if err != nil {
		t.Fatalf("lock not released after the holder died: %v", err)
	}
	l.Release()
}

func TestDefaultDir(t *testing.T) {
	t.Setenv(DirEnv, "/somewhere/locks")
	if dir, err := DefaultDir(); err != nil || dir != "/somewhere/locks" {
		t.Errorf("with %s: %q, %v", DirEnv, dir, err)
	}
	t.Setenv(DirEnv, "")
	cache, _ := os.UserCacheDir()
	if dir, err := DefaultDir(); err != nil || dir != filepath.Join(cache, "goquality") {
		t.Errorf("default: %q, %v", dir, err)
	}
}

func TestAcquireUsesDefaultDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested")
	t.Setenv(DirEnv, dir)
	l, err := Acquire(Options{Name: "x.lock"}, Holder{PID: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	if _, err := os.Stat(filepath.Join(dir, "x.lock")); err != nil {
		t.Error(err)
	}
}
