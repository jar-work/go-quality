package tssource

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, dir string, files ...string) {
	t.Helper()
	for _, f := range files {
		path := filepath.Join(dir, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("export {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSelect(t *testing.T) {
	dir := t.TempDir()
	write(t, dir,
		"src/a.ts", "src/b.tsx", "src/c.js", "src/d.jsx", "src/e.mts", "src/f.cjs", "src/style.css", "src/data.json",
		"src/a.test.ts", "src/b.spec.tsx", "src/Button.stories.tsx", "src/types.d.ts",
		"src/__tests__/x.ts", "src/__mocks__/y.ts", "src/node_modules/z.ts", "src/.hidden/h.ts", "src/dist/d.ts",
		"src/test/setup.ts", "src/deep/nested/n.ts", "lib/l.ts", "other/o.ts",
	)
	files, err := Select(dir, []string{"src", "lib", "src/a.ts"}, []string{"src/test/**"})
	if err != nil {
		t.Fatal(err)
	}
	want := "lib/l.ts,src/a.ts,src/b.tsx,src/c.js,src/d.jsx,src/deep/nested/n.ts,src/e.mts,src/f.cjs"
	if got := strings.Join(files, ","); got != want {
		t.Errorf("files =\n%s\nwant\n%s", got, want)
	}
}

func TestSelectErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := Select(dir, []string{"src"}, nil); err == nil || !strings.Contains(err.Error(), "source.include src") {
		t.Errorf("missing include: %v", err)
	}
	write(t, dir, "src/a.ts")
	if _, err := Select(dir, []string{"src"}, []string{""}); err == nil {
		t.Error("empty exclude pattern accepted")
	}
	// An unreadable directory is an error, not a silently smaller set of files.
	write(t, dir, "src/locked/b.ts")
	locked := filepath.Join(dir, "src", "locked")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	if files, err := Select(dir, []string{"src"}, nil); err == nil {
		t.Errorf("unreadable directory: %v", files)
	}
}

func TestCompile(t *testing.T) {
	for glob, cases := range map[string]map[string]bool{
		"**/*.test.*": {"a.test.ts": true, "src/x/a.test.tsx": true, "src/atest.ts": false, "src/a.test": false},
		"src/test/**": {"src/test/a.ts": true, "src/test/x/y.ts": true, "src/testing/a.ts": false, "lib/src/test/a.ts": false},
		"src/*.ts":    {"src/a.ts": true, "src/x/a.ts": false},
		"src/?.ts":    {"src/a.ts": true, "src/ab.ts": false},
		"**/gen/**":   {"gen/a.ts": true, "src/gen/b/c.ts": true, "src/general/a.ts": false},
		"src/a+b.ts":  {"src/a+b.ts": true, "src/aab.ts": false},
		"src/**.ts":   {"src/a/b.ts": true},
	} {
		re, err := Compile(glob)
		if err != nil {
			t.Fatal(err)
		}
		for path, want := range cases {
			if got := re.MatchString(path); got != want {
				t.Errorf("%s matches %s = %v, want %v", glob, path, got, want)
			}
		}
	}
}

func TestIsSourceFilterUnder(t *testing.T) {
	if !IsSource("a.tsx") || IsSource("a.css") || IsSource("ts") {
		t.Error("IsSource")
	}
	selected := []string{"src/a.ts", "src/ab/b.ts", "src/abc.ts", "lib/c.ts"}
	if got := strings.Join(Filter(selected, []string{"lib/c.ts", "nope.ts", "src/a.ts"}), ","); got != "lib/c.ts,src/a.ts" {
		t.Errorf("Filter = %s", got)
	}
	for target, want := range map[string]string{
		"src/ab":   "src/ab/b.ts",
		"src/ab/":  "src/ab/b.ts",
		"./src/ab": "src/ab/b.ts",
		"src/a.ts": "src/a.ts",
		".":        "src/a.ts,src/ab/b.ts,src/abc.ts,lib/c.ts",
		"src/a":    "",
	} {
		if got := strings.Join(Under(selected, target), ","); got != want {
			t.Errorf("Under(%s) = %s, want %s", target, got, want)
		}
	}
}
