package gitdiff

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestParseDiff(t *testing.T) {
	diff := `diff --git a/src/a.ts b/src/a.ts
--- a/src/a.ts
+++ b/src/a.ts
@@ -3 +3 @@ export function f() {
-  return 1;
+  return 2;
@@ -10,2 +11,3 @@
+x
@@ -20,4 +22,0 @@
diff --git a/src/gone.ts b/src/gone.ts
--- a/src/gone.ts
+++ /dev/null
@@ -1,3 +0,0 @@
diff --git a/src/new.ts b/src/new.ts
--- /dev/null
+++ b/src/new.ts
@@ -0,0 +1,2 @@
`
	ranges := ParseDiff(diff)
	if len(ranges) != 2 || len(ranges["src/a.ts"]) != 2 || ranges["src/a.ts"][0] != (LineRange{3, 3}) ||
		ranges["src/a.ts"][1] != (LineRange{11, 13}) || ranges["src/new.ts"][0] != (LineRange{1, 2}) {
		t.Errorf("ranges = %+v", ranges)
	}
}

func TestContains(t *testing.T) {
	ranges := []LineRange{{3, 3}, {10, 12}}
	for line, want := range map[int]bool{2: false, 3: true, 4: false, 9: false, 10: true, 12: true, 13: false} {
		if Contains(ranges, line) != want {
			t.Errorf("line %d: want %v", line, want)
		}
	}
	if !Contains([]LineRange{{1, 0}}, 99) || !(LineRange{1, 0}).Whole() || (LineRange{1, 1}).Whole() {
		t.Error("a whole file contains every line")
	}
	if Contains(nil, 1) {
		t.Error("no range contains a line")
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The project lives in app/ of the repository: the diff must be relative to it, whatever the
// user's git settings and environment say.
func TestChanged(t *testing.T) {
	repo := t.TempDir()
	project := filepath.Join(repo, "app")
	write(t, project, "src/a.ts", "line1\nline2\nline3\n")
	write(t, project, "src/same.ts", "same\n")
	write(t, project, "src/a.test.ts", "test\n")
	git(t, repo, "init", "-q", "-b", "main")
	git(t, repo, "add", ".")
	git(t, repo, "commit", "-qm", "init")

	t.Setenv("GIT_EXTERNAL_DIFF", "false")
	t.Setenv("GIT_DIFF_OPTS", "--unified=5")
	git(t, repo, "config", "diff.noprefix", "true")
	git(t, repo, "config", "color.diff", "always")
	write(t, project, "src/a.ts", "line1\nchanged\nline3\nadded\n")
	write(t, project, "src/a.test.ts", "changed test\n")
	write(t, project, "src/new.ts", "new\n")
	write(t, project, "src/ignored.ts", "x\n")
	write(t, repo, ".gitignore", "app/src/ignored.ts\n")
	ranges, err := Changed(project, "main", []string{"src/a.ts", "src/ignored.ts", "src/new.ts", "src/same.ts"})
	if err != nil {
		t.Fatal(err)
	}
	if len(ranges) != 2 || len(ranges["src/a.ts"]) != 2 || ranges["src/a.ts"][0] != (LineRange{2, 2}) ||
		ranges["src/a.ts"][1] != (LineRange{4, 4}) || ranges["src/new.ts"][0] != (LineRange{1, 0}) {
		t.Errorf("ranges = %+v", ranges)
	}
	if _, err := Changed(project, "no-such-ref", []string{"src/a.ts"}); err == nil {
		t.Error("an unknown ref is not an error")
	}
	if _, err := Changed(t.TempDir(), "main", nil); err == nil {
		t.Error("outside a repository is not an error")
	}
}
