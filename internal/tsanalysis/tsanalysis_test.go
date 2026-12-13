package tsanalysis

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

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

// requireAnalyzer skips when node or the pinned TypeScript are not available (no network on
// the first run).
func requireAnalyzer(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not installed")
	}
	if _, err := TypeScript(); err != nil {
		t.Skipf("TypeScript for the analyzer is not available: %v", err)
	}
}

const sample = `import { memo } from "react";

export function plain(): number {
  return 1;
}

export function branches(a: number, b?: string): string {
  if (a > 0 && b) {
    return b ?? "x";
  }
  for (const c of [1, 2]) {
    while (c > a) a++;
  }
  switch (a) {
    case 1:
      return "one";
    case 2:
      return a > 1 ? "two" : "dos";
    default:
      return "many";
  }
}

export const Component = memo(function Inner(props: { on: boolean }) {
  const handle = () => {
    try {
      if (props.on || false) return 1;
    } catch {
      return 2;
    }
    do { a ||= 1; } while (false);
    return 0;
  };
  return handle();
});

export default () => 1;

class Store {
  constructor(private x: number) {}
  get value() { return this.x; }
  set value(v) { this.x = v; }
  load = async () => this.x;
  static make() { return new Store(1); }
}

export const api = {
  get: (id: string) => id,
  nested: { put() { return 1; } },
};

[1].map((x) => x);
[2].map((x) => x);
let a = 0;
`

func TestAnalyzeFunctions(t *testing.T) {
	requireAnalyzer(t)
	dir := t.TempDir()
	write(t, dir, "src/sample.tsx", sample)
	r, err := Analyze(dir, []string{"src/sample.tsx"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.TypeScript == "" {
		t.Error("no TypeScript version reported")
	}
	got := map[string]Function{}
	var names []string
	for _, fn := range r.Files["src/sample.tsx"].Functions {
		got[fn.Name] = fn
		names = append(names, fn.Name)
	}
	want := map[string]int{
		"plain": 1,
		// if, &&, ??, for-of, while, case, case, ?:
		"branches": 9,
		// nested arrow counts: try/catch, if, ||, do, ||=
		"Component.Inner":   6,
		"default":           1,
		"Store.constructor": 1, "Store.(get)value": 1, "Store.(set)value": 1, "Store.load": 1, "Store.make": 1,
		"api.get": 1, "api.nested.put": 1,
		"(anonymous)": 1, "(anonymous)#2": 1,
	}
	for name, c := range want {
		fn, ok := got[name]
		if !ok {
			t.Errorf("function %s not found in %v", name, names)
			continue
		}
		if fn.Complexity != c {
			t.Errorf("%s complexity = %d, want %d", name, fn.Complexity, c)
		}
	}
	if len(names) != len(want) {
		t.Errorf("functions = %v", names)
	}
	if fn := got["plain"]; fn.Start != (Pos{Line: 3, Column: 0}) || fn.End != (Pos{Line: 5, Column: 1}) {
		t.Errorf("plain spans %+v to %+v", fn.Start, fn.End)
	}
}

const suppressed = `// @ts-nocheck
/* eslint-disable */
export function f(x: any): unknown {
  // @ts-ignore
  const y = x as unknown as string; // eslint-disable-line no-console
  /** @ts-expect-error: wrong on purpose */
  const z: number = "s";
  // eslint-disable-next-line
  const w = y as any;
  // not @ts-ignore: mentioned in a sentence
  const s = "// @ts-ignore in a string";
  return [y, z, w, s];
}

export const C = () => (
  <div>
    {/* eslint-disable-next-line react/no-danger */}
    <p>// @ts-ignore is text on the page</p>
  </div>
);
`

func TestAnalyzeSuppressions(t *testing.T) {
	requireAnalyzer(t)
	dir := t.TempDir()
	write(t, dir, "src/s.tsx", suppressed)
	r, err := Analyze(dir, []string{"src/s.tsx"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range r.Files["src/s.tsx"].Suppressions {
		got = append(got, m.Rule+"@"+strconv.Itoa(m.Line))
	}
	want := []string{
		"ts-nocheck@1", "eslint-disable@2", "any@3", "ts-ignore@4", "double-cast@5", "eslint-disable@5",
		"ts-expect-error@6", "eslint-disable@8", "any@9", "eslint-disable@17",
	}
	slices.Sort(got)
	slices.Sort(want)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("suppressions =\n%v\nwant\n%v", got, want)
	}
}

const unsafeCode = `export function f(el: HTMLElement, html: string, w: Window) {
  el.innerHTML = html;
  el.outerHTML += html;
  el.insertAdjacentHTML("beforeend", html);
  document.write(html);
  document.createRange().createContextualFragment(html);
  eval(html);
  window.eval(html);
  new Function(html);
  setTimeout("alert(1)", 10);
  setTimeout(() => 1, 10);
  w.postMessage(html, "*");
  w.postMessage(html, "https://example.com");
  const secret = import.meta.env.VITE_CLIENT_SECRET;
  const fine = import.meta.env.VITE_FIREBASE_API_KEY;
  const old = process.env["REACT_APP_DB_PASSWORD"];
  el.textContent = html;
  return [secret, fine, old];
}

export const Link = () => <a href="javascript:void(0)" dangerouslySetInnerHTML={{ __html: "x" }} />;
export const props = { dangerouslySetInnerHTML: { __html: "y" } };
`

func TestAnalyzeSecurity(t *testing.T) {
	requireAnalyzer(t)
	dir := t.TempDir()
	write(t, dir, "src/u.tsx", unsafeCode)
	write(t, dir, "vite.config.ts", `export default { build: { sourcemap: true }, css: { devSourcemap: true } };`)
	write(t, dir, "vite.inline.ts", `export default defineConfig({ build: { sourcemap: "inline", rollupOptions: {} } });`)
	write(t, dir, "vite.hidden.ts", `export default { build: { sourcemap: "hidden" }, sourcemap: true };`)
	r, err := Analyze(dir, []string{"src/u.tsx"}, []string{"vite.config.ts", "vite.inline.ts", "vite.hidden.ts"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range r.Files["src/u.tsx"].Security {
		got = append(got, m.Rule+"@"+strconv.Itoa(m.Line))
	}
	want := []string{
		"raw-html@2", "raw-html@3", "raw-html@4", "raw-html@5", "raw-html@6", "eval@7", "eval@8", "eval@9", "eval@10",
		"postmessage-wildcard@12", "public-env-secret@14", "public-env-secret@16",
		"javascript-url@21", "dangerously-set-inner-html@21", "dangerously-set-inner-html@22",
	}
	slices.Sort(got)
	slices.Sort(want)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("security =\n%v\nwant\n%v", got, want)
	}
	if m := r.Files["src/u.tsx"].Security[0]; m.Text != "el.innerHTML = html" {
		t.Errorf("text = %q", m.Text)
	}
	for file, n := range map[string]int{"vite.config.ts": 1, "vite.inline.ts": 1, "vite.hidden.ts": 0} {
		sec := r.Files[file].Security
		if len(sec) != n || (n == 1 && sec[0].Rule != "production-sourcemap") {
			t.Errorf("%s: %+v", file, sec)
		}
	}
}

func TestAnalyzeLanguagesAndLongSnippets(t *testing.T) {
	requireAnalyzer(t)
	dir := t.TempDir()
	long := strings.Repeat("x", 100)
	write(t, dir, "a.js", "export function f(x) { return x && <b/>; }\n")
	write(t, dir, "b.mjs", "export const g = (x) => x || 1;\n")
	write(t, dir, "c.cts", "export function h(x: number) { return x ? 1 : <any>(<unknown>x); }\n")
	write(t, dir, "d.jsx", "export const D = () => <div/>;\n")
	write(t, dir, "e.ts", "export function e(el: HTMLElement) {\n  el.innerHTML = \""+long+"\";\n}\n")
	r, err := Analyze(dir, []string{"a.js", "b.mjs", "c.cts", "d.jsx", "e.ts"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for file, c := range map[string]int{"a.js": 2, "b.mjs": 2, "c.cts": 2, "d.jsx": 1} {
		fns := r.Files[file].Functions
		if len(fns) != 1 || fns[0].Complexity != c {
			t.Errorf("%s: %+v", file, fns)
		}
	}
	var casts []string
	for _, m := range r.Files["c.cts"].Suppressions {
		casts = append(casts, m.Rule)
	}
	if strings.Join(casts, ",") != "double-cast,any" && strings.Join(casts, ",") != "any,double-cast" {
		t.Errorf("type assertions = %v", casts)
	}
	if text := r.Files["e.ts"].Security[0].Text; len(text) != 80 || !strings.HasSuffix(text, "...") {
		t.Errorf("long snippet = %q (%d)", text, len(text))
	}
}

func TestAnalyzeErrors(t *testing.T) {
	requireAnalyzer(t)
	if _, err := Analyze(t.TempDir(), []string{"missing.ts"}, nil); err == nil || !strings.Contains(err.Error(), "analyzer failed") {
		t.Errorf("missing file: %v", err)
	}
}

func TestParse(t *testing.T) {
	r, err := Parse(`{"typescript":"6.0.3","files":{"a.ts":{"functions":[{"name":"f","start":{"line":1,"column":0},"end":{"line":2,"column":1},"complexity":3}],"suppressions":[],"security":[{"rule":"eval","line":1,"text":"eval(x)"}]}}}`)
	if err != nil || r.Files["a.ts"].Functions[0].Complexity != 3 || r.Files["a.ts"].Security[0].Rule != "eval" {
		t.Errorf("Parse = %+v %v", r, err)
	}
	if _, err := Parse("not json"); err == nil {
		t.Error("invalid output accepted")
	}
}

func TestPosBefore(t *testing.T) {
	for _, c := range []struct {
		p, q Pos
		want bool
	}{
		{Pos{1, 5}, Pos{2, 0}, true},
		{Pos{2, 0}, Pos{1, 5}, false},
		{Pos{2, 3}, Pos{2, 4}, true},
		{Pos{2, 4}, Pos{2, 4}, false},
		{Pos{2, 5}, Pos{2, 4}, false},
	} {
		if got := c.p.Before(c.q); got != c.want {
			t.Errorf("%v before %v = %v", c.p, c.q, got)
		}
	}
}

// fakeNpm puts first on PATH an npm that "installs" a package by writing its package.json, or
// fails when fail is set.
func fakeNpm(t *testing.T, fail bool) {
	t.Helper()
	bin := t.TempDir()
	script := "#!/bin/sh\n" +
		"# args: install --prefix <dir> ... typescript@<version>\n" +
		"[ -n \"$FAIL\" ] && { echo 'network down'; exit 1; }\n" +
		"mkdir -p \"$3/node_modules/typescript\" && echo '{\"version\":\"9.9.9\"}' > \"$3/node_modules/typescript/package.json\"\n"
	write(t, bin, "npm", script)
	if err := os.Chmod(filepath.Join(bin, "npm"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if fail {
		t.Setenv("FAIL", "1")
	} else {
		t.Setenv("FAIL", "")
	}
}

func TestInstall(t *testing.T) {
	fakeNpm(t, false)
	cache := filepath.Join(t.TempDir(), "cache")
	pkg, err := Install(cache, "9.9.9")
	if err != nil {
		t.Fatal(err)
	}
	if pkg != filepath.Join(cache, "typescript-9.9.9", "node_modules", "typescript") {
		t.Errorf("pkg = %s", pkg)
	}
	if _, err := os.Stat(filepath.Join(pkg, "package.json")); err != nil {
		t.Error(err)
	}
	entries, _ := os.ReadDir(cache)
	if len(entries) != 1 {
		t.Errorf("temporary directories left behind: %v", entries)
	}
	// Installed: npm is not called again, even when it would fail.
	fakeNpm(t, true)
	if again, err := Install(cache, "9.9.9"); err != nil || again != pkg {
		t.Errorf("second install: %s %v", again, err)
	}
}

func TestInstallFailure(t *testing.T) {
	fakeNpm(t, true)
	cache := t.TempDir()
	if _, err := Install(cache, "9.9.9"); err == nil || !strings.Contains(err.Error(), "network down") || !strings.Contains(err.Error(), TypeScriptEnv) {
		t.Errorf("err = %v", err)
	}
	entries, _ := os.ReadDir(cache)
	if len(entries) != 0 {
		t.Errorf("a failed install left %v", entries)
	}
}

func TestTypeScriptEnv(t *testing.T) {
	t.Setenv(TypeScriptEnv, "/somewhere/typescript")
	if dir, err := TypeScript(); err != nil || dir != "/somewhere/typescript" {
		t.Errorf("TypeScript() = %s %v", dir, err)
	}
}

func TestTypeScriptWithoutCache(t *testing.T) {
	t.Chdir(t.TempDir())
	fakeNpm(t, true)
	t.Setenv(TypeScriptEnv, "")
	t.Setenv("HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")
	if _, err := TypeScript(); err == nil || !strings.Contains(err.Error(), "locating the cache") || !strings.Contains(err.Error(), TypeScriptEnv) {
		t.Errorf("err = %v", err)
	}
}

func TestEnvFiles(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, ".env", "VITE_API_URL=https://x\nVITE_CLIENT_SECRET=abc\n# VITE_OLD_SECRET=commented\nexport REACT_APP_DB_PASSWORD=\"p\"\nVITE_EMPTY_SECRET=\nVITE_QUOTED_SECRET=''\nVITE_FIREBASE_API_KEY=k\n")
	write(t, dir, ".env.production", "NEXT_PUBLIC_PRIVATE_KEY=k\nSERVER_SECRET=s\n")
	write(t, dir, ".envrc", "VITE_X_SECRET=1\n")
	write(t, dir, ".env.d/x", "")
	files, err := EnvFiles(dir)
	if err != nil || strings.Join(files, ",") != ".env,.env.production" {
		t.Fatalf("EnvFiles = %v %v", files, err)
	}
	marks, err := PublicEnvSecrets(dir, ".env")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range marks {
		got = append(got, m.Text+"@"+strconv.Itoa(m.Line))
	}
	if strings.Join(got, ",") != "VITE_CLIENT_SECRET@2,REACT_APP_DB_PASSWORD@4" || marks[0].Rule != "public-env-secret" {
		t.Errorf(".env marks = %v", got)
	}
	if marks, _ := PublicEnvSecrets(dir, ".env.production"); len(marks) != 1 || marks[0].Text != "NEXT_PUBLIC_PRIVATE_KEY" {
		t.Errorf(".env.production marks = %+v", marks)
	}
	if _, err := PublicEnvSecrets(dir, ".env.missing"); err == nil {
		t.Error("missing file is not an error")
	}
}
