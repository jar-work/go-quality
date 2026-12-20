package pyanalysis

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func python(t *testing.T) string {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	return py
}

func analyzeTestdata(t *testing.T, files ...string) Result {
	t.Helper()
	dir, err := filepath.Abs("testdata")
	if err != nil {
		t.Fatal(err)
	}
	r, err := Analyze(python(t), dir, files)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func byName(t *testing.T, fns []Function) map[string]Function {
	t.Helper()
	m := map[string]Function{}
	for _, f := range fns {
		m[f.Name] = f
	}
	return m
}

func TestFunctions(t *testing.T) {
	r := analyzeTestdata(t, "app/sample.py")
	if !strings.HasPrefix(r.Python, "3.") {
		t.Errorf("python = %q", r.Python)
	}
	fns := byName(t, r.Files["app/sample.py"].Functions)
	for name, want := range map[string]Function{
		"simple":          {Start: 11, End: 12, Body: 12, Complexity: 1, Key: "x_simple", Mutable: true},
		"branches":        {Start: 15, End: 39, Body: 16, Complexity: 15, Key: "x_branches", Mutable: true},
		"fetch":           {Start: 42, End: 43, Body: 43, Complexity: 1, Key: "x_fetch", Mutable: true},
		"lone_static":     {Start: 46, End: 48, Body: 48, Complexity: 1, Key: "x_lone_static", Mutable: true},
		"decorated":       {Start: 51, End: 53, Body: 53, Complexity: 1, Key: "x_decorated", Skip: "decorated"},
		"no_body":         {Start: 56, End: 57, Body: 57, Complexity: 1, Key: "x_no_body"},
		"only_none":       {Start: 60, End: 61, Body: 61, Complexity: 1, Key: "x_only_none"},
		"guarded":         {Start: 64, End: 65, Body: 65, Complexity: 1, Key: "x_guarded"},
		"pragma":          {Start: 68, End: 69, Body: 69, Complexity: 1, Key: "x_pragma", Mutable: true, Pragma: true},
		"Service.method":  {Start: 75, End: 76, Body: 76, Complexity: 1, Key: "xǁServiceǁmethod", Mutable: true},
		"Service.build":   {Start: 78, End: 80, Body: 80, Complexity: 1, Key: "xǁServiceǁbuild", Mutable: true},
		"Service.handler": {Start: 82, End: 84, Body: 84, Complexity: 1, Key: "xǁServiceǁhandler", Skip: "decorated"},
		"Service.__new__": {Start: 86, End: 87, Body: 87, Complexity: 1, Key: "xǁServiceǁ__new__", Skip: "a method mutmut never mutates"},
		"Service.Inner.deep": {Start: 90, End: 91, Body: 91, Complexity: 1,
			Skip: "not a module-level function or a method of a module-level class"},
		"Color.__init__": {Start: 97, End: 98, Body: 98, Complexity: 1, Key: "xǁColorǁ__init__", Skip: "an Enum hook"},
		"Color.label":    {Start: 100, End: 101, Body: 101, Complexity: 1, Key: "xǁColorǁlabel", Mutable: true},
		"Shape.area":     {Start: 105, End: 106, Body: 106, Complexity: 1, Key: "xǁShapeǁarea", Skip: "a method of a Protocol class"},
		"conditional": {Start: 111, End: 112, Body: 112, Complexity: 1,
			Skip: "not a module-level function or a method of a module-level class"},
		"simple#2":   {Start: 115, End: 116, Body: 116, Complexity: 1, Key: "x_simple", Mutable: true},
		"suppressed": {Start: 119, End: 122, Body: 120, Complexity: 1, Key: "x_suppressed", Mutable: true},
	} {
		want.Name = name
		if got, ok := fns[name]; !ok || got != want {
			t.Errorf("%s = %+v, want %+v", name, got, want)
		}
	}
	if len(fns) != 20 {
		t.Errorf("%d functions: %v", len(fns), fns)
	}
}

func TestPackageInit(t *testing.T) {
	r := analyzeTestdata(t, "app/pkg/__init__.py")
	if fns := r.Files["app/pkg/__init__.py"].Functions; len(fns) != 1 || fns[0].Key != "x_f" || !fns[0].Mutable {
		t.Errorf("functions = %+v", fns)
	}
}

func TestPragmas(t *testing.T) {
	fns := byName(t, analyzeTestdata(t, "app/pragmas.py").Files["app/pragmas.py"].Functions)
	for name, pragma := range map[string]bool{"before": false, "after": true, "Late.method": false, "Marked.first": true, "Marked.second": true, "Ignored.third": true} {
		f := fns[name]
		if f.Pragma != pragma || !f.Mutable || !f.MayMutate() || f.MustMutate() == pragma {
			t.Errorf("%s = %+v", name, f)
		}
	}
}

func TestSuppressions(t *testing.T) {
	marks := analyzeTestdata(t, "app/sample.py").Files["app/sample.py"].Suppressions
	want := []Mark{
		{"no-mutate", 68, "# pragma: no mutate"},
		{"any", 119, "def suppressed(x: Any) -> typing.Any:"},
		{"any", 119, "def suppressed(x: Any) -> typing.Any:"},
		{"cast", 120, "y = cast(int, x)  # type: ignore[arg-type]  # noqa: F841"},
		{"noqa", 120, "# type: ignore[arg-type]  # noqa: F841"},
		{"type-ignore", 120, "# type: ignore[arg-type]  # noqa: F841"},
		{"cast", 121, "z = as_type(int, x)  # nosec"},
		{"nosec", 121, "# nosec"},
		{"cast", 122, "return typing.cast(str, y + z)  # pragma: no cover  # pyright: ignore"},
		{"no-cover", 122, "# pragma: no cover  # pyright: ignore"},
		{"pyright-ignore", 122, "# pragma: no cover  # pyright: ignore"},
	}
	if len(marks) != len(want) {
		t.Fatalf("marks = %+v", marks)
	}
	for i := range want {
		if marks[i] != want[i] {
			t.Errorf("mark %d = %+v, want %+v", i, marks[i], want[i])
		}
	}
}

func TestMypyInlineConfig(t *testing.T) {
	marks := analyzeTestdata(t, "app/mypy_ignore.py").Files["app/mypy_ignore.py"].Suppressions
	want := []Mark{
		{"mypy-ignore", 1, "# mypy: ignore-errors"},
		{"mypy-ignore", 5, `# mypy: disable-error-code="return-value"`},
	}
	if len(marks) != len(want) || marks[0] != want[0] || marks[1] != want[1] {
		t.Errorf("marks = %+v, want %+v", marks, want)
	}
}

func TestStatements(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "m.py", "@deco(\n    1,\n)\ndef f(\n    a,\n):\n    # note\n    x = dict(\n        a=a,\n    )\n"+
		"    if (\n        a\n    ):\n        return x\n    y = 1 + \\\n        2\n    return \"\"\"a\nb\"\"\"\n")
	r, err := Analyze(python(t), dir, []string{"m.py"})
	if err != nil {
		t.Fatal(err)
	}
	want := [][2]int{{1, 3}, {4, 6}, {8, 10}, {11, 13}, {15, 16}, {17, 18}}
	if got := r.Files["m.py"].Statements; !slices.Equal(got, want) {
		t.Errorf("statements = %v, want %v", got, want)
	}
}

func TestMutableHeuristics(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]bool{
		"return x\n":                   false,
		"return None\n":                false,
		"pass\n":                       false,
		"return f()\n":                 false,
		"return f(None)\n":             false,
		"return f(*a)\n":               false,
		"return isinstance(x, 1)\n":    false,
		"x: int\n    return x\n":       false,
		"'''doc'''\n    return x\n":    false,
		"return '''text'''\n":          false,
		"return x @ y\n":               false,
		"return f(a)\n":                true,
		"return f(None, None)\n":       true,
		"return f(k=a)\n":              true,
		"return x.lower()\n":           true,
		"return dict()\n":              false,
		"return 'a'\n":                 true,
		"return b'a'\n":                true,
		"return 0\n":                   true,
		"return True\n":                true,
		"return deepcopy\n":            true,
		"y = x\n    return y\n":        true,
		"x += 1\n":                     true,
		"y: int = x\n    return y\n":   true,
		"return not x\n":               true,
		"return x and y\n":             true,
		"return x in y\n":              true,
		"return lambda: x\n":           true,
		"return x if y else z\n":       true,
		"return x + y\n":               true,
		"for i in x:\n        break\n": true,
		"match x:\n        case a:\n            pass\n        case b:\n            pass\n": true,
		"match x:\n        case a:\n            pass\n":                                    false,
		// mutmut mutates no f-string text, only the expressions in it.
		`return f"a{x}"` + "\n":         false,
		`return f"{x:.2f}"` + "\n":      false,
		`return f"""{x}"""` + "\n":      false,
		`return f"{g(x)}"` + "\n":       true,
		`return f"{x + y}"` + "\n":      true,
		`return f"{x:{w + 1}}"` + "\n":  true,
		`return f"a{x}" "b"` + "\n":     true,
		`return f"a{x}" """b"""` + "\n": false,
		// split and rsplit swap only with two arguments or maxsplit.
		"return s.split()\n":              false,
		"return s.rsplit()\n":             false,
		`return s.split(",", 1)` + "\n":   true,
		"return s.split(maxsplit=None)\n": true,
		"return s.split(None)\n":          false,
		// Simple default values are mutated; others are not.
		"def f(x=3):\n    return x\n":      true,
		"def f(*, x='a'):\n    return x\n": true,
		"def f(x=None):\n    return x\n":   false,
		"def f(x=-1):\n    return x\n":     false,
		"def f(x=g(1)):\n    return x\n":   false,
		"def f(x=SOME):\n    return x\n":   false,
		"def f(x=f'{a}'):\n    return x\n": false,
		// mutmut skips a decorated nested function, or one it never mutates, with all it holds.
		"def f(fn):\n    @functools.wraps(fn)\n    def wrapper(*args, **kwargs):\n        return fn(*args, **kwargs) + 1\n    return wrapper\n": false,
		"def f(fn):\n    @staticmethod\n    def inner():\n        return 1\n    return inner\n":                                                 true,
		"def f(fn):\n    @a.staticmethod\n    def inner():\n        return 1\n    return inner\n":                                               false,
		"def f(fn):\n    def inner():\n        return 1\n    return inner\n":                                                                    true,
		"def f(fn):\n    async def inner():\n        return 1\n    return inner\n":                                                              true,
		"def f(fn):\n    @deco\n    async def inner():\n        return 1\n    return inner\n":                                                   false,
		"def f(fn):\n    def __new__(cls):\n        return 1\n    return __new__\n":                                                             false,
		// A nested function's defaults count only when simple.
		"def f(fn):\n    def inner(cb=print(1)):\n        return cb\n    return inner\n": false,
		"def f(fn):\n    def inner(cb=1):\n        return cb\n    return inner\n":        true,
		"def f(fn):\n    def inner(*, cb=g(1)):\n        return cb\n    return inner\n":  false,
		"def f(fn):\n    def inner(*, cb='a'):\n        return cb\n    return inner\n":   true,
		// dict(**kw) has no keyword to rename.
		"return dict(**k)\n":    false,
		"return dict(a=None)\n": true,
		// Strings inside an f-string's replacement fields are walked as expressions.
		`return f"{len('abc')}"` + "\n":      false,
		`return f"{g('abc')}"` + "\n":        true,
		`return f"{x}" f"{len('b')}"` + "\n": false,
		`return f"{x:>{len('abc')}}"` + "\n": false,
		`return f"{x:{'>'}10}"` + "\n":       true,
	}
	var files []string
	i := 0
	names := map[string]string{}
	for body := range cases {
		i++
		name := "c" + string(rune('a'+i/26)) + string(rune('a'+i%26)) + ".py"
		names[name] = body
		files = append(files, name)
		source := "def f(x, y=None, z=None, a=None, b=None, k=None):\n    " + body
		if strings.HasPrefix(body, "def ") {
			source = body
		}
		writeFile(t, dir, name, source)
	}
	r, err := Analyze(python(t), dir, files)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range names {
		fns := r.Files[name].Functions
		if len(fns) != 1 || fns[0].Mutable != cases[body] {
			t.Errorf("%q: %+v, want mutable %v", body, fns, cases[body])
		}
	}
}

func TestComplexity(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]int{
		"pass\n": 1,
		"if a:\n        pass\n    elif b:\n        pass\n    else:\n        pass\n": 3,
		"return a or b or c\n":                         3,
		"return [x for x in a for y in b if x if y]\n": 5,
		"try:\n        pass\n    except A:\n        pass\n    except B:\n        pass\n    finally:\n        pass\n": 3,
		"while a:\n        pass\n": 2,
		"match a:\n        case 1:\n            pass\n        case _ if b:\n            pass\n        case _:\n            pass\n": 3,
		"async for x in a:\n        pass\n":        2,
		"def g():\n        return a if b else c\n": 2,
	}
	var files []string
	names := map[string]string{}
	i := 0
	for body := range cases {
		i++
		name := "k" + string(rune('a'+i)) + ".py"
		names[name] = body
		files = append(files, name)
		writeFile(t, dir, name, "async def f(a, b, c):\n    "+body)
	}
	r, err := Analyze(python(t), dir, files)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range names {
		if fns := r.Files[name].Functions; len(fns) != 1 || fns[0].Complexity != cases[body] {
			t.Errorf("%q: %+v, want %d", body, fns, cases[body])
		}
	}
}

func TestEnclosing(t *testing.T) {
	fns := []Function{{Name: "a", Start: 3, End: 5}, {Name: "b", Start: 8, End: 8}}
	for line, want := range map[int]string{2: "", 3: "a", 5: "a", 6: "", 8: "b", 9: ""} {
		f, ok := Enclosing(fns, line)
		if (want == "") == ok || f.Name != want {
			t.Errorf("line %d: %+v %v", line, f, ok)
		}
	}
}

func TestAnalyzeErrors(t *testing.T) {
	dir, _ := filepath.Abs("testdata")
	if _, err := Analyze(python(t), dir, []string{"broken.py", "app/pkg/__init__.py"}); err == nil || !strings.Contains(err.Error(), "cannot parse broken.py: line 1: invalid syntax") {
		t.Errorf("broken file: %v", err)
	}
	if _, err := Analyze(python(t), dir, []string{"missing.py"}); err == nil || !strings.Contains(err.Error(), "analyzer failed") {
		t.Errorf("missing file: %v", err)
	}
	if _, err := Analyze(filepath.Join(t.TempDir(), "python"), dir, nil); err == nil {
		t.Error("a missing interpreter is not an error")
	}
	if r, err := Analyze(python(t), dir, nil); err != nil || len(r.Files) != 0 {
		t.Errorf("no files: %+v %v", r, err)
	}
	if _, err := Parse("not json"); err == nil {
		t.Error("invalid output accepted")
	}
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
