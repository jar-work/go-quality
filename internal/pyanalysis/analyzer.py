"""pyquality's analyzer: facts about a Python project's source files, as JSON.

Run with the project's interpreter as `python -I analyzer.py <project dir>`, the files to read
(relative to the project) as JSON on stdin: {"files": [...]}. It uses only the standard library
and reports facts; pyquality makes every decision.

Per file:
- functions: the outermost functions (a function nested in another counts toward it) with their
  line range, cyclomatic complexity, and how mutmut names and treats them;
- suppressions: comments and constructs that switch a check off.
"""

import ast
import io
import json
import re
import sys
import tokenize

# Comments that switch a check off, by rule.
COMMENT_RULES = [
    ("type-ignore", re.compile(r"\btype:\s*ignore\b")),
    ("pyright-ignore", re.compile(r"\bpyright:\s*ignore\b")),
    ("noqa", re.compile(r"\bnoqa\b", re.IGNORECASE)),
    ("nosec", re.compile(r"\bnosec\b")),
    ("no-cover", re.compile(r"\bpragma:\s*no\s*cover\b")),
    ("mypy-ignore", re.compile(r"\bmypy:\s*(ignore-errors|disable-error-code)")),
    ("no-mutate", re.compile(r"pragma:.*no mutate")),  # as mutmut reads them
]

TYPING_MODULES = {"typing", "typing_extensions"}

# What mutmut leaves alone (mutmut 3.10.0, mutation/file_mutation.py).
NEVER_MUTATED_NAMES = {"__getattribute__", "__setattr__", "__new__"}
ENUM_BASES = {"Enum", "IntEnum", "StrEnum", "Flag", "IntFlag"}
ENUM_HOOKS = {"__init__", "_generate_next_value_"}
NEVER_MUTATED_CALLS = {"len", "isinstance"}
STRING_METHODS = {
    "lower", "upper", "lstrip", "rstrip", "find", "rfind", "ljust", "rjust", "index", "rindex",
    "removeprefix", "removesuffix", "partition", "rpartition",
}
# split and rsplit swap only with two arguments or maxsplit= (operator_unsymmetrical_string_methods_swap).
SPLIT_METHODS = {"split", "rsplit"}
SWAPPED_BINOPS = (
    ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.LShift, ast.RShift,
    ast.BitAnd, ast.BitOr, ast.BitXor, ast.Pow,
)
# Absent before Python 3.12, which tokenizes a whole f-string as one STRING.
FSTRING_START = getattr(tokenize, "FSTRING_START", -1)
FSTRING_END = getattr(tokenize, "FSTRING_END", -1)
SEPARATOR = "\u01c1"  # mutmut's class separator in mutant names: xǁClassǁmethod


def comments(source):
    """(line, text) of every comment."""
    found = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type == tokenize.COMMENT:
                found.append((tok.start[0], tok.string))
    except (tokenize.TokenError, SyntaxError):
        pass
    return found


def complexity(func):
    """1 plus one per decision point in the function's body, nested functions included."""
    c = 1
    for stmt in func.body:
        for node in ast.walk(stmt):
            if isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)):
                c += 1
            elif isinstance(node, ast.BoolOp):
                c += len(node.values) - 1
            elif isinstance(node, ast.comprehension):
                c += 1 + len(node.ifs)
            elif isinstance(node, ast.match_case):
                irrefutable = isinstance(node.pattern, ast.MatchAs) and node.pattern.pattern is None and node.guard is None
                if not irrefutable:
                    c += 1
    return c


class Imports:
    """The names under which typing's Any, cast and Protocol and the typing modules are imported."""

    def __init__(self, tree):
        self.names = {"Any": set(), "cast": set(), "Protocol": set()}
        self.modules = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in TYPING_MODULES:
                        self.modules.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module in TYPING_MODULES and not node.level:
                for alias in node.names:
                    if alias.name in self.names:
                        self.names[alias.name].add(alias.asname or alias.name)

    def refers(self, node, name):
        if isinstance(node, ast.Name):
            return node.id in self.names[name]
        return (
            isinstance(node, ast.Attribute)
            and node.attr == name
            and isinstance(node.value, ast.Name)
            and node.value.id in self.modules
        )


class FileAnalysis:
    def __init__(self, source, tree):
        self.source = source
        self.lines = source.splitlines()
        self.tree = tree
        self.imports = Imports(tree)
        self.comments = comments(source)
        no_mutate = [line for line, text in self.comments if COMMENT_RULES[-1][1].search(text)]
        # A pragma after code on its line acts on that line; one on a line of its own can act on
        # the statements after it (block, start ... end).
        self.no_mutate_lines = {n for n in no_mutate if not self.standalone(n)}
        self.no_mutate_blocks = {n for n in no_mutate if self.standalone(n)}
        self.functions = []
        self.names = {}

    # -- functions

    def visit(self, stmts, prefix, top, cls):
        """Collect the outermost functions of stmts. top: stmts are the module's body. cls: the
        top-level class whose body stmts are, if any."""
        for node in stmts:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.add(node, prefix, top, cls)
            elif isinstance(node, ast.ClassDef):
                self.visit(node.body, prefix + node.name + ".", False, node if top else None)
            else:
                for field in ("body", "orelse", "finalbody"):
                    self.visit(getattr(node, field, None) or [], prefix, False, None)
                for handler in getattr(node, "handlers", None) or []:
                    self.visit(handler.body, prefix, False, None)
                for case in getattr(node, "cases", None) or []:
                    self.visit(case.body, prefix, False, None)

    def add(self, func, prefix, top, cls):
        name = prefix + func.name
        self.names[name] = self.names.get(name, 0) + 1
        if self.names[name] > 1:
            name += "#%d" % self.names[name]
        start = min([func.lineno] + [d.lineno for d in func.decorator_list])
        key, skip = self.mutmut(func, top, cls)
        self.functions.append({
            "name": name,
            "start": start,
            "end": func.end_lineno,
            "body": func.body[0].lineno,
            "complexity": complexity(func),
            "key": key,
            "skip": skip,
            "mutable": skip == "" and self.mutable(func),
            # mutmut's "pragma: no mutate" comments can leave a function without mutants: one in
            # the function, or a standalone one before it in its class or module, makes whether
            # it has mutants unknown.
            "pragma": skip == "" and key != "" and (
                any(start <= line <= func.end_lineno for line in self.no_mutate_lines)
                # "class C:  # pragma: no mutate block" leaves the whole class alone.
                or (cls is not None and any(cls.lineno <= line < cls.body[0].lineno for line in self.no_mutate_lines))
                or any((cls.lineno if cls is not None else 1) <= line <= func.end_lineno for line in self.no_mutate_blocks)
            ),
        })

    def mutmut(self, func, top, cls):
        """mutmut's key for func (x_name, xǁClassǁname) and why mutmut does not mutate it, if it does not."""
        if top:
            key = "x_" + func.name
        elif cls is not None and not self.single_line(cls):
            key = "x" + SEPARATOR + cls.name + SEPARATOR + func.name
        else:
            return "", "not a module-level function or a method of a module-level class"
        if self.decorated(func):
            return key, "decorated"
        if func.name in NEVER_MUTATED_NAMES:
            return key, "a method mutmut never mutates"
        if cls is not None:
            if any(self.imports.refers(b.value if isinstance(b, ast.Subscript) else b, "Protocol") for b in cls.bases):
                return key, "a method of a Protocol class"
            if func.name in ENUM_HOOKS and any(self.base_name(b) in ENUM_BASES for b in cls.bases):
                return key, "an Enum hook"
        return key, ""

    @staticmethod
    def decorated(func):
        """Whether mutmut skips func for its decorators: any but a lone staticmethod or classmethod."""
        return bool(func.decorator_list) and not (
            len(func.decorator_list) == 1
            and isinstance(func.decorator_list[0], ast.Name)
            and func.decorator_list[0].id in ("staticmethod", "classmethod")
        )

    @staticmethod
    def simple_defaults(args):
        """The default values mutmut mutates: a name, a number or a string. It skips the others."""
        return [d for d in args.defaults + args.kw_defaults if isinstance(d, (ast.Constant, ast.Name))]

    def standalone(self, line):
        return line <= len(self.lines) and self.lines[line - 1].lstrip().startswith("#")

    @staticmethod
    def single_line(cls):
        return cls.body[0].lineno == cls.lineno

    @staticmethod
    def base_name(node):
        if isinstance(node, ast.Attribute):
            return node.attr
        return node.id if isinstance(node, ast.Name) else ""

    # -- mutmut's mutants

    def mutable(self, func):
        """Whether mutmut creates at least one mutant in func's body or its simple default values,
        pragmas aside."""
        stack = list(func.body)
        if stack and isinstance(stack[0], ast.Expr) and isinstance(stack[0].value, ast.Constant) and isinstance(stack[0].value.value, str):
            stack.pop(0)  # docstring
        stack.extend(self.simple_defaults(func.args))
        while stack:
            node = stack.pop()
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in NEVER_MUTATED_CALLS:
                continue
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # mutmut skips a nested function as it skips a top-level one, with everything in it.
                if not self.decorated(node) and node.name not in NEVER_MUTATED_NAMES:
                    stack.extend(node.body)
                    stack.extend(self.simple_defaults(node.args))
                continue
            if isinstance(node, ast.JoinedStr):
                # The text of an f-string is never mutated, only the expressions in it; an
                # f-string implicitly concatenated with a plain string still has that string.
                if self.plain_string_in(node):
                    return True
                stack.extend(v for v in node.values if isinstance(v, ast.FormattedValue))
                continue
            if isinstance(node, ast.FormattedValue):
                # A format spec is an f-string too, but never next to a plain string: only the
                # expressions in its replacement fields count.
                stack.append(node.value)
                if node.format_spec is not None:
                    stack.extend(v for v in node.format_spec.values if isinstance(v, ast.FormattedValue))
                continue
            if self.mutated(node):
                return True
            for field, value in ast.iter_fields(node):
                if field in ("annotation", "returns", "decorator_list"):
                    continue
                children = value if isinstance(value, list) else [value]
                stack.extend(c for c in children if isinstance(c, ast.AST))
        return False

    def mutated(self, node):
        if isinstance(node, ast.Constant):
            v = node.value
            if isinstance(v, bool):
                return True
            if isinstance(v, (int, float, complex)):
                return True
            if isinstance(v, (str, bytes)):
                return not self.triple_quoted(node)
            return False
        if isinstance(node, ast.Name):
            return node.id == "deepcopy"
        if isinstance(node, ast.Assign) or isinstance(node, ast.AugAssign):
            return True
        if isinstance(node, ast.AnnAssign):
            return node.value is not None
        if isinstance(node, (ast.UnaryOp, ast.BoolOp, ast.Compare, ast.Lambda, ast.IfExp, ast.Break, ast.Continue)):
            return True
        if isinstance(node, ast.BinOp):
            return isinstance(node.op, SWAPPED_BINOPS)
        if isinstance(node, ast.Match):
            return len(node.cases) > 1
        if isinstance(node, ast.Call):
            # libcst, which mutmut uses, counts keyword arguments as arguments too.
            values = [a for a in node.args if not isinstance(a, ast.Starred)] + [k.value for k in node.keywords if k.arg]
            if len(node.args) + len(node.keywords) > 1 or any(not (isinstance(v, ast.Constant) and v.value is None) for v in values):
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in STRING_METHODS:
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in SPLIT_METHODS:
                return len(node.args) + len(node.keywords) == 2 or any(k.arg == "maxsplit" for k in node.keywords)
            # dict(a=...) renames a; dict(**kw) has no name to rename.
            return isinstance(node.func, ast.Name) and node.func.id == "dict" and any(k.arg for k in node.keywords)
        return False

    def plain_string_in(self, node):
        """Whether the source of an f-string node holds a plain string literal (not triple-quoted) next
        to it, outside its replacement fields: f"a{x}" "b" does, f"{g('b')}" does not (the expressions
        are walked on their own)."""
        segment = ast.get_source_segment(self.source, node) or ""
        try:
            tokens = list(tokenize.generate_tokens(io.StringIO(segment).readline))
        except (tokenize.TokenError, SyntaxError):
            return False
        depth = 0  # Python 3.12 tokenizes f-strings as FSTRING_START ... FSTRING_END
        for tok in tokens:
            if tok.type == FSTRING_START:
                depth += 1
            elif tok.type == FSTRING_END:
                depth -= 1
            if tok.type != tokenize.STRING or depth:
                continue
            prefix = tok.string[: len(tok.string) - len(tok.string.lstrip("rRbBuUfF"))]
            body = tok.string[len(prefix):]
            if "f" not in prefix.lower() and not body.startswith(('"""', "'''")):
                return True
        return False

    def triple_quoted(self, node):
        if node.lineno > len(self.lines):
            return False
        text = self.lines[node.lineno - 1].encode()[node.col_offset:].decode(errors="replace")
        text = text.lstrip("rRbBuU")
        return text.startswith('"""') or text.startswith("'''")

    # -- suppressions

    def suppressions(self):
        marks = []
        for line, text in self.comments:
            for rule, pattern in COMMENT_RULES:
                if pattern.search(text):
                    marks.append({"rule": rule, "line": line, "text": text.strip()})
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.Name, ast.Attribute)) and self.imports.refers(node, "Any"):
                marks.append({"rule": "any", "line": node.lineno, "text": self.line(node.lineno)})
            elif isinstance(node, ast.Call) and self.imports.refers(node.func, "cast"):
                marks.append({"rule": "cast", "line": node.lineno, "text": self.line(node.lineno)})
        marks.sort(key=lambda m: (m["line"], m["rule"]))
        return marks

    def line(self, n):
        text = self.lines[n - 1].strip() if n <= len(self.lines) else ""
        return text if len(text) <= 80 else text[:77] + "..."


def statements(source):
    """The logical lines that span several physical lines, as [first, last]: a statement, a
    compound statement's header (if (...):, def f(...):) or a decorator. coverage.py groups lines
    the same way and records a statement under its first line only."""
    spans = []
    first = 0
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type == tokenize.NEWLINE:
                if first and tok.start[0] != first:
                    spans.append([first, tok.start[0]])
                first = 0
            elif not first and tok.type != tokenize.COMMENT and tok.string.strip():
                first = tok.start[0]
    except (tokenize.TokenError, SyntaxError):
        return []
    return spans


def analyze(path):
    with open(path, encoding="utf-8") as f:
        source = f.read()
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError as e:
        return {"error": "line %s: %s" % (e.lineno, e.msg)}
    fa = FileAnalysis(source, tree)
    fa.visit(tree.body, "", True, None)
    return {"functions": fa.functions, "suppressions": fa.suppressions(), "statements": statements(source)}


def main():
    root = sys.argv[1]
    files = json.load(sys.stdin)["files"]
    result = {}
    for rel in files:
        result[rel] = analyze(root + "/" + rel)
    json.dump({"python": "%d.%d.%d" % sys.version_info[:3], "files": result}, sys.stdout)


if __name__ == "__main__":
    main()
