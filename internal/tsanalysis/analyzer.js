// tsquality's analyzer: parses TypeScript and JavaScript files with the TypeScript compiler API
// and prints, per file, the outermost functions with their cyclomatic complexity and range, the
// suppressions (any, @ts-ignore, eslint-disable...) and unsafe patterns. It only reports facts;
// tsquality (Go) decides what passes.
//
// usage: node analyzer.js <typescript module dir> <project dir>  (stdin: {"files": [], "configs": []})
"use strict";

const fs = require("fs");
const path = require("path");
const ts = require(process.argv[2]);
const root = process.argv[3];

const PUBLIC_ENV = /^(VITE_|REACT_APP_|NEXT_PUBLIC_|PUBLIC_|EXPO_PUBLIC_)\w*(SECRET|PASSWORD|PASSWD|PRIVATE|CREDENTIAL)/i;

function scriptKind(file) {
  switch (path.extname(file)) {
    case ".tsx": return ts.ScriptKind.TSX;
    case ".jsx": return ts.ScriptKind.JSX;
    case ".js": case ".mjs": case ".cjs": return ts.ScriptKind.JS;
    default: return ts.ScriptKind.TS;
  }
}

function parse(file) {
  const text = fs.readFileSync(path.join(root, file), "utf8");
  return ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, scriptKind(file));
}

function position(sf, pos) {
  const lc = sf.getLineAndCharacterOfPosition(pos);
  return { line: lc.line + 1, column: lc.character };
}

function lineOf(sf, node) {
  return position(sf, node.getStart(sf)).line;
}

function snippet(sf, node) {
  const first = node.getText(sf).split("\n")[0].trim();
  return first.length > 80 ? first.slice(0, 77) + "..." : first;
}

function hasBody(node) {
  switch (node.kind) {
    case ts.SyntaxKind.FunctionDeclaration:
    case ts.SyntaxKind.FunctionExpression:
    case ts.SyntaxKind.ArrowFunction:
    case ts.SyntaxKind.MethodDeclaration:
    case ts.SyntaxKind.Constructor:
    case ts.SyntaxKind.GetAccessor:
    case ts.SyntaxKind.SetAccessor:
      return node.body !== undefined;
  }
  return false;
}

const LOGICAL = new Set([
  ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken,
  ts.SyntaxKind.AmpersandAmpersandEqualsToken, ts.SyntaxKind.BarBarEqualsToken, ts.SyntaxKind.QuestionQuestionEqualsToken,
]);

// complexity is 1 plus one per decision point anywhere in the function, nested functions
// included: if, for, for-in, for-of, while, do, case (not default), catch, ?:, &&, ||, ?? and
// their assignment forms.
function complexity(fn) {
  let c = 1;
  (function visit(node) {
    switch (node.kind) {
      case ts.SyntaxKind.IfStatement:
      case ts.SyntaxKind.ForStatement:
      case ts.SyntaxKind.ForInStatement:
      case ts.SyntaxKind.ForOfStatement:
      case ts.SyntaxKind.WhileStatement:
      case ts.SyntaxKind.DoStatement:
      case ts.SyntaxKind.CaseClause:
      case ts.SyntaxKind.CatchClause:
      case ts.SyntaxKind.ConditionalExpression:
        c++;
        break;
      case ts.SyntaxKind.BinaryExpression:
        if (LOGICAL.has(node.operatorToken.kind)) c++;
        break;
    }
    ts.forEachChild(node, visit);
  })(fn);
  return c;
}

function propertyName(sf, name) {
  if (!name) return undefined;
  if (ts.isIdentifier(name) || ts.isPrivateIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name)) {
    return name.text;
  }
  return name.getText(sf).replace(/\s+/g, "");
}

// segment names a node on the way from a function up to the file, or returns undefined for
// nodes that do not name anything (calls, arrays, parentheses...).
function segment(sf, node) {
  switch (node.kind) {
    case ts.SyntaxKind.FunctionDeclaration:
    case ts.SyntaxKind.ClassDeclaration:
    case ts.SyntaxKind.ClassExpression:
      if (node.name) return node.name.text;
      return node.modifiers && node.modifiers.some((m) => m.kind === ts.SyntaxKind.DefaultKeyword) ? "default" : undefined;
    case ts.SyntaxKind.FunctionExpression:
      return node.name ? node.name.text : undefined;
    case ts.SyntaxKind.Constructor:
      return "constructor";
    case ts.SyntaxKind.GetAccessor:
      return "(get)" + propertyName(sf, node.name);
    case ts.SyntaxKind.SetAccessor:
      return "(set)" + propertyName(sf, node.name);
    case ts.SyntaxKind.MethodDeclaration:
    case ts.SyntaxKind.PropertyDeclaration:
    case ts.SyntaxKind.PropertyAssignment:
    case ts.SyntaxKind.ShorthandPropertyAssignment:
      return propertyName(sf, node.name);
    case ts.SyntaxKind.VariableDeclaration:
      return ts.isIdentifier(node.name) ? node.name.text : "(destructured)";
    case ts.SyntaxKind.ExportAssignment:
      return "default";
    case ts.SyntaxKind.BinaryExpression:
      return node.operatorToken.kind === ts.SyntaxKind.EqualsToken ? node.left.getText(sf).replace(/\s+/g, "") : undefined;
  }
  return undefined;
}

function functionName(sf, fn) {
  const parts = [];
  for (let node = fn; node && node.kind !== ts.SyntaxKind.SourceFile; node = node.parent) {
    const s = segment(sf, node);
    if (s) parts.unshift(s);
  }
  return parts.length ? parts.join(".") : "(anonymous)";
}

const DIRECTIVES = [
  [/^[\s*]*@ts-ignore\b/, "ts-ignore"],
  [/^[\s*]*@ts-expect-error\b/, "ts-expect-error"],
  [/^[\s*]*@ts-nocheck\b/, "ts-nocheck"],
  [/^[\s*]*eslint-disable(-next-line|-line)?\b/, "eslint-disable"],
];

// comments collects every comment once: the leading and trailing trivia of every token. What
// looks like a comment in JSX text is text on the page, not a comment.
function comments(sf) {
  const found = new Map();
  const jsxText = [];
  const text = sf.getFullText();
  const add = (ranges) => (ranges || []).forEach((r) => found.set(r.pos, r));
  (function visit(node) {
    if (node.kind === ts.SyntaxKind.JsxText) {
      jsxText.push(node);
      return;
    }
    if (node.kind <= ts.SyntaxKind.LastToken) {
      add(ts.getLeadingCommentRanges(text, node.pos));
      add(ts.getTrailingCommentRanges(text, node.end));
      return;
    }
    node.getChildren(sf).forEach(visit);
  })(sf);
  // The trailing trivia of a ">" reaches into the JSX text that follows it.
  const inText = (r) => jsxText.some((t) => r.pos >= t.pos && r.pos < t.end);
  return [...found.values()].filter((r) => !inText(r)).map((r) => {
    let body = text.slice(r.pos, r.end);
    body = r.kind === ts.SyntaxKind.SingleLineCommentTrivia ? body.slice(2) : body.slice(2, -2);
    return { body, line: position(sf, r.pos).line };
  });
}

function suppressions(sf) {
  const found = [];
  for (const c of comments(sf)) {
    for (const [re, rule] of DIRECTIVES) {
      if (re.test(c.body)) found.push({ rule, line: c.line, text: c.body.trim().split("\n")[0] });
    }
  }
  return found;
}

function unwrap(node) {
  while (ts.isParenthesizedExpression(node)) node = node.expression;
  return node;
}

function isCast(node) {
  return ts.isAsExpression(node) || ts.isTypeAssertionExpression(node);
}

function calleeName(sf, call) {
  return unwrap(call.expression).getText(sf).replace(/\s+/g, "").replace(/^(window|globalThis|self)\./, "");
}

function isStringish(node) {
  return node && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateExpression(node));
}

function envName(sf, node) {
  // import.meta.env.X, process.env.X, import.meta.env["X"]
  let object, name;
  if (ts.isPropertyAccessExpression(node)) {
    object = node.expression;
    name = node.name.text;
  } else if (ts.isElementAccessExpression(node) && ts.isStringLiteral(node.argumentExpression)) {
    object = node.expression;
    name = node.argumentExpression.text;
  } else {
    return undefined;
  }
  const o = object.getText(sf).replace(/\s+/g, "");
  return o === "import.meta.env" || o === "process.env" ? name : undefined;
}

// unsafe reports one rule per node, or undefined.
function unsafe(sf, node) {
  switch (node.kind) {
    case ts.SyntaxKind.JsxAttribute:
      return node.name.getText(sf) === "dangerouslySetInnerHTML" ? "dangerously-set-inner-html" : undefined;
    case ts.SyntaxKind.PropertyAssignment:
      return propertyName(sf, node.name) === "dangerouslySetInnerHTML" ? "dangerously-set-inner-html" : undefined;
    case ts.SyntaxKind.BinaryExpression: {
      const op = node.operatorToken.kind;
      const left = unwrap(node.left);
      if ((op === ts.SyntaxKind.EqualsToken || op === ts.SyntaxKind.PlusEqualsToken) && ts.isPropertyAccessExpression(left) &&
          (left.name.text === "innerHTML" || left.name.text === "outerHTML")) {
        return "raw-html";
      }
      return undefined;
    }
    case ts.SyntaxKind.CallExpression: {
      const name = calleeName(sf, node);
      const args = node.arguments;
      if (name === "eval") return "eval";
      if ((name === "setTimeout" || name === "setInterval") && isStringish(args[0])) return "eval";
      if (/(^|\.)insertAdjacentHTML$/.test(name) || /(^|\.)createContextualFragment$/.test(name) ||
          name === "document.write" || name === "document.writeln") {
        return "raw-html";
      }
      if (/(^|\.)postMessage$/.test(name) && args.length >= 2 && ts.isStringLiteral(args[1]) && args[1].text === "*") {
        return "postmessage-wildcard";
      }
      return undefined;
    }
    case ts.SyntaxKind.NewExpression:
      return calleeName(sf, node) === "Function" ? "eval" : undefined;
    case ts.SyntaxKind.StringLiteral:
    case ts.SyntaxKind.NoSubstitutionTemplateLiteral:
      return /^\s*javascript:/i.test(node.text) ? "javascript-url" : undefined;
    case ts.SyntaxKind.PropertyAccessExpression:
    case ts.SyntaxKind.ElementAccessExpression: {
      const name = envName(sf, node);
      return name && PUBLIC_ENV.test(name) ? "public-env-secret" : undefined;
    }
  }
  return undefined;
}

// typeEscape reports explicit any and double casts (x as unknown as T).
function typeEscape(node) {
  if (node.kind === ts.SyntaxKind.AnyKeyword) return "any";
  if (isCast(node)) {
    const inner = unwrap(node.expression);
    if (isCast(inner) && (inner.type.kind === ts.SyntaxKind.UnknownKeyword || inner.type.kind === ts.SyntaxKind.AnyKeyword)) {
      return "double-cast";
    }
  }
  return undefined;
}

function analyzeSource(file) {
  const sf = parse(file);
  const functions = [];
  const security = [];
  const supp = suppressions(sf);
  const names = new Map();
  (function visit(node, inFunction) {
    if (!inFunction && hasBody(node)) {
      let name = functionName(sf, node);
      const n = (names.get(name) || 0) + 1;
      names.set(name, n);
      if (n > 1) name += "#" + n;
      functions.push({
        name,
        start: position(sf, node.getStart(sf)),
        end: position(sf, node.end),
        complexity: complexity(node),
      });
      inFunction = true;
    }
    const rule = unsafe(sf, node);
    if (rule) security.push({ rule, line: lineOf(sf, node), text: snippet(sf, node) });
    const escape = typeEscape(node);
    if (escape) supp.push({ rule: escape, line: lineOf(sf, node), text: snippet(sf, node.parent || node) });
    ts.forEachChild(node, (child) => visit(child, inFunction));
  })(sf, false);
  supp.sort((a, b) => a.line - b.line);
  return { functions, suppressions: supp, security };
}

function isBuildProperty(sf, node) {
  for (let p = node.parent; p; p = p.parent) {
    if (ts.isPropertyAssignment(p) && propertyName(sf, p.name) === "build") return true;
  }
  return false;
}

// analyzeConfig reports production source maps in a bundler config: build.sourcemap true or
// "inline" publishes the original source next to the bundle.
function analyzeConfig(file) {
  const sf = parse(file);
  const security = [];
  (function visit(node) {
    if (ts.isPropertyAssignment(node) && propertyName(sf, node.name) === "sourcemap" && isBuildProperty(sf, node)) {
      const v = node.initializer;
      if (v.kind === ts.SyntaxKind.TrueKeyword || (ts.isStringLiteral(v) && v.text === "inline")) {
        security.push({ rule: "production-sourcemap", line: lineOf(sf, node), text: snippet(sf, node) });
      }
    }
    ts.forEachChild(node, visit);
  })(sf);
  return { functions: [], suppressions: [], security };
}

const input = JSON.parse(fs.readFileSync(0, "utf8"));
const result = { typescript: ts.version, files: {} };
for (const file of input.files || []) result.files[file] = analyzeSource(file);
for (const file of input.configs || []) result.files[file] = analyzeConfig(file);
process.stdout.write(JSON.stringify(result));
