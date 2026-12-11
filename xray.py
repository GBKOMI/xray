#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
xray - the zero-dependency, single-file X-Ray for Python projects.
Author: gbkomi

Drop this one file into any repo and run it. No pip install, no config, stdlib only.
It replaces a stack of separate tools (radon + vulture + bandit + detect-secrets +
pydeps + a duplicate finder) with one fast, parallel, CI-friendly command.

    python xray.py                          # scan current directory
    python xray.py src/ -f html -o report.html
    python xray.py . -f sarif -o xray.sarif # GitHub Code Scanning
    python xray.py . --write-baseline .xray-baseline.json   # adopt on legacy code
    python xray.py . --baseline .xray-baseline.json         # fail only on NEW issues

What it measures
  * Complexity   cyclomatic complexity, nesting depth, function length, argument count,
                 Halstead-based maintainability index per file
  * Security     eval/exec, pickle/yaml, shell injection, SQL injection, weak hashes,
                 disabled TLS verification, debug mode, tar/zip extraction, hardcoded
                 secrets (AWS, GitHub, Slack, Stripe, Google, Telegram, private keys...)
  * Quality      bare/swallowed except, mutable defaults, unused imports, unreachable
                 code, `is` with literals, assert on tuples, star imports, ...
  * Architecture import graph, circular imports (Tarjan SCC), fan-in/fan-out, dependency
                 inventory (stdlib vs third-party)
  * Dead code    top-level functions/classes never referenced anywhere in the project
  * Duplication  structurally identical function bodies across files

Suppress a finding inline:   x = eval(s)  # xray: ignore[S001]    (or bare  # noqa)
Project config (pyproject.toml, Python 3.11+):   [tool.xray]  max_complexity = 12 ...

Exit codes: 0 clean, 1 findings at/above --fail-on, 2 usage error.
Requires Python 3.8+.
"""
from __future__ import annotations

__version__ = "1.0.0"
__author__ = "gbkomi"

import argparse
import ast
import concurrent.futures as cf
import fnmatch
import hashlib
import importlib.util
import io
import json
import keyword
import math
import os
import re
import sys
import sysconfig
import time
import tokenize
import warnings
from collections import Counter, defaultdict
from concurrent.futures.process import BrokenProcessPool
from datetime import datetime, timezone
from pathlib import Path

# --------------------------------------------------------------------------- rules

SEV = {"info": 0, "low": 1, "medium": 2, "high": 3}
SARIF_LEVEL = {"info": "note", "low": "note", "medium": "warning", "high": "error"}
WEIGHT = {"info": 0.05, "low": 0.4, "medium": 1.5, "high": 5.0}

# id: (default severity, category, name, advice)
RULES = {
    "S001": ("high", "security", "dynamic-code-execution",
             "eval()/exec() on non-literal input runs attacker-controlled code. Use ast.literal_eval or a real parser."),
    "S002": ("high", "security", "unsafe-deserialization",
             "pickle/marshal/shelve can execute code on load. Use JSON or a signed, schema-checked format."),
    "S003": ("high", "security", "unsafe-yaml-load",
             "yaml.load without SafeLoader can build arbitrary objects. Use yaml.safe_load."),
    "S004": ("high", "security", "shell-injection",
             "Commands run through a shell are injectable. Pass an argument list with shell=False."),
    "S005": ("medium", "security", "weak-hash",
             "MD5/SHA-1 are broken for security purposes. Use SHA-256+ or pass usedforsecurity=False."),
    "S006": ("high", "security", "tls-verification-disabled",
             "Disabling certificate verification allows man-in-the-middle attacks."),
    "S007": ("medium", "security", "insecure-temp-file",
             "tempfile.mktemp is racy. Use NamedTemporaryFile or mkstemp."),
    "S008": ("medium", "security", "debug-enabled",
             "debug=True can expose an interactive debugger in production."),
    "S009": ("high", "security", "sql-injection",
             "SQL assembled with string formatting. Use parameterized queries."),
    "S010": ("high", "security", "hardcoded-secret",
             "Credential committed to source. Rotate it and load it from the environment or a secret store."),
    "S011": ("medium", "security", "archive-path-traversal",
             "extractall on untrusted archives can write outside the target dir. Validate members or use filter='data'."),
    "S012": ("low", "security", "bind-all-interfaces",
             "Binding 0.0.0.0 exposes the service on every network interface."),
    "S013": ("medium", "security", "template-autoescape-off",
             "autoescape=False enables XSS in rendered templates."),
    "Q001": ("medium", "quality", "bare-except",
             "A bare 'except:' also catches KeyboardInterrupt/SystemExit. Catch specific exceptions."),
    "Q002": ("low", "quality", "swallowed-exception",
             "Broad exception silently ignored. Log it or handle it."),
    "Q003": ("medium", "quality", "mutable-default-argument",
             "Default values are evaluated once and shared between calls. Use None and create inside."),
    "Q004": ("low", "quality", "star-import",
             "'from x import *' hides where names come from and breaks static analysis."),
    "Q005": ("low", "quality", "singleton-comparison",
             "Compare to None/True/False with 'is' (or truthiness), not '=='."),
    "Q006": ("low", "quality", "too-many-arguments",
             "Long parameter lists are hard to call correctly. Group them into an object."),
    "Q007": ("low", "quality", "unused-import",
             "Imported name is never used. Remove it (slower startup, misleading dependencies)."),
    "Q009": ("medium", "quality", "is-with-literal",
             "'is' compares identity, not value. Use '==' for strings and numbers."),
    "Q010": ("medium", "quality", "assert-on-tuple",
             "assert (cond, 'msg') is always true because a non-empty tuple is truthy."),
    "Q012": ("low", "quality", "unreachable-code",
             "Statement follows return/raise/break/continue and can never execute."),
    "Q013": ("info", "quality", "todo-comment", "Outstanding TODO/FIXME/HACK marker."),
    "Q020": ("low", "quality", "duplicate-function-body",
             "Structurally identical function bodies. Extract shared logic."),
    "C001": ("low", "complexity", "high-complexity",
             "High cyclomatic complexity. Split the function into smaller pieces."),
    "C002": ("low", "complexity", "long-function", "Very long function. Extract cohesive blocks."),
    "C003": ("low", "complexity", "deep-nesting", "Deeply nested control flow. Use early returns/guard clauses."),
    "D001": ("medium", "architecture", "circular-import",
             "Modules import each other in a cycle. Break it with a shared module or a lazy import."),
    "D002": ("info", "deadcode", "possibly-unused",
             "Top-level name never referenced inside the scanned project (may be public API)."),
    "E001": ("high", "error", "syntax-error", "File could not be parsed."),
}

DEFAULTS = {
    "max_complexity": 10,
    "max_function_lines": 60,
    "max_args": 7,
    "max_nesting": 4,
    "max_bytes": 2_000_000,
    "exclude": [],
    "ignore": [],
    "fail_on": "high",
}

DEFAULT_EXCLUDES = {
    ".git", ".hg", ".svn", "__pycache__", ".venv", "venv", "env", ".env", "node_modules",
    ".tox", ".nox", "build", "dist", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "site-packages", ".eggs",
}

# --------------------------------------------------------------------------- helpers

_SKIP_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
_BRANCH = (ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.Assert)
_MATCH = getattr(ast, "match_case", None)
_NEST = tuple(
    t for t in (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, getattr(ast, "TryStar", None),
                ast.With, ast.AsyncWith) if t is not None
)
_TRY = tuple(t for t in (ast.Try, getattr(ast, "TryStar", None)) if t is not None)
_TOK_SKIP = {tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENDMARKER}
_SUPPRESS = re.compile(
    r"#\s*(?:xray:\s*ignore(?:\[([^\]]*)\])?|noqa\b(?::\s*([A-Za-z0-9_,\s]+))?)", re.I)
_NOQA_MAP = {"F401": "Q007", "E722": "Q001", "B006": "Q003", "C901": "C001"}
_TODO = re.compile(r"\b(TODO|FIXME|HACK|XXX)\b", re.I)
_SQL = re.compile(r"\b(select|insert|update|delete|create|drop|alter|where|from|values)\b", re.I)
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

_PREFILTER = re.compile(
    r"AKIA|ASIA|PRIVATE KEY|gh[pousr]_|xox[baprs]-|AIza|_live_|\d{8,10}:AA|"
    r"pass|secret|key|token|auth|pwd", re.I)
_SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "high"),
    ("private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), "high"),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "high"),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "high"),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "high"),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{24,}\b"), "high"),
    ("Telegram bot token", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b"), "high"),
]
_GENERIC_SECRET = re.compile(
    r"""(?ix)\b[\w.\-]*(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|
        auth[_-]?token|token|private[_-]?key)[\w.\-]*\s*[:=]\s*(['"])([^'"\n]{8,})\1""")
_PLACEHOLDER = re.compile(
    r"(?i)your|example|change.?me|xxx|\*\*\*|dummy|sample|placeholder|<|>|\{|\$|%s|todo|"
    r"none|null|insert|replace|secret_here|token_here|password")


def entropy(s):
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def prefixes(name):
    p = name.split(".")
    return [".".join(p[:i]) for i in range(len(p), 0, -1)]


def complexity(fn):
    """McCabe cyclomatic complexity of one function body (nested defs counted separately)."""
    cc = 1
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        n = stack.pop()
        if isinstance(n, _SKIP_NODES):
            continue
        if isinstance(n, _BRANCH):
            cc += 1
        elif isinstance(n, ast.BoolOp):
            cc += len(n.values) - 1
        elif isinstance(n, ast.comprehension):
            cc += 1 + len(n.ifs)
        elif _MATCH is not None and isinstance(n, _MATCH):
            cc += 1
        stack.extend(ast.iter_child_nodes(n))
    return cc


def max_nesting(fn):
    best = 0
    stack = [(c, 0) for c in ast.iter_child_nodes(fn)]
    while stack:
        n, d = stack.pop()
        if isinstance(n, _SKIP_NODES):
            continue
        if isinstance(n, _NEST):
            d += 1
            best = max(best, d)
        stack.extend((c, d) for c in ast.iter_child_nodes(n))
    return best


def module_name(path):
    p = Path(path)
    parts = [] if p.stem == "__init__" else [p.stem]
    d = p.parent
    while (d / "__init__.py").is_file() and d != d.parent:
        parts.append(d.name)
        d = d.parent
    return ".".join(reversed(parts)) or p.parent.name


def is_stdlib(name):
    names = getattr(sys, "stdlib_module_names", None)
    if names is not None:
        return name in names or name == "__future__"
    try:
        spec = importlib.util.find_spec(name)
    except Exception:
        return False
    if spec is None:
        return False
    if spec.origin in ("built-in", "frozen"):
        return True
    origin = spec.origin or ""
    if "site-packages" in origin or "dist-packages" in origin:
        return False
    try:
        return os.path.realpath(origin).startswith(os.path.realpath(sysconfig.get_paths()["stdlib"]))
    except Exception:
        return False


def token_metrics(src):
    ops, operands = Counter(), Counter()
    code_lines, comments = set(), {}
    try:
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            tt = tok.type
            if tt == tokenize.COMMENT:
                comments[tok.start[0]] = tok.string
                continue
            if tt in _TOK_SKIP:
                continue
            code_lines.update(range(tok.start[0], tok.end[0] + 1))
            if tt == tokenize.NAME:
                (ops if keyword.iskeyword(tok.string) else operands)[tok.string] += 1
            elif tt == tokenize.OP:
                ops[tok.string] += 1
            else:
                operands[tok.string[:40]] += 1
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass
    lines = src.splitlines()
    blank = sum(1 for ln in lines if not ln.strip())
    n_total = sum(ops.values()) + sum(operands.values())
    vocab = len(ops) + len(operands)
    volume = n_total * math.log2(vocab) if vocab > 1 else 0.0
    comment_only = len([ln for ln in comments if ln not in code_lines])
    return {
        "total": len(lines), "code": len(code_lines), "comment": comment_only,
        "blank": blank, "volume": volume, "comments": comments,
    }


def parse_suppressions(comments):
    out = {}
    for line, text in comments.items():
        m = _SUPPRESS.search(text)
        if not m:
            continue
        explicit, noqa_codes = m.group(1), m.group(2)
        if explicit is not None and explicit.strip():
            out[line] = {c.strip().upper() for c in explicit.split(",") if c.strip()}
        elif noqa_codes and noqa_codes.strip():
            codes = {c.strip().upper() for c in noqa_codes.split(",") if c.strip()}
            out[line] = {_NOQA_MAP.get(c, c) for c in codes}
        else:
            out[line] = {"*"}
    return out


def is_suppressed(rule, line, supp):
    s = supp.get(line)
    return bool(s) and ("*" in s or rule in s or any(rule.startswith(x) for x in s if len(x) == 1))


def redact(value):
    return value[:4] + "***" + " (len %d)" % len(value)


# --------------------------------------------------------------------------- per-file analysis


class Analyzer(ast.NodeVisitor):
    def __init__(self, cfg, module, is_init):
        self.cfg = cfg
        self.module = module
        self.is_init = is_init
        self.package = module if is_init else module.rpartition(".")[0]
        self.findings = []
        self.functions = []
        self.imports = []
        self.defined = []
        self.dups = []
        self.imported = defaultdict(list)
        self.alias = {}
        self.used = set()
        self.refs = set()
        self.all_names = set()
        self.scope, self.kinds = [], []
        self.func_depth = 0
        self.typing_depth = 0
        self.try_depth = 0
        self.classes = 0

    # -- infrastructure
    def add(self, rule, where, msg, sev=None):
        line = where if isinstance(where, int) else getattr(where, "lineno", 1)
        self.findings.append({"rule": rule, "severity": sev or RULES[rule][0],
                              "line": line, "message": msg})

    def visit(self, node):
        for field in ("body", "orelse", "finalbody"):
            block = getattr(node, field, None)
            if isinstance(block, list) and block and isinstance(block[0], ast.stmt):
                for i, stmt in enumerate(block[:-1]):
                    if isinstance(stmt, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
                        self.add("Q012", block[i + 1], "unreachable code after %s" % type(stmt).__name__.lower())
                        break
        return super().visit(node)

    def _resolve(self, node):
        d = dotted(node)
        if not d:
            return ""
        head, _, rest = d.partition(".")
        target = self.alias.get(head)
        if target:
            return target + ("." + rest if rest else "")
        return d

    def _record_import(self, cands, line, top):
        self.imports.append({"cands": cands, "line": line, "lazy": self.func_depth > 0,
                             "typing": self.typing_depth > 0, "top": top})

    def _bind(self, local, line, display):
        if self.try_depth == 0:
            self.imported[local].append((line, display))

    def _ann(self, node):
        if node is None:
            return
        for sub in ast.walk(node):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                self.used.update(_IDENT.findall(sub.value))

    # -- imports
    def visit_Import(self, node):
        for a in node.names:
            local = a.asname or a.name.split(".")[0]
            self.alias[local] = a.name if a.asname else a.name.split(".")[0]
            self._bind(local, node.lineno, a.name + (" as " + a.asname if a.asname else ""))
            self._record_import(prefixes(a.name), node.lineno, a.name.split(".")[0])

    def visit_ImportFrom(self, node):
        mod = node.module or ""
        level = node.level or 0
        full, top = mod, (mod.split(".")[0] if mod else None)
        if level:
            parts = self.package.split(".") if self.package else []
            if level - 1 > len(parts):
                full = None
            else:
                base = ".".join(parts[:len(parts) - (level - 1)])
                full = (base + "." + mod).strip(".") if mod else base
            top = None
        for a in node.names:
            if a.name == "*":
                self.add("Q004", node, "star import from '%s%s'" % ("." * level, mod))
                if full:
                    self._record_import(prefixes(full), node.lineno, top)
                continue
            local = a.asname or a.name
            if full is not None:
                self.alias[local] = full + "." + a.name if full else a.name
            if mod != "__future__" or level:
                self._bind(local, node.lineno, "%s%s.%s" % ("." * level, mod, a.name) if mod else "." * level + a.name)
            if full:
                self._record_import([full + "." + a.name] + prefixes(full), node.lineno, top)
            elif full == "" and level:
                self._record_import([a.name], node.lineno, None)

    # -- definitions
    def _func(self, node):
        a = node.args
        in_class = bool(self.kinds) and self.kinds[-1] == "class"
        nargs = (len(a.posonlyargs) + len(a.args) + len(a.kwonlyargs)
                 + (1 if a.vararg else 0) + (1 if a.kwarg else 0))
        if in_class and nargs:
            nargs -= 1
        end = getattr(node, "end_lineno", node.lineno) or node.lineno
        length = end - node.lineno + 1
        cc, nest = complexity(node), max_nesting(node)
        qual = ".".join(self.scope + [node.name])
        self.functions.append({"name": qual, "line": node.lineno, "end": end, "cc": cc,
                               "length": length, "args": nargs, "nesting": nest})
        cfg = self.cfg
        if cc > cfg["max_complexity"]:
            sev = "high" if cc > 3 * cfg["max_complexity"] else "medium" if cc > 2 * cfg["max_complexity"] else "low"
            self.add("C001", node, "%s() has cyclomatic complexity %d (max %d)" % (qual, cc, cfg["max_complexity"]), sev)
        if length > cfg["max_function_lines"]:
            sev = "medium" if length > 3 * cfg["max_function_lines"] else "low"
            self.add("C002", node, "%s() is %d lines long (max %d)" % (qual, length, cfg["max_function_lines"]), sev)
        if nest > cfg["max_nesting"]:
            sev = "medium" if nest > cfg["max_nesting"] + 3 else "low"
            self.add("C003", node, "%s() nests %d levels deep (max %d)" % (qual, nest, cfg["max_nesting"]), sev)
        if nargs > cfg["max_args"]:
            self.add("Q006", node, "%s() takes %d arguments (max %d)" % (qual, nargs, cfg["max_args"]))
        defaults = list(a.defaults) + [k for k in a.kw_defaults if k is not None]
        for d in defaults:
            bad = isinstance(d, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp))
            if not bad and isinstance(d, ast.Call) and isinstance(d.func, ast.Name):
                bad = d.func.id in {"list", "dict", "set", "defaultdict", "deque", "bytearray"}
            if bad:
                self.add("Q003", d, "mutable default argument in %s()" % node.name)
        if not self.scope:
            self.defined.append({"name": node.name, "line": node.lineno, "kind": "function",
                                 "decorated": bool(node.decorator_list)})
        body = node.body[1:] if (node.body and isinstance(node.body[0], ast.Expr)
                                 and isinstance(getattr(node.body[0], "value", None), ast.Constant)
                                 and isinstance(node.body[0].value.value, str)) else node.body
        if length >= 6 and len(body) >= 3:
            try:
                sig = ast.dump(node.args) + ast.dump(ast.Module(body=body, type_ignores=[]))
                self.dups.append({"hash": hashlib.sha256(sig.encode()).hexdigest(), "name": qual,
                                  "line": node.lineno})
            except (RecursionError, ValueError):
                pass
        self._ann(node.returns)
        self.scope.append(node.name)
        self.kinds.append("func")
        self.func_depth += 1
        self.generic_visit(node)
        self.func_depth -= 1
        self.kinds.pop()
        self.scope.pop()

    visit_FunctionDef = _func
    visit_AsyncFunctionDef = _func

    def visit_arg(self, node):
        self._ann(node.annotation)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        self._ann(node.annotation)
        self.generic_visit(node)

    def visit_ClassDef(self, node):
        self.classes += 1
        if not self.scope:
            self.defined.append({"name": node.name, "line": node.lineno, "kind": "class",
                                 "decorated": bool(node.decorator_list)})
        self.scope.append(node.name)
        self.kinds.append("class")
        self.generic_visit(node)
        self.kinds.pop()
        self.scope.pop()

    # -- names & constants
    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load):
            self.used.add(node.id)
            self.refs.add(node.id)

    def visit_Attribute(self, node):
        self.refs.add(node.attr)
        self.generic_visit(node)

    def visit_Constant(self, node):
        v = node.value
        if isinstance(v, str):
            if len(v) <= 80 and v.isidentifier():
                self.refs.add(v)
            if v == "0.0.0.0":
                self.add("S012", node, "binds to 0.0.0.0 (all interfaces)")

    def _collect_all(self, value):
        if isinstance(value, (ast.List, ast.Tuple)):
            for e in value.elts:
                if isinstance(e, ast.Constant) and isinstance(e.value, str):
                    self.all_names.add(e.value)

    def visit_Assign(self, node):
        if any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets):
            self._collect_all(node.value)
        self.generic_visit(node)

    def visit_AugAssign(self, node):
        if isinstance(node.target, ast.Name) and node.target.id == "__all__":
            self._collect_all(node.value)
        self.generic_visit(node)

    # -- control flow rules
    @staticmethod
    def _is_type_checking(test):
        return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or \
               (isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING")

    def visit_If(self, node):
        if self._is_type_checking(node.test):
            self.visit(node.test)
            self.typing_depth += 1
            for s in node.body:
                self.visit(s)
            self.typing_depth -= 1
            for s in node.orelse:
                self.visit(s)
        else:
            self.generic_visit(node)

    def visit_Try(self, node):
        self.try_depth += 1
        self.generic_visit(node)
        self.try_depth -= 1

    if hasattr(ast, "TryStar"):
        visit_TryStar = visit_Try

    def visit_ExceptHandler(self, node):
        broad = node.type is None or dotted(node.type) in ("Exception", "BaseException")
        if node.type is None:
            self.add("Q001", node, "bare 'except:' clause")
        trivial = all(isinstance(s, ast.Pass) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)
                                                  and s.value.value is Ellipsis) for s in node.body)
        if broad and trivial:
            self.add("Q002", node, "exception swallowed with no handling")
        self.generic_visit(node)

    def visit_Compare(self, node):
        for op, comp in zip(node.ops, node.comparators):
            is_const = isinstance(comp, ast.Constant)
            if isinstance(op, (ast.Eq, ast.NotEq)) and is_const and (comp.value is None or isinstance(comp.value, bool)):
                self.add("Q005", node, "comparison to %r with '%s'" % (comp.value, "==" if isinstance(op, ast.Eq) else "!="))
            if isinstance(op, (ast.Is, ast.IsNot)) and is_const and \
                    isinstance(comp.value, (str, bytes, int, float)) and not isinstance(comp.value, bool):
                self.add("Q009", node, "'is' used with literal %r" % (comp.value,))
        self.generic_visit(node)

    def visit_Assert(self, node):
        if isinstance(node.test, ast.Tuple) and node.test.elts:
            self.add("Q010", node, "assert on a non-empty tuple is always true")
        self.generic_visit(node)

    # -- security rules
    @staticmethod
    def _kw(node, name):
        for k in node.keywords:
            if k.arg == name:
                return k.value
        return None

    @staticmethod
    def _dynamic_sql(arg):
        texts, dynamic = [], False
        if isinstance(arg, ast.JoinedStr):
            for v in arg.values:
                if isinstance(v, ast.Constant):
                    texts.append(str(v.value))
                else:
                    dynamic = True
        elif isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Mod, ast.Add)):
            for side in (arg.left, arg.right):
                if isinstance(side, ast.Constant) and isinstance(side.value, str):
                    texts.append(side.value)
                elif isinstance(side, ast.JoinedStr):
                    texts.extend(str(v.value) for v in side.values if isinstance(v, ast.Constant))
                    dynamic = True
                else:
                    dynamic = True
        elif (isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "format"
              and isinstance(arg.func.value, ast.Constant) and isinstance(arg.func.value.value, str) and arg.args):
            texts.append(arg.func.value.value)
            dynamic = True
        return dynamic and bool(_SQL.search(" ".join(texts)))

    def visit_Call(self, node):
        fn = self._resolve(node.func)
        tail = node.func.attr if isinstance(node.func, ast.Attribute) else (
            node.func.id if isinstance(node.func, ast.Name) else "")
        arg0 = node.args[0] if node.args else None
        const0 = isinstance(arg0, ast.Constant)
        if fn in ("eval", "exec"):
            if not const0:
                self.add("S001", node, "%s() on a non-literal expression" % fn)
        elif fn in ("pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads", "marshal.load",
                    "marshal.loads", "shelve.open", "dill.load", "dill.loads", "jsonpickle.decode"):
            self.add("S002", node, "%s() can execute code while deserializing" % fn)
        elif fn in ("yaml.load", "yaml.load_all"):
            loader = self._kw(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
            if loader is None or "Safe" not in dotted(loader):
                self.add("S003", node, "%s() without SafeLoader" % fn)
        elif fn == "yaml.unsafe_load":
            self.add("S003", node, "yaml.unsafe_load() builds arbitrary objects")
        elif fn.startswith("subprocess.") and tail in ("run", "call", "check_call", "check_output", "Popen"):
            shell = self._kw(node, "shell")
            if isinstance(shell, ast.Constant) and shell.value is True:
                self.add("S004", node, "%s(..., shell=True)" % fn, "medium" if const0 else "high")
        elif fn in ("subprocess.getoutput", "subprocess.getstatusoutput", "os.system", "os.popen"):
            self.add("S004", node, "%s() runs through a shell" % fn, "medium" if const0 else "high")
        elif fn in ("hashlib.md5", "hashlib.sha1") or (
                fn == "hashlib.new" and const0 and str(arg0.value).lower() in ("md5", "sha1")):
            flag = self._kw(node, "usedforsecurity")
            if not (isinstance(flag, ast.Constant) and flag.value is False):
                self.add("S005", node, "weak hash algorithm via %s()" % fn)
        elif fn == "tempfile.mktemp":
            self.add("S007", node, "tempfile.mktemp() is race-prone")
        elif fn == "ssl._create_unverified_context":
            self.add("S006", node, "unverified SSL context")
        if tail == "run":
            dbg = self._kw(node, "debug")
            if isinstance(dbg, ast.Constant) and dbg.value is True:
                self.add("S008", node, "run(debug=True)")
        if tail in ("execute", "executemany", "executescript") and arg0 is not None and self._dynamic_sql(arg0):
            self.add("S009", node, "SQL query built with string formatting")
        if tail == "extractall" and self._kw(node, "filter") is None:
            self.add("S011", node, "extractall() without member validation or filter=")
        if tail == "Environment":
            ae = self._kw(node, "autoescape")
            if isinstance(ae, ast.Constant) and ae.value is False:
                self.add("S013", node, "template Environment with autoescape=False")
        for k in node.keywords:
            if k.arg == "verify" and isinstance(k.value, ast.Constant) and k.value.value is False:
                self.add("S006", node, "certificate verification disabled (verify=False)")
        self.generic_visit(node)

    def finish(self):
        if self.is_init:
            return
        for name, entries in self.imported.items():
            if name in self.used or name in self.all_names or name == "_":
                continue
            for line, disp in entries:
                self.add("Q007", line, "'%s' imported but unused" % disp)


def scan_text(lines, comments):
    out, seen = [], set()
    for i, line in enumerate(lines, 1):
        if len(line) < 12 or len(line) > 2000 or not _PREFILTER.search(line):
            continue
        for label, rx, sev in _SECRET_PATTERNS:
            m = rx.search(line)
            if m and (i, label) not in seen:
                seen.add((i, label))
                out.append({"rule": "S010", "severity": sev, "line": i,
                            "message": "possible %s: %s" % (label, redact(m.group(0)))})
        m = _GENERIC_SECRET.search(line)
        if m and (i, "generic") not in seen and not any(k[0] == i for k in seen):
            value = m.group(2)
            low = line.lower()
            if (" " not in value and not _PLACEHOLDER.search(value) and entropy(value) >= 3.2
                    and "environ" not in low and "getenv" not in low):
                seen.add((i, "generic"))
                out.append({"rule": "S010", "severity": "medium", "line": i,
                            "message": "hardcoded credential-like string: %s" % redact(value)})
    for line, text in comments.items():
        m = _TODO.search(text)
        if m:
            out.append({"rule": "Q013", "severity": "info", "line": line,
                        "message": "%s: %s" % (m.group(1).upper(), text.lstrip("# ").strip()[:80])})
    return out


def analyze_file(task):
    path, cfg = task
    result = {"path": path, "module": "", "is_init": False, "loc": {}, "mi": None, "functions": [],
              "imports": [], "defined": [], "refs": [], "dups": [], "findings": [], "classes": 0,
              "error": None}
    try:
        if os.path.getsize(path) > cfg["max_bytes"]:
            result["error"] = "skipped (file larger than %d bytes)" % cfg["max_bytes"]
            return result
        with open(path, "rb") as fh:
            raw = fh.read()
        try:
            enc = tokenize.detect_encoding(io.BytesIO(raw).readline)[0]
            src = raw.decode(enc, errors="replace")
        except (SyntaxError, LookupError):
            src = raw.decode("utf-8", errors="replace")
        if src.startswith("\ufeff"):
            src = src[1:]
        tm = token_metrics(src)
        lines = src.splitlines()
        module = module_name(path)
        is_init = Path(path).name == "__init__.py"
        result.update(module=module, is_init=is_init)
        findings = scan_text(lines, tm["comments"])
        supp = parse_suppressions(tm["comments"])
        cc_sum = 1
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(src, filename=path)
            an = Analyzer(cfg, module, is_init)
            an.visit(tree)
            an.finish()
            findings.extend(an.findings)
            cc_sum = 1 + sum(f["cc"] for f in an.functions)
            result.update(functions=an.functions, imports=an.imports, defined=an.defined,
                          refs=sorted(an.refs | an.used | an.all_names), dups=an.dups, classes=an.classes)
            result["all_names"] = sorted(an.all_names)
        except SyntaxError as e:
            findings.append({"rule": "E001", "severity": "high", "line": e.lineno or 1,
                             "message": "syntax error: %s" % (e.msg,)})
        except (RecursionError, ValueError, MemoryError) as e:
            findings.append({"rule": "E001", "severity": "high", "line": 1,
                             "message": "could not analyze file (%s)" % type(e).__name__})
        loc = max(tm["code"], 1)
        mi = (171 - 5.2 * math.log(max(tm["volume"], 1)) - 0.23 * cc_sum - 16.2 * math.log(loc)) * 100 / 171
        result["mi"] = round(max(0.0, min(100.0, mi)), 1)
        result["cc_total"] = cc_sum
        result["loc"] = {k: tm[k] for k in ("total", "code", "comment", "blank")}
        result["findings"] = [f for f in findings if not is_suppressed(f["rule"], f["line"], supp)]
    except Exception as e:  # never let one file crash the whole scan
        result["error"] = "%s: %s" % (type(e).__name__, e)
    return result


# --------------------------------------------------------------------------- project analysis


def discover(paths, excludes):
    seen, out = set(), []

    def skipped(name, full):
        return any(fnmatch.fnmatch(name, p) or fnmatch.fnmatch(full, p) or fnmatch.fnmatch(full, "*/" + p + "/*")
                   for p in excludes)

    def add(p):
        real = os.path.realpath(p)
        if real not in seen:
            seen.add(real)
            out.append(os.path.abspath(p))

    for raw in paths:
        p = Path(raw)
        if p.is_file():
            if p.suffix == ".py":
                add(str(p))
        elif p.is_dir():
            for dirpath, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in DEFAULT_EXCLUDES and not d.endswith(".egg-info")
                                 and not skipped(d, os.path.join(dirpath, d).replace(os.sep, "/")))
                for f in sorted(files):
                    if f.endswith(".py"):
                        full = os.path.join(dirpath, f)
                        if not skipped(f, full.replace(os.sep, "/")):
                            add(full)
        else:
            print("xray: warning: no such file or directory: %s" % raw, file=sys.stderr)
    return out


def run_pool(tasks, jobs):
    if jobs <= 1 or len(tasks) < 16:
        return [analyze_file(t) for t in tasks]
    try:
        with cf.ProcessPoolExecutor(max_workers=jobs) as ex:
            return list(ex.map(analyze_file, tasks, chunksize=max(1, len(tasks) // (jobs * 4))))
    except (OSError, BrokenProcessPool, NotImplementedError, PermissionError):
        return [analyze_file(t) for t in tasks]


def tarjan(graph):
    index, low, on_stack, stack, result = {}, {}, set(), [], []
    counter = 0
    for root in graph:
        if root in index:
            continue
        index[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on_stack.add(root)
        work = [(root, iter(graph.get(root, ())))]
        while work:
            v, it = work[-1]
            advanced = False
            for w in it:
                if w not in index:
                    index[w] = low[w] = counter
                    counter += 1
                    stack.append(w)
                    on_stack.add(w)
                    work.append((w, iter(graph.get(w, ()))))
                    advanced = True
                    break
                if w in on_stack:
                    low[v] = min(low[v], index[w])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[v])
            if low[v] == index[v]:
                comp = []
                while True:
                    w = stack.pop()
                    on_stack.discard(w)
                    comp.append(w)
                    if w == v:
                        break
                result.append(comp)
    return result


def is_test_path(rel):
    name = rel.rsplit("/", 1)[-1]
    return (name.startswith("test_") or name.endswith("_test.py") or name in ("conftest.py", "setup.py")
            or "/tests/" in "/" + rel or "/test/" in "/" + rel)


def analyze_project(paths, cfg, jobs):
    t0 = time.perf_counter()
    files = discover(paths, cfg["exclude"])
    results = run_pool([(f, cfg) for f in files], jobs)
    cwd = os.getcwd()

    def rel(p):
        try:
            return os.path.relpath(p, cwd).replace(os.sep, "/")
        except ValueError:
            return p.replace(os.sep, "/")

    for r in results:
        r["rel"] = rel(r["path"])

    modules = {r["module"]: r for r in results if r["module"]}
    graph = {m: set() for m in modules}
    full_graph = {m: set() for m in modules}
    ext = {"third_party": Counter(), "stdlib": Counter()}
    findings = []

    for r in results:
        seen_ext = set()
        for imp in r["imports"]:
            target = next((c for c in imp["cands"] if c in modules), None)
            if target:
                if target != r["module"]:
                    full_graph[r["module"]].add(target)
                    if not imp["lazy"] and not imp["typing"]:
                        graph[r["module"]].add(target)
            elif imp["top"] and imp["top"] not in seen_ext:
                seen_ext.add(imp["top"])
                if imp["top"] != "__future__":
                    ext["stdlib" if is_stdlib(imp["top"]) else "third_party"][imp["top"]] += 1

    cycles = []
    for comp in tarjan(graph):
        if len(comp) > 1:
            comp = sorted(comp)
            cycles.append(comp)
            anchor = modules[comp[0]]
            only_init = any(modules[m]["is_init"] for m in comp)
            shown = " -> ".join(comp[:6]) + (" -> ..." if len(comp) > 6 else "") + " -> " + comp[0]
            findings.append({"rule": "D001", "severity": "low" if only_init else "medium", "path": anchor["rel"],
                             "line": 1, "message": "circular import: " + shown})

    refs_all = set()
    for r in results:
        refs_all.update(r["refs"])
    for r in results:
        if is_test_path(r["rel"]) or r["error"]:
            continue
        exported = set(r.get("all_names", []))
        for d in r["defined"]:
            n = d["name"]
            if (n in refs_all or n in exported or d["decorated"] or n == "main"
                    or (n.startswith("__") and n.endswith("__")) or n.startswith("test")):
                continue
            private = n.startswith("_")
            findings.append({"rule": "D002", "severity": "low" if private else "info", "path": r["rel"],
                             "line": d["line"],
                             "message": "%s '%s' is never referenced in the scanned project" % (d["kind"], n)})

    groups = defaultdict(list)
    for r in results:
        for d in r["dups"]:
            groups[d["hash"]].append((r["rel"], d["line"], d["name"]))
    for members in groups.values():
        if len(members) > 1:
            members.sort()
            first = members[0]
            for path, line, name in members[1:]:
                findings.append({"rule": "Q020", "severity": "low", "path": path, "line": line,
                                 "message": "%s() has the same body as %s() at %s:%d" % (name, first[2], first[0], first[1])})

    for r in results:
        if r["error"]:
            findings.append({"rule": "E001", "severity": "info", "path": r["rel"], "line": 1, "message": r["error"]})
        for f in r["findings"]:
            f = dict(f)
            f["path"] = r["rel"]
            findings.append(f)

    for f in findings:
        base = RULES[f["rule"]]
        f["category"], f["name"] = base[1], base[2]
    ignore = tuple(x.strip() for x in cfg["ignore"] if x.strip())
    if ignore:
        findings = [f for f in findings if not f["rule"].startswith(ignore)]
    findings.sort(key=lambda f: (-SEV[f["severity"]], f["path"], f["line"], f["rule"]))

    counts = Counter()
    for f in findings:
        raw = "%s|%s|%s" % (f["rule"], f["path"], f["message"])
        digest = hashlib.sha256(raw.encode()).hexdigest()[:16]
        counts[digest] += 1
        f["fingerprint"] = "%s#%d" % (digest, counts[digest])

    fan_in = Counter()
    for src_mod, targets in full_graph.items():
        for t in targets:
            fan_in[t] += 1
    funcs = [dict(fn, path=r["rel"]) for r in results for fn in r["functions"]]
    funcs.sort(key=lambda f: (-f["cc"], -f["length"]))
    file_rows = [{"path": r["rel"], "module": r["module"], "code": r["loc"].get("code", 0),
                  "total": r["loc"].get("total", 0), "mi": r["mi"], "cc": r.get("cc_total", 0),
                  "functions": len(r["functions"]),
                  "issues": sum(1 for f in findings if f["path"] == r["rel"])} for r in results if r["loc"]]
    code = sum(r["loc"].get("code", 0) for r in results if r["loc"])
    mis = [r["mi"] for r in results if r["mi"] is not None and r["loc"].get("code", 0) > 0]
    cc_values = [f["cc"] for f in funcs]
    return {
        "results": results, "findings": findings, "functions": funcs, "files": file_rows,
        "cycles": cycles, "ext": ext, "code": code, "mi": sum(mis) / len(mis) if mis else 100.0,
        "avg_cc": sum(cc_values) / len(cc_values) if cc_values else 0.0,
        "max_cc": max(cc_values) if cc_values else 0,
        "fan_in": fan_in.most_common(8),
        "fan_out": sorted(((m, len(t)) for m, t in full_graph.items()), key=lambda x: -x[1])[:8],
        "elapsed": time.perf_counter() - t0, "n_files": len(results),
        "loc_total": sum(r["loc"].get("total", 0) for r in results if r["loc"]),
        "comment": sum(r["loc"].get("comment", 0) for r in results if r["loc"]),
        "blank": sum(r["loc"].get("blank", 0) for r in results if r["loc"]),
    }


def grade_for(findings, code_lines):
    penalty = sum(WEIGHT[f["severity"]] for f in findings)
    density = penalty / max(code_lines / 100.0, 3.0)
    score = int(round(100 * math.exp(-density / 3.0)))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 55 else "F"
    return score, grade


def build_report(proj, shown, all_findings, args_ns):
    score, grade = grade_for(all_findings, proj["code"])
    by_sev = Counter(f["severity"] for f in all_findings)
    by_cat = Counter(f["category"] for f in all_findings)
    return {
        "tool": "xray", "version": __version__, "author": __author__,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "python": sys.version.split()[0],
        "summary": {
            "files": proj["n_files"], "lines": proj["loc_total"], "code_lines": proj["code"],
            "comment_lines": proj["comment"], "blank_lines": proj["blank"],
            "functions": len(proj["functions"]), "avg_complexity": round(proj["avg_cc"], 2),
            "max_complexity": proj["max_cc"], "maintainability": round(proj["mi"], 1),
            "score": score, "grade": grade, "elapsed": round(proj["elapsed"], 2),
            "by_severity": {k: by_sev.get(k, 0) for k in ("high", "medium", "low", "info")},
            "by_category": dict(by_cat), "cycles": len(proj["cycles"]),
            "total_findings": len(all_findings), "shown_findings": len(shown),
        },
        "findings": shown,
        "functions": proj["functions"][:200],
        "files": sorted(proj["files"], key=lambda f: (-f["issues"], -f["cc"]))[:500],
        "cycles": proj["cycles"],
        "dependencies": {"third_party": dict(proj["ext"]["third_party"].most_common()),
                         "stdlib": dict(proj["ext"]["stdlib"].most_common())},
        "coupling": {"most_imported": proj["fan_in"], "most_importing": proj["fan_out"]},
    }


# --------------------------------------------------------------------------- renderers


class Style:
    def __init__(self, on):
        self.on = on

    def __call__(self, text, code):
        return "\033[%sm%s\033[0m" % (code, text) if self.on else text


def render_text(rep, top, max_findings, style):
    s, c = rep["summary"], style
    sev_color = {"high": "1;31", "medium": "33", "low": "36", "info": "2"}
    grade_color = {"A": "1;32", "B": "32", "C": "33", "D": "31", "F": "1;31"}[s["grade"]]
    out = []
    out.append(c("xray %s" % rep["version"], "1;35") + c("  by %s  -  Python project X-Ray" % rep["author"], "2"))
    out.append("")
    out.append("Scanned %s files | %s code lines | %s functions | %.2fs"
               % (format(s["files"], ","), format(s["code_lines"], ","), format(s["functions"], ","), s["elapsed"]))
    out.append("Health score  %s   maintainability %.1f   avg complexity %.2f   max %d"
               % (c("%d/100 (%s)" % (s["score"], s["grade"]), grade_color), s["maintainability"],
                  s["avg_complexity"], s["max_complexity"]))
    bs = s["by_severity"]
    out.append("Findings      %s  %s  %s  %s" % (c("%d high" % bs["high"], sev_color["high"]),
                                                c("%d medium" % bs["medium"], sev_color["medium"]),
                                                c("%d low" % bs["low"], sev_color["low"]),
                                                c("%d info" % bs["info"], sev_color["info"])))
    funcs = [f for f in rep["functions"] if f["cc"] > 1][:top]
    if funcs:
        out += ["", c("Most complex functions", "1"), "  %4s %6s %5s  %s" % ("CC", "LINES", "NEST", "FUNCTION")]
        for f in funcs:
            out.append("  %4d %6d %5d  %s  %s" % (f["cc"], f["length"], f["nesting"], f["name"],
                                                   c("%s:%d" % (f["path"], f["line"]), "2")))
    if rep["cycles"]:
        out += ["", c("Circular imports", "1")]
        for comp in rep["cycles"][:top]:
            out.append("  " + " <-> ".join(comp[:6]) + (" ..." if len(comp) > 6 else ""))
    if rep["dependencies"]["third_party"]:
        deps = list(rep["dependencies"]["third_party"].items())[:15]
        out += ["", c("Third-party dependencies", "1"), "  " + ", ".join("%s(%d)" % d for d in deps)]
    findings = rep["findings"]
    if findings:
        out += ["", c("Findings", "1")]
        for f in findings[:max_findings]:
            out.append("  %s  %s  %s  %s" % (c("%-6s" % f["severity"], sev_color[f["severity"]]), f["rule"],
                                              c("%s:%d" % (f["path"], f["line"]), "4"), f["message"]))
        if len(findings) > max_findings:
            out.append(c("  ... %d more (use -f json/html for everything or --max-findings)"
                         % (len(findings) - max_findings), "2"))
    else:
        out += ["", c("No findings. Nice.", "32")]
    return "\n".join(out) + "\n"


def render_markdown(rep, top, max_findings):
    s = rep["summary"]
    bs = s["by_severity"]
    lines = ["# xray report", "",
             "**Health score: %d/100 (%s)** | %d files | %s code lines | maintainability %.1f"
             % (s["score"], s["grade"], s["files"], format(s["code_lines"], ","), s["maintainability"]), "",
             "| High | Medium | Low | Info |", "|---:|---:|---:|---:|",
             "| %d | %d | %d | %d |" % (bs["high"], bs["medium"], bs["low"], bs["info"]), ""]
    funcs = [f for f in rep["functions"] if f["cc"] > 1][:top]
    if funcs:
        lines += ["## Most complex functions", "", "| CC | Lines | Function | Location |", "|---:|---:|---|---|"]
        lines += ["| %d | %d | `%s` | %s:%d |" % (f["cc"], f["length"], f["name"], f["path"], f["line"]) for f in funcs]
        lines.append("")
    if rep["cycles"]:
        lines += ["## Circular imports", ""] + ["- `%s`" % " -> ".join(c) for c in rep["cycles"][:top]] + [""]
    if rep["findings"]:
        lines += ["## Findings", "", "| Severity | Rule | Location | Message |", "|---|---|---|---|"]
        for f in rep["findings"][:max_findings]:
            msg = f["message"].replace("|", "\\|")
            lines.append("| %s | %s | %s:%d | %s |" % (f["severity"], f["rule"], f["path"], f["line"], msg))
        if len(rep["findings"]) > max_findings:
            lines.append("\n_...and %d more._" % (len(rep["findings"]) - max_findings))
    return "\n".join(lines) + "\n"


def render_sarif(rep):
    used = sorted({f["rule"] for f in rep["findings"]})
    rules = [{"id": r, "name": RULES[r][2], "shortDescription": {"text": RULES[r][2]},
              "help": {"text": RULES[r][3]}, "defaultConfiguration": {"level": SARIF_LEVEL[RULES[r][0]]},
              "properties": {"category": RULES[r][1]}} for r in used]
    results = [{"ruleId": f["rule"], "level": SARIF_LEVEL[f["severity"]], "message": {"text": f["message"]},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["path"]},
                                                    "region": {"startLine": max(1, f["line"])}}}],
                "partialFingerprints": {"xray/v1": f["fingerprint"]}} for f in rep["findings"]]
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                       "runs": [{"tool": {"driver": {"name": "xray", "version": rep["version"], "rules": rules}},
                                 "results": results}]}, indent=2)


HTML_TEMPLATE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>xray report</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--fg:#15181d;--mut:#6a7280;--line:#e3e6eb;--acc:#6d4aff;--high:#d92d20;--medium:#d9822b;--low:#2b8bd9;--info:#8a94a3}
@media(prefers-color-scheme:dark){:root{--bg:#0d1014;--card:#161a20;--fg:#e8ebf0;--mut:#8b94a3;--line:#262c35;--acc:#9d85ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;padding:20px 28px;border-bottom:1px solid var(--line);background:var(--card)}
.brand{font-size:22px;font-weight:700;color:var(--acc)}.brand small{color:var(--mut);font-weight:400;font-size:13px}.meta{color:var(--mut)}
main{max-width:1180px;margin:0 auto;padding:24px 20px 60px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:24px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.card .v{font-size:26px;font-weight:700}.card .l{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.grade{display:flex;align-items:center;gap:14px}.grade .g{font-size:46px;font-weight:800;color:var(--acc)}
h2{margin:30px 0 10px;font-size:16px}
.bar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px}
input,select{background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:7px 10px;font:inherit}
.chip{border:1px solid var(--line);background:var(--card);color:var(--fg);border-radius:999px;padding:5px 12px;cursor:pointer;font:inherit}
.chip.on{background:var(--acc);border-color:var(--acc);color:#fff}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden}
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--mut);text-transform:uppercase;letter-spacing:.04em;cursor:pointer;user-select:none;white-space:nowrap}
tr:last-child td{border-bottom:0}.num{text-align:right;font-variant-numeric:tabular-nums}
.sev{font-weight:600;text-transform:uppercase;font-size:11px}.sev.high{color:var(--high)}.sev.medium{color:var(--medium)}.sev.low{color:var(--low)}.sev.info{color:var(--info)}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}.mut{color:var(--mut)}
.wrap{overflow-x:auto}.note{color:var(--mut);margin:6px 0}
</style></head><body>
<div id="app"></div>
<script id="data" type="application/json">__DATA__</script>
<script>
(function(){
var D=JSON.parse(document.getElementById('data').textContent),S=D.summary;
function h(t,a){var e=document.createElement(t);if(a)for(var k in a){if(k==='class')e.className=a[k];else e.setAttribute(k,a[k]);}
for(var i=2;i<arguments.length;i++){var c=arguments[i];if(c==null)continue;if(Array.isArray(c)){c.forEach(function(x){e.append(x instanceof Node?x:document.createTextNode(String(x)))});}else e.append(c instanceof Node?c:document.createTextNode(String(c)));}return e;}
var app=document.getElementById('app');
app.append(h('header',null,h('div',{class:'brand'},'xray ',h('small',null,'by '+D.author+' \u00b7 v'+D.version)),
 h('div',{class:'meta'},D.generated+' \u00b7 '+S.files+' files \u00b7 '+S.code_lines.toLocaleString()+' code lines \u00b7 '+S.elapsed+'s')));
var main=h('main');app.append(main);
function card(v,l){return h('div',{class:'card'},h('div',{class:'v'},v),h('div',{class:'l'},l));}
var cards=h('div',{class:'cards'});
cards.append(h('div',{class:'card grade'},h('div',{class:'g'},S.grade),h('div',null,h('div',{class:'v'},S.score+'/100'),h('div',{class:'l'},'health score'))));
cards.append(card(S.by_severity.high,'high'),card(S.by_severity.medium,'medium'),card(S.by_severity.low,'low'),
 card(S.functions.toLocaleString(),'functions'),card(S.avg_complexity,'avg complexity'),card(S.maintainability,'maintainability'),card(S.cycles,'import cycles'));
main.append(cards);
function table(cols,rows,render){
 var state={k:null,dir:1},wrap=h('div',{class:'wrap'}),tb=h('tbody'),t=h('table',null,h('thead',null,h('tr',null,cols.map(function(c){
  var th=h('th',{class:c.num?'num':''},c.t);th.onclick=function(){state.dir=state.k===c.k?-state.dir:1;state.k=c.k;draw();};return th;}))),tb);
 function draw(){var r=rows.slice();if(state.k)r.sort(function(a,b){var x=a[state.k],y=b[state.k];return (x>y?1:x<y?-1:0)*state.dir;});
  tb.replaceChildren.apply(tb,r.slice(0,1000).map(function(row){return h('tr',null,cols.map(function(c){return render(c,row);}));}));}
 draw();wrap.append(t);return wrap;}
// findings
main.append(h('h2',null,'Findings ('+D.findings.length+')'));
var st={q:'',sev:{high:1,medium:1,low:1,info:1},cat:''},bar=h('div',{class:'bar'}),list=h('div');
var q=h('input',{placeholder:'Filter by file, rule or text...',style:'min-width:260px'});q.oninput=function(){st.q=q.value.toLowerCase();draw();};
bar.append(q);
['high','medium','low','info'].forEach(function(s){var b=h('button',{class:'chip on'},s);b.onclick=function(){st.sev[s]=!st.sev[s];b.classList.toggle('on');draw();};bar.append(b);});
var cats=Array.from(new Set(D.findings.map(function(f){return f.category;}))).sort(),sel=h('select',null,h('option',{value:''},'all categories'));
cats.forEach(function(c){sel.append(h('option',{value:c},c));});sel.onchange=function(){st.cat=sel.value;draw();};bar.append(sel);
main.append(bar,list);
function draw(){
 var rows=D.findings.filter(function(f){return st.sev[f.severity]&&(!st.cat||f.category===st.cat)&&(!st.q||(f.path+' '+f.rule+' '+f.name+' '+f.message).toLowerCase().indexOf(st.q)>=0);});
 list.replaceChildren(table([{k:'severity',t:'Severity'},{k:'rule',t:'Rule'},{k:'path',t:'Location'},{k:'message',t:'Message'}],rows,function(c,r){
  if(c.k==='severity')return h('td',null,h('span',{class:'sev '+r.severity},r.severity));
  if(c.k==='path')return h('td',{class:'mono'},r.path+':'+r.line);
  if(c.k==='rule')return h('td',{class:'mono',title:r.name},r.rule);
  return h('td',null,r.message);}));
 if(rows.length>1000)list.append(h('div',{class:'note'},'Showing first 1000 of '+rows.length+' matches.'));}
draw();
// functions
main.append(h('h2',null,'Most complex functions'));
main.append(table([{k:'cc',t:'CC',num:1},{k:'length',t:'Lines',num:1},{k:'nesting',t:'Nest',num:1},{k:'name',t:'Function'},{k:'path',t:'Location'}],
 D.functions.slice(0,100),function(c,r){if(c.k==='path')return h('td',{class:'mono'},r.path+':'+r.line);return h('td',{class:c.num?'num':''},r[c.k]);}));
// files
main.append(h('h2',null,'Files'));
main.append(table([{k:'path',t:'File'},{k:'code',t:'Code',num:1},{k:'cc',t:'CC',num:1},{k:'mi',t:'MI',num:1},{k:'issues',t:'Issues',num:1}],
 D.files,function(c,r){return h('td',{class:c.num?'num':'mono'},r[c.k]);}));
// cycles
if(D.cycles.length){main.append(h('h2',null,'Circular imports'));D.cycles.forEach(function(c){main.append(h('div',{class:'mono'},c.join(' \u2194 ')));});}
// deps
var tp=Object.keys(D.dependencies.third_party);
main.append(h('h2',null,'Third-party dependencies ('+tp.length+')'));
main.append(h('div',{class:'mono'},tp.length?tp.map(function(k){return k+' ('+D.dependencies.third_party[k]+')';}).join(', '):'none'));
})();
</script></body></html>
"""


def render_html(rep):
    data = json.dumps(rep, ensure_ascii=False).replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    return HTML_TEMPLATE.replace("__DATA__", data)


# --------------------------------------------------------------------------- CLI


def load_config():
    cfg = dict(DEFAULTS)
    pp = Path("pyproject.toml")
    if pp.is_file():
        try:
            import tomllib  # Python 3.11+
            with open(pp, "rb") as fh:
                section = tomllib.load(fh).get("tool", {}).get("xray", {})
            for k, v in section.items():
                key = k.replace("-", "_")
                if key in cfg:
                    cfg[key] = v
        except Exception:
            pass
    return cfg


def build_parser():
    p = argparse.ArgumentParser(prog="xray", description="Zero-dependency X-Ray for Python projects (by gbkomi).",
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="Inline suppression:  # xray: ignore[S001]   or   # noqa")
    p.add_argument("paths", nargs="*", default=["."], help="files or directories (default: .)")
    p.add_argument("-f", "--format", choices=["text", "json", "html", "sarif", "markdown"], default="text")
    p.add_argument("-o", "--output", help="write report to FILE instead of stdout")
    p.add_argument("-s", "--min-severity", choices=list(SEV), default="low", help="lowest severity to show (default: low)")
    p.add_argument("--fail-on", choices=list(SEV) + ["never"], help="exit 1 at this severity or above (default: high)")
    p.add_argument("--ignore", help="comma-separated rule IDs or prefixes to ignore, e.g. Q,D002")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="glob to exclude (repeatable)")
    p.add_argument("--max-complexity", type=int)
    p.add_argument("--max-function-lines", type=int)
    p.add_argument("--max-args", type=int)
    p.add_argument("--max-nesting", type=int)
    p.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 1, help="parallel workers (default: CPU count)")
    p.add_argument("--baseline", metavar="FILE", help="ignore findings recorded in FILE (fail only on new ones)")
    p.add_argument("--write-baseline", metavar="FILE", help="record current findings into FILE and exit 0")
    p.add_argument("--top", type=int, default=10, help="rows in 'most complex' tables (default: 10)")
    p.add_argument("--max-findings", type=int, default=200, help="findings shown in text/markdown output (default: 200)")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("-q", "--quiet", action="store_true", help="no output, exit code only")
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--explain", metavar="RULE")
    p.add_argument("--version", action="version", version="xray %s by %s" % (__version__, __author__))
    return p


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)

    if args.list_rules:
        for rid, (sev, cat, name, _) in RULES.items():
            print("%s  %-7s %-13s %s" % (rid, sev, cat, name))
        return 0
    if args.explain:
        rid = args.explain.upper()
        if rid not in RULES:
            print("xray: unknown rule %s (see --list-rules)" % args.explain, file=sys.stderr)
            return 2
        sev, cat, name, advice = RULES[rid]
        print("%s  %s  [%s / %s]\n%s" % (rid, name, cat, sev, advice))
        return 0

    cfg = load_config()
    for key in ("max_complexity", "max_function_lines", "max_args", "max_nesting"):
        v = getattr(args, key)
        if v is not None:
            cfg[key] = v
    if args.fail_on:
        cfg["fail_on"] = args.fail_on
    cfg["exclude"] = list(cfg.get("exclude", [])) + args.exclude
    if args.ignore:
        cfg["ignore"] = list(cfg.get("ignore", [])) + args.ignore.split(",")
    if cfg["fail_on"] not in list(SEV) + ["never"]:
        print("xray: invalid fail_on in config", file=sys.stderr)
        return 2

    proj = analyze_project(args.paths, cfg, max(1, args.jobs))
    if proj["n_files"] == 0:
        print("xray: no Python files found", file=sys.stderr)
        return 2
    findings = proj["findings"]

    if args.write_baseline:
        with open(args.write_baseline, "w", encoding="utf-8") as fh:
            json.dump({"version": __version__, "fingerprints": sorted(f["fingerprint"] for f in findings)}, fh, indent=1)
        if not args.quiet:
            print("xray: baseline with %d findings written to %s" % (len(findings), args.write_baseline), file=sys.stderr)
        return 0
    if args.baseline:
        try:
            with open(args.baseline, encoding="utf-8") as fh:
                known = set(json.load(fh).get("fingerprints", []))
        except (OSError, ValueError) as e:
            print("xray: cannot read baseline: %s" % e, file=sys.stderr)
            return 2
        findings = [f for f in findings if f["fingerprint"] not in known]

    shown = [f for f in findings if SEV[f["severity"]] >= SEV[args.min_severity]]
    rep = build_report(proj, shown, findings, args)

    if not args.quiet:
        if args.format == "json":
            text = json.dumps(rep, indent=2, ensure_ascii=False)
        elif args.format == "sarif":
            text = render_sarif(rep)
        elif args.format == "html":
            text = render_html(rep)
        elif args.format == "markdown":
            text = render_markdown(rep, args.top, args.max_findings)
        else:
            color = sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR") and not args.output
            text = render_text(rep, args.top, args.max_findings, Style(color))
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(text)
            print("xray: wrote %s report to %s (score %d/%d %s)" % (args.format, args.output,
                  rep["summary"]["score"], 100, rep["summary"]["grade"]), file=sys.stderr)
        else:
            sys.stdout.write(text if text.endswith("\n") else text + "\n")

    if cfg["fail_on"] != "never" and any(SEV[f["severity"]] >= SEV[cfg["fail_on"]] for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except BrokenPipeError:
        sys.exit(0)

