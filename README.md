```markdown
# xray

[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue.svg)]()
[![License MIT](https://img.shields.io/badge/license-MIT-green.svg)]()
[![No Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)]()
[![Made by gbkomi](https://img.shields.io/badge/made%20by-gbkomi-purple.svg)](https://github.com/gbkomi)

One file. Zero dependencies. X-Ray for your Python project.

Drop `xray.py` into any repo and run it. No `pip install`, no config file, stdlib only. It replaces a stack of separate tools — radon + vulture + bandit + detect-secrets + pydeps + a duplicate finder — with one fast, parallel, CI-friendly command.

## Why

Static analysis shouldn't require ten packages and a config file. `xray` gives you a real health check of a Python codebase in a single file you can copy, read, and trust.

## What it measures

- **Complexity** — cyclomatic complexity, nesting depth, function length, argument count, Halstead-based maintainability index per file
- **Security** — eval/exec, pickle/yaml, shell injection, SQL injection, weak hashes, disabled TLS verification, debug mode, tar/zip extraction, hardcoded secrets (AWS, GitHub, Slack, Stripe, Google, Telegram, private keys, …)
- **Quality** — bare/swallowed except, mutable defaults, unused imports, unreachable code, `is` with literals, assert on tuples, star imports
- **Architecture** — import graph, circular imports (Tarjan SCC), fan-in/fan-out, dependency inventory (stdlib vs third-party)
- **Dead code** — top-level functions/classes never referenced anywhere in the project
- **Duplication** — structurally identical function bodies across files

## Usage

```bash
# Scan current directory
python xray.py

# Scan a specific path and write an HTML report
python xray.py src/ -f html -o report.html

# SARIF output for GitHub Code Scanning
python xray.py . -f sarif -o xray.sarif

# Adopt on a legacy codebase: record current findings, then fail only on NEW ones
python xray.py . --write-baseline .xray-baseline.json
python xray.py . --baseline .xray-baseline.json

# Only show high-severity findings and fail the build on them
python xray.py . -s high --fail-on high

# Parallel scan with 8 workers
python xray.py . -j 8
```

Output formats

Format Flag Use case
text -f text (default) Terminal
json -f json Automation, dashboards
markdown -f markdown PRs, docs
html -f html Self-contained report to share
sarif -f sarif GitHub Code Scanning, IDE integrations

What it replaces

 xray radon bandit vulture detect-secrets
Zero deps ✅ ❌ ❌ ❌ ❌
Single file ✅ ❌ ❌ ❌ ❌
Parallel scan ✅ ❌ ❌ ❌ ❌
SARIF output ✅ ❌ ✅ ❌ ❌
Baseline (fail only on new) ✅ ❌ ❌ ❌ ❌
HTML report ✅ ❌ ❌ ❌ ❌
Health score & grade ✅ ❌ ❌ ❌ ❌

Suppress a finding inline

```python
x = eval(s)               # xray: ignore[S001]
x = eval(s)               # noqa
x = eval(s)               # noqa: S001
```

Project config

Python 3.11+, in pyproject.toml:

```toml
[tool.xray]
max_complexity = 12
max_function_lines = 80
max_args = 6
max_nesting = 5
fail_on = "medium"
ignore = ["Q013", "D002"]
exclude = ["migrations/*", "generated/*"]
```

Rules

Run python xray.py --list-rules to see all rules, or:

```bash
python xray.py --explain S010
python xray.py --explain C001
```

Prefix Category Examples
S Security S001 dynamic-code-execution, S010 hardcoded-secret, S009 sql-injection
Q Quality Q001 bare-except, Q003 mutable-default-argument, Q007 unused-import
C Complexity C001 high-complexity, C002 long-function, C003 deep-nesting
D Architecture / Dead code D001 circular-import, D002 possibly-unused
E Errors E001 syntax-error

Exit codes

· 0 — clean
· 1 — findings at or above --fail-on
· 2 — usage error

Install / no install

There is nothing to install. Copy xray.py next to your code, or:

```bash
curl -O https://raw.githubusercontent.com/gbkomi/xray/main/xray.py
python xray.py .
```

Requirements

· Python 3.8+
· No dependencies
· Works on Windows, Linux, macOS

Author

Made by gbkomi.

License

MIT © gbkomi — see LICENSE.

```
