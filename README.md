xray

One file. Zero dependencies. X-Ray for your Python project.

What it does

xray.py is a single Python file you drop into any project. Run it and it checks your code for:

· Complexity — how hard each function is to read and maintain
· Security — dangerous calls like eval, pickle, shell=True, weak hashes, hardcoded secrets
· Quality — bare excepts, mutable defaults, unused imports, dead code
· Architecture — circular imports, dependency graph, fan-in/fan-out
· Duplication — functions with the same body across files

It replaces several separate tools (radon, bandit, vulture, detect-secrets) with one command. No pip install needed.

How to use

Copy xray.py into your project and run:

That scans the current folder and prints a report with a health score.

Common examples

Output formats

· -f text — terminal report (default)
· -f json — machine-readable output
· -f markdown — table for PRs and docs
· -f html — single self-contained HTML file
· -f sarif — GitHub Code Scanning / IDE support

Silence a warning

Configuration (optional)

Add to pyproject.toml (Python 3.11+):

Exit codes

· 0 — clean
· 1 — issues at or above --fail-on
· 2 — usage error (bad flag, no files found)

Requirements

· Python 3.8 or newer
· No external packages
· Works on Windows, Linux, macOS

Author

Made by gbkomi (https://github.com/gbkomi)

License

MIT © gbkomi
