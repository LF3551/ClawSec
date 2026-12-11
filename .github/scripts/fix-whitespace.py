#!/usr/bin/env python3
"""Trim trailing whitespace and add a missing final newline in tracked text files.

Markdown is skipped (two trailing spaces are a line break there), as are
workflow files (the workflow token may not change them) and generated files. Prints each file it changes; exits 0 either way.
"""
import subprocess
import sys

PATTERNS = ["*.c", "*.h", "*.cc", "*.sh", "*.py", "*.yml", "*.yaml", "*.fish",
            "*.bash", "*.service", "*.cff", "Makefile", "Dockerfile", "PKGBUILD",
            "completions/_clawsec"]
# Workflow files are skipped: GITHUB_TOKEN may not push changes to them.
SKIP_PREFIXES = ("releases/", "tests/spake2_vectors.h", ".github/workflows/")

files = subprocess.run(["git", "ls-files", "-z", "--", *PATTERNS],
                       check=True, capture_output=True).stdout.split(b"\0")
changed = []
for name in filter(None, files):
    path = name.decode()
    if path.startswith(SKIP_PREFIXES):
        continue
    with open(path, "rb") as f:
        data = f.read()
    if b"\0" in data:
        continue
    lines = data.split(b"\n")
    fixed = b"\n".join(line.rstrip(b" \t\r") for line in lines)
    if fixed and not fixed.endswith(b"\n"):
        fixed += b"\n"
    if fixed != data:
        with open(path, "wb") as f:
            f.write(fixed)
        changed.append(path)

for path in changed:
    print(f"fixed: {path}")
sys.exit(0)
