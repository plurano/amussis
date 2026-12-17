#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
# SPDX-License-Identifier: EUPL-1.2
"""Require pip check to report exactly the overrides recorded in the lock.

    python3 -B tools/lock_bounds.py PYTHON LOCK

The declared names come from the annotations uv writes into the lock.
This keeps uv the only reader of the overrides file.

Exit status: 0 held, 1 findings, 2 the check could not run.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from toolkit import CheckError, run_command

DEADLINE_SECONDS = 60
CLEAN = "No broken requirements found."
NAME = r"[A-Za-z0-9._-]+"
PIN = re.compile(rf"({NAME})==[^\s=;\\]+(?: ; .+)?(?: \\)?")
ANNOTATION = re.compile(r"    #   --override \S+")
# Only the names matter. Leave extras, bounds and markers to pip.
CONFLICT = re.compile(
    rf"{NAME} \S+ has requirement (?P<name>{NAME})[^A-Za-z0-9._-].*"
    rf", but you have (?P<installed>{NAME}) \S+\."
)


def normalize(name: str) -> str:
    """Compare distribution names in PEP 503 normal form."""
    return re.sub(r"[-_.]+", "-", name).lower()


def declared_names(path: Path) -> set[str]:
    """Associate each uv override annotation with the preceding pin."""
    try:
        text = path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise CheckError(f"cannot read {path}: {error}") from error

    names = set()
    current = None
    for number, line in enumerate(text.split("\n"), 1):
        line = line.removesuffix("\r")
        if pin := PIN.fullmatch(line):
            current = normalize(pin[1])
        elif ANNOTATION.fullmatch(line):
            if current is None:
                raise CheckError(f"{path}:{number}: override annotation before any pin")
            names.add(current)
    if current is None:
        raise CheckError(f"{path}: no pins in lock")
    return names


def findings(lines: list[str], overrides: set[str]) -> list[str]:
    """Allow conflicts only when both package names identify the same override."""
    found = []
    used = set()
    for line in lines:
        match = CONFLICT.fullmatch(line)
        if not match:
            found.append(line or "blank line in pip check output")
            continue
        name = normalize(match["name"])
        if name not in overrides or name != normalize(match["installed"]):
            found.append(line)
            continue
        used.add(name)
    for name in sorted(overrides - used):
        found.append(f"unused override for {name}: delete it from the overrides file and relock")
    return found


def check(python: str, path: Path) -> list[str]:
    """Distinguish a pip failure from a report of broken requirements."""
    overrides = declared_names(path)
    done = run_command([python, "-m", "pip", "check"], Path.cwd(), DEADLINE_SECONDS, allowed_exit_codes=(0, 1))
    lines = done.stdout.splitlines()
    if done.returncode == 0:
        if lines != [CLEAN] or done.stderr:
            raise CheckError(f"unexpected pip check success output: {done.stdout!r} {done.stderr!r}")
        return findings([], overrides)
    if not done.stdout.strip():
        raise CheckError(f"pip check returned no report: {done.stderr.strip()}")
    return findings(lines, overrides) + done.stderr.splitlines()


def main() -> int:
    """Report each defect and distinguish findings from execution errors."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("python", metavar="PYTHON")
    parser.add_argument("lock", type=Path, metavar="LOCK")
    args = parser.parse_args()
    try:
        found = check(args.python, args.lock)
    except CheckError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    for line in found:
        print(f"FAIL: {line}", file=sys.stderr)
    if found:
        return 1
    print(f"PASS: lock bounds match {args.lock}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
