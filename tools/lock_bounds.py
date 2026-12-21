#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
# SPDX-License-Identifier: EUPL-1.2
"""Require pip check to report exactly the overrides recorded in the lock.

    python3 -B tools/lock_bounds.py PYTHON LOCK OVERRIDES

The caller names the maintained overrides file; the lock does not choose it.
Every override annotation uv wrote into the lock must name that same file, the
file must declare exactly the marked names (also when the lock marks none), and
each marked pin must lie inside its declared bounds. pip check may then report
a broken bound only for a marked package installed at its marked version, so a
mark the maintained policy does not authorize waives nothing.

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
PIN = re.compile(rf"({NAME})==(?P<version>[^\s=;\\]+)(?: ; .+)?(?: \\)?")
ANNOTATION = re.compile(r"    #   --override (?P<file>\S+)")
# The overrides file is read by an allow-list: a name and release-number bounds.
RELEASE = r"[0-9]+(?:\.[0-9]+)*"
MAX_RELEASE_CHARS = 64
BOUND = re.compile(rf"(>=|<=|==|!=|<|>)({RELEASE})")
OPERATOR_CHARS = "<>=!"
HOLDS = {">=": lambda c: c >= 0, "<=": lambda c: c <= 0, ">": lambda c: c > 0,
         "<": lambda c: c < 0, "==": lambda c: c == 0, "!=": lambda c: c != 0}
# Only the names matter. Leave extras, bounds and markers to pip.
CONFLICT = re.compile(
    rf"{NAME} \S+ has requirement (?P<name>{NAME})[^A-Za-z0-9._-].*"
    rf", but you have (?P<installed>{NAME}) (?P<version>\S+)\."
)


def normalize(name: str) -> str:
    """Compare distribution names in PEP 503 normal form."""
    return re.sub(r"[-_.]+", "-", name).lower()


def declared_names(path: Path) -> set[str]:
    """Name each pin uv marked as overridden."""
    return set(marked_pins(path)[0])


def marked_pins(path: Path) -> tuple[dict[str, set[str]], list[tuple[int, str]]]:
    """Map each marked name to every marked version (one per marker-specific pin); list every annotation."""
    try:
        text = path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise CheckError(f"cannot read {path}: {error}") from error

    marked = {}
    notes = []
    current = None
    for number, line in enumerate(text.split("\n"), 1):
        line = line.removesuffix("\r")
        if pin := PIN.fullmatch(line):
            current = (normalize(pin[1]), pin["version"])
        elif note := ANNOTATION.fullmatch(line):
            if current is None:
                raise CheckError(f"{path}:{number}: override annotation before any pin")
            marked.setdefault(current[0], set()).add(current[1])
            notes.append((number, note["file"]))
    if current is None:
        raise CheckError(f"{path}: no pins in lock")
    return marked, notes


def read_policy(path: Path) -> dict[str, list[tuple[str, tuple[int, ...]]]]:
    """Read the overrides file: one name per line with optional release-number bounds."""
    try:
        text = path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise CheckError(f"cannot read overrides file {path}: {error}") from error
    policy = {}
    for number, line in enumerate(text.split("\n"), 1):
        line = line.removesuffix("\r").strip()
        if not line or line.startswith("#"):
            continue
        name, bounds = split_policy_line(line)
        if name is None or bounds is None:
            raise CheckError(f"{path}:{number}: not a name with release-number bounds: {line!r}")
        if name in policy:
            raise CheckError(f"{path}:{number}: second override for {name}")
        policy[name] = bounds
    return policy


def split_policy_line(line: str) -> tuple[str | None, list[tuple[str, tuple[int, ...]]] | None]:
    """Split at the first operator character; the name and each comma-separated bound must match whole."""
    cut = next((index for index, char in enumerate(line) if char in OPERATOR_CHARS), len(line))
    if not re.fullmatch(NAME, line[:cut]):
        return None, None
    bounds = []
    for part in line[cut:].split(",") if cut < len(line) else []:
        match = BOUND.fullmatch(part)
        if not match:
            return normalize(line[:cut]), None
        bounds.append((match[1], release(match[2])))
    return normalize(line[:cut]), bounds


def release(text: str) -> tuple[int, ...]:
    """Read a release number such as 1.30.0 into a tuple of integers."""
    if len(text) > MAX_RELEASE_CHARS or not re.fullmatch(RELEASE, text):
        raise CheckError(f"not a plain release number of at most {MAX_RELEASE_CHARS} characters: {text[:80]!r}")
    return tuple(int(part) for part in text.split("."))


def within(version: tuple[int, ...], bounds: list[tuple[str, tuple[int, ...]]]) -> bool:
    """Compare release numbers padded with zeros, as PEP 440 does for release segments."""
    for op, bound in bounds:
        width = max(len(version), len(bound))
        left, right = version + (0,) * (width - len(version)), bound + (0,) * (width - len(bound))
        if not HOLDS[op]((left > right) - (left < right)):
            return False
    return True


def policy_findings(marked: dict[str, set[str]], notes: list[tuple[int, str]], overrides: str) -> list[str]:
    """Hold every mark to the maintained overrides file: same file, same names, pins inside the bounds."""
    found = [f"lock line {number}: the override annotation names {file}, not {overrides}"
             for number, file in notes if file != overrides]
    policy = read_policy(Path(overrides))
    found += [f"{name} is marked as overridden, but {overrides} declares no override for it"
              for name in sorted(set(marked) - set(policy))]
    found += [f"{overrides} declares an override for {name} that the lock does not mark: relock"
              for name in sorted(set(policy) - set(marked))]
    for name in sorted(set(marked) & set(policy)):
        found += [f"{name}=={version} lies outside the bounds {overrides} declares for it"
                  for version in sorted(marked[name]) if policy[name] and not within(release(version), policy[name])]
    return found


def findings(lines: list[str], marked: dict[str, set[str]]) -> list[str]:
    """Allow a conflict only for a marked package installed at its marked version."""
    found = []
    used = set()
    for line in lines:
        match = CONFLICT.fullmatch(line)
        if not match:
            found.append(line or "blank line in pip check output")
            continue
        name = normalize(match["name"])
        if name not in marked or name != normalize(match["installed"]) or match["version"] not in marked[name]:
            found.append(line)
            continue
        used.add(name)
    for name in sorted(set(marked) - used):
        found.append(f"unused override for {name}: delete it from the overrides file and relock")
    return found


def check(python: str, path: Path, overrides: str) -> list[str]:
    """Distinguish a pip failure from a report of broken requirements."""
    marked, notes = marked_pins(path)
    problems = policy_findings(marked, notes, overrides)
    done = run_command([python, "-m", "pip", "check"], Path.cwd(), DEADLINE_SECONDS, allowed_exit_codes=(0, 1))
    lines = done.stdout.splitlines()
    if done.returncode == 0:
        if lines != [CLEAN] or done.stderr:
            raise CheckError(f"unexpected pip check success output: {done.stdout!r} {done.stderr!r}")
        return problems + findings([], marked)
    if not done.stdout.strip():
        raise CheckError(f"pip check returned no report: {done.stderr.strip()}")
    return problems + findings(lines, marked) + done.stderr.splitlines()


def main() -> int:
    """Report each defect and distinguish findings from execution errors."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("python", metavar="PYTHON")
    parser.add_argument("lock", type=Path, metavar="LOCK")
    parser.add_argument("overrides", metavar="OVERRIDES")
    args = parser.parse_args()
    try:
        found = check(args.python, args.lock, args.overrides)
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
