#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
# SPDX-License-Identifier: EUPL-1.2
"""Check lock overrides against the maintained policy and installed versions.

    python3 -B tools/lock_bounds.py PYTHON LOCK OVERRIDES

Every annotation must name the overrides file supplied by the caller.
The lock and policy must name the same overrides, and each marked pin must
meet its declared bounds. pip check may report a conflict only for a marked
package installed at a marked version. Every override must account for a
conflict unless all its marked pins have environment markers and the package
is absent from the checked interpreter.

A pass does not prove that uv wrote an annotation or that it belongs to the
row selected by the environment marker. Regenerate the lock with the command
in its header to establish both.

Exit status: 0 held, 1 findings, 2 the check could not run.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from toolkit import CheckError, run_command

DEADLINE_SECONDS = 60
CLEAN = "No broken requirements found."
NAME = r"[A-Za-z0-9._-]+"
PIN = re.compile(rf"({NAME})==(?P<version>[^\s=;\\]+)(?P<marker> ; .+)?(?: \\)?")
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


@dataclass
class MarkedPins:
    """Collect all marked versions of one name and whether any applies everywhere."""

    versions: set[str] = field(default_factory=set)
    unconditional: bool = False


def normalize(name: str) -> str:
    """Compare distribution names in PEP 503 normal form."""
    return re.sub(r"[-_.]+", "-", name).lower()


def declared_names(path: Path) -> set[str]:
    """Name each pin uv marked as overridden."""
    return set(marked_pins(path)[0])


def marked_pins(path: Path) -> tuple[dict[str, MarkedPins], list[tuple[int, str]]]:
    """Group marked pins by name and record every annotation."""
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
            current = pin
        elif note := ANNOTATION.fullmatch(line):
            if current is None:
                raise CheckError(f"{path}:{number}: override annotation before any pin")
            pins = marked.setdefault(normalize(current[1]), MarkedPins())
            pins.versions.add(current["version"])
            if current["marker"] is None:
                pins.unconditional = True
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


def policy_findings(marked: dict[str, MarkedPins], notes: list[tuple[int, str]], overrides: str) -> list[str]:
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
                  for version in sorted(marked[name].versions) if policy[name] and not within(release(version), policy[name])]
    return found


def installed_names(python: str) -> set[str]:
    """Read installed names from the checked interpreter, rejecting incomplete reports."""
    try:
        done = run_command([python, "-m", "pip", "list", "--format=json"], Path.cwd(), DEADLINE_SECONDS)
        packages = json.loads(done.stdout)
    except (ValueError, RecursionError) as error:
        raise CheckError(f"invalid pip list JSON: {error}") from error
    if not isinstance(packages, list):
        raise CheckError("expected an array from pip list")
    names = set()
    for package in packages:
        if not isinstance(package, dict):
            raise CheckError("expected a package object in pip list")
        name, version = package.get("name"), package.get("version")
        if not isinstance(name, str) or not re.fullmatch(NAME, name):
            raise CheckError("invalid package name in pip list")
        if not isinstance(version, str) or not version.strip():
            raise CheckError("invalid package version in pip list")
        names.add(normalize(name))
    return names


def unused_findings(python: str, marked: dict[str, MarkedPins], unused: set[str]) -> list[str]:
    """Judge conditional overrides only where the package is installed."""
    conditional = {name for name in unused if not marked[name].unconditional}
    skipped = conditional - installed_names(python) if conditional else set()
    for name in sorted(skipped):
        print(f"SKIP: unused override check for {name} (conditional pins only, package not installed)")
    return [f"unused override for {name}: delete it from the overrides file and relock"
            for name in sorted(unused - skipped)]


def findings(lines: list[str], marked: dict[str, MarkedPins], python: str) -> list[str]:
    """Allow a conflict only for a marked package installed at its marked version."""
    found = []
    used = set()
    for line in lines:
        match = CONFLICT.fullmatch(line)
        if not match:
            found.append(line or "blank line in pip check output")
            continue
        name = normalize(match["name"])
        if name not in marked or name != normalize(match["installed"]) or match["version"] not in marked[name].versions:
            found.append(line)
            continue
        used.add(name)
    return found + unused_findings(python, marked, set(marked) - used)


def check(python: str, path: Path, overrides: str) -> list[str]:
    """Distinguish a pip failure from a report of broken requirements."""
    marked, notes = marked_pins(path)
    problems = policy_findings(marked, notes, overrides)
    done = run_command([python, "-m", "pip", "check"], Path.cwd(), DEADLINE_SECONDS, allowed_exit_codes=(0, 1))
    lines = done.stdout.splitlines()
    if done.returncode == 0:
        if lines != [CLEAN] or done.stderr:
            raise CheckError(f"unexpected pip check success output: {done.stdout!r} {done.stderr!r}")
        return problems + findings([], marked, python)
    if not done.stdout.strip():
        raise CheckError(f"pip check returned no report: {done.stderr.strip()}")
    return problems + findings(lines, marked, python) + done.stderr.splitlines()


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
