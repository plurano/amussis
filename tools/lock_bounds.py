#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
# SPDX-License-Identifier: EUPL-1.2
"""Require pip check to report exactly the overrides recorded in the lock.

    python3 -B tools/lock_bounds.py PYTHON LOCK

The declared names come from the annotations uv writes into the lock. Each
annotation names the overrides file uv read; that file must declare exactly
the marked names, and each marked pin must lie inside its declared bounds, so a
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
BOUND = re.compile(rf"(>=|<=|==|!=|<|>)({RELEASE})")
OPERATOR_CHARS = "<>=!"
HOLDS = {">=": lambda c: c >= 0, "<=": lambda c: c <= 0, ">": lambda c: c > 0,
         "<": lambda c: c < 0, "==": lambda c: c == 0, "!=": lambda c: c != 0}
# Only the names matter. Leave extras, bounds and markers to pip.
CONFLICT = re.compile(
    rf"{NAME} \S+ has requirement (?P<name>{NAME})[^A-Za-z0-9._-].*"
    rf", but you have (?P<installed>{NAME}) \S+\."
)


def normalize(name: str) -> str:
    """Compare distribution names in PEP 503 normal form."""
    return re.sub(r"[-_.]+", "-", name).lower()


def declared_names(path: Path) -> set[str]:
    """Name each pin uv marked as overridden."""
    return set(marked_pins(path))


def marked_pins(path: Path) -> dict[str, tuple[str, str]]:
    """Associate each uv override annotation with the preceding pin: name -> (version, overrides file)."""
    try:
        text = path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise CheckError(f"cannot read {path}: {error}") from error

    marked = {}
    current = None
    for number, line in enumerate(text.split("\n"), 1):
        line = line.removesuffix("\r")
        if pin := PIN.fullmatch(line):
            current = (normalize(pin[1]), pin["version"])
        elif note := ANNOTATION.fullmatch(line):
            if current is None:
                raise CheckError(f"{path}:{number}: override annotation before any pin")
            marked[current[0]] = (current[1], note["file"])
    if current is None:
        raise CheckError(f"{path}: no pins in lock")
    return marked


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
    if not re.fullmatch(RELEASE, text):
        raise CheckError(f"not a plain release number: {text!r}")
    return tuple(int(part) for part in text.split("."))


def within(version: tuple[int, ...], bounds: list[tuple[str, tuple[int, ...]]]) -> bool:
    """Compare release numbers padded with zeros, as PEP 440 does for release segments."""
    for op, bound in bounds:
        width = max(len(version), len(bound))
        left, right = version + (0,) * (width - len(version)), bound + (0,) * (width - len(bound))
        if not HOLDS[op]((left > right) - (left < right)):
            return False
    return True


def policy_findings(marked: dict[str, tuple[str, str]]) -> list[str]:
    """Hold each mark to the overrides file it names: same names, pins inside the bounds."""
    files = sorted({file for _, file in marked.values()})
    if len(files) > 1:
        return [f"override annotations name more than one overrides file: {', '.join(files)}"]
    if not files:
        return []
    policy = read_policy(Path(files[0]))
    found = [f"{name} is marked as overridden, but {files[0]} declares no override for it"
             for name in sorted(set(marked) - set(policy))]
    found += [f"{files[0]} declares an override for {name} that the lock does not mark: relock"
              for name in sorted(set(policy) - set(marked))]
    for name in sorted(set(marked) & set(policy)):
        version = marked[name][0]
        if policy[name] and not within(release(version), policy[name]):
            found.append(f"{name}=={version} lies outside the bounds {files[0]} declares for it")
    return found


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
    marked = marked_pins(path)
    overrides = set(marked)
    problems = policy_findings(marked)
    done = run_command([python, "-m", "pip", "check"], Path.cwd(), DEADLINE_SECONDS, allowed_exit_codes=(0, 1))
    lines = done.stdout.splitlines()
    if done.returncode == 0:
        if lines != [CLEAN] or done.stderr:
            raise CheckError(f"unexpected pip check success output: {done.stdout!r} {done.stderr!r}")
        return problems + findings([], overrides)
    if not done.stdout.strip():
        raise CheckError(f"pip check returned no report: {done.stderr.strip()}")
    return problems + findings(lines, overrides) + done.stderr.splitlines()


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
