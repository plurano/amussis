#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
# SPDX-License-Identifier: EUPL-1.2
"""Hold every copyright holder line that names Lusoris to one literal.

The REUSE lint proves that each file carries a holder line, not what the line
says. This check reads every tracked text file and holds each line that names
the maintainer, in any letter case, to the agreed holder:

    an `SPDX-FileCopyrightText` value, in a file header or in a REUSE.toml
    annotation (one string or a list), reads `<year> Lusoris <lusoris@pm.me>`;
    a Cargo `authors` entry reads `Lusoris <lusoris@pm.me>`.

Files this workspace does not write carry their source's line until that
source changes. Each such file is named by a live `holder-line` entry in
exceptions.toml (tools/exceptions_check.py holds the entry's shape and its
end date); an entry whose file holds no other line excuses nothing and fails.

    check       the tracked files of the repository as they stand, today
    selftest    plant a wrong address, a wrong case and a wrong REUSE.toml list
                entry and require each to be refused; require the literal, a
                holder that is not Lusoris and an excused file to pass

Exit status: 0 held, 1 a holder line is wrong, 2 the check itself could not run.
"""

from __future__ import annotations

import argparse
import datetime
import re
import shutil
import subprocess
import sys
from pathlib import Path

import exceptions_check
from toolkit import CheckError, append_to, planted, replace_in, run_selftest

HOLDER = "Lusoris <lusoris@pm.me>"
# Split so this file's own plants are not read as its holder lines.
TAG = "SPDX-" + "FileCopyrightText"
RULE = "holder-line"
NAMES_HOLDER = re.compile(r"lusoris", re.IGNORECASE)
# One SPDX holder value: `SPDX-FileCopyrightText: <value>` in a header, or a
# quoted value after `SPDX-FileCopyrightText =` or inside its TOML list.
HEADER = re.compile(TAG + r":\s*(?P<value>.+?)\s*(?:\*/|-->)?\s*$")
QUOTED = re.compile(r'"(?P<value>[^"]*)"')
AUTHORS = re.compile(r"^\s*authors\s*=")
YEAR = re.compile(r"^\d{4}(?:-\d{4})? ")
MAX_FILES = 20000
MAX_BYTES = 2_000_000
DEADLINE_SECONDS = 60


def tracked(root: Path) -> list[str]:
    """Paths Git tracks under root, or raise CheckError."""
    argv = ["git", "-C", str(root), "ls-files", "-z"]
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=DEADLINE_SECONDS, check=False)  # noqa: S603 - argv list without a shell; the root comes from the command line
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CheckError(f"git ls-files could not run: {error}") from error
    if done.returncode != 0:
        raise CheckError(f"git ls-files failed: {done.stderr.strip()}")
    paths = [path for path in done.stdout.split("\0") if path]
    if len(paths) > MAX_FILES:
        raise CheckError(f"{len(paths)} tracked files; the bound is {MAX_FILES}")
    return paths


def text_of(path: Path) -> str | None:
    """The file's text, or None for a missing, large or binary file."""
    try:
        if not path.is_file() or path.stat().st_size > MAX_BYTES:
            return None
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def holder_values(line: str, in_list: bool) -> list[tuple[str, bool]]:
    """Holder values on one line, each with whether it is a Cargo author."""
    if AUTHORS.match(line):
        return [(match["value"], True) for match in QUOTED.finditer(line)]
    if TAG in line and "=" in line.split(TAG, 1)[1][:3]:
        return [(match["value"], False) for match in QUOTED.finditer(line)]
    header = HEADER.search(line)
    if header:
        return [(header["value"], False)]
    if in_list:
        return [(match["value"], False) for match in QUOTED.finditer(line)]
    return []


def wrong_value(value: str, author: bool) -> bool:
    """Whether one holder value names Lusoris and differs from the literal."""
    if not NAMES_HOLDER.search(value):
        return False
    if author:
        return value != HOLDER
    year = YEAR.match(value)
    return year is None or value[year.end():] != HOLDER


def file_findings(name: str, text: str) -> list[str]:
    """Every wrong holder line of one file, as `path:line: value`."""
    found, in_list = [], False
    for number, line in enumerate(text.splitlines(), start=1):
        opens = bool(re.match(r"^\s*" + TAG + r"\s*=\s*\[", line))
        for value, author in holder_values(line, in_list):
            if wrong_value(value, author):
                found.append(f"{name}:{number}: {value!r} is not {HOLDER!r}")
        if opens and "]" not in line.split("[", 1)[1]:
            in_list = True
        elif in_list and "]" in line:
            in_list = False
    return found


def check(root: Path, today: datetime.date | None = None) -> tuple[list[str], int]:
    """Wrong holder lines without a live exception, and the files read."""
    day = today or datetime.date.today()
    by_key, problems = exceptions_check.load_entries(root, day)
    excused = {
        path for path, expires in exceptions_check.of_rule(by_key, RULE).items()
        if datetime.date.fromisoformat(expires) >= day
    }
    found, used, read = list(problems), set(), 0
    for name in tracked(root):
        text = text_of(root / name)
        if text is None:
            continue
        read += 1
        lines = file_findings(name, text)
        if lines and name in excused:
            used.add(name)
        elif lines:
            found.extend(lines)
    found.extend(f"exceptions.toml: the {RULE} entry for {path} excuses nothing" for path in sorted(excused - used))
    return found, read


def copy_tree(root: Path, copy: Path) -> None:
    """A Git repository holding the files the check reads, for one plant."""
    for name in (*tracked(root),):
        source = root / name
        if source.is_file() and not source.is_symlink():
            target = copy / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
    for argv in (["init", "-q"], ["add", "-A"]):
        done = subprocess.run(["git", "-C", str(copy), *argv], capture_output=True, text=True, timeout=DEADLINE_SECONDS, check=False)  # noqa: S603, S607 - fixed argv without a shell, in a scratch directory
        if done.returncode != 0:
            raise CheckError(f"selftest plant: git {argv[0]} failed: {done.stderr.strip()}")


def plant(root: Path, edit: object) -> Path:
    """A scratch repository of root with edit applied and staged."""
    def with_index(copy: Path) -> None:
        """Apply the edit, then stage it so git ls-files lists a new file."""
        edit(copy)  # type: ignore[operator]
        done = subprocess.run(["git", "-C", str(copy), "add", "-A"], capture_output=True, text=True, timeout=DEADLINE_SECONDS, check=False)  # noqa: S603, S607 - fixed argv without a shell, in a scratch directory
        if done.returncode != 0:
            raise CheckError(f"selftest plant: git add failed: {done.stderr.strip()}")

    return planted(root, "holder-line-", copy_tree, with_index)


def new_file(name: str, text: str):
    """An edit that writes one new file holding text."""
    def edit(copy: Path) -> None:
        """Write the file into the copy."""
        (copy / name).write_text(text, encoding="utf-8")

    return edit


def selftest(root: Path) -> list[str]:
    """Failures of the plants and look-alikes; empty when every one behaves."""
    reuse_list = TAG + ' = [\n    "2026 Vectorize AI, Inc.",\n'
    plants = {
        "other address in a header": new_file("planted.py", "# " + TAG + ": 2026 Lusoris <lusoris@proton.me>\n"),
        "lower-case name in a header": new_file("planted.go", "// " + TAG + ": 2026 lusoris <lusoris@pm.me>\n"),
        "no year in a header": new_file("planted.sh", "# " + TAG + ": Lusoris <lusoris@pm.me>\n"),
        "other address in a REUSE.toml list": append_to(
            "REUSE.toml", '\n[[annotations]]\npath = ["planted/**"]\n' + reuse_list
            + '    "2026 Lusoris <lusoris@proton.me>",\n]\nSPDX-License-Identifier = "MIT"\n'),
        "other address as a Cargo author": replace_in("Cargo.toml", 'authors = ["Lusoris <lusoris@pm.me>"]',
                                                      'authors = ["Lusoris <lusoris@proton.me>"]'),
    }
    look_alikes = {
        "the literal in a header": new_file("planted.py", "# " + TAG + ": 2026 Lusoris <lusoris@pm.me>\n"),
        "a holder that is not Lusoris": new_file("planted.py", "# " + TAG + ": 2025 Vectorize AI, Inc.\n"),
        "a year range": new_file("planted.py", "# " + TAG + ": 2025-2026 Lusoris <lusoris@pm.me>\n"),
    }
    return run_selftest(root, check, plant, plants, look_alikes)


def main() -> int:
    """Run check or selftest and return the exit status."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("check", "selftest"))
    parser.add_argument("--root", type=Path, default=Path.cwd())
    args = parser.parse_args()
    try:
        if args.command == "selftest":
            found, detail = selftest(args.root), "5 plants refused, 3 look-alikes held"
        else:
            found, read = check(args.root)
            detail = f"{read} files read"
    except CheckError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    for line in found:
        print(f"FAIL: {line}", file=sys.stderr)
    if found:
        return 1
    print(f"PASS: holder line {args.command} ({detail})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
