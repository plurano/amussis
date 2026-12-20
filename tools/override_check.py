#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
# SPDX-License-Identifier: EUPL-1.2
"""Verify `pip check` output against explicit PEP 508 dependency overrides.

A `--require-hashes --no-deps` installation skips pip's resolver, so CI runs
`pip check` afterwards to confirm that every installed package satisfies its
consumers' declared bounds. When an advisory forces an override file to lift a
dependency past a consumer's upper pin, `pip check` reports that single version
mismatch and exits 1.

    check OVERRIDES     run `python -m pip check` in the active interpreter and
                        accept a version-conflict line only when OVERRIDES names
                        that package and the installed version satisfies the
                        override specifier; refuse every other finding and any
                        stale override that matched no conflict line

Exit status: 0 every conflict is accepted by a matched override, 1 an unexcused
finding or a stale override remains, 2 the check itself could not run.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import re
import subprocess
import sys
from collections.abc import Iterable, Mapping
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from toolkit import CheckError, read_lines

try:
    from packaging.requirements import InvalidRequirement, Requirement
    from packaging.utils import NormalizedName, canonicalize_name
    from packaging.version import InvalidVersion, Version

    HAVE_PACKAGING = True
except ModuleNotFoundError:
    HAVE_PACKAGING = False

DEADLINE_SECONDS = 120
MAX_OVERRIDES = 256
MAX_CHECK_LINES = 4096
MAX_DISTRIBUTIONS = 16384
CLEAN_OUTPUT = "No broken requirements found."
CONFLICT_RE = re.compile(
    r"^(?P<consumer>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r" (?P<consumer_version>\S+)"
    r" has requirement (?P<requirement>.+),"
    r" but you have (?P<package>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r" (?P<line_version>\S+)\.$"
)


def require_packaging() -> None:
    """Raise CheckError when packaging is absent from the active interpreter."""
    if not HAVE_PACKAGING:
        raise CheckError("packaging is required; run with the target environment's python")


def parse_override_line(raw: str) -> tuple[NormalizedName, str, Requirement] | None:
    """Parse one overrides.txt line; return None for comments, blanks or false markers."""
    text = raw.strip()
    if not text or text.startswith("#"):
        return None
    try:
        req = Requirement(text)
    except InvalidRequirement as error:
        raise CheckError(f"invalid override requirement {text!r}: {error}") from error
    if not req.specifier or req.url is not None:
        raise CheckError(f"override {text!r} must state a version specifier and no URL")
    if req.marker is not None and not req.marker.evaluate():
        return None
    return canonicalize_name(req.name), text, req


def parse_overrides(overrides: Iterable[str]) -> dict[NormalizedName, tuple[str, Requirement]]:
    """Build a canonical-name map of active PEP 508 override requirements."""
    require_packaging()
    parsed: dict[NormalizedName, tuple[str, Requirement]] = {}
    for count, raw in enumerate(overrides, 1):
        if count > MAX_OVERRIDES:
            raise CheckError(f"overrides exceed {MAX_OVERRIDES} lines")
        item = parse_override_line(raw)
        if item is None:
            continue
        pkg, text, req = item
        if pkg in parsed:
            raise CheckError(f"duplicate override for {pkg}")
        parsed[pkg] = (text, req)
    return parsed


def parse_installed(installed_versions: Mapping[str, str]) -> dict[NormalizedName, Version]:
    """Normalize installed package names and parse their PEP 440 versions."""
    require_packaging()
    if len(installed_versions) > MAX_DISTRIBUTIONS:
        raise CheckError(f"installed distributions exceed {MAX_DISTRIBUTIONS}")
    installed: dict[NormalizedName, Version] = {}
    for count, (raw_name, raw_version) in enumerate(installed_versions.items(), 1):
        if count > MAX_DISTRIBUTIONS:
            raise CheckError(f"installed distributions exceed {MAX_DISTRIBUTIONS}")
        try:
            installed[canonicalize_name(raw_name)] = Version(raw_version)
        except InvalidVersion as error:
            raise CheckError(f"invalid installed version for {raw_name}: {raw_version!r}") from error
    return installed


def parse_conflict_line(line: str) -> tuple[NormalizedName, Version] | None:
    """Extract (package, reported_version) from a pip check version-conflict line."""
    match = CONFLICT_RE.fullmatch(line)
    if match is None:
        return None
    try:
        Version(match["consumer_version"])
        consumer_req = Requirement(match["requirement"])
        line_version = Version(match["line_version"])
    except (InvalidRequirement, InvalidVersion):
        return None
    pkg = canonicalize_name(match["package"])
    if canonicalize_name(consumer_req.name) != pkg:
        return None
    return pkg, line_version


def matches_override(req: Requirement, installed_version: Version, line_version: Version) -> bool:
    """Return True when the installed version equals the reported one and satisfies req."""
    if installed_version != line_version:
        return False
    allow_pre = bool(req.specifier.prereleases)
    return req.specifier.contains(installed_version, prereleases=allow_pre)


def classify_line(
    line: str,
    override_map: Mapping[NormalizedName, tuple[str, Requirement]],
    installed_map: Mapping[NormalizedName, Version],
) -> tuple[bool, NormalizedName | None]:
    """Return (is_accepted, conflict_package) for one non-empty pip check line."""
    parsed = parse_conflict_line(line)
    if parsed is None:
        return False, None
    pkg, line_version = parsed
    entry = override_map.get(pkg)
    installed_version = installed_map.get(pkg)
    if entry is None or installed_version is None:
        return False, pkg
    return matches_override(entry[1], installed_version, line_version), pkg


def stale_overrides(
    override_map: Mapping[NormalizedName, tuple[str, Requirement]],
    matched: set[NormalizedName],
    seen_conflicts: set[NormalizedName],
) -> list[str]:
    """Return refusal messages for overrides that matched no pip check conflict."""
    covered = matched | seen_conflicts
    stale: list[str] = []
    for pkg, (raw_override, _) in list(override_map.items())[:MAX_OVERRIDES]:
        if pkg not in covered:
            stale.append(f"stale override matched no pip check conflict: {raw_override}")
    return stale


def judge(
    pip_check_lines: Iterable[str],
    overrides: Iterable[str],
    installed_versions: Mapping[str, str],
) -> tuple[list[str], list[str]]:
    """Partition pip check output into (accepted, refused), refusing stale overrides."""
    override_map = parse_overrides(overrides)
    installed_map = parse_installed(installed_versions)
    accepted: list[str] = []
    refused: list[str] = []
    matched: set[NormalizedName] = set()
    seen_conflicts: set[NormalizedName] = set()
    for count, raw_line in enumerate(pip_check_lines, 1):
        if count > MAX_CHECK_LINES:
            raise CheckError(f"pip check output exceeds {MAX_CHECK_LINES} lines")
        line = raw_line.strip()
        if not line or line == CLEAN_OUTPUT:
            continue
        ok, pkg = classify_line(line, override_map, installed_map)
        if pkg is not None:
            seen_conflicts.add(pkg)
            if ok:
                accepted.append(line)
                matched.add(pkg)
                continue
        refused.append(line)
    refused.extend(stale_overrides(override_map, matched, seen_conflicts))
    return accepted, refused


def run_pip_check(python_exe: str = sys.executable) -> list[str]:
    """Run `python -m pip check` with a deadline and return its output lines."""
    argv = [python_exe, "-m", "pip", "check"]
    try:
        done = subprocess.run(  # noqa: S603 - fixed [sys.executable, -m, pip, check] argv without a shell
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=DEADLINE_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CheckError(f"{' '.join(argv)}: {error}") from error
    if "Error parsing dependencies" in done.stderr:
        raise CheckError(f"pip check reported broken package metadata: {done.stderr.strip()}")
    lines = [line.strip() for line in done.stdout.splitlines() if line.strip()]
    if done.returncode == 0:
        return [line for line in lines if line != CLEAN_OUTPUT]
    if done.returncode == 1 and lines:
        return lines
    detail = done.stderr.strip() or done.stdout.strip()
    raise CheckError(f"{' '.join(argv)} exited {done.returncode}: {detail}")


def installed_distributions() -> dict[str, str]:
    """Read installed package versions from the active interpreter's metadata."""
    require_packaging()
    versions: dict[str, str] = {}
    for count, dist in enumerate(importlib.metadata.distributions(), 1):
        if count > MAX_DISTRIBUTIONS:
            raise CheckError(f"installed distributions exceed {MAX_DISTRIBUTIONS}")
        name = dist.name
        if name:
            versions.setdefault(canonicalize_name(name), dist.version)
    return versions


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    check_cmd = commands.add_parser("check")
    check_cmd.add_argument("overrides", type=Path)
    return parser


def main() -> int:
    """Run the override-aware pip check and map findings and errors to exit codes."""
    args = build_parser().parse_args()
    try:
        require_packaging()
        override_lines = read_lines(args.overrides)
        pip_lines = run_pip_check()
        installed = installed_distributions()
        accepted, refused = judge(pip_lines, override_lines, installed)
    except CheckError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    for line in accepted:
        print(f"accepted by override: {line}")
    for line in refused:
        print(f"FAIL: {line}", file=sys.stderr)
    return 1 if refused else 0


if __name__ == "__main__":
    sys.exit(main())
