#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
# SPDX-License-Identifier: EUPL-1.2
"""Hold every copyright holder line that names Lusoris to one literal.

The REUSE lint proves that each file carries a holder line, not what the line
says. This check reads every tracked non-binary regular file and holds each
holder value that names the maintainer, in any letter case, to the agreed
holder:

    an `SPDX-FileCopyrightText` value, in a file comment header or under any
    TOML key of that name (one string or a list of strings, in any TOML key or
    string quoting form), reads `<year> Lusoris <lusoris@pm.me>`;
    a Cargo `authors` string entry in any TOML `authors` array (ignoring
    inline tables and other non-string entries) reads
    `Lusoris <lusoris@pm.me>`.

Every file is scanned line by line for comment headers, and every `.toml` file
is also parsed with `tomllib` and walked iteratively with an explicit bounded
stack. Non-regular tracked paths and binary files (holding a NUL byte in the
first 8,000 bytes) are skipped. Any non-binary regular file that exceeds the
size bound, cannot be read, is not valid UTF-8, or ends in `.toml` and is not
valid TOML is reported as `not checked`.

Files this workspace does not write carry their source's line until that
source changes. Each such file is named by a live `holder-line` entry in
exceptions.toml (tools/exceptions_check.py holds the entry's shape and its
end date); an entry whose file holds no other line excuses nothing and fails.

    check       check the tracked files of the repository as they stand today
    selftest    plant wrong addresses, wrong letter case, quoted TOML keys,
                single-quoted and multiline TOML strings, bracket-bearing
                multiline strings before wrong headers, invalid TOML, and
                oversize or non-UTF-8 files and require each to be refused;
                require the literal, a year range, another holder,
                inline-table authors, a large escaped-quote multiline TOML
                string, a binary file and the excused files to pass

Exit status: 0 held, 1 a holder line is wrong or a file could not be checked,
2 the check itself could not run.
"""

from __future__ import annotations

import argparse
import datetime
import re
import shutil
import stat
import sys
import tempfile
import time
import tomllib
from pathlib import Path
from unittest import mock

import exceptions_check
from toolkit import (
    CheckError,
    append_to,
    planted,
    replace_in,
    run_command,
    run_selftest,
)

HOLDER = "Lusoris <lusoris@pm.me>"
# Split so this file's own plants are not read as its holder lines.
TAG = "SPDX-" + "FileCopyrightText"
RULE = "holder-line"
NAMES_HOLDER = re.compile(r"lusoris", re.IGNORECASE)
YEAR = re.compile(r"^\d{4}(?:-\d{4})? ")
MAX_FILES = 20000
MAX_BYTES = 2_000_000
MAX_TOML_NODES = MAX_BYTES + 1
BINARY_SNIFF_BYTES = 8000
DEADLINE_SECONDS = 60


def tracked(root: Path) -> list[str]:
    """Return paths Git tracks under root, or raise CheckError."""
    done = run_command(["git", "ls-files", "-z"], root, DEADLINE_SECONDS)
    paths = [path for path in done.stdout.split("\0") if path]
    if len(paths) > MAX_FILES:
        raise CheckError(f"{len(paths)} tracked files; the bound is {MAX_FILES}")
    return paths


def raw_prefix(path: Path) -> tuple[bytes | None, str | None]:
    """Read up to MAX_BYTES + 1 bytes of a regular file, or return None or an error."""
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            return None, None
        with path.open("rb") as handle:
            return handle.read(MAX_BYTES + 1), None
    except (FileNotFoundError, NotADirectoryError):
        return None, None
    except OSError as error:
        return None, str(error)


def text_of(path: Path) -> tuple[str | None, str | None]:
    """Return UTF-8 text of path, (None, None) when skipped, or (None, reason)."""
    raw, problem = raw_prefix(path)
    if raw is None:
        return None, problem
    if b"\x00" in raw[:BINARY_SNIFF_BYTES]:
        return None, None
    if len(raw) > MAX_BYTES:
        return None, f"exceeds {MAX_BYTES} bytes"
    try:
        return raw.decode("utf-8"), None
    except UnicodeDecodeError as error:
        return None, str(error)


def wrong_value(value: str, author: bool) -> bool:
    """Return whether one holder value names Lusoris and differs from the literal."""
    if not NAMES_HOLDER.search(value):
        return False
    if author:
        return value != HOLDER
    year = YEAR.match(value)
    return year is None or value[year.end():] != HOLDER


def spdx_toml_values(node: object) -> list[tuple[str, bool]]:
    """Return SPDX holder pairs from a string or a list of strings."""
    if isinstance(node, str):
        return [(node, False)]
    if isinstance(node, list):
        return [(item, False) for item in node if isinstance(item, str)]
    return []


def author_toml_values(items: list[object]) -> list[tuple[str, bool]]:
    """Return Cargo author holder pairs for string entries in an authors array."""
    return [(item, True) for item in items if isinstance(item, str)]


def push_toml_children(node: object, stack: list[tuple[str | None, object]]) -> None:
    """Push child table entries or container items onto stack in reverse order."""
    if isinstance(node, dict):
        stack.extend(reversed(node.items()))
    elif isinstance(node, list):
        stack.extend((None, item) for item in reversed(node) if isinstance(item, (dict, list)))


def step_toml_node(
    key: str | None,
    node: object,
    stack: list[tuple[str | None, object]],
    values: list[tuple[str, bool]],
) -> None:
    """Collect holder strings for a matched TOML key and push nested containers."""
    if key == TAG:
        values.extend(spdx_toml_values(node))
    elif key == "authors" and isinstance(node, list):
        values.extend(author_toml_values(node))
    push_toml_children(node, stack)


def toml_holder_values(document: dict[str, object]) -> list[tuple[str, bool]]:
    """Walk a parsed TOML document iteratively and return (value, is_author) pairs."""
    values: list[tuple[str, bool]] = []
    stack: list[tuple[str | None, object]] = [(None, document)]
    for _ in range(MAX_TOML_NODES):
        if not stack:
            break
        key, node = stack.pop()
        step_toml_node(key, node, stack, values)
    if stack:
        raise CheckError(f"TOML document exceeds {MAX_TOML_NODES} nodes")
    return values


# Only scan validated TOML. Match comments and strings whole so punctuation
# inside them cannot change the key/value context. A multiline closing run
# can include one or two extra quotes. Basic strings also escape quotes.
TOML_TOKEN = re.compile(
    r'#[^\n]*'
    r'|"""(?:[^"\\]|\\.|"(?!""))*+"{3,5}'
    r"|'''(?:[^']|'(?!''))*+'{3,5}"
    r'|"(?:[^"\\]|\\.)*+"'
    r"|'[^']*'"
    r'|\S',
    re.DOTALL,
)


def line_document(text: str) -> str:
    """Replace string values with quoted opening lines, preserving keys and structure."""
    parts: list[str] = []
    start = 0
    number = 1
    # Only array commas introduce another value. In a table header even
    # the first bracket opens a key, since it is outside a value position.
    arrays = [False]
    value_position = False
    for match in TOML_TOKEN.finditer(text):
        lexeme = match[0]
        if lexeme.startswith("#"):
            continue
        if value_position and lexeme.startswith(("'", '"')):
            number += text.count("\n", start, match.start())
            parts.extend((text[start:match.start()], f'"{number}"'))
            number += lexeme.count("\n")
            start = match.end()
        if lexeme in ("[", "{"):
            arrays.append(value_position and lexeme == "[")
        elif lexeme in ("]", "}"):
            arrays.pop()
        value_position = lexeme == "=" or (lexeme in ("[", ",") and arrays[-1])
    parts.append(text[start:])
    return "".join(parts)


def holder_lines(name: str, text: str) -> list[int]:
    """Let tomllib resolve dotted keys and table order identically in both walks."""
    try:
        locations = toml_holder_values(tomllib.loads(line_document(text)))
        return [int(number) for number, _ in locations]
    except (ValueError, IndexError) as error:
        raise CheckError(f"{name}: cannot locate TOML holder strings: {error}") from error


def header_value(line: str) -> str | None:
    """Return the first header's nonempty value, removing at most one comment closer."""
    _, marker, value = line.partition(TAG + ":")
    if not marker:
        return None
    value = value.strip()
    for closer in ("*/", "-->"):
        if value.endswith(closer):
            value = value.removesuffix(closer).rstrip()
            break
    return value or None


def header_findings(name: str, lines: list[str]) -> list[str]:
    """Return findings for wrong comment-header holder values across all lines."""
    found: list[str] = []
    for number, line in enumerate(lines, start=1):
        value = header_value(line)
        if value is not None and wrong_value(value, False):
            found.append(f"{name}:{number}: {value!r} is not {HOLDER!r}")
    return found


def toml_findings(name: str, text: str) -> tuple[list[str], str | None]:
    """Return wrong TOML holder findings, or an `invalid TOML` problem reason."""
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        return [], f"invalid TOML: {error}"
    values = toml_holder_values(document)
    wrong = [(index, value) for index, (value, author) in enumerate(values) if wrong_value(value, author)]
    if not wrong:
        return [], None
    numbers = holder_lines(name, text)
    if len(numbers) != len(values):
        raise CheckError(f"{name}: TOML holder and line counts differ")
    return [f"{name}:{numbers[index]}: {value!r} is not {HOLDER!r}" for index, value in wrong], None


def file_findings(name: str, text: str) -> tuple[list[str], str | None]:
    """Return wrong holder lines of one file and any TOML parse failure."""
    lines = text.splitlines()
    found = header_findings(name, lines)
    if not name.endswith(".toml"):
        return found, None
    toml_lines, problem = toml_findings(name, text)
    found.extend(toml_lines)
    return found, problem


def check_file(
    root: Path,
    name: str,
    excused: set[str],
    unused: set[str],
    found: list[str],
) -> bool:
    """Check one tracked path, append unexcused findings, and return whether read."""
    text, problem = text_of(root / name)
    if problem is not None:
        found.append(f"{name}: not checked: {problem}")
        return False
    if text is None:
        return False
    lines, toml_problem = file_findings(name, text)
    if toml_problem is not None:
        found.append(f"{name}: not checked: {toml_problem}")
    if lines:
        unused.discard(name)
        if name not in excused:
            found.extend(lines)
    return True


def check(root: Path, today: datetime.date | None = None) -> tuple[list[str], int]:
    """Return wrong holder lines without a live exception, unchecked files, and count read."""
    day = today or datetime.date.today()
    by_key, found = exceptions_check.load_entries(root, day)
    entries = exceptions_check.of_rule(by_key, RULE)
    unused = set(entries)
    excused = {path for path, expires in entries.items() if datetime.date.fromisoformat(expires) >= day}
    read = sum(check_file(root, name, excused, unused, found) for name in tracked(root))
    found.extend(
        f"exceptions.toml: the {RULE} entry for {path} excuses nothing"
        for path in sorted(unused)
    )
    return found, read


def copy_tree(root: Path, copy: Path) -> None:
    """Populate a scratch Git repository holding the tracked regular files of root."""
    for name in (*tracked(root),):
        source = root / name
        if source.is_file() and not source.is_symlink():
            target = copy / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
    init_index(copy)


def init_index(copy: Path) -> None:
    """Track all files in a fresh scratch repository."""
    for argv in (["init", "-q"], ["add", "-A"]):
        run_command(["git", *argv], copy, DEADLINE_SECONDS)


def plant(root: Path, edit: object) -> Path:
    """Create a scratch repository of root with edit applied and staged."""
    def with_index(copy: Path) -> None:
        """Apply the edit, then stage it so git ls-files lists a new file."""
        edit(copy)  # type: ignore[operator]
        run_command(["git", "add", "-A"], copy, DEADLINE_SECONDS)

    return planted(root, "holder-line-", copy_tree, with_index)


def new_file(name: str, content: str | bytes):
    """Return an edit function that writes one new text or binary file."""
    def edit(copy: Path) -> None:
        """Write the file into the copy, creating parent directories."""
        target = copy / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")

    return edit


REUSE_LIST = TAG + ' = [\n    "2026 Vectorize AI, Inc.",\n'

PLANTS = {
    "other address in a header": new_file("planted.py", "# " + TAG + ": 2026 Lusoris <lusoris@proton.me>\n"),
    "lower-case name in a header": new_file("planted.go", "// " + TAG + ": 2026 lusoris <lusoris@pm.me>\n"),
    "no year in a header": new_file("planted.sh", "# " + TAG + ": Lusoris <lusoris@pm.me>\n"),
    "other address in a REUSE.toml list": append_to(
        "REUSE.toml", '\n[[annotations]]\npath = ["planted/**"]\n' + REUSE_LIST
        + '    "2026 Lusoris <lusoris@proton.me>",\n]\nSPDX-License-Identifier = "MIT"\n'),
    "other address as a Cargo author": replace_in("Cargo.toml", 'authors = ["Lusoris <lusoris@pm.me>"]',
                                                  'authors = ["Lusoris <lusoris@proton.me>"]'),
    "other address in multiline Cargo authors": new_file(
        "planted/Cargo.toml",
        '[package]\nname = "planted"\n' + 'authors = [\n    "Lusoris <lusoris@proton.me>",\n]\n',
    ),
    "single-quoted SPDX value": new_file("planted.toml", TAG + " = '2026 lusoris <lusoris@pm.me>'\n"),
    "single-quoted Cargo author": new_file(
        "planted/Cargo.toml",
        "[package]\nname = 'planted'\n" + "authors = [\n    'Lusoris <lusoris@proton.me>',\n]\n",
    ),
    "quoted SPDX key": new_file(
        "planted.toml",
        f'"{TAG}" = "2026 Lusoris <lusoris@proton.me>"\n',
    ),
    "multiline basic string SPDX value": new_file(
        "planted.toml",
        f'{TAG} = """\n2026 Lusoris <lusoris@proton.me>"""\n',
    ),
    "multiline literal string SPDX value": new_file(
        "planted.toml",
        f"{TAG} = '''\n2026 lusoris <lusoris@pm.me>'''\n",
    ),
    "multiline author with bracket before wrong header": new_file(
        "planted.toml",
        'authors = [\n    """multi\n[line""",\n]\n'
        + f"# {TAG}: 2026 Lusoris <lusoris@proton.me>\n",
    ),
    "invalid TOML file": new_file("planted.toml", "broken = [\n"),
    "oversize file with a wrong holder": new_file(
        "planted.py",
        "# " + TAG + ": 2026 Lusoris <lusoris@proton.me>\n" + ("#" * MAX_BYTES) + "\n",
    ),
    "non-UTF-8 non-binary file": new_file(
        "planted.txt",
        b"# " + TAG.encode("ascii") + b": 2026 Lusoris <lusoris@pm.me>\n\xff\n",
    ),
}

LOOK_ALIKES = {
    "the literal in a header": new_file("planted.py", "# " + TAG + ": 2026 Lusoris <lusoris@pm.me>\n"),
    "a holder that is not Lusoris": new_file("planted.py", "# " + TAG + ": 2025 Vectorize AI, Inc.\n"),
    "a year range": new_file("planted.py", "# " + TAG + ": 2025-2026 Lusoris <lusoris@pm.me>\n"),
    "inline-table authors": new_file(
        "planted/pyproject.toml",
        '[project]\n'
        + 'authors = [{ name = "Lusoris", email = "lusoris@pm.me" }]\n'
        + '[tool.other]\n'
        + 'authors = [\n    { name = "Lusoris", email = "lusoris@pm.me" },\n]\n',
    ),
    'TOML multiline string with 100000 \\" pairs': new_file(
        "planted.toml",
        'authors = [\n    """\n' + (r'\"' * 100_000) + '\n""",\n]\n',
    ),
    "binary file with a wrong holder": new_file(
        "planted.bin",
        b"\x00lusoris\n# " + TAG.encode("ascii") + b": 2026 lusoris <lusoris@proton.me>\n",
    ),
}


def not_checked_failures(root: Path) -> list[str]:
    """Require unchecked-file plants to report `not checked` findings."""
    failures: list[str] = []
    for label, prefix in (
        ("oversize file with a wrong holder", "planted.py: not checked: "),
        ("non-UTF-8 non-binary file", "planted.txt: not checked: "),
        ("invalid TOML file", "planted.toml: not checked: invalid TOML: "),
    ):
        copy = plant(root, PLANTS[label])
        try:
            found = check(copy)[0]
            if not any(line.startswith(prefix) for line in found):
                failures.append(f"{label}: expected `{prefix}...`, got {found}")
        finally:
            shutil.rmtree(copy, ignore_errors=True)
    return failures


def location_failures() -> list[str]:
    """Require each finding to name its own opening quote in document walk order."""
    cases = {
        "equal authors": ('authors = [\n"lusoris",\n"lusoris",\n]', [2, 3]),
        "escaped author": ('[package]\nauthors = ["lusoris \\u003cx@y\\u003e"]', [2]),
        "unrelated strings": (
            'name = "lusoris"\n"lusoris" = 1\n# "lusoris"\nauthors = [\'lusoris\']', [4],
        ),
        "multiline holders": (
            f'{TAG} = [\n"""\nlusoris""",\n' + "'''\nlusoris''']",
            [2, 4],
        ),
        "nested and reordered tables": (
            'a.name = "lusoris"\nb = { "authors" = ["lusoris"] }\n'
            '[[a."items"]]\nauthors = ["lusoris"]\n[[a.items]]\nauthors = ["lusoris"]',
            [4, 6, 2],
        ),
    }
    failures: list[str] = []
    for label, (text, expected) in cases.items():
        found, problem = file_findings("planted.toml", text)
        actual = [int(line.split(":", 2)[1]) for line in found]
        if problem or actual != expected:
            failures.append(f"{label}: expected lines {expected}, got {problem or actual}")
    return failures


def large_toml_failures() -> list[str]:
    """Require all 16,000 distinct wrong authors to be located within five seconds."""
    count = 16_000
    text = "authors = [\n" + "".join(f'"lusoris \\u003c{i}@example.org>",\n' for i in range(count)) + "]"
    start = time.perf_counter()
    found, problem = file_findings("large.toml", text)
    elapsed = time.perf_counter() - start
    if problem or len(found) != count or elapsed >= 5:
        return [f"large TOML: {problem or len(found)} findings in {elapsed:.3f}s, expected {count} in <5s"]
    for number, line in enumerate(found, start=2):
        if not line.startswith(f"large.toml:{number}: "):
            return [f"large TOML: expected line {number}, got {line}"]
    return []


def header_failures() -> list[str]:
    """Check long whitespace runs, line numbers and both block-comment closers."""
    wrong = "2026 Lusoris <lusoris@proton.me>"
    # Interior whitespace cannot be consumed as leading padding.
    spaced = "2026" + " " * 3_000 + "Lusoris"
    lines = [
        f"/* {TAG}: 2026 {HOLDER} */  ",
        f"/* {TAG}: {wrong} */  ",
        f"<!-- {TAG}: 2026 {HOLDER} -->  ",
        f"<!-- {TAG}: {wrong} -->  ",
        f"# {TAG}:" + " " * 200_000 + wrong,
        f"# {TAG}: {spaced}",
        f"/* {TAG}: 2026 {HOLDER} --> */",
    ]
    start = time.perf_counter()
    found = header_findings("headers.txt", lines)
    elapsed = time.perf_counter() - start
    expected = [(2, wrong), (4, wrong), (5, wrong), (6, spaced), (7, f"2026 {HOLDER} -->")]
    if found != [f"headers.txt:{number}: {value!r} is not {HOLDER!r}" for number, value in expected]:
        return [f"headers: expected wrong holders on lines 2, 4, 5, 6 and 7, got {found!r:.300}"]
    if elapsed >= 5:
        return [f"headers: took {elapsed:.3f}s, expected <5s"]
    if any(header_value(f"{TAG}:  {suffix}  ") is not None for suffix in ("", "*/", "-->")):
        return ["headers: empty value treated as a holder"]
    return []


def exception_failures() -> list[str]:
    """Check an exception on its last day and after expiry, before and after correction."""
    end = datetime.date(2026, 6, 1)
    expired = end + datetime.timedelta(days=1)
    wrong = "2026 Lusoris <lusoris@proton.me>"
    finding = f"planted.py:1: {wrong!r} is not {HOLDER!r}"
    unused = f"exceptions.toml: the {RULE} entry for planted.py excuses nothing"
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as directory:
        copy = Path(directory)
        entry = f'[[exception]]\nrule = "{RULE}"\npath = "planted.py"\nreason = "planted"\nexpires = "{end}"\n'
        new_file("exceptions.toml", entry)(copy)
        (copy / "planted.py").touch()
        init_index(copy)
        for day, value, expected in (
            (end, wrong, []),
            (expired, wrong, [finding]),
            (expired, f"2026 {HOLDER}", [unused]),
            (end, f"2026 {HOLDER}", [unused]),
        ):
            new_file("planted.py", f"# {TAG}: {value}\n")(copy)
            found, _ = check(copy, today=day)
            if found != expected:
                failures.append(f"holder exception on {day}: expected {expected}, got {found}")
    return failures


def cleanup_failures() -> list[str]:
    """Require failed copies and edits to leave no scratch tree and preserve the error."""
    failures: list[str] = []
    for stage in ("copy", "edit"):
        error = CheckError(f"failed {stage}")
        copy_fn = mock.Mock(side_effect=error if stage == "copy" else None)
        edit = mock.Mock(side_effect=error if stage == "edit" else None)
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(tempfile, "tempdir", directory):
            root = Path(directory)
            try:
                planted(root, "holder-line-", copy_fn, edit)
            except CheckError as caught:
                if caught is not error:
                    failures.append(f"{stage}: replaced the original error")
            else:
                failures.append(f"{stage}: swallowed the original error")
            if any(root.iterdir()):
                failures.append(f"{stage}: leaked a scratch directory")
    return failures


def selftest(root: Path) -> list[str]:
    """Run all planted negative cases and look-alikes and return any failures."""
    failures = run_selftest(root, check, plant, PLANTS, LOOK_ALIKES)
    failures.extend(not_checked_failures(root))
    failures.extend(location_failures())
    failures.extend(large_toml_failures())
    failures.extend(exception_failures())
    failures.extend(cleanup_failures())
    failures.extend(header_failures())
    return failures


def main() -> int:
    """Run check or selftest and return the exit status."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("check", "selftest"))
    parser.add_argument("--root", type=Path, default=Path.cwd())
    args = parser.parse_args()
    try:
        if args.command == "selftest":
            found = selftest(args.root)
            detail = f"{len(PLANTS)} plants refused, {len(LOOK_ALIKES)} look-alikes held"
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
