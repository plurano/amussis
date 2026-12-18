#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
# SPDX-License-Identifier: EUPL-1.2
"""Exercise the lock bounds check against stubbed pip reports."""

from __future__ import annotations

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import lock_bounds
import toolkit

CLEAN = "No broken requirements found.\n"
MCP = "semgrep 1.188.0 has requirement mcp==1.29.0, but you have mcp 1.30.0."
OTHER = "client 2 has requirement lib>=3, but you have lib 2."
VIA = "    # via\n    #   --override overrides.txt\n"
LOCK = "mcp==1.30.0\n" + VIA
BOTH = LOCK + "lib==2\n" + VIA
UNUSED = "FAIL: unused override for lib: delete it from the overrides file and relock\n"


class LockBoundsTests(unittest.TestCase):
    """Run the command line with a real lock and no child process."""

    def setUp(self) -> None:
        """Create a scratch lock path and stub the child process."""
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / "requirements.txt"
        self.run_stub = self.enterContext(patch("toolkit.subprocess.run"))

    def invoke(self, lock: str | None, code: int, output: str, stderr: str = "") -> tuple[int, str]:
        """Capture the exit status and diagnostics from the command line."""
        if lock is not None:
            self.path.write_bytes(lock.encode("utf-8"))
        self.run_stub.return_value = SimpleNamespace(returncode=code, stdout=output, stderr=stderr)
        errors = io.StringIO()
        argv = ["lock_bounds.py", "env/python", str(self.path)]
        with patch.object(sys, "argv", argv), redirect_stderr(errors), redirect_stdout(io.StringIO()):
            status = lock_bounds.main()
        return status, errors.getvalue()

    def test_declared_conflict(self) -> None:
        """A conflict uv marked as overridden holds, and pip check runs once with a deadline."""
        self.assertEqual(self.invoke(LOCK, 1, MCP + "\n"), (0, ""))
        self.run_stub.assert_called_once()
        self.assertEqual(self.run_stub.call_args.args[0], ["env/python", "-m", "pip", "check"])
        self.assertGreater(self.run_stub.call_args.kwargs["timeout"], 0)

    def test_committed_lock(self) -> None:
        """The committed semgrep lock marks mcp and wcmatch as its overrides."""
        path = Path(__file__).parent / "semgrep/requirements.txt"
        self.assertEqual(lock_bounds.declared_names(path), {"mcp", "wcmatch"})

    def test_only_exact_annotations_declare_an_override(self) -> None:
        """A comment that only resembles uv's annotation declares nothing."""
        for comment in ["    # via override", "    #   --override ", "    # via --override file",
                        "# note\u2028    #   --override file", "    #   --override\u00a0file"]:
            with self.subTest(comment=comment):
                lock = f"mcp==1\n{comment}\n"
                self.assertEqual(self.invoke(lock, 0, CLEAN), (0, ""))
                self.assertEqual(self.invoke(lock, 1, MCP), (1, f"FAIL: {MCP}\n"))

    def test_annotation_belongs_to_last_pin(self) -> None:
        """An annotation marks the pin above it and no other."""
        lock = "mcp==1\nlib==2\n" + VIA + "next==3\n"
        self.assertEqual(self.invoke(lock, 1, f"{MCP}\n{OTHER}"), (1, f"FAIL: {MCP}\n"))

    def test_normalization_and_opaque_requirement_text(self) -> None:
        """Spelling, line ends, extras, bounds and markers do not change the match."""
        lock = ("MY--Lib==2 ; os_name == 'nt' \\\n    --hash=sha256:abc\n" + VIA).replace("\n", "\r\n")
        first = 'pkg 1 has requirement My._Lib[x]===custom; python_version >= "3.10", but you have my-lib 2.'
        second = "pkg 2 has requirement my_lib!=2,>=1, but you have MY.LIB 2."
        self.assertEqual(self.invoke(lock, 1, f"{first}\n{second}\n"), (0, ""))

    def test_missing_unknown_and_mismatched_names(self) -> None:
        """Missing packages, unknown lines and differing names are each reported."""
        bad = [
            "client 2 requires mcp, which is not installed.",
            "unrecognized output",
            "client 2 has requirement mcp==1, but you have lib 2.",
            "client 2 has requirement mcp-extra==1, but you have mcp 2.",
            MCP + " trailing text",
        ]
        report = "\n".join([MCP, OTHER, *bad])
        self.assertEqual(self.invoke(BOTH, 1, report), (1, "".join(f"FAIL: {line}\n" for line in bad)))

    def test_unused_override(self) -> None:
        """A marked pin that breaks no bound is reported for removal."""
        self.assertEqual(self.invoke("lib==2\n" + VIA, 0, CLEAN), (1, UNUSED))
        self.assertEqual(self.invoke(BOTH, 1, MCP), (1, UNUSED))
        self.assertEqual(self.invoke(BOTH, 1, f"{MCP}\n{OTHER}"), (0, ""))

    def test_stderr_never_counts_as_a_conflict(self) -> None:
        """A conflict line on stderr is refused and uses no override."""
        self.assertEqual(self.invoke(BOTH, 1, MCP, OTHER), (1, UNUSED + f"FAIL: {OTHER}\n"))
        self.assertEqual(self.invoke("lib==2", 0, CLEAN, "warning\n")[0], 2)

    def test_missing_pin_or_misplaced_annotation_stops_before_pip(self) -> None:
        """An unreadable or malformed lock exits 2 before pip runs."""
        for lock in [None, "", "# header\n  mcp==1\n", "mcp==\n", VIA + "mcp==1\n"]:
            with self.subTest(lock=lock):
                status, errors = self.invoke(lock, 1, MCP)
                self.assertEqual(status, 2)
                self.assertIn(str(self.path), errors)
        self.run_stub.assert_not_called()

    def test_broken_pip_or_inconsistent_report(self) -> None:
        """A failed pip or a report that contradicts its exit code exits 2."""
        for code, output, stderr in [(2, MCP, ""), (1, "", "No module named pip"), (1, "", ""),
                                     (0, "", ""), (0, MCP, ""), (0, CLEAN + "extra", "")]:
            with self.subTest(code=code, output=output, stderr=stderr):
                status, errors = self.invoke(LOCK, code, output, stderr)
                self.assertEqual(status, 2)
                self.assertIn("ERROR:", errors)

    def test_missing_interpreter_or_timeout(self) -> None:
        """A missing interpreter or an expired deadline exits 2."""
        for error in [FileNotFoundError("missing"), toolkit.subprocess.TimeoutExpired("pip", 60)]:
            with self.subTest(error=error):
                self.run_stub.side_effect = error
                status, errors = self.invoke(LOCK, 1, MCP)
                self.assertEqual(status, 2)
                self.assertIn("could not run", errors)


class RunCommandTests(unittest.TestCase):
    """Only callers that request exit 1 may inspect its report."""

    def test_allowed_exit_codes(self) -> None:
        """Exit 1 passes only when the caller allows it; exit 2 never does here."""
        with patch("toolkit.subprocess.run") as run:
            run.return_value = SimpleNamespace(returncode=1, stdout=MCP, stderr="")
            with self.assertRaisesRegex(toolkit.CheckError, "exited 1"):
                toolkit.run_command(["stub"], Path(), 60)
            result = toolkit.run_command(["stub"], Path(), 60, allowed_exit_codes=(0, 1))
            self.assertIs(result, run.return_value)
            run.return_value = SimpleNamespace(returncode=2, stdout="", stderr="failed")
            with self.assertRaisesRegex(toolkit.CheckError, "exited 2"):
                toolkit.run_command(["stub"], Path(), 60, allowed_exit_codes=(0, 1))


if __name__ == "__main__":
    unittest.main()
