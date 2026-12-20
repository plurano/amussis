#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
# SPDX-License-Identifier: EUPL-1.2
"""Unit tests for tools/override_check.py override judging and CLI handling."""

from __future__ import annotations

import contextlib
import io
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import override_check as subject
from toolkit import CheckError

MCP_CONFLICT = "semgrep 1.188.0 has requirement mcp==1.29.0, but you have mcp 1.30.0."
WCMATCH_CONFLICT = "semgrep 1.188.0 has requirement wcmatch~=8.3, but you have wcmatch 13.0.2."
REAL_OVERRIDES = [
    "# SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>",
    "",
    "mcp>=1.30.0,<2",
    "wcmatch>=11.2",
]
REAL_INSTALLED = {"mcp": "1.30.0", "wcmatch": "13.0.2", "semgrep": "1.188.0"}


class PackagingUnavailableTests(unittest.TestCase):
    """Verify fail-closed exit status 2 when packaging is unavailable."""

    def test_missing_packaging_raises_and_exits_two(self) -> None:
        """Without packaging, judge raises CheckError and main exits 2."""
        stderr = io.StringIO()
        with mock.patch.object(subject, "HAVE_PACKAGING", False):
            with self.assertRaises(CheckError):
                subject.judge([], [], {})
            with (
                mock.patch.object(sys, "argv", ["override_check.py", "check", "missing.txt"]),
                contextlib.redirect_stderr(stderr),
            ):
                self.assertEqual(subject.main(), 2)
        self.assertIn("ERROR: packaging is required", stderr.getvalue())


@unittest.skipUnless(subject.HAVE_PACKAGING, "packaging is not installed in runner python")
class JudgeTests(unittest.TestCase):
    """Positive, negative and boundary tests for pure override judging."""

    def test_accepts_both_real_semgrep_overrides(self) -> None:
        """Both real semgrep conflict lines are accepted under overrides.txt."""
        lines = [MCP_CONFLICT, WCMATCH_CONFLICT]
        accepted, refused = subject.judge(lines, REAL_OVERRIDES, REAL_INSTALLED)
        self.assertEqual(accepted, lines)
        self.assertEqual(refused, [])

    def test_normalizes_package_names_across_sources(self) -> None:
        """PEP 503 equivalent spellings match across overrides, pip check and metadata."""
        line = "app 1.0.0 has requirement my-pkg==1.0.0, but you have my.pkg 2.1.0."
        accepted, refused = subject.judge([line], ["My_Pkg>=2.0,<3"], {"MY-PKG": "2.1.0"})
        self.assertEqual(accepted, [line])
        self.assertEqual(refused, [])

    def test_refuses_other_package_conflict(self) -> None:
        """A conflict on a package absent from overrides.txt is refused."""
        other = "semgrep 1.188.0 has requirement click~=8.1.8, but you have click 9.0.0."
        installed = {**REAL_INSTALLED, "click": "9.0.0"}
        accepted, refused = subject.judge(
            [MCP_CONFLICT, WCMATCH_CONFLICT, other], REAL_OVERRIDES, installed
        )
        self.assertEqual(accepted, [MCP_CONFLICT, WCMATCH_CONFLICT])
        self.assertEqual(refused, [other])

    def test_refuses_missing_requirement_lines(self) -> None:
        """Missing-dependency lines are refused even when overrides name that package."""
        cases = (
            "semgrep 1.188.0 has requirement mcp==1.29.0, which is not installed.",
            "semgrep 1.188.0 requires mcp==1.29.0, which is not installed.",
            "semgrep 1.188.0 is not supported on this platform",
            "semgrep 1.188.0 has requirement other==1.0, but you have mcp 1.30.0.",
        )
        for line in cases:
            with self.subTest(line=line):
                accepted, refused = subject.judge([line], ["mcp>=1.30.0,<2"], {"mcp": "1.30.0"})
                self.assertEqual(accepted, [])
                self.assertIn(line, refused)

    def test_refuses_installed_version_outside_override_specifier(self) -> None:
        """Installed versions above, below, prerelease or mismatched are refused."""
        cases = (
            ("semgrep 1.188.0 has requirement mcp==1.29.0, but you have mcp 2.0.0.", {"mcp": "2.0.0"}),
            ("semgrep 1.188.0 has requirement mcp==1.29.0, but you have mcp 1.28.0.", {"mcp": "1.28.0"}),
            ("semgrep 1.188.0 has requirement mcp==1.29.0, but you have mcp 1.31.0rc1.", {"mcp": "1.31.0rc1"}),
            (MCP_CONFLICT, {"mcp": "1.29.0"}),
            (MCP_CONFLICT, {}),
        )
        for line, installed in cases:
            with self.subTest(line=line, installed=installed):
                accepted, refused = subject.judge([line], ["mcp>=1.30.0,<2"], installed)
                self.assertEqual(accepted, [])
                self.assertEqual(refused, [line])

    def test_refuses_stale_override_matching_no_conflict(self) -> None:
        """An override whose package no longer appears in pip check fails as stale."""
        accepted, refused = subject.judge([MCP_CONFLICT], REAL_OVERRIDES, REAL_INSTALLED)
        self.assertEqual(accepted, [MCP_CONFLICT])
        self.assertEqual(refused, ["stale override matched no pip check conflict: wcmatch>=11.2"])

    def test_empty_pip_check_with_no_overrides_passes(self) -> None:
        """Empty or clean pip check output with no active overrides passes cleanly."""
        self.assertEqual(subject.judge([], ["# comment only", ""], {}), ([], []))
        self.assertEqual(
            subject.judge(["No broken requirements found."], ["foo>=1.0; python_version < '3.0'"], {}),
            ([], []),
        )

    def test_invalid_override_definitions_raise_check_error(self) -> None:
        """Malformed, specifier-less or duplicate overrides raise CheckError."""
        for bad in (["not a valid === ??? req"], ["mcp"], ["mcp>=1.30.0", "MCP>=1.31.0"]):
            with self.subTest(bad=bad), self.assertRaises(CheckError):
                subject.judge([], bad, {})
        with self.assertRaises(CheckError):
            subject.judge([], [], {"mcp": "not-a-pep440-version"})


@unittest.skipUnless(subject.HAVE_PACKAGING, "packaging is not installed in runner python")
class CliAndSubprocessTests(unittest.TestCase):
    """Verify subprocess handling and main() exit codes and output formatting."""

    def run_main_with_file(
        self, overrides_text: str, pip_lines: list[str], installed: dict[str, str]
    ) -> tuple[int, str, str]:
        """Execute main() against a temporary overrides file and return (code, out, err)."""
        stdout = io.StringIO()
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="override-check-") as temp_dir:
            path = Path(temp_dir) / "overrides.txt"
            path.write_text(overrides_text, encoding="utf-8")
            with (
                mock.patch.object(subject, "run_pip_check", return_value=pip_lines),
                mock.patch.object(subject, "installed_distributions", return_value=installed),
                mock.patch.object(sys, "argv", ["override_check.py", "check", str(path)]),
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
            ):
                code = subject.main()
        return code, stdout.getvalue(), stderr.getvalue()

    def test_main_prints_accepted_and_exits_zero(self) -> None:
        """Accepted lines print with 'accepted by override:' prefix and exit 0."""
        code, out, err = self.run_main_with_file(
            "\n".join(REAL_OVERRIDES) + "\n",
            [MCP_CONFLICT, WCMATCH_CONFLICT],
            REAL_INSTALLED,
        )
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(
            out.splitlines(),
            [f"accepted by override: {MCP_CONFLICT}", f"accepted by override: {WCMATCH_CONFLICT}"],
        )

    def test_main_prints_fail_and_exits_one(self) -> None:
        """Refused lines or stale overrides print with 'FAIL:' prefix and exit 1."""
        code, out, err = self.run_main_with_file(
            "\n".join(REAL_OVERRIDES) + "\n",
            [MCP_CONFLICT],
            REAL_INSTALLED,
        )
        self.assertEqual(code, 1)
        self.assertEqual(out.splitlines(), [f"accepted by override: {MCP_CONFLICT}"])
        self.assertEqual(err.splitlines(), ["FAIL: stale override matched no pip check conflict: wcmatch>=11.2"])

    def test_run_pip_check_handles_clean_conflict_and_errors(self) -> None:
        """run_pip_check distinguishes clean exit 0, conflict exit 1 and operational errors."""
        with mock.patch.object(subject.subprocess, "run") as run:
            run.return_value = types.SimpleNamespace(
                returncode=0, stdout="No broken requirements found.\n", stderr=""
            )
            self.assertEqual(subject.run_pip_check(), [])
            self.assertEqual(run.call_args.kwargs.get("timeout"), subject.DEADLINE_SECONDS)

            run.return_value = types.SimpleNamespace(
                returncode=1, stdout=f"{MCP_CONFLICT}\n", stderr=""
            )
            self.assertEqual(subject.run_pip_check(), [MCP_CONFLICT])

            for bad in (
                types.SimpleNamespace(returncode=1, stdout="", stderr="WARNING: Error parsing dependencies of x"),
                types.SimpleNamespace(returncode=1, stdout=f"{MCP_CONFLICT}\n", stderr="Error parsing dependencies"),
                types.SimpleNamespace(returncode=2, stdout="", stderr="pip error"),
            ):
                run.return_value = bad
                with self.assertRaises(CheckError):
                    subject.run_pip_check()

            run.side_effect = subprocess.TimeoutExpired(["python", "-m", "pip", "check"], 120)
            with self.assertRaises(CheckError):
                subject.run_pip_check()


if __name__ == "__main__":
    unittest.main()
