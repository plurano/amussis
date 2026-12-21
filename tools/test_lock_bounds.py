#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
# SPDX-License-Identifier: EUPL-1.2
"""Exercise the lock bounds check against stubbed pip reports."""

from __future__ import annotations

import contextlib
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
VIA = "    # via\n    #   --override @POLICY@\n"
LOCK = "mcp==1.30.0\n" + VIA
BOTH = LOCK + "lib==2\n" + VIA
CONDITIONAL = "lib==2 ; sys_platform == 'win32' \\\n    --hash=sha256:abc\n" + VIA
UNUSED = "FAIL: unused override for lib: delete it from the overrides file and relock\n"


class LockBoundsTests(unittest.TestCase):
    """Run the command line with a real lock and no child process."""

    def setUp(self) -> None:
        """Create a scratch lock path and stub the child process."""
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / "requirements.txt"
        self.policy = Path(scratch.name) / "overrides.txt"
        self.run_stub = self.enterContext(patch("toolkit.subprocess.run"))

    def invoke(self, lock: str | None, code: int, output: str, stderr: str = "",
               policy: str | None = "mcp>=1.30,<2\nlib\nmy-lib\n", *, listing: str | None = None) -> tuple[int, str]:
        """Capture the exit status and diagnostics; the policy declares the overrides the lock may mark."""
        if lock is not None:
            self.path.write_bytes(lock.replace("@POLICY@", str(self.policy)).encode("utf-8"))
        if policy is not None:
            self.policy.write_text(policy, encoding="utf-8")
        self.run_stub.return_value = SimpleNamespace(returncode=code, stdout=output, stderr=stderr)
        if listing is not None:
            listed = SimpleNamespace(returncode=0, stdout=listing, stderr="")
            self.run_stub.side_effect = [self.run_stub.return_value, listed]
        errors = io.StringIO()
        self.stdout = io.StringIO()
        argv = ["lock_bounds.py", "env/python", str(self.path), str(self.policy)]
        with patch.object(sys, "argv", argv), redirect_stderr(errors), redirect_stdout(self.stdout):
            status = lock_bounds.main()
        self.run_stub.side_effect = None
        return status, errors.getvalue()

    def test_declared_conflict(self) -> None:
        """A conflict uv marked as overridden holds, and pip check runs once with a deadline."""
        self.assertEqual(self.invoke(LOCK, 1, MCP + "\n", policy="mcp>=1.30,<2\n"), (0, ""))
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
                self.assertEqual(self.invoke(lock, 0, CLEAN, policy=""), (0, ""))
                self.assertEqual(self.invoke(lock, 1, MCP, policy=""), (1, f"FAIL: {MCP}\n"))

    def test_annotation_belongs_to_last_pin(self) -> None:
        """An annotation marks the pin above it and no other."""
        lock = "mcp==1\nlib==2\n" + VIA + "next==3\n"
        self.assertEqual(self.invoke(lock, 1, f"{MCP}\n{OTHER}", policy="lib\n"), (1, f"FAIL: {MCP}\n"))

    def test_normalization_and_opaque_requirement_text(self) -> None:
        """Spelling, line ends, extras, bounds and markers do not change the match."""
        lock = ("MY--Lib==2 ; os_name == 'nt' \\\n    --hash=sha256:abc\n" + VIA).replace("\n", "\r\n")
        first = 'pkg 1 has requirement My._Lib[x]===custom; python_version >= "3.10", but you have my-lib 2.'
        second = "pkg 2 has requirement my_lib!=2,>=1, but you have MY.LIB 2."
        self.assertEqual(self.invoke(lock, 1, f"{first}\n{second}\n", policy="My_Lib>=2\n"), (0, ""))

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
        self.assertEqual(self.invoke(BOTH, 1, report, policy="mcp\nlib\n"),
                         (1, "".join(f"FAIL: {line}\n" for line in bad)))

    def test_unused_override(self) -> None:
        """A marked pin that breaks no bound is reported for removal."""
        self.assertEqual(self.invoke("lib==2\n" + VIA, 0, CLEAN, policy="lib\n"), (1, UNUSED))
        self.run_stub.assert_called_once()
        self.assertEqual(self.invoke(BOTH, 1, MCP, policy="mcp\nlib\n"), (1, UNUSED))
        self.assertEqual(self.invoke(BOTH, 1, f"{MCP}\n{OTHER}", policy="mcp\nlib\n"), (0, ""))

    def test_absent_conditional_override(self) -> None:
        """A conditional package absent from this interpreter skips the unused check with a reason."""
        self.assertEqual(self.invoke(CONDITIONAL, 0, CLEAN, policy="lib\n", listing="[]"), (0, ""))
        self.assertEqual(self.stdout.getvalue().splitlines(),
                         ["SKIP: unused override check for lib (conditional pins only, package not installed)",
                          f"PASS: lock bounds match {self.path}"])
        self.assertEqual(self.run_stub.call_args.args[0], ["env/python", "-m", "pip", "list", "--format=json"])
        self.assertGreater(self.run_stub.call_args.kwargs["timeout"], 0)

    def test_installed_conditional_override(self) -> None:
        """An installed package still needs a conflict, regardless of spelling or installed version."""
        listing = '[{"name": "LIB", "version": "3"}]'
        self.assertEqual(self.invoke(CONDITIONAL, 0, CLEAN, policy="lib\n", listing=listing), (1, UNUSED))

    def test_conditional_overrides_share_one_listing(self) -> None:
        """A used override and an absent package leave only the installed unused name to report."""
        lock = LOCK + CONDITIONAL + CONDITIONAL.replace("lib==", "my-lib==")
        status, errors = self.invoke(lock, 1, MCP, listing='[{"name": "My_Lib", "version": "2"}]')
        self.assertEqual((status, errors), (1, UNUSED.replace("for lib", "for my-lib")))
        self.assertIn("for lib", self.stdout.getvalue())
        self.assertEqual(self.run_stub.call_count, 2)

    def test_any_unconditional_mark_requires_a_conflict(self) -> None:
        """One unconditional marked pin suffices in either row order."""
        plain = "LIB==3 \\\n    --hash=sha256:def\n" + VIA
        for lock in [plain + CONDITIONAL, CONDITIONAL + plain]:
            with self.subTest(lock=lock):
                self.run_stub.reset_mock()
                self.assertEqual(self.invoke(lock, 0, CLEAN, policy="lib\n"), (1, UNUSED))
                self.run_stub.assert_called_once()

    def test_malformed_pip_list(self) -> None:
        """Invalid JSON or malformed package entries cannot establish absence."""
        for listing in ["invalid", "{}", "[null]", "[{}]", '[{"name": 1}]', '[{"name": "", "version": "2"}]',
                        '[{"name": "lib", "version": null}]']:
            with self.subTest(listing=listing):
                status, errors = self.invoke(CONDITIONAL, 0, CLEAN, policy="lib\n", listing=listing)
                self.assertEqual(status, 2)
                self.assertIn("pip list", errors)

    def test_stderr_never_counts_as_a_conflict(self) -> None:
        """A conflict line on stderr is refused and uses no override."""
        self.assertEqual(self.invoke(BOTH, 1, MCP, OTHER, policy="mcp\nlib\n"), (1, UNUSED + f"FAIL: {OTHER}\n"))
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

    def test_committed_lock_holds_to_its_policy(self) -> None:
        """The committed lock marks exactly what the committed overrides file declares, inside its bounds."""
        root = Path(__file__).resolve().parent.parent
        with contextlib.chdir(root):
            marked, notes = lock_bounds.marked_pins(root / "tools/semgrep/requirements.txt")
            self.assertEqual(lock_bounds.policy_findings(marked, notes, "tools/semgrep/overrides.txt"), [])
            self.assertIn('tools/lock_bounds.py "$bin/python" tools/semgrep/requirements.txt tools/semgrep/overrides.txt',
                          (root / ".github/workflows/ci.yml").read_text(encoding="utf-8"))

    def test_mark_without_declared_override(self) -> None:
        """A mark the overrides file does not declare waives nothing."""
        status, errors = self.invoke(BOTH, 1, f"{MCP}\n{OTHER}", policy="mcp>=1.30,<2\n")
        self.assertEqual(status, 1)
        self.assertIn("lib is marked as overridden", errors)

    def test_declared_override_without_mark(self) -> None:
        """An override the lock does not mark asks for a relock."""
        status, errors = self.invoke(LOCK, 1, MCP, policy="mcp>=1.30,<2\nlib\n")
        self.assertEqual((status, errors), (1, f"FAIL: {self.policy} declares an override for lib that the lock "
                                               "does not mark: relock\n"))

    def test_pin_inside_and_outside_bounds(self) -> None:
        """mcp==1.30.0 holds on each edge of its bounds and fails one step past them."""
        for bounds, held in [(">=1.30,<2", True), (">=1.30.0", True), ("<=1.30", True), ("==1.30", True),
                             ("!=1.29", True), (">1.30", False), ("<1.30", False), (">=1.31,<2", False),
                             ("!=1.30.0", False), (">=1,<1.30", False)]:
            with self.subTest(bounds=bounds):
                status, errors = self.invoke(LOCK, 1, MCP, policy=f"mcp{bounds}\n")
                self.assertEqual(status, 0 if held else 1)
                self.assertEqual("lies outside the bounds" in errors, not held)

    def test_annotation_naming_another_file(self) -> None:
        """Every annotation must name the overrides file the caller gives, a second one on a pin included."""
        for lock in [LOCK + "lib==2\n    # via\n    #   --override other.txt\n",
                     BOTH + "    #   --override other.txt\n",
                     "mcp==1.30.0\n    # via\n    #   --override other.txt\n    #   --override @POLICY@\n"]:
            with self.subTest(lock=lock):
                status, errors = self.invoke(lock, 1, f"{MCP}\n{OTHER}", policy="mcp\nlib\n")
                self.assertEqual(status, 1)
                self.assertIn(f"names other.txt, not {self.policy}", errors)

    def test_policy_checked_without_marks(self) -> None:
        """A lock with no marks still needs an overrides file that declares none."""
        self.assertEqual(self.invoke("mcp==1\n", 0, CLEAN, policy="# none\n"), (0, ""))
        self.assertEqual(self.invoke("mcp==1\n", 0, CLEAN, policy="lib\n"),
                         (1, f"FAIL: {self.policy} declares an override for lib that the lock does not mark: relock\n"))

    def test_conflict_needs_the_marked_version(self) -> None:
        """A conflict on a marked name waives nothing when pip reports another installed version."""
        other_version = "semgrep 1.188.0 has requirement mcp==1.29.0, but you have mcp 1.31.0."
        status, errors = self.invoke(LOCK, 1, other_version, policy="mcp>=1.30,<2\n")
        self.assertEqual(status, 1)
        self.assertIn(f"FAIL: {other_version}", errors)

    def test_every_marker_specific_pin_is_checked(self) -> None:
        """Two marked pins of one name under different markers are each held to the bounds."""
        lock = ("mcp==1.29.0 ; python_version < '3.14'\n" + VIA
                + "mcp==1.30.0 ; python_version >= '3.14'\n" + VIA)
        status, errors = self.invoke(lock, 1, MCP, policy="mcp>=1.30,<2\n")
        self.assertEqual(status, 1)
        self.assertIn("mcp==1.29.0 lies outside the bounds", errors)
        held = lock.replace("1.29.0", "1.31.0")
        self.assertEqual(self.invoke(held, 1, MCP, policy="mcp>=1.30,<2\n"), (0, ""))

    def test_oversized_release_number(self) -> None:
        """A release number longer than the bound exits 2 instead of raising from int()."""
        lock = "mcp==" + "9" * 5000 + "\n" + VIA
        self.assertEqual(self.invoke(lock, 1, MCP, policy="mcp>=1.30\n")[0], 2)
        self.assertEqual(self.invoke(LOCK, 1, MCP, policy="mcp>=" + "1" * 65 + "\n")[0], 2)

    def test_unreadable_or_unlisted_policy_stops_before_pip(self) -> None:
        """An overrides line outside the allow-list, a second entry or a missing file exits 2."""
        for policy in ["mcp @ https://example.invalid/mcp.whl\n", "mcp>=1.30.0rc1\n", "mcp~=1.30\n",
                       "mcp; os_name == 'nt'\n", "mcp[cli]>=1\n", "mcp\nMCP>=1\n", "-r other.txt\n",
                       "mcp>=1,\n", "mcp>=1,,<2\n", "mcp=1\n", ">=1\n"]:
            with self.subTest(policy=policy):
                status, errors = self.invoke(LOCK, 1, MCP, policy=policy)
                self.assertEqual(status, 2)
                self.assertIn(str(self.policy), errors)
        self.policy.unlink()
        self.assertEqual(self.invoke(LOCK, 1, MCP, policy=None)[0], 2)
        self.run_stub.assert_not_called()

    def test_pin_that_is_not_a_release_number(self) -> None:
        """A bounded override on a pin with a suffix cannot be compared and exits 2."""
        lock = "mcp==1.30.0.post1\n" + VIA
        self.assertEqual(self.invoke(lock, 1, MCP, policy="mcp>=1.30\n")[0], 2)
        post = "semgrep 1.188.0 has requirement mcp==1.29.0, but you have mcp 1.30.0.post1."
        self.assertEqual(self.invoke(lock, 1, post, policy="# comment\n\nmcp\n"), (0, ""))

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
