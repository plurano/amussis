#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
# SPDX-License-Identifier: EUPL-1.2
"""Check the regeneration commands, declared outputs and shared action pin."""

import json
import re
import unittest
from pathlib import Path

import third_party_notices
import wasm_module

GITHUB = Path(__file__).resolve().parent.parent / ".github"
OUTPUTS = {
    "tools/wasm_module.py": wasm_module.COMMITTED,
    "tools/third_party_notices.py": third_party_notices.NOTICES,
}
ACTION = "plurano/horistes/actions/regenerate"


def command_problems(script: str, command: object) -> list[str]:
    """Require the generator's update invocation and a bounded integer deadline."""
    expected = ["python3", "-B", script, "update"]
    if not isinstance(command, dict) or command.get("argv") != expected:
        return [f"expected command {expected}"]
    timeout = command.get("timeout")
    # bool is a subclass of int, so JSON true would pass as one second.
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 3600:
        return [f"{script} needs an integer timeout in 1..3600 seconds"]
    return []


def config_problems(text: str, declared: str) -> list[str]:
    """Compare the configured update commands and their outputs with the declaration."""
    config = json.loads(text)
    if config.get("schema") != "horistes.regenerate.v1":
        return ["expected the horistes.regenerate.v1 schema"]
    commands = config.get("commands")
    if not isinstance(commands, list) or len(commands) != len(OUTPUTS):
        return ["expected one command per generator"]
    problems = []
    for script, command in zip(OUTPUTS, commands, strict=True):
        problems.extend(command_problems(script, command))
    paths = [line.partition("#")[0].strip() for line in declared.splitlines()]
    listed = sorted(path for path in paths if path)
    expected = sorted(OUTPUTS.values())
    if listed != expected:
        problems.append(f"declared paths {listed} differ from outputs {expected}")
    return problems


def workflow_problems(text: str) -> list[str]:
    """Require a regeneration step pinned to a full commit."""
    refs = re.findall(rf"^      (?:- |  )uses: {ACTION}@(\S+)[ \t]*(?:#.*)?$", text, re.MULTILINE)
    if len(refs) != 1 or not re.fullmatch(r"[0-9a-fA-F]{40}", refs[0]):
        return [f"expected one {ACTION} step at a 40-hex commit"]
    return []


class RegenerateConfigTests(unittest.TestCase):
    """Exercise the committed files and in-memory changes without running generators."""

    def setUp(self):
        """Read the action inputs and workflow from the checkout."""
        self.config = (GITHUB / "regenerate.json").read_text(encoding="utf-8")
        self.declared = (GITHUB / "generated-files").read_text(encoding="utf-8")
        self.workflow = (GITHUB / "workflows/regenerate.yml").read_text(encoding="utf-8")

    def test_committed_files(self):
        """The generators cover exactly the permitted files and the action is pinned."""
        self.assertEqual(config_problems(self.config, self.declared), [])
        self.assertEqual(workflow_problems(self.workflow), [])

    def test_wrong_schema(self):
        """A different configuration schema is refused."""
        data = json.loads(self.config)
        data["schema"] = "horistes.regenerate.v2"
        self.assertTrue(config_problems(json.dumps(data), self.declared))

    def test_extra_path(self):
        """An unrelated file or a repeated output cannot expand the declaration."""
        for path in ("extra.txt", wasm_module.COMMITTED):
            with self.subTest(path=path):
                self.assertTrue(config_problems(self.config, self.declared + "\n" + path))

    def test_missing_command(self):
        """Omitting an update leaves a declared file without a generator."""
        data = json.loads(self.config)
        data["commands"].pop()
        self.assertTrue(config_problems(json.dumps(data), self.declared))

    def test_command_order(self):
        """The module update must precede the notices update."""
        data = json.loads(self.config)
        data["commands"].reverse()
        self.assertTrue(config_problems(json.dumps(data), self.declared))

    def test_wrong_argv(self):
        """Refuse a different interpreter, flag, generator or operation."""
        for index, value in enumerate(("python", "-c", "tools/other.py", "check")):
            with self.subTest(value=value):
                data = json.loads(self.config)
                data["commands"][0]["argv"][index] = value
                self.assertTrue(config_problems(json.dumps(data), self.declared))

    def test_timeout_bounds(self):
        """Timeouts are integer seconds, inclusive of both endpoints."""
        data = json.loads(self.config)
        accepted = ((1, True), (3600, True))
        refused = ((0, False), (3601, False), (True, False), (1.5, False), (None, False))
        for timeout, valid in accepted + refused:
            with self.subTest(timeout=timeout):
                data["commands"][1]["timeout"] = timeout
                problems = config_problems(json.dumps(data), self.declared)
                self.assertEqual(not problems, valid)

    def test_invalid_ref(self):
        """Short hashes, branch names and malformed full-length pins are refused."""
        for ref in ("abc1234", "main", "g" * 40, "a" * 41):
            with self.subTest(ref=ref):
                changed = re.sub(rf"{ACTION}@\S+", f"{ACTION}@{ref}", self.workflow)
                self.assertNotEqual(changed, self.workflow)
                self.assertTrue(workflow_problems(changed))

    def test_release_comment(self):
        """A later pin may name its release beside the commit."""
        changed = re.sub(rf"({ACTION}@\S+)", r"\1  # v0.1.0", self.workflow)
        self.assertNotEqual(changed, self.workflow)
        self.assertEqual(workflow_problems(changed), [])

    def test_missing_action(self):
        """A comment naming the pinned action cannot replace its use."""
        changed = self.workflow.replace(f"uses: {ACTION}", f"# uses: {ACTION}")
        self.assertTrue(workflow_problems(changed))


if __name__ == "__main__":
    unittest.main()
