#!/usr/bin/env python3
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS.parents[3]
LOCK_FILE = SCRIPTS / "requirements.lock"
REQUIREMENTS_FILE = SCRIPTS / "requirements.txt"

PIN_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[[^\]]+\])?"
    r"==(?P<version>[A-Za-z0-9][A-Za-z0-9._+!-]*)$"
)
HASH_RE = re.compile(r"^--hash=sha256:(?P<digest>[0-9a-f]{64})$")


def _logical_lines(path: Path) -> list[str]:
    logical: list[str] = []
    current = ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if line.endswith("\\"):
            current += line[:-1] + " "
            continue
        logical.append(" ".join((current + line).split()))
        current = ""
    if current.strip():
        raise AssertionError(f"unterminated continuation in {path}")
    return logical


def _lock_entries() -> dict[str, str]:
    entries: dict[str, str] = {}
    for line in _logical_lines(LOCK_FILE):
        tokens = line.split()
        match = PIN_RE.match(tokens[0])
        if match is None:
            raise AssertionError(f"non-exact pin in lockfile: {line!r}")
        name = re.sub(r"[-_.]+", "-", match.group("name")).lower()
        if name in entries:
            raise AssertionError(f"duplicate lock entry: {name}")
        hashes = tokens[1:]
        if not hashes:
            raise AssertionError(f"unhashed lock entry: {name}")
        for token in hashes:
            if HASH_RE.match(token) is None:
                raise AssertionError(f"invalid hash token for {name}: {token!r}")
        entries[name] = match.group("version")
    if not entries:
        raise AssertionError("lockfile is empty")
    return entries


def _version_key(value: str) -> tuple[int, ...]:
    return tuple(int(part) for part in value.split("+", 1)[0].split("."))


def _compare(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    width = max(len(left), len(right))
    left = left + (0,) * (width - len(left))
    right = right + (0,) * (width - len(right))
    return (left > right) - (left < right)


def _satisfies(version: str, clause: str) -> bool:
    match = re.match(r"^(===|==|!=|<=|>=|<|>|~=)\s*([0-9][0-9.]*)$", clause)
    if match is None:
        raise AssertionError(f"unsupported clause in test parser: {clause!r}")
    operator, target = match.groups()
    left = _version_key(version)
    right = _version_key(target)
    if operator == "~=":
        prefix = right[:-1]
        upper = prefix[:-1] + (prefix[-1] + 1,)
        return _compare(left, right) >= 0 and _compare(left, upper) < 0
    comparison = _compare(left, right)
    return {
        "===": version == target,
        "==": comparison == 0,
        "!=": comparison != 0,
        "<=": comparison <= 0,
        ">=": comparison >= 0,
        "<": comparison < 0,
        ">": comparison > 0,
    }[operator]


def _run_install_check(root: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHON"] = sys.executable
    return subprocess.run(
        ["bash", str(root / "install.sh"), "--check"],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


class RequirementsLockTests(unittest.TestCase):
    def test_lockfile_is_exact_and_hash_pinned(self):
        entries = _lock_entries()
        self.assertIn("requests", entries)
        self.assertIn("beautifulsoup4", entries)
        self.assertIn("idna", entries)

    def test_lockfile_covers_requirements_constraints(self):
        entries = _lock_entries()
        for line in _logical_lines(REQUIREMENTS_FILE):
            match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(.*)$", line)
            self.assertIsNotNone(match, line)
            assert match is not None
            name = re.sub(r"[-_.]+", "-", match.group(1)).lower()
            self.assertIn(name, entries)
            for clause in filter(None, (part.strip() for part in match.group(2).split(","))):
                self.assertTrue(
                    _satisfies(entries[name], clause),
                    f"{name}=={entries[name]} does not satisfy {clause}",
                )

    def test_install_script_accepts_repository_lock(self):
        with self._checkout_copy() as root:
            (root / "agent/skills/pentx/scripts/requirements.txt").write_text(
                REQUIREMENTS_FILE.read_text(encoding="utf-8"), encoding="utf-8"
            )
            (root / "agent/skills/pentx/scripts/requirements.lock").write_text(
                LOCK_FILE.read_text(encoding="utf-8"), encoding="utf-8"
            )
            result = _run_install_check(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("virtual environment missing", result.stderr)
            self.assertNotIn("lockfile", result.stderr)

    def test_install_script_fails_closed_when_lockfile_is_missing(self):
        with self._checkout_copy() as root:
            (root / "agent/skills/pentx/scripts/requirements.txt").write_text(
                "requests>=2.32,<3\n", encoding="utf-8"
            )
            result = _run_install_check(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("hash-pinned lockfile missing", result.stderr)

    def test_install_script_fails_closed_on_unhashed_lock_entry(self):
        with self._checkout_copy() as root:
            (root / "agent/skills/pentx/scripts/requirements.txt").write_text(
                "requests>=2.32,<3\n", encoding="utf-8"
            )
            (root / "agent/skills/pentx/scripts/requirements.lock").write_text(
                "requests==2.34.2\n", encoding="utf-8"
            )
            result = _run_install_check(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("pinned without --hash", result.stderr)

    def test_install_script_fails_closed_on_unpinned_requirement(self):
        with self._checkout_copy() as root:
            (root / "agent/skills/pentx/scripts/requirements.txt").write_text(
                "requests>=2.32,<3\nbeautifulsoup4>=4.12,<5\n",
                encoding="utf-8",
            )
            (root / "agent/skills/pentx/scripts/requirements.lock").write_text(
                "requests==2.34.2 --hash=sha256:" + "0" * 64 + "\n",
                encoding="utf-8",
            )
            result = _run_install_check(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("beautifulsoup4 is not pinned", result.stderr)

    def _checkout_copy(self):
        return _CheckoutCopy()


class _CheckoutCopy:
    def __enter__(self) -> Path:
        self._tempdir = tempfile.TemporaryDirectory()
        root = Path(self._tempdir.name)
        shutil.copy2(REPO_ROOT / "install.sh", root / "install.sh")
        scripts = root / "agent/skills/pentx/scripts"
        scripts.mkdir(parents=True)
        (scripts / "pentx.py").write_text("", encoding="utf-8")
        return root

    def __exit__(self, *_exc) -> None:
        self._tempdir.cleanup()


if __name__ == "__main__":
    unittest.main()
