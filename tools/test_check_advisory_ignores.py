#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Unit tests for tools/check_advisory_ignores.py."""

from __future__ import annotations

import pathlib
import tempfile
import unittest

import check_advisory_ignores


def _write(root: pathlib.Path, rel: str, content: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class CheckAdvisoryIgnoresTests(unittest.TestCase):
    def test_matching_empty_lists_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(root, "deny.toml", "[advisories]\nignore = []\n")
            _write(root, "osv-scanner.toml", "IgnoredVulns = []\n")
            self.assertEqual(check_advisory_ignores.check_root(root), set())

    def test_matching_advisories_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(
                root,
                "deny.toml",
                '[advisories]\nignore = ["RUSTSEC-2026-0001", { id = "RUSTSEC-2026-0002", reason = "test" }]\n',
            )
            _write(
                root,
                "osv-scanner.toml",
                '[[IgnoredVulns]]\nid = "RUSTSEC-2026-0001"\nreason = "test"\n\n'
                '[[IgnoredVulns]]\nid = "RUSTSEC-2026-0002"\nreason = "control"\n',
            )
            self.assertEqual(
                check_advisory_ignores.check_root(root),
                {"RUSTSEC-2026-0001", "RUSTSEC-2026-0002"},
            )

    def test_rejects_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(root, "deny.toml", '[advisories]\nignore = ["RUSTSEC-2026-0001"]\n')
            _write(root, "osv-scanner.toml", "IgnoredVulns = []\n")
            with self.assertRaisesRegex(check_advisory_ignores.AdvisoryCheckError, "different advisories"):
                check_advisory_ignores.check_root(root)

    def test_rejects_ignore_expiry_and_crate_spec_and_unknown_fields(self) -> None:
        cases = [
            ('[advisories]\nignore-expiry = 2027-01-01\nignore = []\n', "IgnoredVulns = []\n", "ignore-expiry"),
            ('[advisories]\nignore = ["RUSTSEC-2026-0001"]\n', '[[IgnoredVulns]]\nid = "RUSTSEC-2026-0001"\nignoreUntil = 2000-01-01\n', "ignoreUntil"),
            ('[advisories]\nignore = ["foo@1.0.0"]\n', "IgnoredVulns = []\n", "not an advisory id"),
            ('[advisories]\nignore = ["zvariant"]\n', "IgnoredVulns = []\n", "not an advisory id"),
            ('[advisories]\nignore = [{}]\n', "IgnoredVulns = []\n", r"\{\}"),
            ('[advisories]\nignore = [{ id = "RUSTSEC-2026-0001", note = "x" }]\n', "IgnoredVulns = []\n", "does not know"),
            ('[advisories]\nignore = []\n', "PackageOverrides = []\n", "does not compare"),
            ('[advisories]\nignore = []\n', '[[ignoredvulns]]\nid = "RUSTSEC-2026-0001"\n', "does not compare"),
            ('[advisories]\nignore = []\n', '[[IgnoredVulns]]\nreason = "missing"\n', "without an id"),
            ('[advisories]\nignore = []\n', '[[IgnoredVulns]]\nid = "RUSTSEC-2026-0001"\nextra = true\n', "does not know"),
        ]
        for deny_text, osv_text, expected in cases:
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                _write(root, "deny.toml", deny_text)
                _write(root, "osv-scanner.toml", osv_text)
                with self.assertRaisesRegex(check_advisory_ignores.AdvisoryCheckError, expected):
                    check_advisory_ignores.check_root(root)

    def test_rejects_nested_osv_scanner_toml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(root, "deny.toml", "[advisories]\nignore = []\n")
            _write(root, "osv-scanner.toml", "IgnoredVulns = []\n")
            _write(root, "crates/totaldrop-core/osv-scanner.toml", "IgnoredVulns = []\n")
            with self.assertRaisesRegex(check_advisory_ignores.AdvisoryCheckError, "outside the root"):
                check_advisory_ignores.check_root(root)


if __name__ == "__main__":
    unittest.main()
