#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Unit tests for tools/check_layers.py."""

from __future__ import annotations

import pathlib
import tempfile
import unittest

import check_layers


def _valid_metadata() -> dict:
    return {
        "workspace_members": [
            "pkg-crypto",
            "pkg-proto",
            "pkg-l10n",
            "pkg-core",
        ],
        "packages": [
            {
                "id": "pkg-crypto",
                "name": "totaldrop-crypto",
                "manifest_path": "crates/totaldrop-crypto/Cargo.toml",
                "dependencies": [{"name": "blake3", "kind": None}],
            },
            {
                "id": "pkg-proto",
                "name": "totaldrop-proto",
                "manifest_path": "crates/totaldrop-proto/Cargo.toml",
                "dependencies": [{"name": "subtle", "kind": None}],
            },
            {
                "id": "pkg-l10n",
                "name": "totaldrop-l10n",
                "manifest_path": "crates/totaldrop-l10n/Cargo.toml",
                "dependencies": [{"name": "totaldrop-proto", "kind": "dev"}],
            },
            {
                "id": "pkg-core",
                "name": "totaldrop-core",
                "manifest_path": "crates/totaldrop-core/Cargo.toml",
                "dependencies": [
                    {"name": "totaldrop-crypto", "kind": None},
                    {"name": "totaldrop-proto", "kind": None},
                ],
            },
        ],
    }


def _write_valid_manifests(root: pathlib.Path) -> None:
    (root / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/*"]\n\n'
        '[workspace.lints.rust]\nunsafe_code = "forbid"\n',
        encoding="utf-8",
    )
    for name in sorted(check_layers.ALLOWED):
        crate_dir = root / "crates" / name
        crate_dir.mkdir(parents=True, exist_ok=True)
        (crate_dir / "Cargo.toml").write_text(
            f'[package]\nname = "{name}"\n\n[lints]\nworkspace = true\n',
            encoding="utf-8",
        )


class CheckLayersTests(unittest.TestCase):
    def test_valid_workspace_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_valid_manifests(root)
            metadata = _valid_metadata()
            for pkg in metadata["packages"]:
                pkg["manifest_path"] = str(root / pkg["manifest_path"])
            self.assertEqual(check_layers.check_workspace_data(root, metadata), [])

    def test_rejects_forbidden_edges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_valid_manifests(root)
            metadata = _valid_metadata()
            for pkg in metadata["packages"]:
                pkg["manifest_path"] = str(root / pkg["manifest_path"])
                if pkg["name"] == "totaldrop-proto":
                    pkg["dependencies"].append({"name": "totaldrop-crypto", "kind": None})
                if pkg["name"] == "totaldrop-crypto":
                    pkg["dependencies"].append({"name": "totaldrop-core", "kind": "dev"})
            errors = check_layers.check_workspace_data(root, metadata)
            self.assertTrue(any("totaldrop-proto -> totaldrop-crypto" in e for e in errors))
            self.assertTrue(any("totaldrop-crypto -> totaldrop-core (dev)" in e for e in errors))

    def test_rejects_missing_expected_edge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_valid_manifests(root)
            metadata = _valid_metadata()
            for pkg in metadata["packages"]:
                pkg["manifest_path"] = str(root / pkg["manifest_path"])
                if pkg["name"] == "totaldrop-core":
                    pkg["dependencies"] = [{"name": "totaldrop-proto", "kind": None}]
            errors = check_layers.check_workspace_data(root, metadata)
            self.assertTrue(
                any("totaldrop-core -> totaldrop-crypto" in e and "not in the code" in e for e in errors)
            )

    def test_rejects_extra_workspace_crate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_valid_manifests(root)
            metadata = _valid_metadata()
            metadata["workspace_members"].append("pkg-rogue")
            extra_dir = root / "crates" / "totaldrop-rogue"
            extra_dir.mkdir(parents=True)
            (extra_dir / "Cargo.toml").write_text(
                '[package]\nname = "totaldrop-rogue"\n\n[lints]\nworkspace = true\n',
                encoding="utf-8",
            )
            for pkg in metadata["packages"]:
                pkg["manifest_path"] = str(root / pkg["manifest_path"])
            metadata["packages"].append(
                {
                    "id": "pkg-rogue",
                    "name": "totaldrop-rogue",
                    "manifest_path": str(extra_dir / "Cargo.toml"),
                    "dependencies": [],
                }
            )
            errors = check_layers.check_workspace_data(root, metadata)
            self.assertTrue(any("totaldrop-rogue" in e for e in errors))

    def test_rejects_missing_lints_workspace_true(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_valid_manifests(root)
            (root / "crates" / "totaldrop-crypto" / "Cargo.toml").write_text(
                '[package]\nname = "totaldrop-crypto"\n\n[lints.rust]\nunsafe_code = "allow"\n',
                encoding="utf-8",
            )
            metadata = _valid_metadata()
            for pkg in metadata["packages"]:
                pkg["manifest_path"] = str(root / pkg["manifest_path"])
            errors = check_layers.check_workspace_data(root, metadata)
            self.assertTrue(any("[lints] workspace = true" in e for e in errors))

    def test_rejects_weakened_root_unsafe_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_valid_manifests(root)
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/*"]\n\n'
                '[workspace.lints.rust]\nunsafe_code = "warn"\n',
                encoding="utf-8",
            )
            metadata = _valid_metadata()
            for pkg in metadata["packages"]:
                pkg["manifest_path"] = str(root / pkg["manifest_path"])
            errors = check_layers.check_workspace_data(root, metadata)
            self.assertTrue(any('unsafe_code = "forbid"' in e for e in errors))

    def test_rejects_missing_crate_malformed_toml_symlink_and_lint_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_valid_manifests(root)
            outside = root / "outside.toml"
            outside.write_text('[package]\nname = "totaldrop-l10n"\n\n[lints]\nworkspace = true\n', encoding="utf-8")
            link = root / "crates" / "totaldrop-l10n" / "Cargo.toml"
            link.unlink()
            link.symlink_to(outside)
            (root / "crates" / "totaldrop-proto" / "Cargo.toml").write_text(
                '[package]\nname = "totaldrop-proto"\n\n[lints]\nworkspace = true\nrust = {}\n',
                encoding="utf-8",
            )
            (root / "crates" / "totaldrop-crypto" / "Cargo.toml").write_text("not = [valid toml", encoding="utf-8")
            metadata = _valid_metadata()
            metadata["workspace_members"].remove("pkg-core")
            metadata["packages"] = [p for p in metadata["packages"] if p["id"] != "pkg-core"]
            for pkg in metadata["packages"]:
                pkg["manifest_path"] = str(root / pkg["manifest_path"])
            errors = check_layers.check_workspace_data(root, metadata)
            self.assertTrue(any("totaldrop-core: expected workspace crate is missing" in e for e in errors))
            self.assertTrue(any("must not be a symlink" in e for e in errors))
            self.assertTrue(any("with no overrides" in e for e in errors))
            self.assertTrue(any("cannot read" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
