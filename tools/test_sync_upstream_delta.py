#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Unit tests for `sync_upstream_delta.py`."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sync_upstream_delta as sud  # noqa: E402


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


class SyncUpstreamDeltaTests(unittest.TestCase):
    def test_core_crate_maps_to_expected_modules(self) -> None:
        targets = dict(sud.map_upstream_path("crates/totaldrop-proto/src/lib.rs"))
        self.assertEqual(targets["00-core"], "crates/totaldrop-proto/src/lib.rs")
        self.assertEqual(targets["02-servers"], "crates/totaldrop-proto/src/lib.rs")
        self.assertEqual(targets["06-windows"], "crates/totaldrop-proto/src/lib.rs")
        self.assertEqual(targets["10-web-wasm"], "crates/totaldrop-proto/src/lib.rs")
        self.assertNotIn("03-site", targets)

    def test_core_security_files_are_never_silently_excluded(self) -> None:
        core_err = dict(sud.map_upstream_path("crates/totaldrop-core/src/error.rs"))
        self.assertEqual(core_err["04-linux"], "crates/totaldrop-core/src/error.rs")
        l10n_lib = dict(sud.map_upstream_path("crates/totaldrop-l10n/src/lib.rs"))
        self.assertEqual(l10n_lib["04-linux"], "crates/totaldrop-l10n/src/lib.rs")
        fuzz_msg = dict(sud.map_upstream_path("fuzz/fuzz_targets/message.rs"))
        self.assertEqual(fuzz_msg["01-formal-fuzz"], "fuzz/fuzz_targets/message.rs")
        for _, rel in sud.STANDALONE_PROTECTED_RELPATHS:
            self.assertFalse(
                sud.is_core_security_path(rel),
                f"core security path unexpectedly protected: {rel}",
            )

    def test_site_and_server_exact_and_prefix_mappings(self) -> None:
        self.assertEqual(
            sud.map_upstream_path("server/rendezvous-worker/src/index.ts"),
            [("02-servers", "cloudflare-rendezvous/src/index.ts")],
        )
        self.assertEqual(
            sud.map_upstream_path("site/public/index.html"),
            [("03-site", "public/index.html")],
        )
        l10n_status = dict(sud.map_upstream_path("l10n/status.json"))
        self.assertEqual(l10n_status["03-site"], "vendor/l10n/status.json")
        self.assertEqual(l10n_status["00-core"], "l10n/status.json")

    def test_protected_standalone_relpaths_are_excluded(self) -> None:
        linux_desktop = dict(sud.map_upstream_path("linux/src/desktop.rs"))
        self.assertNotIn("04-linux", linux_desktop)

    def test_resolve_module_dir_supports_both_local_and_github_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gh_dir = root / "totaldrop-windows"
            gh_dir.mkdir()
            self.assertEqual(sud.resolve_module_dir(root, "06-windows"), gh_dir)

    def test_default_paths_are_portable_and_honor_env_overrides(self) -> None:
        script_text = (Path(__file__).resolve().parent / "sync_upstream_delta.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("/home/antigravity", script_text)
        with mock.patch.dict(
            os.environ,
            {
                "TOTALDROP_UPSTREAM_DIR": "/tmp/custom-upstream",
                "TOTALDROP_MODULES_DIR": "/tmp/custom-modules",
            },
            clear=False,
        ):
            args = sud.build_parser().parse_args(["verify"])
            self.assertEqual(args.upstream, Path("/tmp/custom-upstream"))
            self.assertEqual(args.modules, Path("/tmp/custom-modules"))

    def test_rejects_symlinks_in_source_and_destination(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream = root / "upstream"
            modules = root / "modules"
            outside = root / "outside.txt"
            outside.write_text("do-not-overwrite\n", encoding="utf-8")
            upstream.mkdir()
            modules.mkdir()
            for _, repo_name in sud.MODULE_TO_GITHUB_REPO.items():
                (modules / repo_name).mkdir()

            _git(upstream, "init", "-b", "main")
            _git(upstream, "config", "user.name", "Test")
            _git(upstream, "config", "user.email", "test@example.com")

            site_file = upstream / "site" / "public" / "app.js"
            site_file.parent.mkdir(parents=True)
            site_file.write_text("console.log('v1');\n", encoding="utf-8")
            _git(upstream, "add", "-A")
            _git(upstream, "commit", "-m", "baseline")
            base_sha = _git(upstream, "rev-parse", "HEAD")

            site_file.write_text("console.log('v2');\n", encoding="utf-8")
            _git(upstream, "add", "-A")
            _git(upstream, "commit", "-m", "update")

            # Destination file symlink must be rejected without touching outside target.
            dst_pub = modules / "totaldrop-site" / "public"
            dst_pub.mkdir(parents=True)
            dst_link = dst_pub / "app.js"
            dst_link.symlink_to(outside)

            err_buf = io.StringIO()
            with redirect_stderr(err_buf), redirect_stdout(io.StringIO()):
                rc = sud.cmd_sync(upstream, modules, base_sha, "HEAD", True)
            self.assertEqual(rc, 1)
            self.assertIn("symlink", err_buf.getvalue().lower())
            self.assertEqual(outside.read_text(encoding="utf-8"), "do-not-overwrite\n")

            verify_buf = io.StringIO()
            with redirect_stdout(verify_buf):
                self.assertEqual(sud.cmd_verify(upstream, modules), 1)
            self.assertIn("REJECTED_DEST", verify_buf.getvalue())

            # Source symlink in upstream must also be rejected.
            dst_link.unlink()
            src_link = upstream / "site" / "public" / "evil.js"
            src_link.symlink_to(outside)
            _git(upstream, "add", "-A")
            _git(upstream, "commit", "-m", "add symlink")

            err_buf2 = io.StringIO()
            with redirect_stderr(err_buf2), redirect_stdout(io.StringIO()):
                rc2 = sud.cmd_sync(upstream, modules, base_sha, "HEAD", True)
            self.assertEqual(rc2, 1)
            self.assertIn("symlink", err_buf2.getvalue().lower())
            self.assertFalse((dst_pub / "evil.js").exists())

            verify_buf2 = io.StringIO()
            with redirect_stdout(verify_buf2):
                self.assertEqual(sud.cmd_verify(upstream, modules), 1)
            self.assertIn("REJECTED_SOURCE", verify_buf2.getvalue())

    def test_end_to_end_delta_verify_and_sync_on_temp_git_repos(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream = root / "upstream"
            modules = root / "modules"
            upstream.mkdir()
            modules.mkdir()

            _git(upstream, "init", "-b", "main")
            _git(upstream, "config", "user.name", "Test")
            _git(upstream, "config", "user.email", "test@example.com")

            # Initial baseline commit in upstream
            proto_file = upstream / "crates" / "totaldrop-proto" / "src" / "wire.rs"
            site_file = upstream / "site" / "public" / "app.js"
            old_file = upstream / "site" / "public" / "legacy.js"
            proto_file.parent.mkdir(parents=True)
            site_file.parent.mkdir(parents=True)
            proto_file.write_text("// v1\n", encoding="utf-8")
            site_file.write_text("console.log('v1');\n", encoding="utf-8")
            old_file.write_text("legacy();\n", encoding="utf-8")
            _git(upstream, "add", "-A")
            _git(upstream, "commit", "-m", "baseline")
            base_sha = _git(upstream, "rev-parse", "HEAD")

            # Populate matching module folders using GitHub repository directory names
            for _, repo_name in sud.MODULE_TO_GITHUB_REPO.items():
                (modules / repo_name).mkdir()
            for rel in ("crates/totaldrop-proto/src/wire.rs", "site/public/app.js", "site/public/legacy.js"):
                for mod, dest in sud.map_upstream_path(rel):
                    dst = sud.resolve_module_dir(modules, mod) / dest
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes((upstream / rel).read_bytes())

            # Baseline verify passes
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = sud.cmd_verify(upstream, modules)
            self.assertEqual(rc, 0)
            self.assertIn("Parity OK", buf.getvalue())

            # Advance upstream with Modify + Add + Delete
            proto_file.write_text("// v2\n", encoding="utf-8")
            new_site = upstream / "site" / "public" / "new.css"
            new_site.write_text("body { margin: 0; }\n", encoding="utf-8")
            old_file.unlink()
            _git(upstream, "add", "-A")
            _git(upstream, "commit", "-m", "update")

            # Verify now detects drift before sync
            with redirect_stdout(io.StringIO()):
                self.assertEqual(sud.cmd_verify(upstream, modules), 1)

            # JSON delta lists affected GitHub repositories accurately
            delta_buf = io.StringIO()
            with redirect_stdout(delta_buf):
                self.assertEqual(sud.cmd_delta(upstream, base_sha, "HEAD", True), 0)
            payload = json.loads(delta_buf.getvalue())
            self.assertEqual(payload["changed_upstream_files"], 3)
            self.assertIn("totaldrop-core", payload["affected_repositories"])
            self.assertIn("totaldrop-site", payload["affected_repositories"])

            # Dry-run does not write changes
            with redirect_stdout(io.StringIO()):
                self.assertEqual(sud.cmd_sync(upstream, modules, base_sha, "HEAD", False), 0)
            self.assertFalse((modules / "totaldrop-site" / "public" / "new.css").exists())

            # Apply sync updates all mapped repositories and restores 100% parity
            with redirect_stdout(io.StringIO()):
                self.assertEqual(sud.cmd_sync(upstream, modules, base_sha, "HEAD", True), 0)
            self.assertTrue((modules / "totaldrop-site" / "public" / "new.css").is_file())
            self.assertFalse((modules / "totaldrop-site" / "public" / "legacy.js").exists())
            with redirect_stdout(io.StringIO()):
                self.assertEqual(sud.cmd_verify(upstream, modules), 0)

    def test_rejects_directory_destination_with_nested_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream = root / "upstream"
            modules = root / "modules"
            outside = root / "outside.rs"
            outside.write_text("original-outside-content\n", encoding="utf-8")
            upstream.mkdir()
            modules.mkdir()
            for _, repo_name in sud.MODULE_TO_GITHUB_REPO.items():
                (modules / repo_name).mkdir()

            _git(upstream, "init", "-b", "main")
            _git(upstream, "config", "user.name", "Test")
            _git(upstream, "config", "user.email", "test@example.com")

            err_rs = upstream / "crates" / "totaldrop-core" / "src" / "error.rs"
            err_rs.parent.mkdir(parents=True)
            err_rs.write_text("// v1\n", encoding="utf-8")
            _git(upstream, "add", "-A")
            _git(upstream, "commit", "-m", "baseline")
            base_sha = _git(upstream, "rev-parse", "HEAD")

            err_rs.write_text("// v2\n", encoding="utf-8")
            _git(upstream, "add", "-A")
            _git(upstream, "commit", "-m", "update")

            # Replace destination file path with a directory containing a nested symlink
            # of the same basename (`error.rs/error.rs -> outside.rs`).
            dst_dir = modules / "totaldrop-linux" / "crates" / "totaldrop-core" / "src" / "error.rs"
            dst_dir.mkdir(parents=True)
            (dst_dir / "error.rs").symlink_to(outside)

            err_buf = io.StringIO()
            with redirect_stderr(err_buf), redirect_stdout(io.StringIO()):
                rc = sud.cmd_sync(upstream, modules, base_sha, "HEAD", True)
            self.assertEqual(rc, 1)
            self.assertIn("directory destination", err_buf.getvalue().lower())
            self.assertEqual(outside.read_text(encoding="utf-8"), "original-outside-content\n")

    def test_cmd_verify_records_invalid_tracked_path_without_aborting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream = root / "upstream"
            modules = root / "modules"
            upstream.mkdir()
            modules.mkdir()
            with mock.patch.object(
                sud.subprocess,
                "check_output",
                return_value="crates/totaldrop-core/src\\bad.rs\n",
            ):
                out_buf = io.StringIO()
                with redirect_stdout(out_buf):
                    rc = sud.cmd_verify(upstream, modules)
            self.assertEqual(rc, 1)
            self.assertIn("REJECTED_SOURCE", out_buf.getvalue())

    def test_cmd_verify_reports_missing_tracked_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream = root / "upstream"
            modules = root / "modules"
            upstream.mkdir()
            modules.mkdir()
            for _, repo_name in sud.MODULE_TO_GITHUB_REPO.items():
                (modules / repo_name).mkdir()
            with mock.patch.object(
                sud.subprocess,
                "check_output",
                return_value="crates/totaldrop-core/src/deleted_from_worktree.rs\n",
            ):
                out_buf = io.StringIO()
                with redirect_stdout(out_buf):
                    rc = sud.cmd_verify(upstream, modules)
            self.assertEqual(rc, 1)
            self.assertIn("MISSING_SOURCE", out_buf.getvalue())

    def test_rejects_directory_destination_for_deletion_during_preflight(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream = root / "upstream"
            modules = root / "modules"
            upstream.mkdir()
            modules.mkdir()
            for _, repo_name in sud.MODULE_TO_GITHUB_REPO.items():
                (modules / repo_name).mkdir()

            _git(upstream, "init", "-b", "main")
            _git(upstream, "config", "user.name", "Test")
            _git(upstream, "config", "user.email", "test@example.com")

            err_rs = upstream / "crates" / "totaldrop-core" / "src" / "error.rs"
            err_rs.parent.mkdir(parents=True)
            err_rs.write_text("// v1\n", encoding="utf-8")
            _git(upstream, "add", "-A")
            _git(upstream, "commit", "-m", "baseline")
            base_sha = _git(upstream, "rev-parse", "HEAD")

            err_rs.unlink()
            _git(upstream, "add", "-A")
            _git(upstream, "commit", "-m", "delete error.rs")

            # Seed an ordinary file in totaldrop-core and a directory in totaldrop-linux.
            core_dst = modules / "totaldrop-core" / "crates" / "totaldrop-core" / "src" / "error.rs"
            core_dst.parent.mkdir(parents=True)
            core_dst.write_text("// v1\n", encoding="utf-8")
            linux_dst_dir = modules / "totaldrop-linux" / "crates" / "totaldrop-core" / "src" / "error.rs"
            linux_dst_dir.mkdir(parents=True)
            (linux_dst_dir / "keep.txt").write_text("keep\n", encoding="utf-8")

            err_buf = io.StringIO()
            with redirect_stderr(err_buf), redirect_stdout(io.StringIO()):
                rc = sud.cmd_sync(upstream, modules, base_sha, "HEAD", True)
            self.assertEqual(rc, 1)
            self.assertIn("directory destination", err_buf.getvalue().lower())
            # Preflight rejection must prevent partial deletions in earlier modules and preserve the directory.
            self.assertTrue(core_dst.is_file())
            self.assertTrue((linux_dst_dir / "keep.txt").is_file())

    def test_cmd_delta_reports_rejected_paths_without_aborting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            upstream = Path(tmp) / "upstream"
            upstream.mkdir()
            with (
                mock.patch.object(sud.subprocess, "check_output", return_value="abcdef1234567890\n"),
                mock.patch.object(
                    sud,
                    "git_changed_files",
                    return_value=[
                        ("A", "crates/totaldrop-core/src\\escaped.rs"),
                        ("M", "crates/totaldrop-proto/src/wire.rs"),
                    ],
                ),
            ):
                out_buf = io.StringIO()
                with redirect_stdout(out_buf):
                    rc = sud.cmd_delta(upstream, "0000000", "HEAD", True)
            self.assertEqual(rc, 0)
            payload = json.loads(out_buf.getvalue())
            self.assertEqual(len(payload["rejected_paths"]), 1)
            self.assertIn("escaped.rs", payload["rejected_paths"][0])
            self.assertIn("totaldrop-core", payload["affected_repositories"])

    def test_sync_rejects_missing_target_checkout_without_creating_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            upstream = Path(tmp) / "upstream"
            src_file = upstream / "crates" / "totaldrop-proto" / "src" / "wire.rs"
            src_file.parent.mkdir(parents=True)
            src_file.write_text("pub fn ok() {}\n", encoding="utf-8")

            modules = Path(tmp) / "modules"
            modules.mkdir()
            # Provide legacy checkout only; split checkouts (`08-ios`, `totaldrop-ios`, ...) are absent.
            for mod in sud.MODULE_TO_GITHUB_REPO:
                if mod not in ("08-ios", "08-ipados", "08-tvos"):
                    (modules / mod).mkdir()

            with mock.patch.object(
                sud,
                "git_changed_files",
                return_value=[("M", "crates/totaldrop-proto/src/wire.rs")],
            ):
                err_buf = io.StringIO()
                with redirect_stderr(err_buf):
                    rc = sud.cmd_sync(upstream, modules, "0000000", "HEAD", apply_changes=True)
            self.assertEqual(rc, 1)
            self.assertIn("totaldrop-ios", err_buf.getvalue())
            self.assertIn("totaldrop-ipados", err_buf.getvalue())
            self.assertIn("totaldrop-tvos", err_buf.getvalue())
            for missing in ("08-ios", "08-ipados", "08-tvos"):
                self.assertFalse((modules / missing).exists())
            # Zero partial writes to present checkouts either.
            self.assertFalse((modules / "00-core" / "crates" / "totaldrop-proto" / "src" / "wire.rs").exists())


if __name__ == "__main__":
    unittest.main()
