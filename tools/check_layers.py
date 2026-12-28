#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Verify totaldrop-core's crate-layer DAG and workspace unsafe_code policy."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tomllib

ALLOWED: dict[str, list[str]] = {
    "totaldrop-crypto": [],
    "totaldrop-proto": [],
    "totaldrop-l10n": [],
    "totaldrop-core": ["totaldrop-crypto", "totaldrop-proto"],
}

ALLOWED_DEV: dict[str, list[str]] = {
    "totaldrop-crypto": [],
    "totaldrop-proto": [],
    "totaldrop-l10n": ["totaldrop-proto"],
    "totaldrop-core": [],
}


def _check_lints(root: pathlib.Path, packages: list[dict]) -> list[str]:
    errors: list[str] = []
    resolved_root = root.resolve()
    root_manifest = resolved_root / "Cargo.toml"
    try:
        with root_manifest.open("rb") as f:
            root_toml = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return [f"cannot read {root_manifest}: {exc}"]

    unsafe_policy = (
        root_toml.get("workspace", {})
        .get("lints", {})
        .get("rust", {})
        .get("unsafe_code")
    )
    if unsafe_policy != "forbid":
        errors.append(
            f'Cargo.toml: [workspace.lints.rust] must set unsafe_code = "forbid" (got {unsafe_policy!r})'
        )

    for pkg in packages:
        name = pkg["name"]
        manifest_path = pathlib.Path(pkg["manifest_path"])
        if manifest_path.is_symlink():
            errors.append(f"{name}: {manifest_path.name} must not be a symlink")
            continue
        if not manifest_path.resolve().is_relative_to(resolved_root):
            errors.append(f"{name}: {manifest_path} escapes workspace root")
            continue
        try:
            with manifest_path.open("rb") as f:
                manifest = tomllib.load(f)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            errors.append(f"{name}: cannot read {manifest_path}: {exc}")
            continue
        lints = manifest.get("lints")
        if not isinstance(lints, dict) or lints.get("workspace") is not True or set(lints) != {"workspace"}:
            errors.append(
                f"{name}: {manifest_path.name} must declare [lints] workspace = true with no overrides"
            )
    return errors


def check_workspace_data(root: pathlib.Path, metadata: dict) -> list[str]:
    members = set(metadata.get("workspace_members", []))
    packages = [p for p in metadata.get("packages", []) if p.get("id") in members]
    names = {p["name"] for p in packages}
    expected_names = set(ALLOWED)
    errors: list[str] = []

    for extra in sorted(names - expected_names):
        errors.append(f"{extra}: unexpected workspace crate; update tools/check_layers.py if approved")
    for missing in sorted(expected_names - names):
        errors.append(f"{missing}: expected workspace crate is missing")

    for pkg in sorted(packages, key=lambda p: p["name"]):
        name = pkg["name"]
        if name not in ALLOWED:
            continue
        deps = [
            (d["name"], d.get("kind") == "dev")
            for d in pkg.get("dependencies", [])
            if d.get("name") in names
        ]
        allowed_runtime = set(ALLOWED[name])
        allowed_dev = set(ALLOWED_DEV.get(name, []))

        for dep_name, is_dev in deps:
            ok = (dep_name in allowed_runtime) or (is_dev and dep_name in allowed_dev)
            if not ok:
                suffix = " (dev)" if is_dev else ""
                errors.append(f"{name} -> {dep_name}{suffix}: not allowed")

        present_runtime = {dep_name for dep_name, is_dev in deps if not is_dev}
        present_dev = {dep_name for dep_name, is_dev in deps if is_dev}

        for req in sorted(allowed_runtime - present_runtime):
            errors.append(f"{name} -> {req}: in ALLOWED but not in the code")
        for req in sorted(allowed_dev - present_dev):
            errors.append(f"{name} -> {req} (dev): in ALLOWED_DEV but not in the code")

    errors.extend(_check_lints(root, packages))
    return errors


def read_workspace(root: pathlib.Path) -> dict:
    proc = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--offline"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(proc.stdout)


def main() -> int:
    root = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent
    metadata = read_workspace(root)
    errors = check_workspace_data(root, metadata)
    if errors:
        print("Crate layering or lint policy broken:", file=sys.stderr)
        for err in errors:
            print(f"  {err}", file=sys.stderr)
        return 1
    names = ", ".join(sorted(ALLOWED))
    print(f"layers ok: {len(ALLOWED)} crates ({names}); DAG and unsafe_code forbid verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
