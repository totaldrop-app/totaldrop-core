#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Verify deny.toml and osv-scanner.toml ignore the exact same advisories."""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tomllib


class AdvisoryCheckError(Exception):
    """Raised when deny.toml and osv-scanner.toml cannot be verified in parity."""


def _load(root: pathlib.Path, name: str) -> dict:
    path = root / name
    try:
        with path.open("rb") as f:
            data = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise AdvisoryCheckError(f"{name}: failed to load TOML: {exc}") from exc
    if not isinstance(data, dict):
        raise AdvisoryCheckError(f"{name}: expected table at root")
    return data


def _of_type(value: object, kind: type, what: str):
    if not isinstance(value, kind):
        raise AdvisoryCheckError(
            f"{what}: expected {kind.__name__}, found {type(value).__name__}"
        )
    return value


def _is_advisory_id(text: str) -> bool:
    prefix, dash, _ = text.partition("-")
    return bool(dash) and prefix.isascii() and prefix.isupper() and "@" not in text


def check_root(root: pathlib.Path) -> set[str]:
    advisories = _of_type(
        _load(root, "deny.toml").get("advisories", {}),
        dict,
        "deny.toml: [advisories]",
    )
    if "ignore-expiry" in advisories:
        raise AdvisoryCheckError(
            "deny.toml: ignore-expiry narrows cargo-deny's ignores only"
        )

    deny: set[str] = set()
    for entry in _of_type(advisories.get("ignore", []), list, "deny.toml: ignore"):
        table = entry if isinstance(entry, dict) else None
        advisory = table.get("id") if table is not None else entry
        if not isinstance(advisory, str) or not _is_advisory_id(advisory):
            bad = table if table is not None else advisory
            raise AdvisoryCheckError(
                f"deny.toml: ignore entry that is not an advisory id: {bad!r}"
            )
        unknown = sorted(set(table or {}) - {"id", "reason"})
        if unknown:
            raise AdvisoryCheckError(
                f"deny.toml: {advisory}: ignore fields this check does not know: {', '.join(unknown)}"
            )
        deny.add(advisory)

    config = _load(root, "osv-scanner.toml")
    other = sorted(set(config) - {"IgnoredVulns"})
    if other:
        raise AdvisoryCheckError(
            f"osv-scanner.toml: keys this check does not compare: {', '.join(other)}"
        )

    osv: set[str] = set()
    for entry in _of_type(
        config.get("IgnoredVulns", []), list, "osv-scanner.toml: IgnoredVulns"
    ):
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
            raise AdvisoryCheckError(
                f"osv-scanner.toml: IgnoredVulns entry without an id: {entry!r}"
            )
        if "ignoreUntil" in entry:
            raise AdvisoryCheckError(
                f"osv-scanner.toml: {entry['id']}: ignoreUntil narrows OSV-Scanner's ignores only"
            )
        unknown = sorted(set(entry) - {"id", "reason"})
        if unknown:
            raise AdvisoryCheckError(
                f"osv-scanner.toml: {entry['id']}: fields this check does not know: {', '.join(unknown)}"
            )
        osv.add(entry["id"])

    if (root / ".git").exists():
        raw = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            check=True,
            capture_output=True,
        ).stdout.decode("utf-8", errors="surrogateescape")
        files = [f for f in raw.split("\0") if f]
    else:
        files = [
            os.path.relpath(os.path.join(dirpath, filename), root)
            for dirpath, _, filenames in os.walk(root)
            for filename in filenames
        ]

    nested = sorted(
        f
        for f in files
        if os.path.basename(f).lower() == "osv-scanner.toml"
        and f != "osv-scanner.toml"
    )
    if nested:
        raise AdvisoryCheckError(
            f"osv-scanner.toml files outside the root: {', '.join(nested)}"
        )

    if deny != osv:
        raise AdvisoryCheckError(
            "deny.toml and osv-scanner.toml ignore different advisories: "
            f"deny.toml={sorted(deny) or '(none)'}, osv-scanner.toml={sorted(osv) or '(none)'}"
        )
    return deny


def main() -> int:
    root = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent
    try:
        agreed = check_root(root)
    except AdvisoryCheckError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print("advisory ignores agree:", " ".join(sorted(agreed)) or "(none)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
