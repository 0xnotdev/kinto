#!/usr/bin/env python3
"""Prepare and hash the exact KIN V1.1 release artifact set."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path


def expected_artifact_names(version: str) -> tuple[str, ...]:
    return tuple(sorted((
        f"KIN-Setup-{version}.exe",
        f"kin_cli-{version}-py3-none-any.whl",
        f"kin_cli-{version}.tar.gz",
        f"kin_relay-{version}-py3-none-any.whl",
        f"kin_relay-{version}.tar.gz",
        "requirements-windows.lock",
    )))


def _unexpected_files(release_dir: Path, version: str) -> list[str]:
    allowed = set(expected_artifact_names(version)) | {"README.md", "SHA256SUMS"}
    return sorted(path.name for path in release_dir.iterdir() if path.is_file() and path.name not in allowed)


def prepare_release_directory(release_dir: Path, version: str) -> None:
    release_dir = release_dir.resolve()
    release_dir.mkdir(parents=True, exist_ok=True)
    unexpected = _unexpected_files(release_dir, version)
    if unexpected:
        raise RuntimeError(f"unexpected release artifacts: {', '.join(unexpected)}")
    # Delete only this version's generated outputs. README and the dependency
    # lock are tracked release inputs, not generated build products.
    for name in expected_artifact_names(version):
        if name != "requirements-windows.lock":
            (release_dir / name).unlink(missing_ok=True)
    (release_dir / "SHA256SUMS").unlink(missing_ok=True)


def write_release_manifest(release_dir: Path, version: str) -> Path:
    release_dir = release_dir.resolve()
    unexpected = _unexpected_files(release_dir, version)
    if unexpected:
        raise RuntimeError(f"unexpected release artifacts: {', '.join(unexpected)}")
    names = expected_artifact_names(version)
    missing = [name for name in names if not (release_dir / name).is_file()]
    if missing:
        raise RuntimeError(f"missing expected release artifacts: {', '.join(missing)}")
    lines = [
        f"{hashlib.sha256((release_dir / name).read_bytes()).hexdigest()}  {name}"
        for name in names
    ]
    target = release_dir / "SHA256SUMS"
    target.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return target


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("prepare", "write"))
    parser.add_argument("release_dir", type=Path)
    parser.add_argument("version")
    args = parser.parse_args()
    if args.operation == "prepare":
        prepare_release_directory(args.release_dir, args.version)
    else:
        write_release_manifest(args.release_dir, args.version)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
