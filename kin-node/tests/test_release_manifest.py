from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path

import pytest


SCRIPT = Path(__file__).parents[2] / "scripts" / "release_manifest.py"


def _module():
    spec = importlib.util.spec_from_file_location("release_manifest", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_prepare_rejects_stale_exe_and_wheel(tmp_path: Path) -> None:
    module = _module()
    (tmp_path / "README.md").write_text("release", encoding="utf-8")
    (tmp_path / "requirements-windows.lock").write_text("lock", encoding="utf-8")
    (tmp_path / "KIN-Setup-1.0.0.exe").write_bytes(b"stale")
    (tmp_path / "kin_cli-1.0.0-py3-none-any.whl").write_bytes(b"stale")

    with pytest.raises(RuntimeError, match="unexpected release artifacts"):
        module.prepare_release_directory(tmp_path, "1.1.0")


def test_manifest_is_exact_deterministic_and_duplicate_free(tmp_path: Path) -> None:
    module = _module()
    (tmp_path / "README.md").write_text("release", encoding="utf-8")
    for index, name in enumerate(module.expected_artifact_names("1.1.0")):
        (tmp_path / name).write_bytes(f"artifact-{index}".encode())

    first = module.write_release_manifest(tmp_path, "1.1.0")
    second = module.write_release_manifest(tmp_path, "1.1.0")
    lines = first.read_text(encoding="utf-8").splitlines()

    assert first.read_bytes() == second.read_bytes()
    assert [line.split("  ", 1)[1] for line in lines] == sorted(module.expected_artifact_names("1.1.0"))
    assert len(lines) == len(set(lines)) == 6
    for line in lines:
        digest, name = line.split("  ", 1)
        assert digest == hashlib.sha256((tmp_path / name).read_bytes()).hexdigest()


def test_manifest_rejects_random_or_stale_artifacts(tmp_path: Path) -> None:
    module = _module()
    (tmp_path / "README.md").write_text("release", encoding="utf-8")
    for name in module.expected_artifact_names("1.1.0"):
        (tmp_path / name).write_bytes(b"current")
    (tmp_path / "stale-package.tar.gz").write_bytes(b"stale")

    with pytest.raises(RuntimeError, match="unexpected release artifacts"):
        module.write_release_manifest(tmp_path, "1.1.0")
