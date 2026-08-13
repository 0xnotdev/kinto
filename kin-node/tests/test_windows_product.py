"""Windows product packaging lifecycle tests, runnable without registry writes."""

from __future__ import annotations

import json
from pathlib import Path

from kin.windows.product import install_product, uninstall_product


class _RuntimeStub:
    def __init__(self) -> None:
        self.stopped = False
        self.autostart_removed = False

    def stop(self, *, wait_seconds: float = 8.0):
        self.stopped = True

    def disable_autostart(self) -> None:
        self.autostart_removed = True


def test_install_upgrade_and_safe_uninstall_preserve_profile(tmp_path: Path) -> None:
    source = tmp_path / "download" / "KIN-Setup-1.1.0.exe"
    source.parent.mkdir()
    source.write_bytes(b"self-contained-test-artifact")
    local = tmp_path / "LocalAppData"
    roaming = tmp_path / "AppData"
    profiles = tmp_path / ".kin"
    identity = profiles / "profiles" / "default" / "identity.fixture"
    identity.parent.mkdir(parents=True)
    identity.write_text("must survive", encoding="utf-8")

    first = install_product(source, local_app_data=local, app_data=roaming, test_mode=True)
    second = install_product(source, local_app_data=local, app_data=roaming, test_mode=True)

    assert first.executable.read_bytes() == source.read_bytes()
    assert not first.upgraded and second.upgraded
    assert json.loads(first.manifest.read_text(encoding="utf-8"))["profiles_preserved_on_upgrade"] is True
    assert first.start_menu_shortcut.exists()
    assert (local / "KIN" / "protocol-registration.test.json").exists()

    runtime = _RuntimeStub()
    preserved = uninstall_product(
        local_app_data=local, app_data=roaming, profile_root=profiles,
        runtime=runtime, test_mode=True,
    )
    assert runtime.stopped and runtime.autostart_removed
    assert preserved == profiles and identity.read_text(encoding="utf-8") == "must survive"
    assert not (local / "KIN").exists()
    assert not first.start_menu_shortcut.parent.exists()


def test_explicit_destructive_uninstall_removes_profiles(tmp_path: Path) -> None:
    profiles = tmp_path / ".kin"
    profiles.mkdir()
    uninstall_product(
        remove_profiles=True, local_app_data=tmp_path / "local", app_data=tmp_path / "roaming",
        profile_root=profiles, runtime=_RuntimeStub(), test_mode=True,
    )
    assert not profiles.exists()


def test_product_build_requires_real_https_relay_and_pinned_builder() -> None:
    script = (Path(__file__).parents[2] / "scripts" / "build_windows_product.ps1").read_text(encoding="utf-8")
    assert "[Parameter(Mandatory = $true)][string]$DefaultRelayUrl" in script
    assert "pyinstaller==6.16.0" in script
    assert "verify-tag" in script
    assert "example.invalid" in script
