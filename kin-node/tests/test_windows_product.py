"""Windows product packaging lifecycle tests, runnable without registry writes."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from kin.windows.product import (
    _replace_executable_after_runtime_exit,
    install_product,
    uninstall_product,
)


class _RuntimeStub:
    def __init__(self) -> None:
        self.stopped = False
        self.autostart_removed = False

    def stop(self, *, wait_seconds: float = 8.0):
        self.stopped = True

    def disable_autostart(self) -> None:
        self.autostart_removed = True


class _UpgradeRuntimeStub:
    def __init__(self) -> None:
        self.running = True
        self.actions: list[str] = []

    def status(self):
        return SimpleNamespace(running=self.running)

    def stop(self, *, wait_seconds: float = 8.0):
        self.actions.append("stop")
        self.running = False
        return self.status()

    def start(self):
        self.actions.append("start")
        self.running = True
        return self.status()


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
    startup = roaming / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup" / "KIN-default-runtime.vbs"
    startup_text = startup.read_text(encoding="utf-8")
    assert str(first.executable) in startup_text
    assert str(source) not in startup_text
    source.unlink()
    assert first.executable.exists()
    assert str(first.executable) in startup.read_text(encoding="utf-8")

    runtime = _RuntimeStub()
    preserved = uninstall_product(
        local_app_data=local, app_data=roaming, profile_root=profiles,
        runtime=runtime, test_mode=True,
    )
    assert runtime.stopped and runtime.autostart_removed
    assert preserved == profiles and identity.read_text(encoding="utf-8") == "must survive"
    assert not (local / "KIN").exists()
    assert not first.start_menu_shortcut.parent.exists()


def test_upgrade_stops_running_runtime_rebinds_autostart_and_restarts(tmp_path: Path) -> None:
    source = tmp_path / "download" / "KIN-Setup-1.1.0.exe"
    source.parent.mkdir()
    source.write_bytes(b"candidate-v1")
    local = tmp_path / "LocalAppData"
    roaming = tmp_path / "AppData"
    install_product(source, local_app_data=local, app_data=roaming, test_mode=True)
    source.write_bytes(b"candidate-v1-rebuilt")
    runtime = _UpgradeRuntimeStub()

    upgraded = install_product(
        source,
        local_app_data=local,
        app_data=roaming,
        runtime=runtime,
        test_mode=True,
    )

    assert upgraded.upgraded is True
    assert runtime.actions == ["stop", "start"]
    assert upgraded.executable.read_bytes() == b"candidate-v1-rebuilt"
    startup = roaming / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup" / "KIN-default-runtime.vbs"
    assert str(upgraded.executable) in startup.read_text(encoding="utf-8")


def test_live_upgrade_waits_for_transient_windows_image_lock(tmp_path: Path, monkeypatch) -> None:
    temporary = tmp_path / "KIN.exe.new"
    target = tmp_path / "KIN.exe"
    temporary.write_bytes(b"new")
    target.write_bytes(b"old")
    real_replace = __import__("os").replace
    attempts = 0

    def sharing_violation_then_replace(source, destination):
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise PermissionError(5, "simulated Windows sharing violation", str(destination))
        return real_replace(source, destination)

    monkeypatch.setattr("kin.windows.product.os.replace", sharing_violation_then_replace)

    _replace_executable_after_runtime_exit(temporary, target, wait_seconds=1.0)

    assert attempts == 3
    assert target.read_bytes() == b"new"
    assert not temporary.exists()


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
    assert "$temporaryDefaults = Join-Path $temporaryDefaultsRoot 'product_defaults.json'" in script
    assert '--add-data "$temporaryDefaults;kin"' in script
    assert "WriteAllText($defaultsPath" not in script
    assert "verify-tag" in script
    assert "example.invalid" in script
