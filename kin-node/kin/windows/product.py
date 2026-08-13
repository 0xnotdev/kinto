"""Per-user install/upgrade/uninstall for the self-contained Windows executable."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from kin.runtime.manager import RuntimeManager
from kin.version import KIN_VERSION


@dataclass(frozen=True, slots=True)
class ProductInstall:
    executable: Path
    start_menu_shortcut: Path
    manifest: Path
    upgraded: bool


class _RuntimeLifecycle(Protocol):
    def status(self): ...
    def start(self): ...
    def stop(self, *, wait_seconds: float = 8.0): ...
    def disable_autostart(self) -> None: ...


def _atomic_write_text(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.new")
    temporary.write_text(value, encoding="utf-8")
    os.replace(temporary, path)


def _replace_executable_after_runtime_exit(
    temporary: Path, target: Path, *, wait_seconds: float = 15.0
) -> None:
    """Atomically replace a Windows executable after its frozen parent releases the image."""
    deadline = time.monotonic() + wait_seconds
    while True:
        try:
            os.replace(temporary, target)
            return
        except PermissionError:
            if time.monotonic() >= deadline:
                temporary.unlink(missing_ok=True)
                raise
            time.sleep(0.1)


def product_root(local_app_data: Path | None = None) -> Path:
    root = local_app_data or Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    return root / "KIN"


def _powershell(command: str) -> None:
    subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
        check=True, capture_output=True, text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def _create_shortcut(path: Path, target: Path, arguments: str = "") -> None:
    escaped_path = str(path).replace("'", "''")
    escaped_target = str(target).replace("'", "''")
    escaped_args = arguments.replace("'", "''")
    _powershell(
        "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('" + escaped_path + "');"
        "$s.TargetPath='" + escaped_target + "';$s.Arguments='" + escaped_args + "';"
        "$s.WorkingDirectory='" + str(target.parent).replace("'", "''") + "';$s.Save()"
    )


def install_product(
    source_executable: Path,
    *,
    local_app_data: Path | None = None,
    app_data: Path | None = None,
    runtime: _RuntimeLifecycle | None = None,
    profile: str = "default",
    test_mode: bool = False,
) -> ProductInstall:
    """Atomically install or upgrade KIN without touching profiles or global Python."""
    root = product_root(local_app_data)
    version_dir = root / "app" / KIN_VERSION
    version_dir.mkdir(parents=True, exist_ok=True)
    target = version_dir / "KIN.exe"
    upgraded = (root / "install.json").exists()
    lifecycle = runtime or RuntimeManager(profile)
    was_running = bool(upgraded and (runtime is not None or not test_mode) and lifecycle.status().running)
    if was_running:
        lifecycle.stop()
    if source_executable.resolve() != target.resolve():
        temp = version_dir / "KIN.exe.new"
        shutil.copy2(source_executable, temp)
        _replace_executable_after_runtime_exit(temp, target)

    start_menu = (app_data or Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "KIN"
    start_menu.mkdir(parents=True, exist_ok=True)
    shortcut = start_menu / "KIN.lnk"
    uninstall_shortcut = start_menu / "Uninstall KIN.lnk"
    manifest = root / "install.json"
    _atomic_write_text(manifest, json.dumps({
        "version": KIN_VERSION, "executable": str(target), "install_mode": "per-user",
        "profiles_preserved_on_upgrade": True,
    }, indent=2, sort_keys=True))

    if test_mode:
        shortcut.write_text(str(target), encoding="utf-8")
        uninstall_shortcut.write_text(f"{target} product-uninstall", encoding="utf-8")
        (root / "protocol-registration.test.json").write_text(json.dumps({"scheme": "kin", "command": f'"{target}" "%1"'}), encoding="utf-8")
    else:
        _create_shortcut(shortcut, target)
        _create_shortcut(uninstall_shortcut, target, "product-uninstall")
        commands = [
            ["reg.exe", "add", r"HKCU\Software\Classes\kin", "/ve", "/d", "URL:KIN Invite", "/f"],
            ["reg.exe", "add", r"HKCU\Software\Classes\kin", "/v", "URL Protocol", "/d", "", "/f"],
            ["reg.exe", "add", r"HKCU\Software\Classes\kin\shell\open\command", "/ve", "/d", f'"{target}" "%1"', "/f"],
            ["reg.exe", "add", rf"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\KIN", "/v", "DisplayName", "/d", "KIN", "/f"],
            ["reg.exe", "add", rf"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\KIN", "/v", "DisplayVersion", "/d", KIN_VERSION, "/f"],
            ["reg.exe", "add", rf"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\KIN", "/v", "UninstallString", "/d", f'"{target}" product-uninstall', "/f"],
        ]
        for command in commands:
            subprocess.run(command, check=True, capture_output=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    installed_runtime = RuntimeManager(profile, runtime_executable=target, app_data=app_data)
    installed_runtime.enable_autostart()
    if was_running:
        (lifecycle if runtime is not None else installed_runtime).start()
    return ProductInstall(target, shortcut, manifest, upgraded)


def uninstall_product(
    *, remove_profiles: bool = False,
    local_app_data: Path | None = None,
    app_data: Path | None = None,
    profile_root: Path | None = None,
    runtime: _RuntimeLifecycle | None = None,
    test_mode: bool = False,
) -> Path:
    """Remove application integration while preserving identity data by default."""
    manager = runtime or RuntimeManager(app_data=app_data)
    manager.stop()
    try:
        manager.disable_autostart()
    except RuntimeError:
        pass
    root = product_root(local_app_data)
    start_menu = (app_data or Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "KIN"
    if start_menu.exists():
        shutil.rmtree(start_menu)
    if not test_mode:
        subprocess.run(["reg.exe", "delete", r"HKCU\Software\Classes\kin", "/f"], capture_output=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        subprocess.run(["reg.exe", "delete", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\KIN", "/f"], capture_output=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    profiles = profile_root or (Path.home() / ".kin")
    if remove_profiles and profiles.exists():
        shutil.rmtree(profiles)
    if root.exists():
        shutil.rmtree(root)
    return profiles
