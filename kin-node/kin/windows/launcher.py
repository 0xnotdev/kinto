"""PyInstaller entry point for the normal Windows product artifact."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from kin.version import KIN_VERSION
from kin.windows.product import install_product, product_root, uninstall_product


def main() -> int:
    args = sys.argv[1:]
    if args and args[0] == "--product-smoke":
        import json
        import keyring
        from kin.tui.first_flight import FirstFlightController
        from kin.tui.persistence import UiStatePreferences
        from kin.runtime.manager import RuntimeManager
        with tempfile.TemporaryDirectory(prefix="kin-product-smoke-") as temporary:
            root = Path(temporary)
            install = install_product(
                Path(sys.executable), local_app_data=root / "LocalAppData",
                app_data=root / "AppData", test_mode=True,
            )
            upgraded = install_product(
                Path(sys.executable), local_app_data=root / "LocalAppData",
                app_data=root / "AppData", test_mode=True,
            )
            profile_root = root / ".kin"
            profile_dir = profile_root / "profiles" / "smoke"
            profile_dir.mkdir(parents=True)
            identity_fixture = profile_dir / "identity-preservation.fixture"
            identity_fixture.write_text("preserve", encoding="utf-8")
            controller = FirstFlightController("smoke", profile_dir)
            if controller.determine_start_step(UiStatePreferences()) != "identity":
                raise RuntimeError("Fresh First Flight did not open at identity creation.")
            runtime = RuntimeManager("smoke", profile_dir)
            # A frozen child launched by the lifecycle smoke is already the product executable.
            os.environ["KIN_PRODUCT_INSTALLED"] = "1"
            started = runtime.start()
            stopped = runtime.stop()
            uninstall_product(
                local_app_data=root / "LocalAppData", app_data=root / "AppData",
                profile_root=profile_root, runtime=runtime, test_mode=True,
            )
            if not started.running or stopped.running or not upgraded.upgraded or not identity_fixture.exists():
                raise RuntimeError("Product lifecycle smoke did not preserve all invariants.")
            result = {
                "first_flight": "identity", "install": "per-user", "keyring": type(keyring.get_keyring()).__name__,
                "profile_preserved": True, "runtime_start_stop": True, "upgrade": True, "version": KIN_VERSION,
            }
            print(json.dumps(result, sort_keys=True))
        return 0
    if args and args[0] == "product-uninstall":
        if getattr(sys, "frozen", False) and "--uninstall-helper" not in args:
            helper = Path(tempfile.gettempdir()) / f"KIN-uninstall-{os.getpid()}.exe"
            shutil.copy2(sys.executable, helper)
            subprocess.Popen([str(helper), "product-uninstall", "--uninstall-helper", *args[1:]])
            return 0
        uninstall_product(remove_profiles="--remove-profiles" in args)
        if "--uninstall-helper" in args:
            helper = str(Path(sys.executable)).replace("'", "''")
            subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                 f"Start-Sleep -Milliseconds 500; Remove-Item -LiteralPath '{helper}' -Force"],
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        return 0
    if args and args[0].startswith("kin://pair/"):
        from kin.onboarding.invites import parse_invite
        parse_invite(args[0])
        os.environ["KIN_PENDING_INVITE"] = args[0]
        args = []

    executable = Path(sys.executable)
    installed_root = product_root() / "app"
    is_installed = os.environ.get("KIN_PRODUCT_INSTALLED") == "1" or (
        executable.is_relative_to(installed_root) if hasattr(executable, "is_relative_to") else str(executable).startswith(str(installed_root))
    )
    if getattr(sys, "frozen", False) and not is_installed:
        install = install_product(executable)
        environment = os.environ.copy()
        environment["KIN_PRODUCT_INSTALLED"] = "1"
        subprocess.Popen([str(install.executable), "--installed", *args], cwd=str(install.executable.parent), env=environment)
        return 0
    if args and args[0] == "--installed":
        args = args[1:]
    if args:
        from kin.cli import app
        sys.argv = [sys.argv[0], *args]
        app()
        return 0
    from kin.tui.__main__ import main as tui_main
    tui_main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
