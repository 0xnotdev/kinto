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
    if args and args[0] in {
        "--product-e2e-install", "--product-e2e-setup", "--product-e2e-worker",
        "--windows-credential-smoke",
    }:
        from kin.network.config import is_candidate_product_build

        if (
            not getattr(sys, "frozen", False)
            or not is_candidate_product_build()
            or os.environ.get("KIN_PRODUCT_E2E") != "1"
        ):
            raise RuntimeError("Candidate-only product test command refused outside the frozen E2E gate.")
        if args[0] == "--windows-credential-smoke":
            if os.name != "nt":
                raise RuntimeError("Windows Credential Manager smoke requires Windows.")
            import json
            import secrets
            from kin.identity.storage import (
                SecretNotFoundError,
                credential_backend_status,
                delete_llm_api_key,
                load_llm_api_key,
                save_llm_api_key,
            )

            secure, backend = credential_backend_status()
            if not secure or backend != "Windows Credential Manager":
                raise RuntimeError("The product is not using Windows Credential Manager.")
            profile = f"credential-smoke-{os.getpid()}"
            value = secrets.token_urlsafe(32)
            try:
                save_llm_api_key(profile, "openai", value)
                if not secrets.compare_digest(load_llm_api_key(profile, "openai"), value):
                    raise RuntimeError("Credential round-trip equality failed.")
            finally:
                delete_llm_api_key(profile, "openai")
            try:
                load_llm_api_key(profile, "openai")
                raise RuntimeError("Disposable credential remained after deletion.")
            except SecretNotFoundError:
                pass
            print(json.dumps({"backend": backend, "deleted": True, "round_trip": True}, sort_keys=True))
            return 0
        if args[0] == "--product-e2e-install":
            import argparse
            import json
            from kin.runtime.manager import RuntimeManager

            parser = argparse.ArgumentParser()
            parser.add_argument("--profile", required=True)
            parsed = parser.parse_args(args[1:])
            profile_dir = Path.home() / ".kin" / "profiles" / parsed.profile
            app_data = Path(os.environ["APPDATA"])
            target = product_root() / "app" / KIN_VERSION / "KIN.exe"
            runtime = RuntimeManager(
                parsed.profile, profile_dir, runtime_executable=target, app_data=app_data,
            )
            result = install_product(
                Path(sys.executable), runtime=runtime, profile=parsed.profile,
                app_data=app_data, test_mode=True,
            )
            state = runtime.status()
            startup = runtime._startup_script()
            print(json.dumps({
                "autostart": str(startup), "executable": str(result.executable),
                "runtime_pid": state.pid, "runtime_running": state.running,
                "upgraded": result.upgraded,
            }, sort_keys=True))
            return 0
        sys.argv = [sys.argv[0], *args[1:]]
        if args[0] == "--product-e2e-setup":
            from scripts.product_smoke_setup import main as setup_main

            setup_main()
        else:
            from scripts.smoke_v11_worker import main as worker_main

            worker_main()
        return 0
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
