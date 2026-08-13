"""Same-user runtime process ownership, stale recovery, and autostart."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from kin.runtime.status import RuntimeStatus


class RuntimeManager:
    """Own one background runtime for one profile through a small lifecycle interface."""

    def __init__(
        self,
        profile: str = "default",
        profile_dir: Path | None = None,
        *,
        runtime_executable: Path | None = None,
        app_data: Path | None = None,
    ) -> None:
        self.profile = profile
        self.profile_dir = profile_dir or (Path.home() / ".kin" / "profiles" / profile)
        self.runtime_dir = self.profile_dir / "runtime"
        self.lock_path = self.runtime_dir / "runtime.lock"
        self.guard_path = self.runtime_dir / "runtime.guard"
        self.status_path = self.runtime_dir / "status.json"
        self.stop_path = self.runtime_dir / "stop.request"
        self.runtime_executable = runtime_executable
        self.app_data = app_data

    def acquire_runtime_guard(self) -> int | None:
        """Acquire the profile's OS-released process lock without blocking."""
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(self.guard_path, os.O_CREAT | os.O_RDWR)
        try:
            if os.fstat(descriptor).st_size == 0:
                os.write(descriptor, b"0")
                os.fsync(descriptor)
            os.lseek(descriptor, 0, os.SEEK_SET)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return descriptor
        except OSError:
            os.close(descriptor)
            return None

    @staticmethod
    def release_runtime_guard(descriptor: int) -> None:
        try:
            os.lseek(descriptor, 0, os.SEEK_SET)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)

    def _guard_is_held(self) -> bool:
        descriptor = self.acquire_runtime_guard()
        if descriptor is None:
            return True
        self.release_runtime_guard(descriptor)
        return False

    @staticmethod
    def _pid_running(pid: int) -> bool:
        if pid <= 0:
            return False
        try:
            if os.name == "nt":
                result = subprocess.run(
                    ["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True,
                    text=True, timeout=3, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                return str(pid) in result.stdout
            os.kill(pid, 0)
            return True
        except (OSError, subprocess.SubprocessError):
            return False

    def _read_pid(self) -> int | None:
        try:
            return int(json.loads(self.lock_path.read_text(encoding="utf-8"))["pid"])
        except (OSError, ValueError, KeyError, json.JSONDecodeError, TypeError):
            return None

    def status(self) -> RuntimeStatus:
        pid = self._read_pid()
        running = bool(pid and self._pid_running(pid))
        if not running and self.lock_path.exists() and not self._guard_is_held():
            self.lock_path.unlink(missing_ok=True)
        try:
            raw = json.loads(self.status_path.read_text(encoding="utf-8")) if running else {}
        except (OSError, json.JSONDecodeError):
            raw = {}
        return RuntimeStatus(
            running=running, profile=self.profile,
            relay_connected=bool(raw.get("relay_connected", False)),
            last_successful_sync=raw.get("last_successful_sync"),
            pending_outbound_count=max(0, int(raw.get("pending_outbound_count", 0))),
            public_direct_endpoint_present=bool(raw.get("public_direct_endpoint_present", False)),
            pid=pid if running else None,
        )

    def _command(self) -> list[str]:
        args = ["--profile", self.profile, "--profile-dir", str(self.profile_dir)]
        if self.runtime_executable is not None:
            return [str(self.runtime_executable), "--profile", self.profile, "runtime", "run", "--profile-dir", str(self.profile_dir)]
        if getattr(sys, "frozen", False):
            return [sys.executable, "--profile", self.profile, "runtime", "run", "--profile-dir", str(self.profile_dir)]
        return [sys.executable, "-m", "kin.runtime", "run", *args]

    def start(self, *, wait_seconds: float = 5.0) -> RuntimeStatus:
        current = self.status()
        if current.running:
            return current
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        self.stop_path.unlink(missing_ok=True)
        kwargs: dict[str, object] = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL,
                                     "stderr": subprocess.DEVNULL, "cwd": str(self.profile_dir)}
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
        else:
            kwargs["start_new_session"] = True
        subprocess.Popen(self._command(), **kwargs)
        deadline = time.monotonic() + wait_seconds
        while time.monotonic() < deadline:
            state = self.status()
            if state.running:
                return state
            time.sleep(0.05)
        return self.status()

    def ensure(self) -> RuntimeStatus:
        state = self.status()
        return state if state.running else self.start()

    def stop(self, *, wait_seconds: float = 8.0) -> RuntimeStatus:
        state = self.status()
        if not state.running or state.pid is None:
            return state
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        self.stop_path.write_text("stop\n", encoding="utf-8")
        deadline = time.monotonic() + wait_seconds
        while time.monotonic() < deadline and self._pid_running(state.pid):
            time.sleep(0.1)
        if self._pid_running(state.pid):
            try:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/PID", str(state.pid), "/T", "/F"], capture_output=True,
                                   timeout=5, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                else:
                    os.kill(state.pid, signal.SIGTERM)
            except (OSError, subprocess.SubprocessError):
                pass
        self.lock_path.unlink(missing_ok=True)
        return self.status()

    def restart(self) -> RuntimeStatus:
        self.stop()
        return self.start()

    def _startup_script(self) -> Path:
        appdata = self.app_data or (Path(os.environ["APPDATA"]) if os.environ.get("APPDATA") else None)
        if appdata is None or (os.name != "nt" and self.app_data is None):
            raise RuntimeError("Per-user autostart is currently supported on Windows.")
        startup = Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        startup.mkdir(parents=True, exist_ok=True)
        return startup / f"KIN-{self.profile}-runtime.vbs"

    def enable_autostart(self) -> Path:
        target = self._startup_script()
        command = subprocess.list2cmdline(self._command()).replace('"', '""')
        target.write_text('Set shell = CreateObject("WScript.Shell")\n' + f'shell.Run "{command}", 0, False\n', encoding="utf-8")
        return target

    def disable_autostart(self) -> None:
        self._startup_script().unlink(missing_ok=True)
