"""Background relay synchronization loop using the existing node transport path."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from kin.node.app import _synchronize_once
from kin.runtime.manager import RuntimeManager
from kin.version import KIN_VERSION


def _atomic_json(path: Path, payload: dict[str, object]) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def run_runtime(profile: str, profile_dir: Path) -> int:
    manager = RuntimeManager(profile, profile_dir)
    manager.runtime_dir.mkdir(parents=True, exist_ok=True)
    while True:
        try:
            fd = os.open(manager.lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            break
        except FileExistsError:
            pid = manager._read_pid()
            if pid and manager._pid_running(pid):
                return 2
            manager.lock_path.unlink(missing_ok=True)
    os.write(fd, json.dumps({"pid": os.getpid(), "profile": profile}).encode("utf-8"))
    os.close(fd)
    app = SimpleNamespace(state=SimpleNamespace(profile_name=profile, db_path=profile_dir / "kin.db"))
    last_successful: str | None = None
    try:
        while not manager.stop_path.exists():
            result = _synchronize_once(app)
            if result.get("relay_connected"):
                last_successful = datetime.now(timezone.utc).isoformat()
            _atomic_json(manager.status_path, {
                "running": True, "profile": profile,
                "relay_connected": bool(result.get("relay_connected")),
                "last_successful_sync": last_successful,
                "pending_outbound_count": int(result.get("pending_outbound_count", 0)),
                "public_direct_endpoint_present": bool(result.get("public_direct_endpoint_present", False)),
                "version": KIN_VERSION, "pid": os.getpid(),
            })
            delay = 2.0 if result.get("pending_outbound_count") else 5.0
            deadline = time.monotonic() + delay
            while time.monotonic() < deadline and not manager.stop_path.exists():
                time.sleep(0.1)
        return 0
    finally:
        manager.stop_path.unlink(missing_ok=True)
        manager.lock_path.unlink(missing_ok=True)
        _atomic_json(manager.status_path, {"running": False, "profile": profile, "version": KIN_VERSION})
