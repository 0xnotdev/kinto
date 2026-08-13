from __future__ import annotations

import json
import os

import pytest

from kin.runtime.manager import RuntimeManager


def test_stale_lock_is_recovered_without_false_running_status(tmp_path):
    manager = RuntimeManager("alice", tmp_path / "alice")
    manager.runtime_dir.mkdir(parents=True)
    manager.lock_path.write_text(json.dumps({"pid": 99999999, "profile": "alice"}), encoding="utf-8")
    state = manager.status()
    assert not state.running
    assert state.profile == "alice"
    assert not manager.lock_path.exists()


def test_status_contract_is_redacted(tmp_path, monkeypatch):
    manager = RuntimeManager("alice", tmp_path / "alice")
    manager.runtime_dir.mkdir(parents=True)
    manager.lock_path.write_text(json.dumps({"pid": os.getpid()}), encoding="utf-8")
    manager.status_path.write_text(json.dumps({
        "relay_connected": True,
        "last_successful_sync": "2026-08-13T00:00:00+00:00",
        "pending_outbound_count": 2,
        "public_direct_endpoint_present": False,
        "api_key": "must-not-escape",
        "recovery_phrase": "must-not-escape",
    }), encoding="utf-8")
    monkeypatch.setattr(manager, "_pid_running", lambda pid: True)
    payload = manager.status().to_dict()
    assert payload["relay_connected"] is True
    assert payload["pending_outbound_count"] == 2
    assert "api_key" not in payload
    assert "recovery_phrase" not in payload


def test_runtime_start_already_running_and_clean_stop(tmp_path, monkeypatch):
    monkeypatch.setenv("KIN_UNSAFE_TEST_KEYRING", "1")
    manager = RuntimeManager("runtime-test", tmp_path / "runtime-test")
    first = manager.start()
    try:
        assert first.running
        second = manager.start()
        assert second.running
        assert second.pid == first.pid
    finally:
        stopped = manager.stop()
    assert not stopped.running
    assert not manager.lock_path.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows per-user Startup registration")
def test_windows_autostart_install_and_remove_is_per_user(tmp_path, monkeypatch):
    monkeypatch.setenv("APPDATA", str(tmp_path / "AppData" / "Roaming"))
    manager = RuntimeManager("alice", tmp_path / "profile")
    script = manager.enable_autostart()
    text = script.read_text(encoding="utf-8")
    assert "WScript.Shell" in text
    assert "alice" in text
    assert str(script).startswith(str(tmp_path))
    manager.disable_autostart()
    assert not script.exists()
