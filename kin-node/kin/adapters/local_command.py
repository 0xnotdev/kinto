"""Supervised local command subprocess bridge implementation per §15.7 and §2.2."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

from kin.adapters.base import (
    AdapterActivityEvent,
    AdapterMessage,
    AdapterRequest,
    AdapterResponse,
)
from kin.schemas import AgentCard, MessageKind


class LocalCommandAdapter:
    """Supervised local command subprocess execution bridge."""

    ALLOWED_ENV_VARS: set[str] = {"PATH", "HOME", "USERPROFILE", "LANG", "LC_ALL", "SYSTEMROOT", "TMP", "TEMP"}

    def __init__(self, card: AgentCard):
        self.card = card
        if card.adapter.type != "local_command" and getattr(card.adapter.type, "value", None) != "local_command":
            raise ValueError("LocalCommandAdapter requires a card with adapter.type == 'local_command'.")

    def invoke(self, request: AdapterRequest, vault_key: bytes | None = None) -> AdapterResponse:
        """Execute supervised subprocess command bounded by security constraints."""
        adapter_cfg = self.card.adapter
        cmd_cfg = adapter_cfg.command
        if isinstance(cmd_cfg, str):
            import shlex
            # ``posix=False`` retains surrounding quotes and makes a normal
            # Windows command such as ``"C:\\Program Files\\...\\python.exe"``
            # impossible to spawn with ``shell=False``. POSIX tokenization
            # removes those grouping quotes while preserving quoted Windows
            # backslashes.
            cmd_args = shlex.split(cmd_cfg, posix=True)
        elif isinstance(cmd_cfg, list):
            cmd_args = cmd_cfg
        else:
            return AdapterResponse(
                events=[AdapterActivityEvent(label="Invalid command configuration")],
                error={"code": "INVALID_COMMAND_CONFIG", "message": "Command must be a string or list of argument strings."},
            )

        if not cmd_args:
            return AdapterResponse(
                events=[AdapterActivityEvent(label="Invalid command configuration")],
                error={"code": "INVALID_COMMAND_CONFIG", "message": "Command cannot be empty."},
            )

        # 1. Re-verify working directory as absolute and traversal-free
        work_dir = Path(adapter_cfg.working_directory).resolve()
        if not work_dir.is_absolute():
            return AdapterResponse(
                events=[AdapterActivityEvent(label="Insecure working directory configuration")],
                error={"code": "INSECURE_WORKING_DIR", "message": "Working directory must be an absolute path."},
            )
        if ".." in adapter_cfg.working_directory:
            return AdapterResponse(
                events=[AdapterActivityEvent(label="Path traversal detected in working directory")],
                error={"code": "PATH_TRAVERSAL_DETECTED", "message": "Path traversal '..' is forbidden in working directory."},
            )

        # 2. Build minimal environment dict (no parent env leakage)
        minimal_env: dict[str, str] = {}
        for k in self.ALLOWED_ENV_VARS:
            if k in os.environ:
                minimal_env[k] = os.environ[k]

        # 3. Timeouts and limits
        max_runtime = float(self.card.boundaries.max_runtime_seconds or 30.0)
        max_bytes = int(self.card.boundaries.max_artifact_bytes or 1_048_576)

        # 4. Invoke via subprocess.Popen(shell=False)
        popen_kwargs: dict[str, Any] = {
            "cwd": str(work_dir),
            "env": minimal_env,
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "shell": False,
        }
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            popen_kwargs["start_new_session"] = True

        try:
            process = subprocess.Popen(cmd_args, **popen_kwargs)
        except Exception as e:
            return AdapterResponse(
                events=[AdapterActivityEvent(label=f"Failed to spawn process: {e}")],
                error={"code": "PROCESS_SPAWN_FAILED", "message": str(e)},
            )

        # Write request JSON to stdin
        req_json_bytes = json.dumps(request.model_dump(mode="json")).encode("utf-8")

        stdout_capture = bytearray()
        stderr_capture = bytearray()
        output_totals = {"stdout": 0, "stderr": 0}
        timed_out = False

        def drain_stream(stream, capture: bytearray, stream_name: str) -> None:
            try:
                while True:
                    chunk = stream.read(65_536)
                    if not chunk:
                        break
                    output_totals[stream_name] += len(chunk)
                    remaining = max_bytes - len(capture)
                    if remaining > 0:
                        capture.extend(chunk[:remaining])
            finally:
                stream.close()

        def write_request() -> None:
            try:
                process.stdin.write(req_json_bytes)
                process.stdin.flush()
            except (BrokenPipeError, OSError):
                pass
            finally:
                process.stdin.close()

        stdout_thread = threading.Thread(
            target=drain_stream,
            args=(process.stdout, stdout_capture, "stdout"),
            name=f"kin-local-stdout-{process.pid}",
            daemon=True,
        )
        stderr_thread = threading.Thread(
            target=drain_stream,
            args=(process.stderr, stderr_capture, "stderr"),
            name=f"kin-local-stderr-{process.pid}",
            daemon=True,
        )
        stdin_thread = threading.Thread(
            target=write_request,
            name=f"kin-local-stdin-{process.pid}",
            daemon=True,
        )
        stdout_thread.start()
        stderr_thread.start()
        stdin_thread.start()

        try:
            process.wait(timeout=max_runtime)
        except subprocess.TimeoutExpired:
            timed_out = True
            self._kill_process_tree(process.pid)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

        stdin_thread.join(timeout=2)
        stdout_thread.join(timeout=2)
        stderr_thread.join(timeout=2)
        stdout_bytes = bytes(stdout_capture)
        stderr_bytes = bytes(stderr_capture)

        events: list[AdapterActivityEvent] = []

        if timed_out:
            events.append(AdapterActivityEvent(label=f"Process tree killed due to runtime timeout ({max_runtime}s)"))
            return AdapterResponse(
                events=events,
                error={
                    "code": "PROCESS_TIMEOUT_KILLED",
                    "message": f"Local command timed out after {max_runtime}s and process tree was terminated.",
                },
            )

        # Bounded stdout/stderr
        truncated = output_totals["stdout"] > max_bytes or output_totals["stderr"] > max_bytes

        if truncated:
            events.append(AdapterActivityEvent(label=f"Output truncated to max_artifact_bytes ({max_bytes} bytes)"))

        if process.returncode != 0:
            return AdapterResponse(
                events=events + [AdapterActivityEvent(label=f"Local command exited with status {process.returncode}")],
                error={
                    "code": "PROCESS_EXIT_NONZERO",
                    "message": f"Local command exited with non-zero status {process.returncode}.",
                },
            )

        out_text = stdout_bytes.decode("utf-8", errors="replace").strip()

        # Parse JSON response from output if present, or treat stdout as message content
        if out_text.startswith("{") and out_text.endswith("}"):
            try:
                parsed = json.loads(out_text)
                if not isinstance(parsed, dict):
                    raise ValueError("adapter JSON output must be an object")
                return AdapterResponse.model_validate(parsed)
            except Exception:
                return AdapterResponse(
                    events=events + [AdapterActivityEvent(label="Local command returned malformed adapter JSON")],
                    error={
                        "code": "MALFORMED_ADAPTER_OUTPUT",
                        "message": "Local command returned JSON that does not match the KIN V1.1 adapter response contract.",
                    },
                )

        return AdapterResponse(
            events=events,
            message=AdapterMessage(kind=MessageKind.PROPOSAL, content=out_text or "Process completed with no output."),
        )

    def _kill_process_tree(self, pid: int) -> None:
        """Kill entire process tree to prevent orphaned child processes."""
        try:
            if sys.platform == "win32":
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True, check=False)
            else:
                try:
                    import psutil

                    parent = psutil.Process(pid)
                    children = parent.children(recursive=True)
                    for child in children:
                        child.kill()
                    parent.kill()
                except ImportError:
                    os.killpg(os.getpgid(pid), signal.SIGKILL)
        except Exception:
            pass
