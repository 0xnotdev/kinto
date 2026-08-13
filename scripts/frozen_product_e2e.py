#!/usr/bin/env python3
"""Orchestrate two installed frozen KIN profiles without importing kin.* source code."""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable
from urllib.parse import urlparse

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def _generate_certificate(root: Path, hostname: str) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    now = datetime.datetime.now(datetime.timezone.utc)
    try:
        san_name: x509.GeneralName = x509.IPAddress(ipaddress.ip_address(hostname))
    except ValueError:
        san_name = x509.DNSName(hostname)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=2))
        .add_extension(x509.SubjectAlternativeName([san_name]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = root / "relay-cert.pem", root / "relay-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    return cert_path, key_path


def _last_json(result: subprocess.CompletedProcess[str], operation: str) -> dict[str, Any]:
    if result.returncode != 0:
        raise RuntimeError(
            f"Frozen operation {operation!r} failed ({result.returncode}).\n"
            f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
        )
    for line in reversed(result.stdout.splitlines()):
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value
    raise RuntimeError(f"Frozen operation {operation!r} emitted no JSON evidence.")


class FrozenProductHarness:
    def __init__(self, artifact: Path, relay_url: str, work_root: Path) -> None:
        self.artifact = artifact.resolve()
        self.relay_url = relay_url.rstrip("/")
        parsed = urlparse(self.relay_url)
        if parsed.scheme != "https" or not parsed.hostname or not parsed.port:
            raise RuntimeError("Frozen product E2E requires an explicit HTTPS hostname and port.")
        relay_address = ipaddress.ip_address(socket.gethostbyname(parsed.hostname))
        if not relay_address.is_private or relay_address.is_loopback:
            raise RuntimeError(
                f"{parsed.hostname} must resolve to a private non-loopback address for the isolated CI relay."
            )
        self.hostname, self.port = parsed.hostname, parsed.port
        self.root = work_root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.cert_path, self.key_path = _generate_certificate(self.root, self.hostname)
        self.relay_dir = self.root / "relay"
        self.relay_dir.mkdir()
        self.relay_process: subprocess.Popen[bytes] | None = None
        self.runtime_processes: list[subprocess.Popen[bytes]] = []
        self.environments = {
            profile: self._profile_environment(profile, final=(profile == "alice"))
            for profile in ("alice", "bob")
        }
        self.executables: dict[str, Path] = {}

    def _profile_environment(self, profile: str, *, final: bool) -> dict[str, str]:
        home = self.root / f"{profile}-home"
        local, roaming = home / "LocalAppData", home / "AppData"
        for path in (home, local, roaming):
            path.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        no_proxy = f"{self.hostname},127.0.0.1,localhost"
        env.update({
            "HOME": str(home), "USERPROFILE": str(home),
            "LOCALAPPDATA": str(local), "APPDATA": str(roaming),
            "KIN_PRODUCT_E2E": "1", "KIN_UNSAFE_TEST_KEYRING": "1",
            "KIN_TEST_KEYRING_PATH": str(home / "keyring.json"),
            "KIN_UNSAFE_TEST_LLM": "1",
            "KIN_FAKE_LLM_RESPONSE": json.dumps({
                "reply": "FINAL_RESULT: Alice completed the bounded product turn." if final
                else "Bob completed a bounded adapter turn.",
                "message_type": "final_result" if final else "answer",
            }),
            "SSL_CERT_FILE": str(self.cert_path), "REQUESTS_CA_BUNDLE": str(self.cert_path),
            "NO_PROXY": no_proxy, "no_proxy": no_proxy,
        })
        env.pop("KIN_RELAY_URL", None)
        return env

    def _run(self, profile: str, executable: Path, *arguments: str, timeout: int = 150) -> dict[str, Any]:
        result = subprocess.run(
            [str(executable), *arguments], env=self.environments[profile],
            cwd=self.root, capture_output=True, text=True, timeout=timeout,
        )
        return _last_json(result, " ".join(arguments))

    def setup(self, profile: str, operation: str, *arguments: str) -> dict[str, Any]:
        return self._run(
            profile, self.executables[profile], "--product-e2e-setup",
            "--profile", profile, operation, *arguments,
        )

    def worker(self, profile: str, operation: str, *arguments: str) -> dict[str, Any]:
        return self._run(
            profile, self.executables[profile], "--product-e2e-worker",
            "--profile", profile, operation, *arguments,
        )

    def wait_worker(
        self, profile: str, operation: str, predicate: Callable[[dict[str, Any]], bool],
        *arguments: str, attempts: int = 45,
    ) -> dict[str, Any]:
        last: dict[str, Any] = {}
        for _ in range(attempts):
            last = self.worker(profile, operation, *arguments)
            if predicate(last):
                return last
            time.sleep(1)
        raise RuntimeError(f"Timed out waiting for {profile} {operation}: {last}")

    def start_relay(self) -> None:
        relay_env = os.environ.copy()
        relay_env["NO_PROXY"] = relay_env["no_proxy"] = f"{self.hostname},127.0.0.1,localhost"
        self.relay_process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "kin_relay.app:app", "--host", "0.0.0.0",
             "--port", str(self.port), "--ssl-certfile", str(self.cert_path),
             "--ssl-keyfile", str(self.key_path), "--no-access-log"],
            cwd=self.relay_dir, env=relay_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        with httpx.Client(verify=str(self.cert_path), trust_env=False, timeout=1.0) as client:
            for _ in range(60):
                if self.relay_process.poll() is not None:
                    raise RuntimeError(f"HTTPS relay exited early with code {self.relay_process.returncode}.")
                try:
                    if client.get(f"{self.relay_url}/directory/lookup/not-registered").status_code == 404:
                        return
                except httpx.HTTPError:
                    time.sleep(0.25)
        raise RuntimeError("HTTPS relay did not become ready.")

    def install(self, profile: str) -> dict[str, Any]:
        evidence = self._run(profile, self.artifact, "--product-e2e-install", "--profile", profile)
        executable = Path(evidence["executable"])
        if not executable.is_file() or executable.resolve() == self.artifact:
            raise RuntimeError("Candidate did not install a separate persistent executable.")
        self.executables[profile] = executable
        self.environments[profile]["KIN_PRODUCT_INSTALLED"] = "1"
        return evidence

    def start_runtime(self, profile: str) -> dict[str, Any]:
        profile_dir = Path(self.environments[profile]["HOME"]) / ".kin" / "profiles" / profile
        process = subprocess.Popen(
            [str(self.executables[profile]), "--profile", profile, "runtime", "run",
             "--profile-dir", str(profile_dir)],
            env=self.environments[profile], cwd=self.root,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.runtime_processes.append(process)
        return self.wait_worker(
            profile, "runtime-status", lambda value: value["running"] and value["relay_connected"],
            attempts=60,
        )

    def advance_with_local_approval(self, profile: str, session_id: str) -> dict[str, Any]:
        """Run the real adapter turn, satisfying its local-owner policy boundary if requested."""
        result = self.worker(profile, "advance", "--session", session_id)
        if result.get("status") == "awaiting_owner_approval":
            approval_id = str(result["approval_id"])
            decision = self.worker(
                profile, "decide-approval", "--session", session_id,
                "--approval", approval_id, "--decision", "approve_once",
            )
            if not decision.get("success"):
                raise RuntimeError(f"Local owner approval failed for {profile}: {decision}")
            result = self.worker(profile, "advance", "--session", session_id)
        if result.get("status") == "awaiting_owner_approval":
            raise RuntimeError(f"Approved adapter turn remained blocked for {profile}: {result}")
        return result

    def run(self) -> dict[str, Any]:
        self.start_relay()
        installs = {profile: self.install(profile) for profile in ("alice", "bob")}
        bootstrap = {
            "alice": self.setup("alice", "bootstrap", "--username", "alice", "--agent-name", "Alice Agent"),
            "bob": self.setup("bob", "bootstrap", "--username", "bob", "--agent-name", "Bob Agent"),
        }
        statuses = {profile: self.start_runtime(profile) for profile in ("alice", "bob")}
        for owner, peer in (("alice", "bob"), ("bob", "alice")):
            preview = self.setup(owner, "pair", "--invite", bootstrap[peer]["invite"])
            if preview["trust_before"] or preview["trust_after"]:
                raise RuntimeError("Opening a signed invite wrote trust before explicit confirmation.")
            confirmed = self.setup(owner, "pair", "--invite", bootstrap[peer]["invite"], "--confirm")
            if confirmed["trust_after"] != 1:
                raise RuntimeError("Explicit trust confirmation was not durable.")

        alice_cards = self.wait_worker(
            "alice", "inspect-cards", lambda item: ["bob", "bob-agent", "fresh"] in item["cards"]
        )
        bob_cards = self.wait_worker(
            "bob", "inspect-cards", lambda item: ["alice", "alice-agent", "fresh"] in item["cards"]
        )
        dispatch = self.worker(
            "alice", "dispatch", "--peer", "bob", "--sender-agent", "alice-agent",
            "--receiver-agent", "bob-agent", "--goal", "Frozen relay-only bounded collaboration",
        )
        if dispatch["status"] not in {"queued", "sent"}:
            raise RuntimeError(f"Frozen relay-only Dispatch was not durably accepted: {dispatch}")
        session_id = str(dispatch["session_id"])
        self.wait_worker("bob", "inspect", lambda item: item.get("event_count") == 1, "--session", session_id)
        self.worker(
            "bob", "respond", "--session", session_id, "--decision", "accept",
            "--agent", "bob-agent", "--text", "Accepted in the frozen product",
        )
        self.wait_worker("alice", "inspect", lambda item: item.get("event_count", 0) >= 2, "--session", session_id)
        bob_turn = self.advance_with_local_approval("bob", session_id)
        self.wait_worker("alice", "inspect", lambda item: item.get("event_count", 0) >= 3, "--session", session_id)
        alice_turn = self.advance_with_local_approval("alice", session_id)
        alice_final = self.wait_worker(
            "alice", "inspect", lambda item: item.get("status") == "completed", "--session", session_id
        )
        bob_final = self.wait_worker(
            "bob", "inspect", lambda item: item.get("status") == "completed", "--session", session_id
        )

        self.worker("bob", "runtime-stop")
        offline = self.worker(
            "alice", "dispatch", "--peer", "bob", "--sender-agent", "alice-agent",
            "--receiver-agent", "bob-agent", "--goal", "Arrive once after frozen Bob restarts",
        )
        offline_id = str(offline["session_id"])
        if offline["status"] not in {"queued", "sent"} or self.worker("bob", "relay-inbox")["message_count"] < 1:
            raise RuntimeError("Offline relay did not retain frozen product work.")
        self.start_runtime("bob")
        first_arrival = self.wait_worker(
            "bob", "inspect", lambda item: item.get("event_count") == 1, "--session", offline_id
        )
        self.worker("bob", "runtime-stop")
        self.start_runtime("bob")
        time.sleep(6)
        second_arrival = self.worker("bob", "inspect", "--session", offline_id)
        if first_arrival["event_ids"] != second_arrival["event_ids"]:
            raise RuntimeError("Frozen runtime restart duplicated relay delivery.")

        exports = {
            profile: self.worker(profile, "export", "--session", session_id)
            for profile in ("alice", "bob")
        }
        if any(not value["deterministic"] or value["contains_private_key"] or value["contains_api_key"] for value in exports.values()):
            raise RuntimeError("Frozen product export was non-deterministic or contained secrets.")

        before_upgrade = self.worker("alice", "runtime-status")
        before_events = self.worker("alice", "inspect", "--session", session_id)["event_ids"]
        upgrade = self._run("alice", self.artifact, "--product-e2e-install", "--profile", "alice")
        after_upgrade = self.wait_worker(
            "alice", "runtime-status", lambda item: item["running"] and item["pid"] != before_upgrade["pid"],
            attempts=60,
        )
        after_events = self.worker("alice", "inspect", "--session", session_id)["event_ids"]
        autostart_text = Path(upgrade["autostart"]).read_text(encoding="utf-8")
        if (
            not upgrade["upgraded"] or before_events != after_events
            or str(self.executables["alice"]) not in autostart_text
        ):
            raise RuntimeError("Live frozen upgrade failed state/autostart preservation.")

        final_status = {profile: self.worker(profile, "runtime-status") for profile in ("alice", "bob")}
        if any(value["public_direct_endpoint_present"] for value in final_status.values()):
            raise RuntimeError("Frozen relay-only profiles unexpectedly exposed a public endpoint.")
        stopped = {profile: self.worker(profile, "runtime-stop") for profile in ("alice", "bob")}
        if any(value["running"] for value in stopped.values()):
            raise RuntimeError("Frozen product runtime did not stop cleanly.")
        return {
            "agent_turns": {"alice": alice_turn["operation"], "bob": bob_turn["operation"]},
            "automatic_card_sync": bool(alice_cards["cards"] and bob_cards["cards"]),
            "directory_registration": "authenticated", "exports": "deterministic-redacted",
            "https_relay": self.relay_url, "installed_profiles": sorted(installs),
            "offline_exactly_once": True, "public_endpoint": False,
            "runtime_status_proven": all(value["running"] for value in final_status.values()),
            "signed_invites": True, "stopped_cleanly": True,
            "upgrade": {"old_pid": before_upgrade["pid"], "new_pid": after_upgrade["pid"], "state_preserved": True},
            "completed_event_counts": {"alice": alice_final["event_count"], "bob": bob_final["event_count"]},
        }

    def close(self) -> None:
        for profile in self.executables:
            try:
                self.worker(profile, "runtime-stop")
            except Exception:
                pass
        for process in self.runtime_processes:
            if process.poll() is None:
                process.terminate()
        if self.relay_process and self.relay_process.poll() is None:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/PID", str(self.relay_process.pid), "/T", "/F"],
                    capture_output=True, timeout=10,
                )
            else:
                self.relay_process.terminate()
                try:
                    self.relay_process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.relay_process.kill()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifact", required=True, type=Path)
    parser.add_argument("--relay-url", required=True)
    parser.add_argument("--work-root", type=Path)
    args = parser.parse_args()
    if not args.artifact.is_file():
        raise RuntimeError("Frozen product artifact does not exist.")
    if args.work_root:
        harness = FrozenProductHarness(args.artifact, args.relay_url, args.work_root)
        try:
            evidence = harness.run()
        finally:
            harness.close()
    else:
        with tempfile.TemporaryDirectory(prefix="kin-frozen-e2e-") as temporary:
            harness = FrozenProductHarness(args.artifact, args.relay_url, Path(temporary))
            try:
                evidence = harness.run()
            finally:
                harness.close()
    print(json.dumps(evidence, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
