"""Production adapter implementations exercised through the real session orchestrator."""

from __future__ import annotations

import sqlite3
import sys

import httpx
import keyring
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from kin.agent_registry.registry import register_card
from kin.schemas import (
    AgentAutonomy,
    AgentBoundaries,
    AgentCapabilities,
    AgentCard,
    AutonomyLevel,
    EmbeddedAdapterConfig,
    LocalCommandAdapterConfig,
    SdkAdapterConfig,
    WebhookAdapterConfig,
)
from kin.session.orchestrator import advance_session_turn
from kin.storage.migrations import run_migrations


def _card(adapter) -> AgentCard:
    return AgentCard(
        schema_version="1.1",
        id="alice_agent",
        name="Alice Agent",
        description="Production adapter integration fixture",
        adapter=adapter,
        capabilities=AgentCapabilities(tags=["test"], accepts=["text/plain"], produces=["text/plain"]),
        boundaries=AgentBoundaries(
            network_access="allow" if adapter.type == "webhook" else "deny",
            filesystem="workspace_read_write_with_approval" if adapter.type == "local_command" else "none",
            shell="approval_required" if adapter.type == "local_command" else "deny",
            max_runtime_seconds=5,
            max_artifact_bytes=1_048_576,
        ),
        autonomy=AgentAutonomy(
            relay_information=AutonomyLevel.ALWAYS_ALLOW,
            propose_actions=AutonomyLevel.ALWAYS_ASK,
            execute_local_actions=AutonomyLevel.ALWAYS_ASK,
        ),
    )


def _node(card: AgentCard):
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    run_migrations(conn)
    vault_key = b"test-vault-key-32bytes-long!!!!!"
    identity_key = ed25519.Ed25519PrivateKey.generate()
    conn.execute(
        "INSERT INTO identity VALUES (?, ?, ?, ?)",
        ("alice", identity_key.public_key().public_bytes_raw().hex(), "keyring-ref", "1.1"),
    )
    register_card(conn, vault_key, card, profile_name="alice")
    conn.execute("UPDATE agents SET enabled = 1 WHERE agent_id = ?", (card.id,))
    conn.execute(
        """INSERT INTO sessions (
               session_id, type, objective, initiator_username, receiver_username,
               status, sender_agent_id, receiver_agent_id, turn_limit,
               created_at, updated_at
           ) VALUES (
               'sess_real_adapter', 'ask', 'Summarize the approved input',
               'alice', 'bob', 'active', ?, 'bob_agent', 12,
               '2026-08-12T12:00:00Z', '2026-08-12T12:00:00Z'
           )""",
        (card.id,),
    )
    conn.commit()
    return conn, vault_key, identity_key


@pytest.mark.parametrize("adapter_type", ["embedded", "webhook", "local_command", "sdk"])
def test_all_declared_adapters_run_through_real_orchestrator(
    adapter_type: str,
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected = f"{adapter_type} production result"
    if adapter_type == "embedded":
        adapter_config = EmbeddedAdapterConfig(type="embedded", provider="openai", model="test-model")

        class Message:
            content = expected

        class Choice:
            message = Message()

        class Result:
            choices = [Choice()]

        monkeypatch.setattr("kin.identity.storage.load_llm_api_key", lambda profile, provider: "test-api-key")
        monkeypatch.setattr("litellm.completion", lambda **kwargs: Result())
    elif adapter_type == "webhook":
        adapter_config = WebhookAdapterConfig(
            type="webhook",
            webhook_url="https://agent.example.test/invoke",
            credential_ref="kin-alice-agent-alice_agent-webhook_secret",
        )
        monkeypatch.setattr(keyring, "get_password", lambda service, username: "test-webhook-secret")

        def post(self, url, **kwargs):
            return httpx.Response(
                200,
                json={"message": {"kind": "proposal", "content": expected}},
                request=httpx.Request("POST", url),
            )

        monkeypatch.setattr(httpx.Client, "post", post)
    elif adapter_type == "local_command":
        script = tmp_path / "local adapter.py"
        script.write_text(
            "import json\n"
            f"print(json.dumps({{'message': {{'kind': 'proposal', 'content': {expected!r}}}}}))\n",
            encoding="utf-8",
        )
        adapter_config = LocalCommandAdapterConfig(
            type="local_command",
            command=f'"{sys.executable}" "{script}"',
            working_directory=str(tmp_path),
        )
    else:
        module = tmp_path / "kin_real_sdk_fixture.py"
        module.write_text(
            "def run(request):\n"
            f"    return {{'message': {{'kind': 'proposal', 'content': {expected!r}}}}}\n",
            encoding="utf-8",
        )
        monkeypatch.syspath_prepend(str(tmp_path))
        adapter_config = SdkAdapterConfig(type="sdk", entry_point="kin_real_sdk_fixture:run")

    card = _card(adapter_config)
    conn, vault_key, identity_key = _node(card)
    try:
        result = advance_session_turn(
            conn,
            vault_key,
            identity_key,
            "alice",
            "sess_real_adapter",
            profile_name="alice",
        )
        assert result["status"] == "sent"
        assert result["queued_locally"] is True

        row = conn.execute(
            "SELECT kind, payload_json FROM session_events WHERE session_id = ? ORDER BY event_order DESC LIMIT 1",
            ("sess_real_adapter",),
        ).fetchone()
        assert row is not None and row[0] == "proposal"
        assert conn.execute(
            "SELECT COUNT(*) FROM outbound_envelope_queue WHERE session_id = ? AND delivery_state = 'pending'",
            ("sess_real_adapter",),
        ).fetchone()[0] == 1
    finally:
        conn.close()
