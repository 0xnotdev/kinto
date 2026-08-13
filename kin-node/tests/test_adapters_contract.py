"""Unit tests for adapter contract, schemas, and factory (§15.7)."""

from __future__ import annotations

import time

import httpx
import keyring
import multiprocessing
import pytest
from pydantic import ValidationError

from kin.adapters import (
    AdapterActivityEvent,
    AdapterApprovalEvent,
    AdapterErrorEvent,
    AdapterRequest,
    AdapterResponse,
    get_adapter,
)
from kin.adapters.embedded import EmbeddedAdapter
from kin.adapters.local_command import LocalCommandAdapter
from kin.adapters.sdk import SdkAdapter
from kin.adapters.webhook import WebhookAdapter
from kin.schemas import (
    ActionClass,
    AgentAutonomy,
    AgentBoundaries,
    AgentCapabilities,
    AgentCard,
    ApprovalRequest,
    AutonomyLevel,
    EmbeddedAdapterConfig,
    LocalCommandAdapterConfig,
    MessageKind,
    SdkAdapterConfig,
    WebhookAdapterConfig,
)


def _make_card(adapter_type: str) -> AgentCard:
    if adapter_type == "embedded":
        adapter_cfg = EmbeddedAdapterConfig(type="embedded", provider="openai", model="gpt-4o")
    elif adapter_type == "webhook":
        adapter_cfg = WebhookAdapterConfig(type="webhook", webhook_url="https://agent.example.com/webhook", credential_ref="cred_1")
    elif adapter_type == "local_command":
        adapter_cfg = LocalCommandAdapterConfig(type="local_command", command="echo test", working_directory="/tmp")
    elif adapter_type == "sdk":
        adapter_cfg = SdkAdapterConfig(type="sdk", entry_point="kin.adapters.sdk:SdkAdapter")

    return AgentCard(
        schema_version="1.1",
        id="test_ag",
        name="Test Agent",
        description="Test Agent Description",
        adapter=adapter_cfg,
        capabilities=AgentCapabilities(tags=[], accepts=[], produces=[]),
        boundaries=AgentBoundaries(network_access="deny", filesystem="none", shell="deny", max_runtime_seconds=30, max_artifact_bytes=1048576),
        autonomy=AgentAutonomy(relay_information=AutonomyLevel.ALWAYS_ALLOW, propose_actions=AutonomyLevel.ALWAYS_ASK, execute_local_actions=AutonomyLevel.ALWAYS_ASK),
    )


def test_adapter_factory_dispatch():
    c_emb = _make_card("embedded")
    a_emb = get_adapter(c_emb)
    assert isinstance(a_emb, EmbeddedAdapter)

    c_web = _make_card("webhook")
    a_web = get_adapter(c_web)
    assert isinstance(a_web, WebhookAdapter)

    c_cmd = _make_card("local_command")
    a_cmd = get_adapter(c_cmd)
    assert isinstance(a_cmd, LocalCommandAdapter)

    c_sdk = _make_card("sdk")
    assert isinstance(get_adapter(c_sdk), SdkAdapter)


def test_adapter_request_schema_validation():
    req = AdapterRequest(
        schema_version="1.1",
        protocol_version="1.1",
        session={"id": "s1", "type": "ask", "turn": 1},
        self_participant={"agent_id": "a1", "card_snapshot": {}},
        peer={"person": "bob", "agent_id": "b1", "card_snapshot": {}},
        objective="Test objective",
    )
    assert req.schema_version == "1.1"

    with pytest.raises(ValidationError):
        AdapterRequest(
            session={"id": "s1"},
            self_participant={},
            peer={},
            objective="test",
            extra_field="forbidden",
        )


def _write_sdk_fixture(tmp_path):
    module_path = tmp_path / "kin_test_sdk_fixture.py"
    module_path.write_text(
        """\
import time

def sdk_agent(request):
    return {
        "schema_version": "1.1",
        "protocol_version": "1.1",
        "events": [{"event_kind": "activity", "label": "SDK work complete"}],
        "message": {"kind": "proposal", "content": request.objective},
    }

def sdk_slow_agent(request):
    time.sleep(60)
    return sdk_agent(request)

def sdk_extra_argument_probe(request, *extra):
    response = sdk_agent(request)
    response["message"]["content"] = str(len(extra))
    return response
""",
        encoding="utf-8",
    )
    return module_path


def test_sdk_adapter_invokes_owner_entry_point_through_normalized_contract(tmp_path, monkeypatch):
    _write_sdk_fixture(tmp_path)
    monkeypatch.syspath_prepend(str(tmp_path))
    card = _make_card("sdk")
    card.adapter.entry_point = "kin_test_sdk_fixture:sdk_agent"
    adapter = get_adapter(card)
    response = adapter.invoke(
        AdapterRequest(
            session={"id": "s1", "type": "ask", "turn": 1},
            self_participant={"agent_id": "test_ag", "card_snapshot": {}},
            peer={"person": "bob", "agent_id": "bob_agent", "card_snapshot": {}},
            objective="bounded SDK objective",
        )
    )

    assert response.message is not None
    assert response.message.content == "bounded SDK objective"
    assert response.events[0].label == "SDK work complete"


def test_sdk_adapter_timeout_terminates_worker_process(tmp_path, monkeypatch):
    _write_sdk_fixture(tmp_path)
    monkeypatch.syspath_prepend(str(tmp_path))
    card = _make_card("sdk")
    card.adapter.entry_point = "kin_test_sdk_fixture:sdk_slow_agent"
    card.boundaries.max_runtime_seconds = 1
    before_children = {child.pid for child in multiprocessing.active_children()}
    started = time.monotonic()
    response = SdkAdapter(card).invoke(
        AdapterRequest(
            session={"id": "s1", "type": "ask", "turn": 1},
            self_participant={"agent_id": "test_ag", "card_snapshot": {}},
            peer={"person": "bob", "agent_id": "bob_agent", "card_snapshot": {}},
            objective="must time out",
        ),
        vault_key=b"must-not-reach-sdk",
    )

    assert time.monotonic() - started < 5
    assert response.error is not None and response.error.code == "ADAPTER_TIMEOUT"
    assert {child.pid for child in multiprocessing.active_children()} == before_children


def test_sdk_adapter_never_exposes_the_vault_key_to_owner_code(tmp_path, monkeypatch):
    _write_sdk_fixture(tmp_path)
    monkeypatch.syspath_prepend(str(tmp_path))
    card = _make_card("sdk")
    card.adapter.entry_point = "kin_test_sdk_fixture:sdk_extra_argument_probe"
    response = SdkAdapter(card).invoke(
        AdapterRequest(
            session={"id": "s1", "type": "ask", "turn": 1},
            self_participant={"agent_id": "test_ag", "card_snapshot": {}},
            peer={"person": "bob", "agent_id": "bob_agent", "card_snapshot": {}},
            objective="least-data SDK contract",
        ),
        vault_key=b"sensitive-vault-key-must-stay-parent-side",
    )

    assert response.error is None
    assert response.message is not None
    assert response.message.content == "0"


def test_webhook_adapter_uses_validated_webhook_url(monkeypatch):
    observed = {}

    def post(self, url, **kwargs):
        observed["url"] = url
        return httpx.Response(
            200,
            json={
                "schema_version": "1.1",
                "protocol_version": "1.1",
                "message": {"kind": "proposal", "content": "webhook result"},
            },
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(httpx.Client, "post", post)
    monkeypatch.setattr(keyring, "get_password", lambda service, username: "test-webhook-token")
    response = get_adapter(_make_card("webhook")).invoke(
        AdapterRequest(
            session={"id": "s1", "type": "ask", "turn": 1},
            self_participant={"agent_id": "test_ag", "card_snapshot": {}},
            peer={"person": "bob", "agent_id": "bob_agent", "card_snapshot": {}},
            objective="call the configured webhook",
        )
    )

    assert observed["url"] == "https://agent.example.com/webhook"
    assert response.message is not None and response.message.content == "webhook result"


def test_webhook_adapter_loads_bearer_credential_from_declared_service(monkeypatch):
    observed = {}

    def get_password(service, username):
        observed["service"] = service
        observed["username"] = username
        return "super-secret-webhook-token"

    def post(self, url, **kwargs):
        observed["authorization"] = kwargs["headers"].get("Authorization")
        return httpx.Response(
            200,
            json={"message": {"kind": "proposal", "content": "authenticated"}},
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(keyring, "get_password", get_password)
    monkeypatch.setattr(httpx.Client, "post", post)
    response = WebhookAdapter(_make_card("webhook")).invoke(
        AdapterRequest(
            session={"id": "s1", "type": "ask", "turn": 1},
            self_participant={"agent_id": "test_ag", "card_snapshot": {}},
            peer={"person": "bob", "agent_id": "bob_agent", "card_snapshot": {}},
            objective="authenticated call",
        )
    )

    assert response.error is None
    assert observed == {
        "service": "cred_1",
        "username": "webhook_secret",
        "authorization": "Bearer super-secret-webhook-token",
    }


def test_webhook_missing_credential_fails_before_network(monkeypatch):
    network_called = False

    def post(self, url, **kwargs):
        nonlocal network_called
        network_called = True
        raise AssertionError("network must not be called without the configured credential")

    monkeypatch.setattr(keyring, "get_password", lambda service, username: None)
    monkeypatch.setattr(httpx.Client, "post", post)
    response = WebhookAdapter(_make_card("webhook")).invoke(
        AdapterRequest(
            session={"id": "s1", "type": "ask", "turn": 1},
            self_participant={"agent_id": "test_ag", "card_snapshot": {}},
            peer={"person": "bob", "agent_id": "bob_agent", "card_snapshot": {}},
            objective="must not call unauthenticated",
        )
    )

    assert network_called is False
    assert response.error is not None
    assert response.error.code == "ADAPTER_EXECUTION_ERROR"
    assert "credential" in response.error.message.lower()


def test_embedded_adapter_uses_profile_key_and_card_timeout(monkeypatch):
    observed = {}

    class Message:
        content = "bounded embedded result"

    class Choice:
        message = Message()

    class Result:
        choices = [Choice()]

    def fake_completion(**kwargs):
        observed.update(kwargs)
        return Result()

    monkeypatch.setattr("kin.identity.storage.load_llm_api_key", lambda profile, provider: "profile-api-key")
    monkeypatch.setattr("litellm.completion", fake_completion)
    card = _make_card("embedded")
    card.boundaries.max_runtime_seconds = 7
    response = EmbeddedAdapter(card, profile_name="alice").invoke(
        AdapterRequest(
            session={"id": "s1", "type": "ask", "turn": 1},
            self_participant={"agent_id": "test_ag", "card_snapshot": {}},
            peer={"person": "bob", "agent_id": "bob_agent", "card_snapshot": {}},
            objective="bounded embedded call",
        )
    )

    assert response.message is not None
    assert response.message.content == "bounded embedded result"
    assert observed["api_key"] == "profile-api-key"
    assert observed["timeout"] == 7


def test_embedded_adapter_guarded_fake_uses_real_adapter_path(monkeypatch):
    monkeypatch.setenv("KIN_UNSAFE_TEST_LLM", "1")
    monkeypatch.setenv("KIN_FAKE_LLM_RESPONSE", '{"reply":"bounded fake answer","message_type":"answer"}')
    card = _make_card("embedded")

    response = EmbeddedAdapter(card, profile_name="alice").invoke(
        AdapterRequest(
            session={"id": "s1", "type": "ask", "turn": 1},
            self_participant={"agent_id": "test_ag", "card_snapshot": {}},
            peer={"person": "bob", "agent_id": "bob_agent", "card_snapshot": {}},
            objective="candidate E2E adapter path",
        )
    )

    assert response.message is not None
    assert response.message.kind == MessageKind.ANSWER
    assert response.message.content == "bounded fake answer"
    assert response.events[0].label == "Completed guarded deterministic test inference"


from kin.schemas import RiskLabel

def test_adapter_event_discriminated_union():
    act = AdapterActivityEvent(label="Doing work")
    assert act.event_kind == "activity"

    req_ev = AdapterApprovalEvent(
        approval_request=ApprovalRequest(
            schema_version="1.1",
            approval_id="app_1",
            session_id="s1",
            agent_id="test_ag",
            action_class=ActionClass.WORKSPACE_WRITE,
            summary="Writing file",
            reason="Writing file to workspace",
            risk_label=RiskLabel.MEDIUM,
            requested_scope={"path": "/path/to/file"},
            expires_at="2026-07-22T12:00:00Z",
        )
    )
    assert req_ev.event_kind == "approval_request"

    err = AdapterErrorEvent(code="ERR", message="Failed")
    assert err.event_kind == "error"
