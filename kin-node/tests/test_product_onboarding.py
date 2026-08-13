from __future__ import annotations

import json

import pytest

from kin.agent_registry.loader import load_card_file
from kin.agent_registry.availability import compute_availability
from kin.identity.storage import load_llm_api_key
from kin.onboarding.agents import create_embedded_agent
from kin.onboarding.invites import KinInvite, create_invite, parse_invite
from kin.onboarding.providers import connect_provider
from kin.storage.db import create_schema, get_connection
from kin.schemas import AgentAvailability, AgentCard
from kin.tui.first_flight import FirstFlightController


def test_provider_credential_uses_existing_keychain_and_agent_is_safe_durable(tmp_path):
    profile = "product-owner"
    profile_dir = tmp_path / profile
    profile_dir.mkdir()
    connect_provider(profile, "openrouter", "sk-product-test-key")
    assert load_llm_api_key(profile, "openrouter") == "sk-product-test-key"
    card = create_embedded_agent(
        profile=profile,
        profile_dir=profile_dir,
        name="Research Friend",
        description="Research and summarize",
        provider="openrouter",
        model="openrouter/openai/gpt-4o-mini",
    )
    card_path = profile_dir / "agents" / "research-friend.yaml"
    loaded = load_card_file(card_path, profile_name=profile)
    assert loaded == card
    assert loaded.boundaries.network_access == "deny"
    assert loaded.boundaries.filesystem == "none"
    assert loaded.boundaries.shell == "deny"
    text = card_path.read_text(encoding="utf-8")
    assert "sk-product-test-key" not in text
    conn = get_connection(profile_dir / "kin.db")
    try:
        row = conn.execute("SELECT published_card_json FROM agents WHERE agent_id='research-friend'").fetchone()
    finally:
        conn.close()
    projection = json.loads(row[0])
    assert "adapter" not in projection
    assert "boundaries" not in projection
    assert "autonomy" not in projection


def test_invite_is_bounded_non_secret_and_never_creates_trust(tmp_path):
    invite = KinInvite("alice", "11" * 32, "22" * 32)
    code = create_invite(invite)
    assert parse_invite(code) == invite
    assert "private" not in code
    controller = FirstFlightController("bob", tmp_path / "bob")
    conn = controller._ensure_db()
    try:
        conn.execute("INSERT INTO identity (username, public_key, protocol_version) VALUES ('bob', ?, '1.1')", ("33" * 32,))
        conn.commit()
    finally:
        conn.close()
    prepared, fingerprint, error = controller.prepare_invite_pairing(code)
    assert error is None and prepared and fingerprint
    conn = controller._ensure_db()
    try:
        assert conn.execute("SELECT COUNT(*) FROM contacts").fetchone()[0] == 0
    finally:
        conn.close()


@pytest.mark.parametrize("code", ["", "not-an-invite", "kin://pair/AAAA.bad", "kin://pair/" + "A" * 5000])
def test_malformed_tampered_and_oversized_invites_are_rejected(code):
    with pytest.raises(ValueError):
        parse_invite(code)


def test_local_provider_is_keyless_but_paid_provider_is_not(tmp_path):
    connect_provider("local-owner", "ollama", None)
    with pytest.raises(ValueError, match="required"):
        connect_provider("local-owner", "openai", None)


def test_supported_remote_provider_agent_needs_key_when_credential_is_missing():
    card = AgentCard.model_validate({
        "schema_version": "1.1", "id": "remote", "name": "Remote", "description": "Remote",
        "adapter": {"type": "embedded", "provider": "openai", "model": "gpt-4o-mini"},
        "capabilities": {},
        "boundaries": {"max_runtime_seconds": 300, "max_artifact_bytes": 1048576},
        "autonomy": {},
    })
    assert compute_availability(card, "missing-key") is AgentAvailability.NEEDS_KEY
