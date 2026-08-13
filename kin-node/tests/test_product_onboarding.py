from __future__ import annotations

import json
import base64
import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from kin.agent_registry.loader import load_card_file
from kin.agent_registry.availability import compute_availability
from kin.identity.storage import SecretNotFoundError, load_llm_api_key, save_llm_api_key
from kin.onboarding.agents import create_embedded_agent
from kin.onboarding.invites import KinInvite, create_invite, parse_invite
from kin.onboarding.providers import connect_provider, provider_connected, resolve_provider_model
from kin.storage.db import create_schema, get_connection
from kin.schemas import AgentAvailability, AgentCard
from kin.tui.first_flight import FirstFlightController


def test_provider_credential_uses_existing_keychain_and_agent_is_safe_durable(tmp_path):
    profile = "product-owner"
    profile_dir = tmp_path / profile
    profile_dir.mkdir()
    connect_provider(
        profile,
        "openrouter",
        "sk-product-test-key",
        model="default",
        validator=lambda preset, secret, model: None,
    )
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
    assert b"sk-product-test-key" not in (profile_dir / "kin.db").read_bytes()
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
    private_key = ed25519.Ed25519PrivateKey.generate()
    invite = KinInvite(
        "alice",
        private_key.public_key().public_bytes_raw().hex(),
        x25519.X25519PrivateKey.generate().public_key().public_bytes_raw().hex(),
    )
    code = create_invite(invite, private_key.private_bytes_raw())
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


def _rewrite_invite(code: str, **changes: str) -> str:
    payload = code.removeprefix("kin://pair/").split(".", 1)[0]
    raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
    data = json.loads(raw)
    aliases = {
        "x": "x25519_public_key",
        "ed": "ed25519_public_key",
        "u": "username",
        "v": "protocol_version",
    }
    for key, value in changes.items():
        if key == "sig":
            data["signature"] = value
        else:
            data["binding"][aliases[key]] = value
    modified = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
    encoded = base64.urlsafe_b64encode(modified).decode("ascii").rstrip("=")
    checksum = hashlib.sha256(modified).hexdigest()[:16]
    return f"kin://pair/{encoded}.{checksum}"


@pytest.mark.parametrize(
    "change",
    [
        {"x": "44" * 32},
        {"ed": "55" * 32},
        {"u": "mallory"},
        {"v": "1.2"},
        {"sig": "66" * 64},
    ],
)
def test_signed_invite_rejects_modified_identity_binding_even_with_recomputed_checksum(change):
    private_key = ed25519.Ed25519PrivateKey.generate()
    invite = KinInvite(
        "alice",
        private_key.public_key().public_bytes_raw().hex(),
        x25519.X25519PrivateKey.generate().public_key().public_bytes_raw().hex(),
    )
    code = create_invite(invite, private_key.private_bytes_raw())

    with pytest.raises(ValueError, match="malformed, tampered, or unsupported"):
        parse_invite(_rewrite_invite(code, **change))


def test_unsigned_legacy_invite_is_rejected():
    raw = json.dumps(
        {"v": "1.1", "u": "alice", "ed": "11" * 32, "x": "22" * 32},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    payload = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    checksum = hashlib.sha256(raw).hexdigest()[:16]

    with pytest.raises(ValueError, match="malformed, tampered, or unsupported"):
        parse_invite(f"kin://pair/{payload}.{checksum}")


@pytest.mark.parametrize("code", ["", "not-an-invite", "kin://pair/AAAA.bad", "kin://pair/" + "A" * 5000])
def test_malformed_tampered_and_oversized_invites_are_rejected(code):
    with pytest.raises(ValueError):
        parse_invite(code)


def test_local_provider_is_keyless_but_paid_provider_is_not(tmp_path):
    connect_provider(
        "local-owner", "ollama", None, model="default", validator=lambda preset, secret, model: None
    )
    with pytest.raises(ValueError, match="required"):
        connect_provider("local-owner", "openai", None)


@pytest.mark.parametrize(
    ("provider", "expected"),
    [
        ("openrouter", "openrouter/openai/gpt-4o-mini"),
        ("openai", "gpt-4o-mini"),
        ("ollama", "ollama/llama3.1"),
    ],
)
def test_provider_default_model_is_provider_aware(provider: str, expected: str):
    assert resolve_provider_model(provider, "default") == expected
    assert resolve_provider_model(provider, "") == expected


def test_explicit_provider_compatible_custom_model_is_retained():
    assert resolve_provider_model("openrouter", "openrouter/anthropic/claude-sonnet-4") == "openrouter/anthropic/claude-sonnet-4"
    assert resolve_provider_model("openai", "gpt-5-mini") == "gpt-5-mini"
    assert resolve_provider_model("ollama", "ollama/qwen3:8b") == "ollama/qwen3:8b"


@pytest.mark.parametrize("provider", ["openai", "openrouter"])
def test_failed_remote_provider_validation_stores_no_credential_or_readiness(provider: str):
    profile = f"invalid-{provider}"
    secret = f"sk-{provider}-definitely-invalid"

    def reject(preset, credential, model):
        assert credential == secret
        raise ValueError("Provider rejected the credential.")

    with pytest.raises(ValueError, match="rejected"):
        connect_provider(profile, provider, secret, model="default", validator=reject)
    with pytest.raises(SecretNotFoundError):
        load_llm_api_key(profile, provider)
    assert provider_connected(profile, provider) is False


@pytest.mark.parametrize(
    ("message", "model"),
    [("Ollama is unreachable.", "default"), ("Ollama model must be pulled first.", "ollama/missing")],
)
def test_failed_ollama_validation_is_not_ready(message: str, model: str):
    profile = "ollama-not-ready-" + model.replace("/", "-")

    def reject(preset, credential, resolved_model):
        raise ValueError(message)

    with pytest.raises(ValueError, match="Ollama"):
        connect_provider(profile, "ollama", None, model=model, validator=reject)
    assert provider_connected(profile, "ollama") is False


def test_failed_validation_does_not_create_fake_ready_agent(tmp_path):
    profile = "failed-provider-agent"
    profile_dir = tmp_path / profile
    profile_dir.mkdir()
    controller = FirstFlightController(
        profile,
        profile_dir,
        provider_validator=lambda preset, secret, model: (_ for _ in ()).throw(ValueError("invalid credential")),
    )
    credential = "sk-secret-must-not-persist"
    error = controller.connect_ai("openai", "default", credential, "Fake Ready", "must fail")
    assert error is not None
    assert credential not in repr(error)
    assert not (profile_dir / "agents").exists()
    db_text = (profile_dir / "kin.db").read_bytes() if (profile_dir / "kin.db").exists() else b""
    assert credential.encode() not in db_text


def test_supported_remote_provider_agent_needs_key_when_credential_is_missing():
    card = AgentCard.model_validate({
        "schema_version": "1.1", "id": "remote", "name": "Remote", "description": "Remote",
        "adapter": {"type": "embedded", "provider": "openai", "model": "gpt-4o-mini"},
        "capabilities": {},
        "boundaries": {"max_runtime_seconds": 300, "max_artifact_bytes": 1048576},
        "autonomy": {},
    })
    assert compute_availability(card, "missing-key") is AgentAvailability.NEEDS_KEY


def test_credential_presence_without_successful_readiness_is_not_ready():
    profile = "unvalidated-key"
    save_llm_api_key(profile, "openai", "sk-present-but-unvalidated")
    card = AgentCard.model_validate({
        "schema_version": "1.1", "id": "unvalidated", "name": "Unvalidated", "description": "Unvalidated",
        "adapter": {"type": "embedded", "provider": "openai", "model": "gpt-4o-mini"},
        "capabilities": {},
        "boundaries": {"max_runtime_seconds": 300, "max_artifact_bytes": 1048576},
        "autonomy": {},
    })
    assert compute_availability(card, profile) is AgentAvailability.OFFLINE
