from __future__ import annotations

import json
import secrets
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from fastapi.testclient import TestClient

from kin_relay.app import app
from kin_relay.db import create_schema, get_connection


@pytest.fixture
def client() -> TestClient:
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "directory-auth.db"
        conn = get_connection(db_path)
        create_schema(conn)
        conn.close()
        app.state.db_path = str(db_path)
        with TestClient(app) as test_client:
            yield test_client


def _signed_registration(
    private_key: ed25519.Ed25519PrivateKey,
    *,
    username: str = "alice",
    x25519_public_key: str | None = None,
    endpoint: str = "https://alice.example",
    timestamp: str | None = None,
    request_id: str | None = None,
) -> dict[str, str]:
    body = {
        "schema": "kin.directory-registration/1",
        "protocol_version": "1.1",
        "username": username,
        "public_key": private_key.public_key().public_bytes_raw().hex(),
        "x25519_public_key": x25519_public_key
        or x25519.X25519PrivateKey.generate().public_key().public_bytes_raw().hex(),
        "endpoint": endpoint,
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
        "request_id": request_id or secrets.token_hex(16),
    }
    canonical = json.dumps(body, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return {**body, "signature": private_key.sign(canonical).hex()}


def test_directory_requires_signed_proof_for_first_registration(client) -> None:
    private_key = ed25519.Ed25519PrivateKey.generate()
    signed = _signed_registration(private_key)
    assert client.post("/directory/register", json=signed).status_code == 200

    unsigned = {key: value for key, value in _signed_registration(ed25519.Ed25519PrivateKey.generate(), username="bob").items() if key != "signature"}
    assert client.post("/directory/register", json=unsigned).status_code in {400, 401, 422}


def test_directory_rejects_forgery_key_mutation_stale_and_replay(client) -> None:
    owner = ed25519.Ed25519PrivateKey.generate()
    x_key = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    first = _signed_registration(owner, x25519_public_key=x_key)
    assert client.post("/directory/register", json=first).status_code == 200

    forged = _signed_registration(ed25519.Ed25519PrivateKey.generate(), x25519_public_key=x_key, endpoint="https://attacker.example")
    forged["public_key"] = first["public_key"]
    assert client.post("/directory/register", json=forged).status_code == 401

    replaced_ed = _signed_registration(owner, x25519_public_key=x_key)
    replaced_ed["public_key"] = "33" * 32
    replaced_ed["signature"] = owner.sign(
        json.dumps(
            {key: value for key, value in replaced_ed.items() if key != "signature"},
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    ).hex()
    assert client.post("/directory/register", json=replaced_ed).status_code == 409

    rotated_x = _signed_registration(owner, x25519_public_key="44" * 32)
    assert client.post("/directory/register", json=rotated_x).status_code == 409

    stale = _signed_registration(
        owner,
        x25519_public_key=x_key,
        timestamp=(datetime.now(timezone.utc) - timedelta(minutes=6)).isoformat(),
    )
    assert client.post("/directory/register", json=stale).status_code == 401

    replay = _signed_registration(owner, x25519_public_key=x_key)
    assert client.post("/directory/register", json=replay).status_code == 200
    assert client.post("/directory/register", json=replay).status_code == 409

    malformed = _signed_registration(owner, x25519_public_key=x_key)
    malformed["signature"] = "not-a-signature"
    assert client.post("/directory/register", json=malformed).status_code == 422


def test_directory_allows_only_owner_signed_endpoint_update(client) -> None:
    owner = ed25519.Ed25519PrivateKey.generate()
    x_key = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    assert client.post("/directory/register", json=_signed_registration(owner, x25519_public_key=x_key)).status_code == 200
    update = _signed_registration(owner, x25519_public_key=x_key, endpoint="https://alice-new.example")
    assert client.post("/directory/register", json=update).status_code == 200
    assert client.get("/directory/lookup/alice").json()["endpoint"] == "https://alice-new.example"
