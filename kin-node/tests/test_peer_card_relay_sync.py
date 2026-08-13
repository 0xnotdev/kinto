from __future__ import annotations

import json

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from kin.agent_registry.card_sync import (
    CONTROL_SCHEMA,
    CardSyncError,
    process_card_sync_control,
    request_peer_cards,
)
from kin.identity.keys import decrypt_from_sender
from kin.schemas import AgentAvailability, PublishedAgentCard, sign_envelope
from kin.storage.db import create_schema, get_connection


class RecordingClient:
    def __init__(self):
        self.posts: list[tuple[str, dict]] = []

    def post(self, url, **kwargs):
        self.posts.append((url, kwargs))
        return httpx.Response(200, json={"status": "queued"}, request=httpx.Request("POST", url))


@pytest.fixture
def sync_state(tmp_path):
    conn = get_connection(tmp_path / "kin.db")
    create_schema(conn)
    ed = {name: ed25519.Ed25519PrivateKey.generate() for name in ("alice", "bob", "mallory")}
    x = {name: x25519.X25519PrivateKey.generate() for name in ("alice", "bob", "mallory")}
    for name in ("alice", "bob"):
        peer = "bob" if name == "alice" else "alice"
        conn.execute(
            "INSERT INTO contacts (username, public_key, x25519_public_key, endpoint, fingerprint_verified_at) "
            "VALUES (?, ?, ?, '', 'verified')",
            (
                peer,
                ed[peer].public_key().public_bytes_raw().hex(),
                x[peer].public_key().public_bytes_raw().hex(),
            ),
        )
    conn.commit()
    yield conn, ed, x
    conn.close()


def _response(sender, private_key, request_id, cards):
    envelope = {
        "control_schema": CONTROL_SCHEMA,
        "control_type": "card_sync_response",
        "sender_username": sender,
        "request_id": request_id,
        "timestamp": "2026-08-13T00:00:00Z",
        "cards": cards,
    }
    envelope["signature"] = sign_envelope(envelope, private_key)
    return envelope


def test_relay_card_request_is_encrypted_and_contains_no_private_projection(sync_state):
    conn, ed, x = sync_state
    client = RecordingClient()
    request_peer_cards(
        conn,
        owner_username="alice",
        owner_private_key=ed["alice"],
        owner_x25519_private_key=x["alice"].private_bytes_raw(),
        peer_username="bob",
        relay_url="https://relay.test",
        http_client=client,
    )
    raw_post = json.dumps(client.posts[0][1]["json"])
    assert "card_sync_request" not in raw_post
    assert "adapter" not in raw_post
    encrypted = bytes.fromhex(client.posts[0][1]["json"]["encrypted_blob"])
    plaintext = decrypt_from_sender(
        x["bob"].private_bytes_raw(), x["alice"].public_key().public_bytes_raw(), encrypted
    )
    assert json.loads(plaintext)["control_type"] == "card_sync_request"


def test_only_verified_signed_contacts_can_update_cached_cards(sync_state):
    conn, ed, x = sync_state
    card = PublishedAgentCard(
        schema_version="1.1",
        protocol_version="1.1",
        agent_id="bob-safe",
        name="Bob Safe",
        description="Safe projection",
        capabilities={"tags": ["research"], "accepts": [], "produces": []},
        availability=AgentAvailability.READY,
        requires_owner_acceptance=True,
    ).model_dump(mode="json")
    request_id = "4ea0fa21-94f2-473a-8230-a6ad75026f3d"
    envelope = _response("bob", ed["bob"], request_id, [card])
    assert process_card_sync_control(
        conn,
        envelope,
        routed_sender="bob",
        owner_username="alice",
        owner_private_key=ed["alice"],
        owner_x25519_private_key=x["alice"].private_bytes_raw(),
        relay_url="https://relay.test",
        http_client=RecordingClient(),
    )
    cached = conn.execute(
        "SELECT card_json, status FROM peer_agent_cards WHERE peer_username='bob' AND agent_id='bob-safe'"
    ).fetchone()
    assert cached and cached[1] == "fresh"
    assert "adapter" not in cached[0]
    assert "boundaries" not in cached[0]

    tampered = dict(envelope)
    tampered["cards"] = [{**card, "name": "Tampered"}]
    with pytest.raises(CardSyncError, match="signature"):
        process_card_sync_control(
            conn,
            tampered,
            routed_sender="bob",
            owner_username="alice",
            owner_private_key=ed["alice"],
            owner_x25519_private_key=x["alice"].private_bytes_raw(),
            relay_url="https://relay.test",
            http_client=RecordingClient(),
        )


def test_invite_or_unverified_sender_cannot_sync_cards(sync_state):
    conn, ed, x = sync_state
    envelope = _response("mallory", ed["mallory"], "054ca34c-bc84-4a56-b440-da6645860ccd", [])
    with pytest.raises(CardSyncError, match="verified"):
        process_card_sync_control(
            conn,
            envelope,
            routed_sender="mallory",
            owner_username="alice",
            owner_private_key=ed["alice"],
            owner_x25519_private_key=x["alice"].private_bytes_raw(),
            relay_url="https://relay.test",
            http_client=RecordingClient(),
        )
