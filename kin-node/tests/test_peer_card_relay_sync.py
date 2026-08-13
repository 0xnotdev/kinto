from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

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


def _response(sender, private_key, request_id, cards, *, recipient="alice", timestamp=None):
    envelope = {
        "control_schema": CONTROL_SCHEMA,
        "control_type": "card_sync_response",
        "sender_username": sender,
        "recipient_username": recipient,
        "request_id": request_id,
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "cards": cards,
    }
    envelope["signature"] = sign_envelope(envelope, private_key)
    return envelope


def _request(sender, private_key, request_id, *, recipient="alice", timestamp=None):
    envelope = {
        "control_schema": CONTROL_SCHEMA,
        "control_type": "card_sync_request",
        "sender_username": sender,
        "recipient_username": recipient,
        "request_id": request_id,
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    envelope["signature"] = sign_envelope(envelope, private_key)
    return envelope


def _outstanding(sync_state, peer="bob"):
    conn, ed, x = sync_state
    return request_peer_cards(
        conn,
        owner_username="alice",
        owner_private_key=ed["alice"],
        owner_x25519_private_key=x["alice"].private_bytes_raw(),
        peer_username=peer,
        relay_url="https://relay.test",
        http_client=RecordingClient(),
    )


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
    decoded = json.loads(plaintext)
    assert decoded["control_type"] == "card_sync_request"
    assert decoded["sender_username"] == "alice"
    assert decoded["recipient_username"] == "bob"


def test_response_requires_outstanding_request_correlation(sync_state):
    conn, ed, x = sync_state
    envelope = _response("bob", ed["bob"], "4ea0fa21-94f2-473a-8230-a6ad75026f3d", [])
    with pytest.raises(CardSyncError, match="outstanding"):
        process_card_sync_control(
            conn, envelope, routed_sender="bob", owner_username="alice",
            owner_private_key=ed["alice"], owner_x25519_private_key=x["alice"].private_bytes_raw(),
            relay_url="https://relay.test", http_client=RecordingClient(),
        )


def test_expired_signed_control_is_rejected(sync_state):
    conn, ed, x = sync_state
    expired = (datetime.now(timezone.utc) - timedelta(minutes=6)).isoformat()
    envelope = _response(
        "bob", ed["bob"], "c435de6c-bf61-4d66-b7bb-6f98f0042d45", [], timestamp=expired
    )
    with pytest.raises(CardSyncError, match="freshness"):
        process_card_sync_control(
            conn, envelope, routed_sender="bob", owner_username="alice",
            owner_private_key=ed["alice"], owner_x25519_private_key=x["alice"].private_bytes_raw(),
            relay_url="https://relay.test", http_client=RecordingClient(),
        )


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
    request_id = _outstanding(sync_state)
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


def test_duplicate_request_and_response_have_no_second_effect(sync_state):
    conn, ed, x = sync_state
    request_id = "f1267f23-ce35-48ea-9ed5-5643ba4513a4"
    request = _request("bob", ed["bob"], request_id)
    client = RecordingClient()
    for _ in range(2):
        assert process_card_sync_control(
            conn, request, routed_sender="bob", owner_username="alice",
            owner_private_key=ed["alice"], owner_x25519_private_key=x["alice"].private_bytes_raw(),
            relay_url="https://relay.test", http_client=client,
        )
    assert len(client.posts) == 1

    response_request_id = _outstanding(sync_state)
    card = PublishedAgentCard(
        schema_version="1.1", protocol_version="1.1", agent_id="once", name="Once",
        description="Once", capabilities={}, availability=AgentAvailability.READY,
        requires_owner_acceptance=True,
    ).model_dump(mode="json")
    response = _response("bob", ed["bob"], response_request_id, [card])
    process_card_sync_control(
        conn, response, routed_sender="bob", owner_username="alice",
        owner_private_key=ed["alice"], owner_x25519_private_key=x["alice"].private_bytes_raw(),
        relay_url="https://relay.test", http_client=RecordingClient(),
    )
    before = conn.execute(
        "SELECT last_seen_at, status FROM peer_agent_cards WHERE peer_username='bob' AND agent_id='once'"
    ).fetchone()
    process_card_sync_control(
        conn, response, routed_sender="bob", owner_username="alice",
        owner_private_key=ed["alice"], owner_x25519_private_key=x["alice"].private_bytes_raw(),
        relay_url="https://relay.test", http_client=RecordingClient(),
    )
    after = conn.execute(
        "SELECT last_seen_at, status FROM peer_agent_cards WHERE peer_username='bob' AND agent_id='once'"
    ).fetchone()
    assert after == before


def test_response_wrong_peer_recipient_and_oversized_set_are_rejected(sync_state):
    conn, ed, x = sync_state
    request_id = _outstanding(sync_state)
    wrong_recipient = _response("bob", ed["bob"], request_id, [], recipient="mallory")
    with pytest.raises(CardSyncError, match="recipient"):
        process_card_sync_control(
            conn, wrong_recipient, routed_sender="bob", owner_username="alice",
            owner_private_key=ed["alice"], owner_x25519_private_key=x["alice"].private_bytes_raw(),
            relay_url="https://relay.test", http_client=RecordingClient(),
        )

    conn.execute(
        "INSERT INTO contacts (username, public_key, x25519_public_key, endpoint, fingerprint_verified_at) "
        "VALUES ('mallory', ?, ?, '', 'verified')",
        (ed["mallory"].public_key().public_bytes_raw().hex(), x["mallory"].public_key().public_bytes_raw().hex()),
    )
    conn.commit()
    wrong_peer = _response("mallory", ed["mallory"], request_id, [])
    with pytest.raises(CardSyncError, match="wrong peer"):
        process_card_sync_control(
            conn, wrong_peer, routed_sender="mallory", owner_username="alice",
            owner_private_key=ed["alice"], owner_x25519_private_key=x["alice"].private_bytes_raw(),
            relay_url="https://relay.test", http_client=RecordingClient(),
        )

    oversized = _response("bob", ed["bob"], request_id, [{}] * 65)
    with pytest.raises(CardSyncError, match="invalid card collection"):
        process_card_sync_control(
            conn, oversized, routed_sender="bob", owner_username="alice",
            owner_private_key=ed["alice"], owner_x25519_private_key=x["alice"].private_bytes_raw(),
            relay_url="https://relay.test", http_client=RecordingClient(),
        )


def test_authoritative_response_marks_omitted_card_removed_and_reappearance_stale(sync_state):
    conn, ed, x = sync_state
    card = PublishedAgentCard(
        schema_version="1.1", protocol_version="1.1", agent_id="removable", name="Removable",
        description="Safe", capabilities={}, availability=AgentAvailability.READY,
        requires_owner_acceptance=True,
    ).model_dump(mode="json")

    for cards, expected in [([card], "fresh"), ([], "removed"), ([card], "stale")]:
        request_id = _outstanding(sync_state)
        process_card_sync_control(
            conn, _response("bob", ed["bob"], request_id, cards),
            routed_sender="bob", owner_username="alice", owner_private_key=ed["alice"],
            owner_x25519_private_key=x["alice"].private_bytes_raw(), relay_url="https://relay.test",
            http_client=RecordingClient(),
        )
        status = conn.execute(
            "SELECT status FROM peer_agent_cards WHERE peer_username='bob' AND agent_id='removable'"
        ).fetchone()[0]
        assert status == expected


def test_replay_state_is_durable_and_bounded(sync_state):
    conn, ed, x = sync_state
    request_id = "32765895-b291-420c-bd22-f5744eff61af"
    request = _request("bob", ed["bob"], request_id)
    first_client = RecordingClient()
    process_card_sync_control(
        conn, request, routed_sender="bob", owner_username="alice", owner_private_key=ed["alice"],
        owner_x25519_private_key=x["alice"].private_bytes_raw(), relay_url="https://relay.test",
        http_client=first_client,
    )
    database_path = conn.execute("PRAGMA database_list").fetchone()[2]
    restarted = get_connection(database_path)
    create_schema(restarted)
    try:
        replay_client = RecordingClient()
        process_card_sync_control(
            restarted, request, routed_sender="bob", owner_username="alice", owner_private_key=ed["alice"],
            owner_x25519_private_key=x["alice"].private_bytes_raw(), relay_url="https://relay.test",
            http_client=replay_client,
        )
        assert replay_client.posts == []
        restarted.execute(
            "INSERT INTO card_sync_seen_controls VALUES ('bob', ?, 'card_sync_request', ?, ?)",
            ("75aecb46-0380-4db5-b99a-c15fb068196a", "2020-01-01T00:00:00+00:00", "2020-01-01T00:01:00+00:00"),
        )
        restarted.commit()
        _outstanding((restarted, ed, x))
        assert restarted.execute(
            "SELECT COUNT(*) FROM card_sync_seen_controls WHERE expires_at < ?",
            (datetime.now(timezone.utc).isoformat(),),
        ).fetchone()[0] == 0
    finally:
        restarted.close()
