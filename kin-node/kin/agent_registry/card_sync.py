"""Encrypted, correlated, replay-bounded peer card synchronization."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric import ed25519

from kin.agent_registry.peer_cards import cache_peer_card, reconcile_peer_cards
from kin.agent_registry.registry import list_cards
from kin.identity.keys import encrypt_for_recipient
from kin.schemas import PublishedAgentCard, sign_envelope, verify_envelope_signature

CONTROL_SCHEMA = "kin.card-sync/1"
MAX_CONTROL_BYTES = 256 * 1024
MAX_PUBLISHED_CARDS = 64
CONTROL_FRESHNESS_SECONDS = 300
CONTROL_RETENTION_SECONDS = 600


class CardSyncError(ValueError):
    """A card-sync control envelope is unsafe, unauthenticated, or malformed."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _trusted_contact(conn: sqlite3.Connection, username: str) -> tuple[bytes, bytes] | None:
    row = conn.execute(
        "SELECT public_key, x25519_public_key FROM contacts "
        "WHERE username = ? AND fingerprint_verified_at IS NOT NULL",
        (username,),
    ).fetchone()
    if not row or not row[0] or not row[1]:
        return None
    return bytes.fromhex(row[0]), bytes.fromhex(row[1])


def _signed_control(
    kind: str,
    sender: str,
    recipient: str,
    request_id: str,
    private_key: ed25519.Ed25519PrivateKey,
    **payload: Any,
) -> dict[str, Any]:
    control = {
        "control_schema": CONTROL_SCHEMA,
        "control_type": kind,
        "sender_username": sender,
        "recipient_username": recipient,
        "request_id": request_id,
        "timestamp": _now(),
        **payload,
    }
    control["signature"] = sign_envelope(control, private_key)
    return control


def _parse_timestamp(value: Any) -> datetime:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, TypeError) as exc:
        raise CardSyncError("Malformed card-sync request identity or timestamp.") from exc
    if parsed.tzinfo is None:
        raise CardSyncError("Card-sync timestamps must include a timezone.")
    return parsed.astimezone(timezone.utc)


def _validate_control(
    conn: sqlite3.Connection,
    envelope: dict[str, Any],
    routed_sender: str,
    owner_username: str,
) -> None:
    if len(json.dumps(envelope, separators=(",", ":")).encode("utf-8")) > MAX_CONTROL_BYTES:
        raise CardSyncError("Card-sync envelope exceeds the bounded payload size.")
    base = {
        "control_schema",
        "control_type",
        "sender_username",
        "recipient_username",
        "request_id",
        "timestamp",
        "signature",
    }
    kind = envelope.get("control_type")
    expected = base | ({"cards"} if kind == "card_sync_response" else set())
    if (
        set(envelope) != expected
        or kind not in {"card_sync_request", "card_sync_response"}
        or envelope.get("control_schema") != CONTROL_SCHEMA
    ):
        raise CardSyncError("Unsupported card-sync envelope.")
    if envelope.get("sender_username") != routed_sender:
        raise CardSyncError("Relay sender hint does not match the signed sender.")
    if envelope.get("recipient_username") != owner_username:
        raise CardSyncError("Card-sync recipient does not match this identity.")
    try:
        uuid.UUID(str(envelope["request_id"]))
    except (ValueError, TypeError) as exc:
        raise CardSyncError("Malformed card-sync request identity or timestamp.") from exc
    timestamp = _parse_timestamp(envelope["timestamp"])
    if abs((datetime.now(timezone.utc) - timestamp).total_seconds()) > CONTROL_FRESHNESS_SECONDS:
        raise CardSyncError("Card-sync control is outside the allowed freshness window.")
    trusted = _trusted_contact(conn, routed_sender)
    if trusted is None:
        raise CardSyncError("Only verified contacts may synchronize agent cards.")
    public_key = ed25519.Ed25519PublicKey.from_public_bytes(trusted[0])
    if not verify_envelope_signature(envelope, public_key):
        raise CardSyncError("Card-sync signature verification failed.")


def _prune_control_state(conn: sqlite3.Connection, now: datetime | None = None) -> None:
    current = (now or datetime.now(timezone.utc)).isoformat()
    conn.execute("DELETE FROM card_sync_seen_controls WHERE expires_at < ?", (current,))
    conn.execute("DELETE FROM card_sync_requests WHERE expires_at < ?", (current,))
    conn.commit()


def _queue_control(
    conn: sqlite3.Connection,
    envelope: dict[str, Any],
    *,
    sender_username: str,
    sender_x25519_private_key: bytes,
    recipient_username: str,
    relay_url: str,
    http_client: httpx.Client,
) -> None:
    trusted = _trusted_contact(conn, recipient_username)
    if trusted is None:
        raise CardSyncError("Card synchronization requires an explicitly verified contact.")
    encrypted = encrypt_for_recipient(
        sender_x25519_private_key,
        trusted[1],
        json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode("utf-8"),
    )
    response = http_client.post(
        f"{relay_url.rstrip('/')}/relay/mailbox/{recipient_username}",
        json={"sender_username": sender_username, "encrypted_blob": encrypted.hex()},
    )
    response.raise_for_status()


def request_peer_cards(
    conn: sqlite3.Connection,
    *,
    owner_username: str,
    owner_private_key: ed25519.Ed25519PrivateKey,
    owner_x25519_private_key: bytes,
    peer_username: str,
    relay_url: str,
    http_client: httpx.Client | None = None,
) -> str:
    """Queue one authenticated encrypted request and persist response correlation."""
    request_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    _prune_control_state(conn, now)
    envelope = _signed_control(
        "card_sync_request", owner_username, peer_username, request_id, owner_private_key
    )
    conn.execute(
        "INSERT INTO card_sync_requests (request_id, peer_username, created_at, expires_at, state) "
        "VALUES (?, ?, ?, ?, 'outstanding')",
        (
            request_id,
            peer_username,
            now.isoformat(),
            (now + timedelta(seconds=CONTROL_FRESHNESS_SECONDS)).isoformat(),
        ),
    )
    conn.commit()
    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=10.0)
    try:
        _queue_control(
            conn,
            envelope,
            sender_username=owner_username,
            sender_x25519_private_key=owner_x25519_private_key,
            recipient_username=peer_username,
            relay_url=relay_url,
            http_client=client,
        )
    except Exception:
        conn.execute("DELETE FROM card_sync_requests WHERE request_id = ?", (request_id,))
        conn.commit()
        raise
    finally:
        if owns_client:
            client.close()
    return request_id


def process_card_sync_control(
    conn: sqlite3.Connection,
    envelope: dict[str, Any],
    *,
    routed_sender: str,
    owner_username: str,
    owner_private_key: ed25519.Ed25519PrivateKey,
    owner_x25519_private_key: bytes,
    relay_url: str,
    http_client: httpx.Client,
) -> bool:
    """Validate, correlate, deduplicate, and process one mailbox control."""
    _validate_control(conn, envelope, routed_sender, owner_username)
    kind = str(envelope["control_type"])
    request_id = str(envelope["request_id"])
    now = datetime.now(timezone.utc)
    _prune_control_state(conn, now)
    seen = conn.execute(
        "SELECT 1 FROM card_sync_seen_controls "
        "WHERE peer_username = ? AND request_id = ? AND control_type = ?",
        (routed_sender, request_id, kind),
    ).fetchone()
    if seen is not None:
        return True

    if kind == "card_sync_request":
        expiry = (now + timedelta(seconds=CONTROL_RETENTION_SECONDS)).isoformat()
        conn.execute(
            "INSERT INTO card_sync_seen_controls "
            "(peer_username, request_id, control_type, seen_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            (routed_sender, request_id, kind, now.isoformat(), expiry),
        )
        conn.commit()
        cards = [card["published_card"] for card in list_cards(conn) if card.get("published_card")]
        cards = cards[:MAX_PUBLISHED_CARDS]
        response = _signed_control(
            "card_sync_response",
            owner_username,
            routed_sender,
            request_id,
            owner_private_key,
            cards=cards,
        )
        try:
            _queue_control(
                conn,
                response,
                sender_username=owner_username,
                sender_x25519_private_key=owner_x25519_private_key,
                recipient_username=routed_sender,
                relay_url=relay_url,
                http_client=http_client,
            )
        except Exception:
            conn.execute(
                "DELETE FROM card_sync_seen_controls "
                "WHERE peer_username = ? AND request_id = ? AND control_type = ?",
                (routed_sender, request_id, kind),
            )
            conn.commit()
            raise
        return True

    request = conn.execute(
        "SELECT peer_username, expires_at, state FROM card_sync_requests WHERE request_id = ?",
        (request_id,),
    ).fetchone()
    if request is None:
        raise CardSyncError("Card-sync response has no outstanding local request.")
    if request[0] != routed_sender:
        raise CardSyncError("Card-sync response came from the wrong peer.")
    if request[2] != "outstanding":
        return True
    if datetime.fromisoformat(request[1]) < now:
        raise CardSyncError("Card-sync response arrived after its outstanding request expired.")
    raw_cards = envelope.get("cards")
    if not isinstance(raw_cards, list) or len(raw_cards) > MAX_PUBLISHED_CARDS:
        raise CardSyncError("Card-sync response has an invalid card collection.")
    cards = [PublishedAgentCard.model_validate(card) for card in raw_cards]
    for card in cards:
        cache_peer_card(conn, routed_sender, card)
    reconcile_peer_cards(conn, routed_sender, {card.agent_id for card in cards})
    expiry = (now + timedelta(seconds=CONTROL_RETENTION_SECONDS)).isoformat()
    conn.execute(
        "UPDATE card_sync_requests SET state = 'consumed', expires_at = ? WHERE request_id = ?",
        (expiry, request_id),
    )
    conn.execute(
        "INSERT INTO card_sync_seen_controls "
        "(peer_username, request_id, control_type, seen_at, expires_at) VALUES (?, ?, ?, ?, ?)",
        (routed_sender, request_id, kind, now.isoformat(), expiry),
    )
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (f"last_peer_card_sync:{routed_sender}", _now()),
    )
    conn.commit()
    return True
