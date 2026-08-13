"""Encrypted relay control envelopes for trusted peer card synchronization."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric import ed25519

from kin.agent_registry.peer_cards import cache_peer_card
from kin.agent_registry.registry import list_cards
from kin.identity.keys import encrypt_for_recipient
from kin.schemas import PublishedAgentCard, sign_envelope, verify_envelope_signature

CONTROL_SCHEMA = "kin.card-sync/1"
MAX_CONTROL_BYTES = 256 * 1024
MAX_PUBLISHED_CARDS = 64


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


def _signed_control(kind: str, sender: str, request_id: str, private_key: ed25519.Ed25519PrivateKey, **payload: Any) -> dict[str, Any]:
    control = {
        "control_schema": CONTROL_SCHEMA,
        "control_type": kind,
        "sender_username": sender,
        "request_id": request_id,
        "timestamp": _now(),
        **payload,
    }
    control["signature"] = sign_envelope(control, private_key)
    return control


def _validate_control(conn: sqlite3.Connection, envelope: dict[str, Any], routed_sender: str) -> ed25519.Ed25519PublicKey:
    if len(json.dumps(envelope, separators=(",", ":")).encode("utf-8")) > MAX_CONTROL_BYTES:
        raise CardSyncError("Card-sync envelope exceeds the bounded payload size.")
    required = {"control_schema", "control_type", "sender_username", "request_id", "timestamp", "signature"}
    if not required.issubset(envelope) or envelope.get("control_schema") != CONTROL_SCHEMA:
        raise CardSyncError("Unsupported card-sync envelope.")
    if envelope.get("sender_username") != routed_sender:
        raise CardSyncError("Relay sender hint does not match the signed sender.")
    try:
        uuid.UUID(str(envelope["request_id"]))
        datetime.fromisoformat(str(envelope["timestamp"]).replace("Z", "+00:00"))
    except (ValueError, TypeError) as exc:
        raise CardSyncError("Malformed card-sync request identity or timestamp.") from exc
    trusted = _trusted_contact(conn, routed_sender)
    if trusted is None:
        raise CardSyncError("Only verified contacts may synchronize agent cards.")
    public_key = ed25519.Ed25519PublicKey.from_public_bytes(trusted[0])
    if not verify_envelope_signature(envelope, public_key):
        raise CardSyncError("Card-sync signature verification failed.")
    return public_key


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
    """Queue one authenticated encrypted request; return its idempotency key."""
    request_id = str(uuid.uuid4())
    envelope = _signed_control("card_sync_request", owner_username, request_id, owner_private_key)
    _queue_control(
        conn,
        envelope,
        sender_username=owner_username,
        sender_x25519_private_key=owner_x25519_private_key,
        recipient_username=peer_username,
        relay_url=relay_url,
        http_client=http_client or httpx.Client(timeout=10.0),
    )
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
    """Validate and process one control envelope through the existing mailbox seam."""
    _validate_control(conn, envelope, routed_sender)
    kind = envelope["control_type"]
    request_id = str(envelope["request_id"])
    if kind == "card_sync_request":
        dedupe_key = f"card_sync_request:{routed_sender}:{request_id}"
        if conn.execute("SELECT 1 FROM settings WHERE key = ?", (dedupe_key,)).fetchone():
            return True
        cards = [card["published_card"] for card in list_cards(conn) if card.get("published_card")]
        if len(cards) > MAX_PUBLISHED_CARDS:
            cards = cards[:MAX_PUBLISHED_CARDS]
        response = _signed_control(
            "card_sync_response", owner_username, request_id, owner_private_key, cards=cards
        )
        _queue_control(
            conn,
            response,
            sender_username=owner_username,
            sender_x25519_private_key=owner_x25519_private_key,
            recipient_username=routed_sender,
            relay_url=relay_url,
            http_client=http_client,
        )
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (dedupe_key, _now()))
        conn.commit()
        return True
    if kind == "card_sync_response":
        raw_cards = envelope.get("cards")
        if not isinstance(raw_cards, list) or len(raw_cards) > MAX_PUBLISHED_CARDS:
            raise CardSyncError("Card-sync response has an invalid card collection.")
        cards = [PublishedAgentCard.model_validate(card) for card in raw_cards]
        for card in cards:
            cache_peer_card(conn, routed_sender, card)
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (f"last_peer_card_sync:{routed_sender}", _now()),
        )
        conn.commit()
        return True
    raise CardSyncError("Unknown card-sync control type.")
