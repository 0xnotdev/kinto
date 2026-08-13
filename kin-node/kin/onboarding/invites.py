"""Versioned, bounded, non-secret pairing bootstrap codes."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from kin.schemas import canonical_jcs

MAX_INVITE_LENGTH = 4096
_USERNAME = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
IDENTITY_BINDING_SCHEMA = "kin.identity-binding/1"


@dataclass(frozen=True, slots=True)
class KinInvite:
    username: str
    public_key: str
    x25519_public_key: str
    protocol_version: str = "1.1"
    identity_signature: str = field(default="", compare=False, repr=False)


def _identity_binding(invite: KinInvite) -> dict[str, str]:
    return {
        "schema": IDENTITY_BINDING_SCHEMA,
        "protocol_version": invite.protocol_version,
        "username": invite.username,
        "ed25519_public_key": invite.public_key,
        "x25519_public_key": invite.x25519_public_key,
    }


def _validate_invite_fields(invite: KinInvite) -> None:
    if not _USERNAME.fullmatch(invite.username):
        raise ValueError("Invite username is invalid.")
    for value in (invite.public_key, invite.x25519_public_key):
        if len(value) != 64:
            raise ValueError("Invite public keys are invalid.")
        bytes.fromhex(value)
    if invite.protocol_version != "1.1":
        raise ValueError("Unsupported KIN invite version.")


def create_invite(invite: KinInvite, signing_private_key: bytes) -> str:
    """Create a bootstrap whose X25519 key is authenticated by its Ed25519 identity."""
    _validate_invite_fields(invite)
    private_key = ed25519.Ed25519PrivateKey.from_private_bytes(signing_private_key)
    if private_key.public_key().public_bytes_raw().hex() != invite.public_key:
        raise ValueError("Invite signing key does not match the included identity.")
    binding = _identity_binding(invite)
    signature = private_key.sign(canonical_jcs(binding)).hex()
    raw = canonical_jcs({"binding": binding, "signature": signature})
    payload = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    checksum = hashlib.sha256(raw).hexdigest()[:16]
    return f"kin://pair/{payload}.{checksum}"


def parse_invite(value: str) -> KinInvite:
    text = value.strip()
    if not text or len(text) > MAX_INVITE_LENGTH or not text.startswith("kin://pair/"):
        raise ValueError("This is not a valid KIN invite.")
    try:
        payload, checksum = text.removeprefix("kin://pair/").split(".", 1)
        raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        if not hmac.compare_digest(hashlib.sha256(raw).hexdigest()[:16], checksum):
            raise ValueError("Invite checksum does not match.")
        data = json.loads(raw)
        if not isinstance(data, dict) or set(data) != {"binding", "signature"}:
            raise ValueError("Unsigned KIN invites are not supported.")
        binding = data["binding"]
        signature = data["signature"]
        if not isinstance(binding, dict) or set(binding) != {
            "schema", "protocol_version", "username", "ed25519_public_key", "x25519_public_key"
        }:
            raise ValueError("Invite identity binding is malformed.")
        if binding["schema"] != IDENTITY_BINDING_SCHEMA:
            raise ValueError("Unsupported identity binding.")
        invite = KinInvite(
            binding["username"], binding["ed25519_public_key"], binding["x25519_public_key"],
            binding["protocol_version"], signature,
        )
        _validate_invite_fields(invite)
        if not isinstance(signature, str) or len(signature) != 128:
            raise ValueError("Invite identity signature is malformed.")
        ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(invite.public_key)).verify(
            bytes.fromhex(signature), canonical_jcs(binding)
        )
        return invite
    except (InvalidSignature, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("This KIN invite is malformed, tampered, or unsupported.") from exc
