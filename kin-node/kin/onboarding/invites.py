"""Versioned, bounded, non-secret pairing bootstrap codes."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from dataclasses import dataclass

MAX_INVITE_LENGTH = 4096
_USERNAME = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


@dataclass(frozen=True, slots=True)
class KinInvite:
    username: str
    public_key: str
    x25519_public_key: str
    protocol_version: str = "1.1"


def create_invite(invite: KinInvite) -> str:
    if not _USERNAME.fullmatch(invite.username):
        raise ValueError("Invite username is invalid.")
    for value in (invite.public_key, invite.x25519_public_key):
        if len(value) != 64:
            raise ValueError("Invite public keys are invalid.")
        bytes.fromhex(value)
    raw = json.dumps({"v": invite.protocol_version, "u": invite.username, "ed": invite.public_key, "x": invite.x25519_public_key},
                     separators=(",", ":"), sort_keys=True).encode("utf-8")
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
        if set(data) != {"v", "u", "ed", "x"} or data["v"] != "1.1":
            raise ValueError("Unsupported KIN invite version.")
        invite = KinInvite(data["u"], data["ed"], data["x"], data["v"])
        create_invite(invite)
        return invite
    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("This KIN invite is malformed, tampered, or unsupported.") from exc
