"""Authenticated relay-directory registration requests."""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric import ed25519

from kin.schemas import canonical_jcs
from kin.version import V11_PROTOCOL_VERSION

DIRECTORY_REQUEST_SCHEMA = "kin.directory-registration/1"


def build_directory_registration(
    *,
    username: str,
    public_key: str,
    x25519_public_key: str,
    endpoint: str,
    signing_private_key: bytes | ed25519.Ed25519PrivateKey,
    timestamp: datetime | None = None,
    request_id: str | None = None,
) -> dict[str, str]:
    """Build one canonical Ed25519-signed registration/update request."""
    key = (
        signing_private_key
        if isinstance(signing_private_key, ed25519.Ed25519PrivateKey)
        else ed25519.Ed25519PrivateKey.from_private_bytes(signing_private_key)
    )
    if key.public_key().public_bytes_raw().hex() != public_key:
        raise ValueError("Directory signing key does not match the registered Ed25519 identity.")
    body = {
        "schema": DIRECTORY_REQUEST_SCHEMA,
        "protocol_version": V11_PROTOCOL_VERSION,
        "username": username,
        "public_key": public_key,
        "x25519_public_key": x25519_public_key,
        "endpoint": endpoint,
        "timestamp": (timestamp or datetime.now(timezone.utc)).isoformat(),
        "request_id": request_id or secrets.token_hex(16),
    }
    return {**body, "signature": key.sign(canonical_jcs(body)).hex()}


def register_directory_identity(
    relay_url: str,
    *,
    username: str,
    public_key: str,
    x25519_public_key: str,
    endpoint: str,
    signing_private_key: bytes | ed25519.Ed25519PrivateKey,
    client: Any | None = None,
) -> httpx.Response:
    """Submit authenticated ownership proof using an optional injected client."""
    payload = build_directory_registration(
        username=username,
        public_key=public_key,
        x25519_public_key=x25519_public_key,
        endpoint=endpoint,
        signing_private_key=signing_private_key,
    )
    if client is not None:
        response = client.post(f"{relay_url.rstrip('/')}/directory/register", json=payload)
    else:
        response = httpx.post(f"{relay_url.rstrip('/')}/directory/register", json=payload, timeout=15)
    response.raise_for_status()
    return response
