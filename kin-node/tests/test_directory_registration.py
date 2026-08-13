from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from kin.network.directory import DIRECTORY_REQUEST_SCHEMA, build_directory_registration
from kin.schemas import canonical_jcs


def test_directory_registration_is_canonical_signed_identity_ownership_proof() -> None:
    owner = ed25519.Ed25519PrivateKey.generate()
    public_key = owner.public_key().public_bytes_raw().hex()
    x_public = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    request = build_directory_registration(
        username="alice",
        public_key=public_key,
        x25519_public_key=x_public,
        endpoint="https://alice.example",
        signing_private_key=owner,
        request_id="11" * 16,
    )
    assert request["schema"] == DIRECTORY_REQUEST_SCHEMA
    signature = bytes.fromhex(request.pop("signature"))
    owner.public_key().verify(signature, canonical_jcs(request))


def test_directory_registration_rejects_mismatched_signing_identity() -> None:
    owner = ed25519.Ed25519PrivateKey.generate()
    unrelated = ed25519.Ed25519PrivateKey.generate()
    try:
        build_directory_registration(
            username="alice",
            public_key=owner.public_key().public_bytes_raw().hex(),
            x25519_public_key="22" * 32,
            endpoint="",
            signing_private_key=unrelated,
        )
    except ValueError as exc:
        assert "does not match" in str(exc)
    else:
        raise AssertionError("Mismatched signing identity was accepted")
