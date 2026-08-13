"""Single authoritative resolver for product and developer network settings.

Callers supply explicit/runtime and profile-local values.  This module owns all
remaining precedence, normalization, packaged defaults, and release validation.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from enum import Enum
from importlib.resources import files
from ipaddress import ip_address
from urllib.parse import urlparse

DEVELOPMENT_RELAY_URL = "http://localhost:8000"
_PLACEHOLDER_HOSTS = {"example.invalid", "relay.example.invalid", "your-relay.example"}


class NetworkConfigurationError(ValueError):
    """Raised when network configuration is unsafe or unusable."""


class ConnectivityMode(str, Enum):
    RELAY_ONLY = "relay_only"
    DIRECT_OPTIONAL = "direct_optional"
    OFFLINE = "offline"


@dataclass(frozen=True, slots=True)
class NetworkConfig:
    relay_url: str | None
    relay_source: str
    connectivity_mode: ConnectivityMode
    explicit_public_endpoint: str | None
    direct_transport_enabled: bool
    product_build: bool
    candidate_build: bool

    @property
    def relay_enabled(self) -> bool:
        return self.relay_url is not None and self.connectivity_mode is not ConnectivityMode.OFFLINE


def _packaged_defaults() -> dict[str, object]:
    try:
        raw = files("kin").joinpath("product_defaults.json").read_text(encoding="utf-8")
        data = json.loads(raw)
    except (FileNotFoundError, json.JSONDecodeError, TypeError):
        return {"default_relay_url": "", "product_build": False}
    return data if isinstance(data, dict) else {"default_relay_url": "", "product_build": False}


def is_candidate_product_build() -> bool:
    """Return whether immutable packaged defaults identify a candidate artifact."""
    defaults = _packaged_defaults()
    return bool(defaults.get("product_build", False) and defaults.get("candidate_build", False))


def _normalize_relay_url(value: str, *, release: bool, allow_candidate_host: bool = False) -> str:
    normalized = value.strip().rstrip("/")
    parsed = urlparse(normalized)
    if parsed.scheme not in ({"https"} if release else {"http", "https"}) or not parsed.hostname:
        expected = "an HTTPS URL" if release else "an HTTP(S) URL"
        raise NetworkConfigurationError(f"Relay must be {expected}.")
    host = parsed.hostname.lower().rstrip(".")
    try:
        loopback = ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    reserved = (
        host in _PLACEHOLDER_HOSTS
        or host.endswith((".example.invalid", ".invalid", ".test", ".localhost"))
    )
    if release and (loopback or (reserved and not allow_candidate_host)):
        raise NetworkConfigurationError("Product relay must be a real non-loopback HTTPS endpoint.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise NetworkConfigurationError("Relay URL must not contain credentials, query parameters, or fragments.")
    return normalized


def normalize_public_endpoint(value: str | None) -> str | None:
    """Return a remotely publishable HTTPS endpoint, or ``None`` for no endpoint.

    Loopback and local HTTP listeners are deliberately represented as absent.
    They remain usable inside the process but are never advertised to peers.
    """
    if not value or not value.strip():
        return None
    normalized = value.strip().rstrip("/")
    parsed = urlparse(normalized)
    if parsed.scheme != "https" or not parsed.hostname:
        raise NetworkConfigurationError("A public direct endpoint must use HTTPS.")
    host = parsed.hostname.lower().rstrip(".")
    try:
        if ip_address(host).is_loopback:
            return None
    except ValueError:
        if host == "localhost" or host.endswith(".localhost"):
            return None
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise NetworkConfigurationError("Public endpoint must not contain credentials, query parameters, or fragments.")
    return normalized


def resolve_network_config(
    *,
    explicit_relay_url: str | None = None,
    profile_relay_override: str | None = None,
    explicit_public_endpoint: str | None = None,
    direct_transport_enabled: bool | None = None,
    connectivity_mode: ConnectivityMode | str | None = None,
    product_build: bool | None = None,
    environ: dict[str, str] | None = None,
) -> NetworkConfig:
    """Resolve network state with one tested precedence contract.

    Precedence is explicit argument, developer environment override,
    profile-local advanced override, packaged product default, then the local
    development fallback (development builds only).
    """
    env = os.environ if environ is None else environ
    defaults = _packaged_defaults()
    is_product = bool(defaults.get("product_build", False)) if product_build is None else product_build
    is_candidate = bool(defaults.get("candidate_build", False)) if is_product else False

    candidates = (
        ("explicit", explicit_relay_url),
        ("environment", env.get("KIN_RELAY_URL")),
        ("profile", profile_relay_override),
        ("product_default", str(defaults.get("default_relay_url") or "")),
    )
    relay_url: str | None = None
    relay_source = "offline"
    for source, candidate in candidates:
        if candidate and candidate.strip():
            relay_url = _normalize_relay_url(
                candidate,
                release=is_product,
                allow_candidate_host=is_candidate and source == "product_default",
            )
            relay_source = source
            break
    if relay_url is None and not is_product:
        relay_url = DEVELOPMENT_RELAY_URL
        relay_source = "development_fallback"
    if relay_url is None and is_product:
        raise NetworkConfigurationError("Product build has no configured default relay URL.")

    endpoint = normalize_public_endpoint(explicit_public_endpoint)
    direct = bool(endpoint) if direct_transport_enabled is None else bool(direct_transport_enabled and endpoint)
    mode = ConnectivityMode(connectivity_mode) if connectivity_mode else (
        ConnectivityMode.DIRECT_OPTIONAL if direct else ConnectivityMode.RELAY_ONLY
    )
    if mode is ConnectivityMode.OFFLINE:
        direct = False
    return NetworkConfig(relay_url, relay_source, mode, endpoint, direct, is_product, is_candidate)
