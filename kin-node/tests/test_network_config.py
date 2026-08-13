from __future__ import annotations

import pytest

from kin.network.config import (
    ConnectivityMode,
    DEVELOPMENT_RELAY_URL,
    NetworkConfigurationError,
    normalize_public_endpoint,
    resolve_network_config,
)


def test_network_precedence_is_explicit_env_profile_product(monkeypatch):
    monkeypatch.setattr(
        "kin.network.config._packaged_defaults",
        lambda: {"default_relay_url": "https://product.example.com", "product_build": True},
    )
    config = resolve_network_config(
        explicit_relay_url="https://explicit.example.com/",
        profile_relay_override="https://profile.example.com",
        environ={"KIN_RELAY_URL": "https://environment.example.com"},
    )
    assert config.relay_url == "https://explicit.example.com"
    assert config.relay_source == "explicit"

    config = resolve_network_config(
        profile_relay_override="https://profile.example.com",
        environ={"KIN_RELAY_URL": "https://environment.example.com"},
    )
    assert (config.relay_url, config.relay_source) == ("https://environment.example.com", "environment")

    config = resolve_network_config(profile_relay_override="https://profile.example.com", environ={})
    assert (config.relay_url, config.relay_source) == ("https://profile.example.com", "profile")

    config = resolve_network_config(environ={})
    assert (config.relay_url, config.relay_source) == ("https://product.example.com", "product_default")


def test_development_fallback_is_local_but_product_build_requires_real_https(monkeypatch):
    monkeypatch.setattr("kin.network.config._packaged_defaults", lambda: {"default_relay_url": "", "product_build": False})
    assert resolve_network_config(environ={}).relay_url == DEVELOPMENT_RELAY_URL
    with pytest.raises(NetworkConfigurationError, match="no configured default"):
        resolve_network_config(product_build=True, environ={})


@pytest.mark.parametrize("url", ["http://relay.test", "https://localhost", "https://127.0.0.1", "https://relay.example.invalid"])
def test_packaged_product_default_must_be_real_https(monkeypatch, url):
    monkeypatch.setattr("kin.network.config._packaged_defaults", lambda: {"default_relay_url": url, "product_build": True})
    with pytest.raises(NetworkConfigurationError):
        resolve_network_config(environ={})


@pytest.mark.parametrize(
    ("source", "value"),
    [
        ("environment", "http://relay.example.com"),
        ("environment", "http://127.0.0.1:8000"),
        ("profile", "http://relay.example.com"),
        ("explicit", "https://localhost:8443"),
        ("explicit", "https://user:pass@relay.example.com"),
        ("profile", "https://relay.example.com/path?token=secret"),
    ],
)
def test_every_product_relay_source_enforces_production_constraints(monkeypatch, source, value):
    monkeypatch.setattr(
        "kin.network.config._packaged_defaults",
        lambda: {"default_relay_url": "https://relay.real.example.com", "product_build": True, "candidate_build": False},
    )
    kwargs = {"environ": {}}
    if source == "environment":
        kwargs["environ"] = {"KIN_RELAY_URL": value}
    elif source == "profile":
        kwargs["profile_relay_override"] = value
    else:
        kwargs["explicit_relay_url"] = value
    with pytest.raises(NetworkConfigurationError):
        resolve_network_config(**kwargs)


def test_product_allows_alternate_real_https_but_candidate_test_host_only_as_packaged_default(monkeypatch):
    monkeypatch.setattr(
        "kin.network.config._packaged_defaults",
        lambda: {"default_relay_url": "https://relay.real.example.com", "product_build": True, "candidate_build": False},
    )
    assert resolve_network_config(
        explicit_relay_url="https://alternate.real.example.com", environ={}
    ).relay_url == "https://alternate.real.example.com"

    monkeypatch.setattr(
        "kin.network.config._packaged_defaults",
        lambda: {"default_relay_url": "https://relay.candidate.test", "product_build": True, "candidate_build": True},
    )
    assert resolve_network_config(environ={}).relay_url == "https://relay.candidate.test"
    with pytest.raises(NetworkConfigurationError):
        resolve_network_config(environ={"KIN_RELAY_URL": "https://override.test"})


def test_loopback_is_never_a_public_endpoint():
    assert normalize_public_endpoint(None) is None
    assert normalize_public_endpoint("") is None
    with pytest.raises(NetworkConfigurationError):
        normalize_public_endpoint("http://127.0.0.1:8321")
    assert normalize_public_endpoint("https://127.0.0.1:8321") is None
    assert normalize_public_endpoint("https://kin.example.test/node/") == "https://kin.example.test/node"


def test_relay_only_is_default_and_direct_requires_a_public_endpoint():
    config = resolve_network_config(environ={}, product_build=False)
    assert config.connectivity_mode is ConnectivityMode.RELAY_ONLY
    assert not config.direct_transport_enabled
    config = resolve_network_config(
        environ={}, product_build=False, explicit_public_endpoint="https://node.example.test"
    )
    assert config.connectivity_mode is ConnectivityMode.DIRECT_OPTIONAL
    assert config.direct_transport_enabled
