"""Authoritative product network configuration and reachability semantics."""

from kin.network.config import (
    ConnectivityMode,
    NetworkConfig,
    NetworkConfigurationError,
    normalize_public_endpoint,
    resolve_network_config,
)

__all__ = [
    "ConnectivityMode",
    "NetworkConfig",
    "NetworkConfigurationError",
    "normalize_public_endpoint",
    "resolve_network_config",
]
