"""Authoritative product network configuration and reachability semantics."""

from kin.network.config import (
    ConnectivityMode,
    NetworkConfig,
    NetworkConfigurationError,
    normalize_public_endpoint,
    resolve_network_config,
)
from kin.network.directory import build_directory_registration, register_directory_identity

__all__ = [
    "ConnectivityMode",
    "NetworkConfig",
    "NetworkConfigurationError",
    "normalize_public_endpoint",
    "resolve_network_config",
    "build_directory_registration",
    "register_directory_identity",
]
