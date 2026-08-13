"""Friendly provider presets over the existing provider-keyed keychain seam."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from kin.identity.storage import SecretNotFoundError, load_llm_api_key, save_llm_api_key


@dataclass(frozen=True, slots=True)
class ProviderPreset:
    identifier: str
    display_name: str
    default_model: str
    key_required: bool


_PRESETS = (
    ProviderPreset("openrouter", "OpenRouter", "openrouter/openai/gpt-4o-mini", True),
    ProviderPreset("openai", "OpenAI", "gpt-4o-mini", True),
    ProviderPreset("ollama", "Ollama (local)", "ollama/llama3.1", False),
)


def provider_presets() -> tuple[ProviderPreset, ...]:
    return _PRESETS


def get_provider(identifier: str) -> ProviderPreset:
    normalized = identifier.strip().lower()
    for preset in _PRESETS:
        if preset.identifier == normalized:
            return preset
    raise ValueError("Choose OpenRouter, OpenAI, or Ollama.")


def connect_provider(
    profile: str,
    provider: str,
    api_key: str | None,
    *,
    validator: Callable[[ProviderPreset, str | None], None] | None = None,
) -> ProviderPreset:
    """Validate and store a provider credential without returning or logging it."""
    preset = get_provider(provider)
    secret = api_key.strip() if api_key else None
    if preset.key_required and not secret:
        raise ValueError("An API key is required for this provider.")
    if secret and (len(secret) < 8 or len(secret) > 4096 or any(ch.isspace() for ch in secret)):
        raise ValueError("The credential format is invalid.")
    if validator:
        validator(preset, secret)
    if preset.key_required:
        save_llm_api_key(profile, preset.identifier, secret or "")
    return preset


def provider_connected(profile: str, provider: str) -> bool:
    preset = get_provider(provider)
    if not preset.key_required:
        return True
    try:
        return bool(load_llm_api_key(profile, preset.identifier))
    except SecretNotFoundError:
        return False
