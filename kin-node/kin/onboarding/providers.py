"""Friendly provider presets over the existing provider-keyed keychain seam."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import quote

import httpx

from kin.identity.storage import (
    SecretNotFoundError,
    delete_llm_api_key,
    delete_provider_readiness,
    load_llm_api_key,
    load_provider_readiness,
    save_llm_api_key,
    save_provider_readiness,
)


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
DEFAULT_PROVIDER_SELECTION = "openrouter"
DEFAULT_MODEL_SELECTION = "default"


def provider_presets() -> tuple[ProviderPreset, ...]:
    return _PRESETS


def get_provider(identifier: str) -> ProviderPreset:
    normalized = identifier.strip().lower()
    for preset in _PRESETS:
        if preset.identifier == normalized:
            return preset
    raise ValueError("Choose OpenRouter, OpenAI, or Ollama.")


def resolve_provider_model(provider: str, model: str | None) -> str:
    """Resolve a friendly/default model without cross-provider stale defaults."""
    preset = get_provider(provider)
    value = (model or "").strip()
    if not value or value.lower() == "default":
        return preset.default_model
    lowered = value.lower()
    if preset.identifier == "openrouter":
        if lowered.startswith(("openai/", "ollama/")):
            value = f"openrouter/{value}"
        elif not lowered.startswith("openrouter/"):
            value = f"openrouter/{value}"
    elif preset.identifier == "openai" and lowered.startswith(("openrouter/", "ollama/")):
        raise ValueError("Choose an OpenAI model name or use 'default'.")
    elif preset.identifier == "ollama":
        if lowered.startswith(("openrouter/", "openai/")):
            raise ValueError("Choose a local Ollama model name or use 'default'.")
        if not lowered.startswith("ollama/"):
            value = f"ollama/{value}"
    if len(value) > 256 or any(ch.isspace() for ch in value):
        raise ValueError("The model name is invalid.")
    return value


def _require_success(response: httpx.Response, *, provider: str, model_check: bool = False) -> None:
    if response.status_code in {401, 403}:
        raise ValueError(f"{provider} rejected this credential.")
    if response.status_code == 404 and model_check:
        raise ValueError(f"The selected {provider} model is not available to this credential.")
    try:
        response.raise_for_status()
    except httpx.HTTPError as exc:
        raise ValueError(f"{provider} readiness could not be verified. Check the connection and retry.") from exc


def validate_provider_readiness(
    preset: ProviderPreset,
    secret: str | None,
    model: str,
    *,
    client: httpx.Client | None = None,
) -> None:
    """Perform a lightweight, non-generating credential/backend/model probe."""
    owns_client = client is None
    transport = client or httpx.Client(timeout=8.0)
    try:
        if preset.identifier == "openai":
            response = transport.get(
                f"https://api.openai.com/v1/models/{quote(model, safe='')}",
                headers={"Authorization": f"Bearer {secret}"},
            )
            _require_success(response, provider="OpenAI", model_check=True)
            return
        if preset.identifier == "openrouter":
            headers = {"Authorization": f"Bearer {secret}"}
            auth = transport.get("https://openrouter.ai/api/v1/key", headers=headers)
            _require_success(auth, provider="OpenRouter")
            slug = model.removeprefix("openrouter/")
            if "/" not in slug:
                raise ValueError("Choose a valid OpenRouter model or use 'default'.")
            author, model_slug = slug.split("/", 1)
            available = transport.get(
                f"https://openrouter.ai/api/v1/model/{quote(author, safe='')}/{quote(model_slug, safe='/:')}",
                headers=headers,
            )
            _require_success(available, provider="OpenRouter", model_check=True)
            return

        response = transport.get("http://127.0.0.1:11434/api/tags")
        _require_success(response, provider="Ollama")
        requested = model.removeprefix("ollama/")
        try:
            models = response.json().get("models", [])
            available_names = {
                value
                for item in models if isinstance(item, dict)
                for value in (item.get("name"), item.get("model")) if isinstance(value, str)
            }
        except (ValueError, AttributeError) as exc:
            raise ValueError("Ollama returned an invalid model inventory.") from exc
        if not any(name == requested or name.removesuffix(":latest") == requested for name in available_names):
            raise ValueError(f"Ollama model '{requested}' is not installed. Pull it in Ollama, then retry.")
    except httpx.HTTPError as exc:
        if preset.identifier == "ollama":
            raise ValueError("Ollama is not reachable. Start Ollama, then retry.") from exc
        raise ValueError(f"{preset.display_name} is not reachable. Check the connection and retry.") from exc
    finally:
        if owns_client:
            transport.close()


def connect_provider(
    profile: str,
    provider: str,
    api_key: str | None,
    *,
    model: str | None = None,
    validator: Callable[[ProviderPreset, str | None, str], None] | None = None,
) -> ProviderPreset:
    """Validate and store a provider credential without returning or logging it."""
    preset = get_provider(provider)
    secret = api_key.strip() if api_key else None
    if preset.key_required and not secret:
        raise ValueError("An API key is required for this provider.")
    if secret and (len(secret) < 8 or len(secret) > 4096 or any(ch.isspace() for ch in secret)):
        raise ValueError("The credential format is invalid.")
    resolved_model = resolve_provider_model(preset.identifier, model)
    (validator or validate_provider_readiness)(preset, secret, resolved_model)
    try:
        old_secret = load_llm_api_key(profile, preset.identifier) if preset.key_required else None
    except SecretNotFoundError:
        old_secret = None
    old_readiness = load_provider_readiness(profile, preset.identifier)
    try:
        if preset.key_required:
            save_llm_api_key(profile, preset.identifier, secret or "")
        save_provider_readiness(
            profile, preset.identifier, resolved_model, datetime.now(timezone.utc).isoformat()
        )
    except Exception:
        if preset.key_required:
            if old_secret is None:
                delete_llm_api_key(profile, preset.identifier)
            else:
                save_llm_api_key(profile, preset.identifier, old_secret)
        if old_readiness is None:
            delete_provider_readiness(profile, preset.identifier)
        else:
            save_provider_readiness(
                profile, preset.identifier, old_readiness["model"], old_readiness["validated_at"]
            )
        raise
    return preset


def provider_connected(profile: str, provider: str) -> bool:
    preset = get_provider(provider)
    if preset.key_required:
        try:
            if not load_llm_api_key(profile, preset.identifier):
                return False
        except SecretNotFoundError:
            return False
    return load_provider_readiness(profile, preset.identifier) is not None
