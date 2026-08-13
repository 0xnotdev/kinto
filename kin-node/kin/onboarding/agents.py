"""Atomic friendly AgentCard creation through the existing registry."""

from __future__ import annotations

import os
import re
from pathlib import Path

import yaml

from kin.agent_registry.registry import register_card
from kin.identity.storage import get_or_create_vault_key
from kin.onboarding.providers import get_provider, provider_connected
from kin.schemas import AgentCard
from kin.storage.db import create_schema, get_connection


def _agent_id(name: str) -> str:
    value = re.sub(r"[^a-z0-9_-]+", "-", name.strip().lower()).strip("-")
    if not value:
        raise ValueError("Agent name must contain letters or numbers.")
    return value[:64]


def create_embedded_agent(
    *,
    profile: str,
    profile_dir: Path,
    name: str,
    description: str,
    provider: str,
    model: str | None = None,
) -> AgentCard:
    """Create, validate, atomically persist, and register a safe embedded card."""
    preset = get_provider(provider)
    if not provider_connected(profile, preset.identifier):
        raise ValueError("Connect the provider credential before creating this agent.")
    card = AgentCard.model_validate({
        "schema_version": "1.1",
        "id": _agent_id(name),
        "name": name.strip(),
        "description": description.strip() or "General collaboration",
        "adapter": {"type": "embedded", "provider": preset.identifier, "model": (model or preset.default_model).strip()},
        "capabilities": {"tags": ["general-collaboration"], "accepts": ["text/plain"], "produces": ["text/plain"]},
        "boundaries": {"network_access": "deny", "filesystem": "none", "shell": "deny", "max_runtime_seconds": 300, "max_artifact_bytes": 1_048_576},
        "autonomy": {"relay_information": "always_ask", "propose_actions": "always_ask", "execute_local_actions": "always_ask"},
    })
    agents_dir = profile_dir / "agents"
    agents_dir.mkdir(parents=True, exist_ok=True)
    target = agents_dir / f"{card.id}.yaml"
    if target.exists():
        raise ValueError(f"An agent with id '{card.id}' already exists.")
    temp = agents_dir / f".{card.id}.{os.getpid()}.tmp"
    temp.write_text(yaml.safe_dump(card.model_dump(mode="json"), sort_keys=False), encoding="utf-8")
    try:
        os.replace(temp, target)
        conn = get_connection(profile_dir / "kin.db")
        try:
            create_schema(conn)
            register_card(conn, get_or_create_vault_key(profile), card, profile_name=profile)
        finally:
            conn.close()
    except Exception:
        target.unlink(missing_ok=True)
        temp.unlink(missing_ok=True)
        raise
    return card
