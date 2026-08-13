from __future__ import annotations

import json
import sys

import pytest

from kin.agent_backend.llm_backend import LLMAgentBackend


def test_fake_llm_response_is_rejected_without_unmistakable_test_guard(monkeypatch) -> None:
    monkeypatch.setenv("KIN_FAKE_LLM_RESPONSE", json.dumps({"reply": "test", "message_type": "answer"}))
    monkeypatch.delenv("KIN_UNSAFE_TEST_LLM", raising=False)

    with pytest.raises(RuntimeError, match="test-only fake LLM"):
        LLMAgentBackend("profile")._check_fake_llm_response()


def test_fake_llm_response_requires_test_context_even_with_guard(monkeypatch) -> None:
    monkeypatch.setenv("KIN_FAKE_LLM_RESPONSE", json.dumps({"reply": "test", "message_type": "answer"}))
    monkeypatch.setenv("KIN_UNSAFE_TEST_LLM", "1")
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.delenv("KIN_PRODUCT_E2E", raising=False)

    with pytest.raises(RuntimeError, match="test-only fake LLM"):
        LLMAgentBackend("profile")._check_fake_llm_response()


def test_official_frozen_product_rejects_fake_even_with_all_environment_guards(monkeypatch) -> None:
    monkeypatch.setenv("KIN_FAKE_LLM_RESPONSE", json.dumps({"reply": "test", "message_type": "answer"}))
    monkeypatch.setenv("KIN_UNSAFE_TEST_LLM", "1")
    monkeypatch.setenv("KIN_PRODUCT_E2E", "1")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr("kin.network.config.is_candidate_product_build", lambda: False)

    with pytest.raises(RuntimeError, match="test-only fake LLM"):
        LLMAgentBackend("profile")._check_fake_llm_response()


def test_frozen_product_orchestrator_never_imports_kin_source_directly() -> None:
    from pathlib import Path
    import re

    script = (Path(__file__).parents[2] / "scripts" / "frozen_product_e2e.py").read_text(encoding="utf-8")
    assert re.search(r"(?m)^\s*(?:from|import)\s+kin(?:\.|\s)", script) is None
    assert "--product-e2e-worker" in script
    assert '"advance"' in script
