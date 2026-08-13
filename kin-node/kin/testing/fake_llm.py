"""Dependency-free guard for deterministic candidate/source test inference."""

from __future__ import annotations

import json
import os
import sys


def get_guarded_fake_llm_payload() -> dict[str, str] | None:
    fake_env = os.environ.get("KIN_FAKE_LLM_RESPONSE")
    if not fake_env:
        return None
    explicit_guard = os.environ.get("KIN_UNSAFE_TEST_LLM") == "1"
    test_context = bool(os.environ.get("PYTEST_CURRENT_TEST")) or os.environ.get("KIN_PRODUCT_E2E") == "1"
    frozen = bool(getattr(sys, "frozen", False))
    candidate = False
    if frozen:
        from kin.network.config import is_candidate_product_build

        candidate = is_candidate_product_build()
    if not explicit_guard or not test_context or (frozen and not candidate):
        raise RuntimeError("KIN refused the test-only fake LLM outside an explicit candidate/test context.")
    data = json.loads(fake_env)
    if (
        not isinstance(data, dict)
        or set(data) != {"reply", "message_type"}
        or not isinstance(data["reply"], str)
        or not isinstance(data["message_type"], str)
    ):
        raise RuntimeError("KIN test-only fake LLM payload has an invalid schema.")
    return data
