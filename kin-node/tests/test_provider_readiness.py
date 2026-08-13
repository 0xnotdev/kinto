from __future__ import annotations

import httpx
import pytest

from kin.onboarding.providers import get_provider, validate_provider_readiness


def _client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.mark.parametrize(
    ("provider", "model"),
    [("openai", "gpt-4o-mini"), ("openrouter", "openrouter/openai/gpt-4o-mini")],
)
def test_remote_provider_invalid_credential_is_rejected_without_echo(provider: str, model: str):
    credential = "sk-invalid-secret-must-not-appear"

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == f"Bearer {credential}"
        return httpx.Response(401, request=request)

    with _client(handler) as client, pytest.raises(ValueError) as error:
        validate_provider_readiness(get_provider(provider), credential, model, client=client)
    assert credential not in str(error.value)
    assert "rejected" in str(error.value).lower()


def test_openrouter_validates_authentication_and_selected_model():
    visited: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        visited.append(request.url.path)
        return httpx.Response(200, request=request, json={"data": {}})

    with _client(handler) as client:
        validate_provider_readiness(
            get_provider("openrouter"), "sk-valid-test-only", "openrouter/anthropic/claude-sonnet-4", client=client
        )
    assert visited == ["/api/v1/key", "/api/v1/model/anthropic/claude-sonnet-4"]


def test_ollama_unreachable_and_missing_model_are_actionable():
    def unreachable(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    with _client(unreachable) as client, pytest.raises(ValueError, match="not reachable"):
        validate_provider_readiness(get_provider("ollama"), None, "ollama/llama3.1", client=client)

    def missing(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, request=request, json={"models": [{"name": "qwen3:8b"}]})

    with _client(missing) as client, pytest.raises(ValueError, match="not installed"):
        validate_provider_readiness(get_provider("ollama"), None, "ollama/llama3.1", client=client)


def test_ollama_accepts_installed_latest_tag_without_downloading():
    def installed(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, request=request, json={"models": [{"name": "llama3.1:latest"}]})

    with _client(installed) as client:
        validate_provider_readiness(get_provider("ollama"), None, "ollama/llama3.1", client=client)
