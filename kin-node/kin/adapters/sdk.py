"""Owner-configured Python SDK adapter behind the normalized V1.1 contract."""

from __future__ import annotations

import importlib
import inspect
import multiprocessing
from multiprocessing.connection import Connection
from typing import Any

from kin.adapters.base import AdapterActivityEvent, AdapterRequest, AdapterResponse
from kin.schemas import AgentCard


def _call_sdk_entry_point(card: AgentCard, request: AdapterRequest) -> AdapterResponse:
    """Import and call the configured entry point with only the normalized request."""
    module_name, attribute_name = card.adapter.entry_point.split(":", 1)
    target: Any = getattr(importlib.import_module(module_name), attribute_name)
    if inspect.isclass(target):
        target = target(card) if inspect.signature(target).parameters else target()
    callable_target = target.invoke if hasattr(target, "invoke") else target
    if not callable(callable_target):
        raise TypeError(f"SDK entry point '{card.adapter.entry_point}' is not callable.")
    result = callable_target(request)
    return result if isinstance(result, AdapterResponse) else AdapterResponse.model_validate(result)


def _sdk_process_worker(
    card_data: dict[str, Any],
    request_data: dict[str, Any],
    result_pipe: Connection,
) -> None:
    """Child-process boundary for owner SDK code; never receives KIN vault keys."""
    try:
        card = AgentCard.model_validate(card_data)
        request = AdapterRequest.model_validate(request_data)
        response = _call_sdk_entry_point(card, request)
        result_pipe.send({"ok": True, "response": response.model_dump(mode="json")})
    except BaseException as exc:
        result_pipe.send(
            {
                "ok": False,
                "error_type": type(exc).__name__,
                "message": str(exc),
            }
        )
    finally:
        result_pipe.close()


def _terminate_process(process: multiprocessing.Process) -> None:
    """Bounded process cleanup that leaves no SDK worker behind."""
    if process.is_alive():
        process.terminate()
        process.join(timeout=2)
    if process.is_alive() and hasattr(process, "kill"):
        process.kill()
        process.join(timeout=2)


class SdkAdapter:
    """Run one explicit ``module:callable`` in a bounded child process."""

    def __init__(self, card: AgentCard):
        self.card = card

    def invoke(self, request: AdapterRequest, vault_key: bytes | None = None) -> AdapterResponse:
        timeout_seconds = self.card.boundaries.max_runtime_seconds or 30.0
        context = multiprocessing.get_context("spawn")
        parent_pipe, child_pipe = context.Pipe(duplex=False)
        process = context.Process(
            target=_sdk_process_worker,
            args=(
                self.card.model_dump(mode="json"),
                request.model_dump(mode="json"),
                child_pipe,
            ),
            name=f"kin-sdk-{self.card.id}",
        )
        try:
            process.start()
            child_pipe.close()
            if not parent_pipe.poll(timeout_seconds):
                _terminate_process(process)
                return AdapterResponse(
                    events=[AdapterActivityEvent(label=f"SDK adapter timed out after {timeout_seconds} seconds")],
                    error={"code": "ADAPTER_TIMEOUT", "message": f"SDK adapter timed out after {timeout_seconds}s."},
                )

            try:
                result = parent_pipe.recv()
            except EOFError:
                result = {
                    "ok": False,
                    "error_type": "WorkerExited",
                    "message": "SDK worker exited without returning a response.",
                }
            process.join(timeout=2)
            _terminate_process(process)

            if result.get("ok"):
                return AdapterResponse.model_validate(result["response"])
            error_type = result.get("error_type", "SDKError")
            message = result.get("message") or "SDK adapter invocation failed."
            return AdapterResponse(
                events=[AdapterActivityEvent(label="SDK adapter invocation failed")],
                error={
                    "code": "ADAPTER_EXECUTION_ERROR",
                    "message": f"{error_type}: {message}",
                },
            )
        except Exception as exc:
            _terminate_process(process)
            return AdapterResponse(
                events=[AdapterActivityEvent(label="SDK adapter invocation failed")],
                error={"code": "ADAPTER_EXECUTION_ERROR", "message": str(exc)},
            )
        finally:
            parent_pipe.close()
            child_pipe.close()
            if process.pid is not None and not process.is_alive():
                process.close()
