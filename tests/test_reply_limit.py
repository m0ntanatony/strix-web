"""Replies cut off at the output token limit, and the loops they cause.

Repro of a lab run: an unknown model on an ``anthropic/`` route got LiteLLM's
fallback of 4096 output tokens (thinking included). Every
create_vulnerability_report call was cut off; the gateway closed the cut JSON,
so the tool only reported missing fields, and the agent resent the report 116
times in ten minutes.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import TYPE_CHECKING, Any

import pytest
from agents import Agent, Runner, function_tool
from agents.models.interface import Model, ModelProvider
from agents.models.openai_chatcompletions import OpenAIChatCompletionsModel
from agents.run import RunConfig
from agents.tool_context import ToolContext
from openai import AsyncOpenAI

from strix.agents.factory import _with_coerced_arguments
from strix.config import reply_limit
from strix.config.models import _NonStreamingModel, _TurnGuardModel
from strix.core.inputs import make_model_settings, reply_token_cap, reply_token_limit


if TYPE_CHECKING:
    from collections.abc import Iterator


_LIMIT = 1000


def _completion(*, tool_args: str | None, completion_tokens: int) -> dict[str, Any]:
    message: dict[str, Any] = {"role": "assistant", "content": None if tool_args else "done"}
    if tool_args is not None:
        message["tool_calls"] = [
            {
                "id": "call_report",
                "type": "function",
                "function": {"name": "file_report", "arguments": tool_args},
            }
        ]
    return {
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "created": 0,
        "model": "gw-model",
        "choices": [
            {
                "index": 0,
                "finish_reason": "length" if tool_args else "stop",
                "message": message,
            }
        ],
        "usage": {
            "prompt_tokens": 5,
            "completion_tokens": completion_tokens,
            "total_tokens": 5 + completion_tokens,
        },
    }


class _Gateway:
    def __init__(self, first: dict[str, Any]) -> None:
        self.first = first
        self.requests: list[dict[str, Any]] = []


def _serve(gateway: _Gateway) -> HTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            gateway.requests.append(body)
            payload = (
                gateway.first
                if len(gateway.requests) == 1
                else _completion(tool_args=None, completion_tokens=3)
            )
            encoded = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    reply_limit.reset()
    yield
    reply_limit.reset()


async def _run(first: dict[str, Any]) -> tuple[list[dict[str, Any]], _Gateway]:
    gateway = _Gateway(first)
    server = _serve(gateway)
    filed: list[dict[str, Any]] = []

    @function_tool
    def file_report(title: str, description: str = "") -> str:
        filed.append({"title": title, "description": description})
        return "filed"

    class Provider(ModelProvider):
        def get_model(self, model_name: str | None) -> Model:  # noqa: ARG002
            client = AsyncOpenAI(
                api_key="tok", base_url=f"http://127.0.0.1:{server.server_address[1]}/v1"
            )
            inner = _NonStreamingModel(
                OpenAIChatCompletionsModel(model="gw-model", openai_client=client)
            )
            return _TurnGuardModel(inner, reply_token_limit=_LIMIT)

    agent = Agent(
        name="t", instructions="report", tools=[_with_coerced_arguments(file_report)],
        model="gw-model",
    )  # fmt: skip
    try:
        result = Runner.run_streamed(
            agent, input="go", run_config=RunConfig(model_provider=Provider())
        )
        async for _ in result.stream_events():
            pass
    finally:
        server.shutdown()
        server.server_close()
    return filed, gateway


def _tool_result(gateway: _Gateway) -> str:
    messages = gateway.requests[1]["messages"]
    return next(m["content"] for m in messages if m.get("role") == "tool")


@pytest.mark.asyncio
async def test_a_call_from_a_reply_cut_at_the_limit_is_refused_with_the_reason() -> None:
    # The gateway closed the cut JSON: it parses, but the call is incomplete.
    filed, gateway = await _run(
        _completion(tool_args='{"title": "Shared pool alias"}', completion_tokens=_LIMIT)
    )

    assert filed == []
    result = _tool_result(gateway)
    assert "NOT executed" in result
    assert f"all {_LIMIT} output tokens" in result
    assert "file under /workspace" in result


@pytest.mark.asyncio
async def test_a_reply_under_the_limit_runs_its_calls() -> None:
    filed, gateway = await _run(
        _completion(tool_args='{"title": "ok"}', completion_tokens=_LIMIT - 100)
    )

    assert filed == [{"title": "ok", "description": ""}]
    assert _tool_result(gateway) == "filed"


@pytest.mark.asyncio
async def test_repeated_broken_arguments_get_advice_instead_of_another_retry() -> None:
    calls: list[str] = []

    @function_tool
    def create_vulnerability_report(title: str, description: str) -> str:
        calls.append(f"{title}: {description}")
        return "filed"

    tool = _with_coerced_arguments(create_vulnerability_report)
    ctx = ToolContext(
        context={"agent_id": "a1"}, tool_name=tool.name, tool_call_id="c",
        tool_arguments="{}",
    )  # fmt: skip
    results = [await tool.on_invoke_tool(ctx, '{"title": "x"}') for _ in range(4)]

    assert calls == []
    assert "Do not resend" not in results[2]
    assert "call 4 in a row" in results[3]
    assert "update_vulnerability_report" in results[3]
    # A good call clears the count.
    assert await tool.on_invoke_tool(ctx, '{"title": "x", "description": "y"}') == "filed"
    assert "in a row" not in await tool.on_invoke_tool(ctx, '{"title": "x"}')


def test_unknown_anthropic_route_models_get_room_for_a_report() -> None:
    # LiteLLM would send its 4096 fallback for a model it does not know.
    assert reply_token_cap("anthropic/coder-medium") == 32_000
    assert make_model_settings(None, model_name="anthropic/coder-medium").max_tokens == 32_000
    # The setting wins; known models keep their own limit, sent by LiteLLM.
    assert reply_token_cap("anthropic/coder-medium", 12_000) == 12_000
    assert reply_token_cap("anthropic/claude-sonnet-4-5-20250929") is None
    assert reply_token_limit("anthropic/claude-sonnet-4-5-20250929") == 64_000
    # OpenAI-compatible routes are left to the server.
    assert make_model_settings(None, model_name="openai/gw-model").max_tokens is None
