"""One call to the configured Strix model from the web server.

The web UI's own helpers (scope parsing, the lab's deployment agent) ask the
same model the scans use, with the operator's settings, but without tools: the
reply is text the caller parses.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any


def _response_text(response: Any) -> str:
    chunks: list[str] = []
    for item in getattr(response, "output", None) or []:
        for part in getattr(item, "content", None) or []:
            text = getattr(part, "text", None)
            if isinstance(text, str):
                chunks.append(text)
    return "".join(chunks)


async def ask(system: str, messages: str | list[dict[str, str]], *, timeout: float = 0) -> str:
    """The model's reply to ``messages`` (a prompt, or ``{"role", "content"}`` turns)."""
    from agents.models.interface import ModelTracing  # noqa: PLC0415 - heavy SDK import

    from strix.config import load_settings  # noqa: PLC0415
    from strix.config.models import (  # noqa: PLC0415
        StrixProvider,
        configure_sdk_model_defaults,
    )
    from strix.core.inputs import make_model_settings  # noqa: PLC0415

    settings = load_settings()
    model_name = (settings.llm.model or "").strip()
    if not model_name:
        raise RuntimeError("No model configured (Settings -> General, or STRIX_LLM).")
    configure_sdk_model_defaults(settings)
    model = StrixProvider().get_model(model_name)
    request_settings = make_model_settings(
        None,
        model_name=model_name,
        request_timeout=settings.llm.timeout,
        prompt_cache=False,
        extra_headers=settings.llm.extra_headers,
        extra_body=settings.llm.extra_body,
        has_tools=False,
        max_output_tokens=settings.llm.max_output_tokens,
    )
    response = await asyncio.wait_for(
        model.get_response(
            system_instructions=system,
            input=messages,  # type: ignore[arg-type]  # easy-input messages
            model_settings=request_settings,
            tools=[],
            output_schema=None,
            handoffs=[],
            tracing=ModelTracing.DISABLED,
            previous_response_id=None,
            conversation_id=None,
            prompt=None,
        ),
        timeout=timeout or max(settings.llm.timeout, 60),
    )
    return _response_text(response)


def ask_sync(system: str, messages: str | list[dict[str, str]], *, timeout: float = 0) -> str:
    return asyncio.run(ask(system, messages, timeout=timeout))


def json_object(text: str) -> dict[str, Any]:
    """The JSON object in a reply, tolerating code fences and prose around it."""
    text = text.strip()
    match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if match:
        text = match.group(1)
    else:
        start, end = text.find("{"), text.rfind("}")
        if start != -1 and end > start:
            text = text[start : end + 1]
    data = json.loads(text)
    if not isinstance(data, dict):
        raise TypeError("the model did not return a JSON object")
    return data


def model_name() -> str:
    from strix.config import load_settings  # noqa: PLC0415

    return (load_settings().llm.model or "").strip()
