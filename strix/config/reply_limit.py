"""Tool calls from a reply that ran into the model's output limit.

When a reply uses every token it was allowed, it stopped mid-sentence: a tool
call in it is incomplete even when its arguments happen to parse (some
gateways close the cut JSON, dropping the fields that did not arrive). Running
it would file a half report or a cut shell command, and the model, told only
that fields are missing, resends the same oversized call over and over.

The model wrapper flags the calls of such a reply here; the tool wrappers
refuse a flagged call with a message that says what happened and how to make
the call fit. A run of failed calls with broken arguments gets the same
advice, for routes where the limit is not known.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from typing import Any


_MAX_FLAGGED = 512
_SLACK_TOKENS = 16
_REPEAT_THRESHOLD = 4

_lock = threading.Lock()
_flagged: OrderedDict[str, int] = OrderedDict()
_failures: dict[tuple[str, str], int] = {}

_CALL_TYPES = {"function_call", "custom_tool_call"}


def _field(item: Any, name: str) -> Any:
    return item.get(name) if isinstance(item, dict) else getattr(item, name, None)


def reply_was_cut(usage: Any, limit: int | None) -> bool:
    if not limit or usage is None:
        return False
    used = _field(usage, "output_tokens")
    return isinstance(used, int) and used >= limit - _SLACK_TOKENS


def flag_cut_reply(output: Any, usage: Any, limit: int | None) -> int:
    """Flag the tool calls of a reply that hit ``limit``; returns how many."""
    if not reply_was_cut(usage, limit) or not isinstance(output, list):
        return 0
    ids = [
        str(_field(item, "call_id"))
        for item in output
        if _field(item, "type") in _CALL_TYPES and _field(item, "call_id")
    ]
    with _lock:
        for call_id in ids:
            _flagged[call_id] = int(limit or 0)
            _flagged.move_to_end(call_id)
        while len(_flagged) > _MAX_FLAGGED:
            _flagged.popitem(last=False)
    return len(ids)


def cut_call_message(tool_name: str, ctx: Any) -> str | None:
    """The refusal for a flagged call, or None to run it."""
    call_id = getattr(ctx, "tool_call_id", None)
    if not call_id:
        return None
    with _lock:
        limit = _flagged.pop(str(call_id), None)
    if limit is None:
        return None
    _record(tool_name, ctx, failed=True)
    return (
        f"{tool_name}: NOT executed. Your reply used all {limit} output tokens it may use "
        "(thinking included) and was cut off, so this call's arguments are incomplete. "
        "Resending the same call will be cut off again. " + fit_advice(tool_name)
    )


def fit_advice(tool_name: str) -> str:
    advice = (
        "Make the call smaller: think briefly before it, keep every field short, put long "
        "code, logs or output in a file under /workspace and give its path instead of the "
        "content, and leave optional fields out."
    )
    if tool_name == "create_vulnerability_report":
        advice += (
            " For a long report, file it with the required fields kept short, then add the "
            "detail (poc_script_code, technical_analysis, code_locations, ...) with "
            "update_vulnerability_report, one or two fields per call."
        )
    return advice


def _agent_of(ctx: Any) -> str:
    inner = getattr(ctx, "context", None)
    agent = inner.get("agent_id") if isinstance(inner, dict) else None
    return str(agent or "")


def _record(tool_name: str, ctx: Any, *, failed: bool) -> int:
    key = (_agent_of(ctx), tool_name)
    with _lock:
        if not failed:
            _failures.pop(key, None)
            return 0
        _failures[key] = _failures.get(key, 0) + 1
        return _failures[key]


_BROKEN_ARGUMENT_MARKERS = (
    "Invalid JSON input for tool",
    "arguments were truncated or otherwise not valid JSON",
)


def after_call(tool_name: str, ctx: Any, result: Any) -> Any:
    """Count calls that failed on broken arguments; advise after a few in a row."""
    text = result if isinstance(result, str) else ""
    broken = any(marker in text for marker in _BROKEN_ARGUMENT_MARKERS)
    count = _record(tool_name, ctx, failed=broken)
    if count < _REPEAT_THRESHOLD:
        return result
    return (
        f"{text}\n\nThis is failed {tool_name} call {count} in a row with incomplete "
        "arguments. Do not resend the same call: the reply is most likely running into "
        "the model's output token limit and the end of the call never arrives. "
        + fit_advice(tool_name)
    )


def reset() -> None:
    """Forget everything (tests)."""
    with _lock:
        _flagged.clear()
        _failures.clear()


__all__ = ["after_call", "cut_call_message", "fit_advice", "flag_cut_reply", "reply_was_cut"]
