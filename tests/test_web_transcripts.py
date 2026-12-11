"""The web UI's incremental transcripts must match the engine's own full rebuild."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.core.sessions import open_agent_session, replace_session_items
from strix.interface.viewer.transcript import build_run_state
from strix.interface.web import transcripts
from strix.interface.web.transcripts import TranscriptCache


if TYPE_CHECKING:
    from pathlib import Path


ROOT, CHILD = "root0001", "child002"


def _user(text: str) -> dict[str, Any]:
    return {"role": "user", "content": text}


def _say(text: str) -> dict[str, Any]:
    return {
        "type": "message",
        "role": "assistant",
        "content": [{"type": "output_text", "text": text}],
    }


def _call(call_id: str, name: str, args: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "function_call",
        "call_id": call_id,
        "name": name,
        "arguments": json.dumps(args),
    }


def _output(call_id: str, output: str) -> dict[str, Any]:
    return {"type": "function_call_output", "call_id": call_id, "output": output}


class Run:
    """A run directory written the way the engine writes it."""

    def __init__(self, run_dir: Path) -> None:
        self.dir = run_dir
        self.state = run_dir / ".state"
        self.state.mkdir(parents=True)
        (run_dir / "run.json").write_text(
            json.dumps(
                {
                    "run_name": run_dir.name,
                    "status": "running",
                    "start_time": "2026-01-01T00:00:00+00:00",
                    "user_instruction": "Test the login form",
                }
            )
        )
        self.agents: dict[str, dict[str, Any]] = {}

    def agent(self, agent_id: str, name: str, parent: str | None, status: str = "running") -> None:
        self.agents[agent_id] = {"name": name, "parent": parent, "status": status}
        (self.state / "agents.json").write_text(
            json.dumps(
                {
                    "statuses": {a: v["status"] for a, v in self.agents.items()},
                    "names": {a: v["name"] for a, v in self.agents.items()},
                    "parent_of": {a: v["parent"] for a, v in self.agents.items()},
                }
            )
        )

    def add(self, agent_id: str, *items: dict[str, Any]) -> None:
        async def go() -> None:
            session = open_agent_session(agent_id, self.state / "agents.db")
            try:
                await session.add_items(list(items))
            finally:
                session.close()

        asyncio.run(go())

    def rewrite(self, agent_id: str, *items: dict[str, Any]) -> None:
        async def go() -> None:
            session = open_agent_session(agent_id, self.state / "agents.db")
            try:
                await replace_session_items(session, list(items))
            finally:
                session.close()

        asyncio.run(go())


def _normalized(payload: dict[str, Any]) -> dict[str, Any]:
    """What the UI shows, per agent and in order (event ids and the moment of hydration aside)."""
    agents = sorted(
        (a["id"], a["name"], a.get("parent_id"), a["status"]) for a in payload["agents"]
    )
    per_agent: dict[str, list[Any]] = {}
    events = sorted(payload["events"], key=lambda e: int(str(e["id"]).rsplit("_", 1)[-1]))
    for event in events:
        per_agent.setdefault(event["agent_id"], []).append(
            (event["type"], event.get("version"), event["timestamp"], event["data"])
        )
    return {"agents": agents, "events": per_agent}


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Run:
    monkeypatch.setattr(transcripts, "_MIN_REBUILD_SECONDS", 0.0)
    return Run(tmp_path / "run-1")


def _incremental(cache: TranscriptCache, run: Run) -> bool:
    """Whether the run is served by the live view (not the full-rebuild fallback)."""
    state = cache._runs[str(run.dir.resolve())]
    return state.view is not None


def _check(cache: TranscriptCache, run: Run, cursor: str | None = None) -> dict[str, Any]:
    incremental = cache.payload(run.dir, cursor)
    if not incremental["delta"]:
        assert _normalized(incremental) == _normalized(build_run_state(run.dir))
    return incremental


def test_incremental_transcript_matches_the_full_rebuild(run: Run) -> None:
    cache = TranscriptCache()
    run.agent(ROOT, "Root Agent", None)
    run.add(ROOT, _user("You are the root. Test the login form."), _say("Starting recon."))
    first = _check(cache, run)
    assert [e["data"].get("content") for e in first["events"] if e["type"] == "chat"][-1] == (
        "Starting recon."
    )

    # A tool call, then (in a later write) its output: the call's event changes.
    run.add(ROOT, _call("c1", "exec_command", {"cmd": "curl -s target"}))
    step = cache.payload(run.dir, first["cursor"])
    assert step["delta"] is True
    assert [e["type"] for e in step["events"]] == ["tool"]
    run.add(ROOT, _output("c1", "HTTP/1.1 200 OK"))
    step2 = cache.payload(run.dir, step["cursor"])
    assert [e["id"] for e in step2["events"]] == [e["id"] for e in step["events"]]
    assert step2["events"][0]["version"] > step["events"][0]["version"]

    # A sub-agent appears with a backlog of rows, while the root keeps working.
    run.agent(CHILD, "Recon", ROOT)
    run.add(CHILD, _user("Your task: map the app."), _say("Mapping."))
    run.add(ROOT, _say("Waiting for Recon."))
    run.add(CHILD, _call("c2", "list_requests", {}), _output("c2", "[]"))
    run.agent(CHILD, "Recon", ROOT, status="completed")
    step3 = cache.payload(run.dir, step2["cursor"])
    assert step3["delta"] is True
    assert {e["agent_id"] for e in step3["events"]} == {ROOT, CHILD}
    assert next(a for a in step3["agents"] if a["id"] == CHILD)["status"] == "completed"

    assert _incremental(cache, run)
    # Every answer so far adds up to the full rebuild.
    full = cache.payload(run.dir)
    assert _normalized(full) == _normalized(build_run_state(run.dir))

    # Nothing new: an empty delta, no rebuild.
    idle = cache.payload(run.dir, full["cursor"])
    assert idle["events"] == []
    assert idle["cursor"] == full["cursor"]


def test_a_rewritten_session_rebuilds_the_run(run: Run) -> None:
    cache = TranscriptCache()
    run.agent(ROOT, "Root Agent", None)
    run.add(ROOT, _user("task"), _say("one"), _say("two"), _say("three"))
    before = _check(cache, run)
    # Context compaction: the session is cleared and a summary stored.
    run.rewrite(ROOT, _user("task"), _say("Summary of one, two, three."))
    after = cache.payload(run.dir, before["cursor"])
    assert after["delta"] is False  # the old cursor no longer applies
    assert _normalized(after) == _normalized(build_run_state(run.dir))
    texts = [e["data"].get("content") for e in after["events"] if e["type"] == "chat"]
    assert "Summary of one, two, three." in texts
    assert "two" not in texts
    assert _incremental(cache, run)


def test_a_broken_engine_internal_falls_back_to_the_full_rebuild(
    run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    run.agent(ROOT, "Root Agent", None)
    run.add(ROOT, _user("task"), _say("hello"))

    def gone(*_: Any, **__: Any) -> None:
        raise AttributeError("upstream renamed it")

    # Only the incremental path uses this; the full rebuild does not.
    monkeypatch.setattr(transcripts, "_sqlite_timestamp_to_iso", gone)
    cache = TranscriptCache()
    payload = cache.payload(run.dir)
    assert not _incremental(cache, run)
    assert _normalized(payload) == _normalized(build_run_state(run.dir))
    chat = [e["data"].get("content") for e in payload["events"] if e["type"] == "chat"]
    assert chat == ["Test the login form", "hello"]
