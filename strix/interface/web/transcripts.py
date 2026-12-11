"""Agent transcripts for the web UI, rebuilt only when a run's files change.

Building a transcript reads a run's whole ``agents.db`` and replays every
message: seconds of CPU for a long scan, and megabytes of JSON. The web UI
polls it while a scan runs, so a few open tabs on two live scans kept the server
busy rebuilding the same thing and every other request waited behind them.

Here each run's transcript is built once per change of its files (and at most
once a second while they change), and a poller that passes back the ``cursor``
of its last answer gets only the events that are new or changed since then.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from strix.core.paths import run_record_path, runtime_state_dir
from strix.interface.tui.approval_history import _history_path
from strix.interface.viewer.transcript import build_run_state


if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


# Cursors from before a server restart mean nothing to this process.
_BOOT = secrets.token_hex(4)
_MIN_REBUILD_SECONDS = 1.0
_MAX_RUNS = 8

Signature = tuple[tuple[str, int, int], ...]


def _signature(run_dir: Path) -> Signature:
    """Size and mtime of every file a transcript is built from."""
    state = runtime_state_dir(run_dir)
    paths = (
        run_record_path(run_dir),
        state / "agents.json",
        state / "agents.db",
        state / "agents.db-wal",
        _history_path(run_dir),
    )
    parts = []
    for path in paths:
        try:
            st = path.stat()
        except OSError:
            parts.append((path.name, -1, -1))
        else:
            parts.append((path.name, st.st_mtime_ns, st.st_size))
    return tuple(parts)


def _fingerprint(event: Any) -> str:
    raw = json.dumps(event, sort_keys=True, default=str).encode("utf-8")
    return hashlib.blake2b(raw, digest_size=12).hexdigest()


@dataclass
class _Entry:
    lock: threading.Lock = field(default_factory=threading.Lock)
    signature: Signature | None = None
    built_at: float = 0.0
    generation: int = 0
    state: dict[str, Any] = field(default_factory=dict)
    # event id -> (fingerprint, generation it last changed in)
    marks: dict[str, tuple[str, int]] = field(default_factory=dict)


class TranscriptCache:
    def __init__(self, build: Callable[[Path], dict[str, Any]] | None = None) -> None:
        self._build = build or build_run_state
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, _Entry] = OrderedDict()

    def _entry(self, key: str) -> _Entry:
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                entry = self._entries[key] = _Entry()
            self._entries.move_to_end(key)
            while len(self._entries) > _MAX_RUNS:
                self._entries.popitem(last=False)
            return entry

    def _refresh(self, run_dir: Path, entry: _Entry) -> None:
        """Rebuild when the files changed, but not more than once a second."""
        signature = _signature(run_dir)
        if entry.signature == signature:
            return
        if entry.signature is not None and time.monotonic() - entry.built_at < _MIN_REBUILD_SECONDS:
            return
        state = self._build(run_dir)
        generation = entry.generation + 1
        marks: dict[str, tuple[str, int]] = {}
        changed = False
        for event in state.get("events") or []:
            event_id = str(event.get("id")) if isinstance(event, dict) else ""
            fingerprint = _fingerprint(event)
            previous = entry.marks.get(event_id)
            if previous is not None and previous[0] == fingerprint:
                marks[event_id] = previous
            else:
                marks[event_id] = (fingerprint, generation)
                changed = True
        if changed or len(marks) != len(entry.marks) or not entry.state:
            entry.generation = generation
        entry.state = state
        entry.marks = marks
        entry.signature = signature
        entry.built_at = time.monotonic()

    def payload(self, run_dir: Path, cursor: str | None = None) -> dict[str, Any]:
        """The transcript, or only what changed since ``cursor`` when it is still valid."""
        key = str(run_dir.resolve())
        entry = self._entry(key)
        with entry.lock:
            self._refresh(run_dir, entry)
            state, marks, generation = entry.state, entry.marks, entry.generation
        since = self._since(cursor, key, generation)
        events = state.get("events") or []
        if since is not None:
            events = [e for e in events if marks.get(str(e.get("id")), ("", generation))[1] > since]
        return {
            "agents": state.get("agents") or [],
            "events": events,
            "approval_history": state.get("approval_history") or [],
            "cursor": f"{_BOOT}.{_run_tag(key)}.{generation}",
            "delta": since is not None,
        }

    @staticmethod
    def _since(cursor: str | None, key: str, generation: int) -> int | None:
        if not cursor:
            return None
        parts = cursor.split(".")
        if len(parts) != 3 or parts[0] != _BOOT or parts[1] != _run_tag(key):
            return None
        try:
            since = int(parts[2])
        except ValueError:
            return None
        return since if 0 <= since <= generation else None


def _run_tag(key: str) -> str:
    return hashlib.blake2b(key.encode("utf-8"), digest_size=4).hexdigest()


__all__ = ["TranscriptCache"]
