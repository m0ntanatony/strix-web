"""Copy the scan's Caido traffic into the run directory while the scan runs.

See :mod:`strix.report.traffic`. The recorder polls Caido for requests newer
than the last one it saved, a page at a time, and goes back for responses that
had not arrived yet. It shares the proxy tools' lock, so it never runs a Caido
call at the same moment as an agent. A recorder that fails only logs: traffic
history must never break a scan.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import TYPE_CHECKING, Any

from strix.report.traffic import TrafficStore
from strix.runtime.caido_handle import CaidoBootstrapHandle


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

_PAGE = 100
_PAGES_PER_TICK = 10
_INTERVAL = 3.0
_FINAL_FLUSH_SECONDS = 15.0


def _row(node: Any) -> dict[str, Any]:
    req = node.request
    resp = getattr(node, "response", None)
    created = getattr(req, "created_at", None)
    return {
        "id": int(req.id),
        "created_at": created.isoformat(timespec="seconds") if created else None,
        "method": req.method,
        "tls": bool(req.is_tls),
        "host": req.host,
        "port": req.port,
        "path": req.path,
        "query": req.query or "",
        "req_raw": req.raw if isinstance(req.raw, bytes) else None,
        "status": resp.status_code if resp is not None else None,
        "resp_len": resp.length if resp is not None else None,
        "roundtrip_ms": (resp.roundtrip_time or None) if resp is not None else None,
        "resp_raw": resp.raw if resp is not None and isinstance(resp.raw, bytes) else None,
    }


class TrafficRecorder:
    """One scan process's recorder. ``session`` is set once Caido answers."""

    def __init__(self, caido: Any, run_dir: Path, *, interval: float = _INTERVAL) -> None:
        self._caido = caido
        self._run_dir = run_dir
        self._interval = interval
        self._store: TrafficStore | None = None
        self._client: Any = None
        self._task: asyncio.Task[None] | None = None
        self._stopping = asyncio.Event()
        self.session: int | None = None

    def start(self) -> None:
        self._task = asyncio.create_task(self._run(), name="traffic-recorder")

    async def _resolve(self) -> bool:
        caido = self._caido
        try:
            self._client = await caido.get() if isinstance(caido, CaidoBootstrapHandle) else caido
        except Exception:  # noqa: BLE001
            logger.info("Traffic recorder: no Caido for this scan; nothing recorded")
            return False
        if self._client is None:
            return False
        try:
            self._store = TrafficStore(self._run_dir)
            self.session = self._store.new_session()
        except Exception:
            logger.exception("Traffic recorder: cannot open the traffic file")
            return False
        logger.info("Traffic recorder: session %s", self.session)
        return True

    async def _run(self) -> None:
        if not await self._resolve():
            return
        while not self._stopping.is_set():
            try:
                await self.poll()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                logger.warning("Traffic recorder: poll failed", exc_info=True)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._stopping.wait(), self._interval)

    async def _query(self, httpql: str, first: int) -> Any:
        from strix.tools.proxy.tools import _call  # noqa: PLC0415 - heavy Caido SDK import

        def build(client: Any) -> Any:
            return (
                client.request.list().first(first).filter(httpql).ascending("req", "id").execute()
            )

        return await _call(self._client, build)

    async def poll(self) -> int:
        """Save what is new since the last poll. Returns the number of rows written."""
        store, session = self._store, self.session
        if store is None or session is None:
            return 0
        written = 0
        for _ in range(_PAGES_PER_TICK):
            last = store.last_id(session)
            page = await self._query(f"row.id.gt:{last}", _PAGE)
            rows = [_row(edge.node) for edge in page.edges]
            written += store.save(session, rows)
            if not page.page_info.has_next_page or not rows:
                break
        waiting = store.awaiting_response(session)
        if waiting:
            clause = " OR ".join(f"row.id.eq:{i}" for i in waiting)
            page = await self._query(clause, len(waiting))
            done = [r for r in (_row(edge.node) for edge in page.edges) if r["status"] is not None]
            written += store.save(session, done)
        return written

    async def stop(self) -> None:
        """Stop polling after one last flush, so the end of the scan is kept too."""
        self._stopping.set()
        task = self._task
        if task is not None:
            try:
                await asyncio.wait_for(task, _FINAL_FLUSH_SECONDS)
            except (TimeoutError, asyncio.CancelledError):
                task.cancel()
            except Exception:  # noqa: BLE001
                logger.warning("Traffic recorder ended with an error", exc_info=True)
        if self._store is not None and self._client is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self.poll(), _FINAL_FLUSH_SECONDS)
            self._store.close()
