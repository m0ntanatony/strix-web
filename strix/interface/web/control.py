"""Loopback control channel between a headless scan process and ``strix web``.

A scan launched by the web UI runs as its own ``strix -n`` process, so the web
server cannot reach the scan's coordinator or event loop directly (the way the
in-TUI viewer does). When ``STRIX_WEB_CONTROL=1`` is set, the headless runner
starts this tiny HTTP server on 127.0.0.1 with a random port and token and
writes both to ``<run>/.state/web_control.json`` (mode 0600). The web server
reads that file and forwards steering, approval and stop requests.

The server binds to loopback only and every request must carry the token, so a
process that can reach the port but cannot read the run directory cannot drive
the scan.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import json
import logging
import os
import secrets
import threading
import urllib.error
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any

from strix.core.paths import runtime_state_dir
from strix.utils.secret_files import write_secret_text


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)


class ScanEndingError(RuntimeError):
    """The scan's event loop is closing; the request cannot be served."""


CONTROL_ENV = "STRIX_WEB_CONTROL"
CONTROL_FILENAME = "web_control.json"
_TOKEN_HEADER = "X-Strix-Control-Token"
_STEER_MESSAGE_MAX = 4000
_STOPPABLE_AGENT_STATUSES = {"running", "waiting", "budget_paused"}


def control_requested() -> bool:
    return os.environ.get(CONTROL_ENV, "").strip().lower() in {"1", "true", "yes"}


def control_file(run_dir: Path) -> Path:
    return runtime_state_dir(run_dir) / CONTROL_FILENAME


class _NullLiveView:
    """``send_user_message_to_agent`` records into a live view; headless has none."""

    def record_user_message(self, agent_id: str, content: str) -> None:  # noqa: ARG002
        return


class ScanControlServer:
    """Serve control requests for one live scan from a background thread."""

    def __init__(self, run_dir: Path, coordinator: Any, loop: asyncio.AbstractEventLoop) -> None:
        self.run_dir = run_dir
        self.coordinator = coordinator
        self.loop = loop
        self.token = secrets.token_urlsafe(32)
        self._httpd: ThreadingHTTPServer | None = None

    # -- actions, executed on the scan loop ---------------------------------

    def _run(self, coro: Any, timeout: float = 10.0) -> Any:
        if self.loop.is_closed():
            coro.close()
            raise ScanEndingError("scan loop is closed")
        try:
            return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout=timeout)
        except concurrent.futures.CancelledError as exc:
            # The scan is shutting down and cancelled its pending tasks.
            raise ScanEndingError("scan is ending") from exc

    def agents(self) -> list[dict[str, Any]]:
        """Every agent with the status the control channel sees, for steering."""

        async def snapshot() -> list[dict[str, Any]]:
            async with self.coordinator._lock:
                return [
                    {
                        "agent_id": agent_id,
                        "name": self.coordinator.names.get(agent_id, agent_id),
                        "parent_id": self.coordinator.parent_of.get(agent_id),
                        "status": status,
                        "reachable": not self.coordinator._unreachable_locked(agent_id),
                    }
                    for agent_id, status in self.coordinator.statuses.items()
                ]

        return list(self._run(snapshot()))

    def steer(self, agent_id: str, message: str) -> bool:
        from strix.interface.tui.backend.messages import send_user_message_to_agent

        return send_user_message_to_agent(
            coordinator=self.coordinator,
            loop=self.loop,
            live_view=_NullLiveView(),
            target_agent_id=agent_id,
            message=message,
            wait_for_delivery=True,
        )

    def approvals(self) -> dict[str, Any]:
        async def snapshot() -> dict[str, Any]:
            guard = getattr(self.coordinator, "action_approvals", None)
            if guard is None:
                return {"pending": [], "can_decide": False}
            fields = ("approval_id", "agent_id", "agent_name", "tool", "summary", "risky",
                      "category", "reason", "expires_at", "truncated")  # fmt: skip
            return {
                "pending": [{k: item.get(k) for k in fields} for item in guard.pending()],
                "can_decide": True,
                "on_timeout": guard.settings.on_timeout,
            }

        return dict(self._run(snapshot(), timeout=5))

    def decide(self, approval_id: str, approved: bool) -> bool:
        async def decide() -> bool:
            guard = getattr(self.coordinator, "action_approvals", None)
            return bool(guard and guard.resolve(approval_id, approved, decided_by="web"))

        return bool(self._run(decide(), timeout=5))

    def stop_agent(self, agent_id: str) -> bool:
        statuses = getattr(self.coordinator, "statuses", {}) or {}
        if str(statuses.get(agent_id, "")) not in _STOPPABLE_AGENT_STATUSES:
            return False
        return bool(self._run(self.coordinator.cancel_descendants_graceful(agent_id)))

    # -- server lifecycle ----------------------------------------------------

    def start(self) -> None:
        handler = _make_handler(self)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        httpd.daemon_threads = True
        self._httpd = httpd
        port = int(httpd.server_address[1])
        threading.Thread(target=httpd.serve_forever, name="strix-web-control", daemon=True).start()
        write_secret_text(
            control_file(self.run_dir),
            json.dumps({"port": port, "token": self.token, "pid": os.getpid()}),
        )
        logger.info("web control channel listening on 127.0.0.1:%d", port)

    def stop(self) -> None:
        with contextlib.suppress(OSError):
            control_file(self.run_dir).unlink()
        httpd, self._httpd = self._httpd, None
        if httpd is not None:
            with contextlib.suppress(Exception):
                httpd.shutdown()
                httpd.server_close()


def _make_handler(server: ScanControlServer) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "StrixControl/1.0"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            logger.debug("control %s", format % args)

        def _authorized(self) -> bool:
            supplied = self.headers.get(_TOKEN_HEADER, "")
            return bool(supplied) and secrets.compare_digest(supplied, server.token)

        def _send(self, status: HTTPStatus, payload: Any) -> None:
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self) -> dict[str, Any]:
            length = min(int(self.headers.get("Content-Length") or 0), 64 * 1024)
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                return {}
            return data if isinstance(data, dict) else {}

        def do_GET(self) -> None:
            if not self._authorized():
                self._send(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            try:
                if self.path == "/approvals":
                    self._send(HTTPStatus.OK, server.approvals())
                elif self.path == "/agents":
                    self._send(HTTPStatus.OK, {"agents": server.agents()})
                elif self.path == "/ping":
                    self._send(HTTPStatus.OK, {"ok": True, "pid": os.getpid()})
                else:
                    self._send(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})
            except ScanEndingError:
                self._send(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "scan_ending"})
            except Exception:
                logger.exception("control GET %s failed", self.path)
                self._send(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal error"})

        def do_POST(self) -> None:  # noqa: PLR0912
            if not self._authorized():
                self._send(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            body = self._body()
            try:
                if self.path == "/steer":
                    agent_id, message = body.get("agent_id"), body.get("message")
                    if not isinstance(agent_id, str) or not agent_id.strip():
                        self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid_agent_id"})
                    elif (
                        not isinstance(message, str)
                        or not message.strip()
                        or len(message) > _STEER_MESSAGE_MAX
                    ):
                        self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid_message"})
                    else:
                        self._send(HTTPStatus.OK, {"ok": server.steer(agent_id, message)})
                elif self.path == "/approvals/decide":
                    approval_id, approved = body.get("approval_id"), body.get("approved")
                    if not isinstance(approval_id, str) or not isinstance(approved, bool):
                        self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid_decision"})
                    else:
                        self._send(HTTPStatus.OK, {"ok": server.decide(approval_id, approved)})
                elif self.path == "/agents/stop":
                    agent_id = body.get("agent_id")
                    if not isinstance(agent_id, str) or not agent_id.strip():
                        self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid_agent_id"})
                    else:
                        self._send(HTTPStatus.OK, {"ok": server.stop_agent(agent_id)})
                else:
                    self._send(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})
            except ScanEndingError:
                self._send(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "scan_ending"})
            except Exception:
                logger.exception("control POST %s failed", self.path)
                self._send(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal error"})

    return Handler


# ---------------------------------------------------------------------------
# Client side, used by the web server
# ---------------------------------------------------------------------------


class ControlUnavailableError(RuntimeError):
    """The run has no reachable control channel (not live, or not web-launched)."""


def read_control(run_dir: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(control_file(run_dir).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("port"), int):
        return None
    pid = data.get("pid")
    if isinstance(pid, int) and not _pid_alive(pid):
        return None
    return data


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def call_control(
    run_dir: Path,
    path: str,
    payload: dict[str, Any] | None = None,
    *,
    timeout: float = 15.0,
) -> dict[str, Any]:
    info = read_control(run_dir)
    if info is None:
        raise ControlUnavailableError("no live control channel")
    url = f"http://127.0.0.1:{info['port']}{path}"
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(  # noqa: S310 - fixed loopback URL
        url,
        data=data,
        method="POST" if payload is not None else "GET",
        headers={_TOKEN_HEADER: str(info.get("token", "")), "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            result = json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            result = json.loads(exc.read() or b"{}")
        except json.JSONDecodeError:
            result = {"error": f"http {exc.code}"}
        result.setdefault("ok", False)
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise ControlUnavailableError(str(exc)) from exc
    return result if isinstance(result, dict) else {}


__all__ = [
    "CONTROL_ENV",
    "ControlUnavailableError",
    "ScanControlServer",
    "ScanEndingError",
    "call_control",
    "control_file",
    "control_requested",
    "read_control",
]
