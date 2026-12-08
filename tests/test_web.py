"""Tests for the persistent web UI (strix.interface.web)."""

from __future__ import annotations

import asyncio
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from typing import TYPE_CHECKING, Any

import pytest

from strix.config import loader
from strix.interface.scan_setup import _requested_run_name
from strix.interface.web import scope as scope_module
from strix.interface.web import settings_store
from strix.interface.web.auth import WebAuth, hash_password
from strix.interface.web.control import (
    ControlUnavailableError,
    ScanControlServer,
    call_control,
    control_file,
    read_control,
)
from strix.interface.web.jobs import JobManager, LaunchError, LaunchRequest
from strix.interface.web.scope import build_instructions, heuristic_parse, normalize
from strix.interface.web.server import WebState, serve_in_thread


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


PASSWORD = "correct-horse-battery"  # noqa: S105 - test fixture


def _make_run(data_dir: Path, name: str, *, status: str = "completed", end: bool = True) -> Path:
    run_dir = data_dir / "strix_runs" / name
    (run_dir / ".state").mkdir(parents=True)
    record = {
        "run_name": name,
        "status": status,
        "start_time": "2026-01-01T00:00:00Z",
        "end_time": "2026-01-01T01:00:00Z" if end else None,
        "targets_info": [{"original": "https://example.com"}],
        "scan_mode": "quick",
    }
    (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")
    (run_dir / "vulnerabilities.json").write_text(
        json.dumps([{"id": "v1", "title": "XSS", "severity": "high"}]), encoding="utf-8"
    )
    (run_dir / "penetration_test_report.md").write_text("# Report\n\nAll good.", encoding="utf-8")
    return run_dir


# A stand-in for ``strix -n``: writes run.json for the requested run name and
# waits for SIGINT, so job management can be tested without Docker or an LLM.
_FAKE_SCAN = r"""
import json, os, signal, sys, time, pathlib
resume = [a.split("=", 1)[1] for a in sys.argv if a.startswith("--resume=")]
name = os.environ.get("STRIX_RUN_NAME") or resume[0]
run = pathlib.Path("strix_runs") / name
run.mkdir(parents=True, exist_ok=True)
(run / "run.json").write_text(json.dumps({"run_name": name, "status": "running", "end_time": None}))
print("fake scan started", " ".join(sys.argv[1:]), flush=True)
def stop(*_):
    record = {"run_name": name, "status": "interrupted", "end_time": "x"}
    (run / "run.json").write_text(json.dumps(record))
    sys.exit(1)
signal.signal(signal.SIGINT, stop)
assert "STRIX_WEB_PASSWORD" not in os.environ
time.sleep(60)
"""


@pytest.fixture
def fake_scan(tmp_path: Path) -> list[str]:
    script = tmp_path / "fake_scan.py"
    script.write_text(_FAKE_SCAN, encoding="utf-8")
    return [sys.executable, str(script)]


@pytest.fixture
def config_file(tmp_path: Path) -> Iterator[Path]:
    path = tmp_path / "cli-config.json"
    previous = loader._override
    loader.apply_config_override(path)
    yield path
    loader._override = previous
    loader._cached = None


class Client:
    """A cookie-keeping JSON client for the web server."""

    def __init__(self, base: str) -> None:
        self.base = base
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))

    def request(
        self,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, Any, dict[str, str]]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(  # noqa: S310 - local test server
            self.base + path,
            data=data,
            method="POST" if body is not None else "GET",
            headers={"Content-Type": "application/json", **(headers or {})},
        )
        try:
            with self.opener.open(req, timeout=10) as resp:
                raw = resp.read()
                status, hdrs = resp.status, dict(resp.headers)
        except urllib.error.HTTPError as exc:
            raw, status, hdrs = exc.read(), exc.code, dict(exc.headers)
        try:
            payload = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            payload = raw
        return status, payload, hdrs

    def get(self, path: str) -> tuple[int, Any]:
        status, payload, _ = self.request(path)
        return status, payload

    def post(self, path: str, body: dict[str, Any]) -> tuple[int, Any]:
        status, payload, _ = self.request(path, body)
        return status, payload

    def login(self) -> None:
        status, payload, _ = self.request(
            "/api/web/login", {"username": "admin", "password": PASSWORD}
        )
        assert status == 200, payload


@pytest.fixture
def web(
    tmp_path: Path, fake_scan: list[str], config_file: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[Client, WebState]]:
    del config_file
    # WebState exports its custom skills dir; restore the environment afterwards.
    monkeypatch.delenv("STRIX_SKILLS_DIR", raising=False)
    monkeypatch.setenv("STRIX_MCP_CONFIG", str(tmp_path / "mcp-servers.json"))
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    jobs = JobManager(data_dir, strix_command=fake_scan)
    state = WebState(
        data_dir=data_dir,
        auth=WebAuth(secret=b"s" * 48, password=PASSWORD),
        jobs=jobs,
    )
    httpd, url = serve_in_thread(state)
    try:
        yield Client(url), state
    finally:
        jobs.shutdown()
        httpd.shutdown()
        httpd.server_close()


def _wait(predicate: Any, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    raise AssertionError("condition not met in time")


# -- auth -----------------------------------------------------------------------


def test_sessions_are_signed_and_expire() -> None:
    auth = WebAuth(secret=b"k" * 48, password=PASSWORD)
    cookie = auth.mint_session(now=1000.0)
    assert auth.session_valid(cookie, now=1001.0)
    assert not auth.session_valid(cookie, now=1000.0 + 8 * 24 * 3600)
    assert not auth.session_valid(cookie[:-1] + ("0" if cookie[-1] != "0" else "1"), now=1001.0)
    other = WebAuth(secret=b"x" * 48, password=PASSWORD)
    assert not other.session_valid(cookie, now=1001.0)


def test_password_hash_round_trip() -> None:
    encoded = hash_password(PASSWORD, iterations=1000)
    auth = WebAuth(secret=b"k" * 48, password_hash=encoded)
    assert auth.check_credentials("admin", PASSWORD)
    assert not auth.check_credentials("admin", "wrong")
    assert not auth.check_credentials("root", PASSWORD)


def test_api_requires_login(web: tuple[Client, WebState]) -> None:
    client, _ = web
    for path in ("/api/runs", "/api/run", "/api/settings", "/api/transcript"):
        status, payload, _ = client.request(path)
        assert status == 401, path
        assert payload == {"error": "login_required"}
    status, _, _ = client.request("/api/scans", {"targets": ["x"]})
    assert status == 401


def test_login_logout_and_throttling(web: tuple[Client, WebState]) -> None:
    client, _ = web
    status, payload, _ = client.request("/api/web/session")
    assert payload == {"authenticated": False, "username": None}
    for _ in range(5):
        status, _, _ = client.request("/api/web/login", {"username": "admin", "password": "nope"})
        assert status == 401
    status, payload, _ = client.request(
        "/api/web/login", {"username": "admin", "password": PASSWORD}
    )
    assert status == 429, "correct password must also be refused while throttled"


def test_login_sets_httponly_strict_cookie(web: tuple[Client, WebState]) -> None:
    client, _ = web
    status, _, headers = client.request(
        "/api/web/login", {"username": "admin", "password": PASSWORD}
    )
    assert status == 200
    cookie = headers["Set-Cookie"]
    assert "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie
    _, payload, _ = client.request("/api/web/session")
    assert payload == {"authenticated": True, "username": "admin"}
    client.request("/api/web/logout", {})
    _, payload, _ = client.request("/api/web/session")
    assert payload["authenticated"] is False


def test_cross_origin_and_non_json_posts_are_refused(web: tuple[Client, WebState]) -> None:
    client, _ = web
    client.login()
    status, payload, _ = client.request(
        "/api/scans", {"targets": ["https://a"]}, {"Origin": "https://evil.example"}
    )
    assert (status, payload) == (403, {"error": "cross_origin"})
    status, _, _ = client.request(
        "/api/scans", {"targets": ["https://a"]}, {"Content-Type": "text/plain"}
    )
    assert status == 403


# -- runs -----------------------------------------------------------------------


def test_runs_listing_is_unlocked_and_downloads_work(web: tuple[Client, WebState]) -> None:
    client, state = web
    _make_run(state.data_dir, "alpha")
    client.login()
    _, payload, _ = client.request("/api/runs")
    assert payload["locked"] is False
    assert [r["name"] for r in payload["runs"]] == ["alpha"]
    assert payload["runs"][0]["severity_counts"]["high"] == 1

    _, summary, _ = client.request("/api/run?run=alpha")
    assert summary["finished"] is True
    assert summary["web"]["active"] is False

    status, body, headers = client.request("/api/report/download?run=alpha&format=md")
    assert status == 200
    assert b"All good." in body
    assert "attachment" in headers["Content-Disposition"]
    status, body, headers = client.request("/api/report/download?run=alpha&format=pdf")
    assert status == 200
    assert body[:5] == b"%PDF-"

    status, _, _ = client.request("/api/run?run=../alpha")
    assert status == 404


def test_launch_stop_resume_delete_lifecycle(web: tuple[Client, WebState]) -> None:
    client, state = web
    client.login()
    status, payload, _ = client.request(
        "/api/scans",
        {"targets": ["https://example.com"], "scan_mode": "quick", "run_name": "demo-run"},
    )
    assert status == 200, payload
    assert payload["run"] == "demo-run"
    _wait((state.runs_dir / "demo-run" / "run.json").is_file)

    _, summary, _ = client.request("/api/run?run=demo-run")
    assert summary["web"]["active"] is True
    assert summary["finished"] is False

    _, log, _ = client.request("/api/scans/log?run=demo-run")
    _wait(lambda: "fake scan started" in client.request("/api/scans/log?run=demo-run")[1]["log"])
    assert log["job"]["request"]["scan_mode"] == "quick"

    status, payload, _ = client.request("/api/scans/delete", {"run": "demo-run"})
    assert status == 409, "an active run must not be deletable"

    status, _, _ = client.request("/api/scans/stop", {"run": "demo-run"})
    assert status == 200
    _wait(lambda: not state.jobs.is_active("demo-run"))
    _, summary, _ = client.request("/api/run?run=demo-run")
    assert summary["finished"] is True
    assert summary["status"] == "interrupted"
    assert summary["web"]["resumable"] is True

    status, _, _ = client.request("/api/scans/resume", {"run": "demo-run"})
    assert status == 200
    _wait(lambda: state.jobs.is_active("demo-run"))
    client.request("/api/scans/stop", {"run": "demo-run"})
    _wait(lambda: not state.jobs.is_active("demo-run"))

    status, _, _ = client.request("/api/scans/delete", {"run": "demo-run"})
    assert status == 200
    assert not (state.runs_dir / "demo-run").exists()
    _, payload, _ = client.request("/api/runs")
    assert payload["runs"] == []


def test_dead_web_job_is_reported_finished(web: tuple[Client, WebState]) -> None:
    client, state = web
    _make_run(state.data_dir, "ghost", status="running", end=False)
    (state.jobs.jobs_dir / "ghost.json").write_text(
        json.dumps({"run_name": "ghost", "state": "running", "pid": 2**22 + 12345})
    )
    client.login()
    _, summary, _ = client.request("/api/run?run=ghost")
    assert summary["finished"] is True
    assert summary["web"]["stale"] is True
    assert summary["status"] == "interrupted"


def test_launch_validation() -> None:
    with pytest.raises(LaunchError):
        LaunchRequest.from_payload({"targets": []})
    with pytest.raises(LaunchError):
        LaunchRequest.from_payload({"targets": ["x"], "scan_mode": "ultra"})
    with pytest.raises(LaunchError):
        LaunchRequest.from_payload({"targets": ["x"], "run_name": "../escape"})
    with pytest.raises(LaunchError):
        LaunchRequest.from_payload({"targets": ["x"], "max_budget_usd": -1})
    request = LaunchRequest.from_payload(
        {"targets": ["--help", "https://a"], "instruction": "-x", "max_budget_usd": "2.5"}
    )
    argv = request.argv()
    # Values that look like flags stay values.
    assert "--target=--help" in argv
    assert "--instruction=-x" in argv
    assert "--max-budget=2.5" in argv
    with pytest.raises(LaunchError):
        LaunchRequest.from_payload({"instruction": "no target"})


# -- settings -------------------------------------------------------------------


def test_settings_round_trip_keeps_secrets_private(
    web: tuple[Client, WebState], config_file: Path
) -> None:
    client, _ = web
    client.login()
    status, payload, _ = client.request(
        "/api/settings",
        {
            "values": {
                "STRIX_LLM": "openai/gpt-5",
                "LLM_API_KEY": "sk-secret",
                "STRIX_TELEMETRY": "false",
            }
        },
    )
    assert status == 200, payload
    stored = json.loads(config_file.read_text())["env"]
    assert stored["LLM_API_KEY"] == "sk-secret"
    assert oct(config_file.stat().st_mode & 0o777) == "0o600"

    _, described, _ = client.request("/api/settings")
    fields = {f["key"]: f for f in described["fields"]}
    assert fields["STRIX_LLM"]["value"] == "openai/gpt-5"
    assert fields["LLM_API_KEY"]["is_set"] is True
    assert fields["LLM_API_KEY"]["value"] is None
    assert "sk-secret" not in json.dumps(described)

    status, payload, _ = client.request(
        "/api/settings", {"values": {"STRIX_REASONING_EFFORT": "ludicrous"}}
    )
    assert status == 400
    assert "STRIX_REASONING_EFFORT" in payload["errors"]

    client.request("/api/settings", {"values": {"LLM_API_KEY": None}})
    assert "LLM_API_KEY" not in json.loads(config_file.read_text())["env"]


def test_settings_catalogue_covers_engine_settings(config_file: Path) -> None:
    del config_file
    keys = {f["key"] for f in settings_store.describe()["fields"]}
    assert {"STRIX_LLM", "LLM_API_KEY", "STRIX_IMAGE", "PERPLEXITY_API_KEY"} <= keys


# -- control channel ------------------------------------------------------------


class _FakeGuard:
    class settings:  # noqa: N801 - mimics the attribute shape
        on_timeout = "block"

    def __init__(self) -> None:
        self.decisions: list[tuple[str, bool]] = []

    def pending(self) -> list[dict[str, Any]]:
        return [
            {"approval_id": "a1", "agent_id": "root", "agent_name": "strix", "summary": "rm -rf"}
        ]

    def resolve(self, approval_id: str, approved: bool, decided_by: str | None = None) -> bool:
        assert decided_by == "web"
        self.decisions.append((approval_id, approved))
        return approval_id == "a1"


class _FakeCoordinator:
    def __init__(self) -> None:
        self.statuses = {"root": "running", "done": "completed"}
        self.action_approvals = _FakeGuard()
        self.sent: list[tuple[str, dict[str, Any]]] = []
        self.cancelled: list[str] = []

    async def send(self, agent_id: str, message: dict[str, Any]) -> bool:
        self.sent.append((agent_id, message))
        return agent_id in self.statuses

    async def cancel_descendants_graceful(self, agent_id: str) -> list[str]:
        self.cancelled.append(agent_id)
        return [agent_id]


@pytest.fixture
def scan_loop() -> Iterator[asyncio.AbstractEventLoop]:
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    yield loop
    loop.call_soon_threadsafe(loop.stop)
    thread.join(timeout=5)
    loop.close()


def test_control_channel_steers_decides_and_stops(
    tmp_path: Path, scan_loop: asyncio.AbstractEventLoop
) -> None:
    run_dir = tmp_path / "strix_runs" / "live"
    run_dir.mkdir(parents=True)
    coordinator = _FakeCoordinator()
    server = ScanControlServer(run_dir, coordinator, scan_loop)
    server.start()
    try:
        info = read_control(run_dir)
        assert info is not None
        assert oct(control_file(run_dir).stat().st_mode & 0o777) == "0o600"

        result = call_control(run_dir, "/steer", {"agent_id": "root", "message": "check /admin"})
        assert result == {"ok": True}
        assert coordinator.sent[0][1]["content"] == "check /admin"

        approvals = call_control(run_dir, "/approvals")
        assert approvals["can_decide"] is True
        assert approvals["pending"][0]["approval_id"] == "a1"
        assert call_control(run_dir, "/approvals/decide", {"approval_id": "a1", "approved": False})[
            "ok"
        ]
        assert coordinator.action_approvals.decisions == [("a1", False)]

        assert call_control(run_dir, "/agents/stop", {"agent_id": "root"})["ok"] is True
        assert call_control(run_dir, "/agents/stop", {"agent_id": "done"})["ok"] is False

        # A caller without the token is refused.
        req = urllib.request.Request(f"http://127.0.0.1:{info['port']}/approvals")
        with pytest.raises(urllib.error.HTTPError) as excinfo:
            urllib.request.urlopen(req, timeout=5)  # noqa: S310
        assert excinfo.value.code == 403
    finally:
        server.stop()
    assert not control_file(run_dir).exists()
    with pytest.raises(ControlUnavailableError):
        call_control(run_dir, "/approvals")


def test_web_proxies_steering_to_live_scan(
    web: tuple[Client, WebState], scan_loop: asyncio.AbstractEventLoop
) -> None:
    client, state = web
    run_dir = _make_run(state.data_dir, "live", status="running", end=False)
    coordinator = _FakeCoordinator()
    server = ScanControlServer(run_dir, coordinator, scan_loop)
    server.start()
    try:
        client.login()
        _, summary, _ = client.request("/api/run?run=live")
        assert summary["web"]["controllable"] is True
        status, payload, _ = client.request(
            "/api/agents/steer", {"run": "live", "agent_id": "root", "message": "go"}
        )
        assert (status, payload) == (200, {"ok": True})
        _, approvals, _ = client.request("/api/approvals?run=live")
        assert approvals["pending"][0]["approval_id"] == "a1"
        status, _, _ = client.request(
            "/api/approvals/decide", {"run": "live", "approval_id": "a1", "approved": True}
        )
        assert status == 200
    finally:
        server.stop()
    status, payload, _ = client.request(
        "/api/agents/steer", {"run": "live", "agent_id": "root", "message": "go"}
    )
    assert status == 409
    assert payload["error"] == "steering_unavailable"


def test_scan_setup_honors_requested_run_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STRIX_RUN_NAME", "web-run_1")
    assert _requested_run_name() == "web-run_1"
    for bad in ("../x", "a/b", "-flag", ""):
        monkeypatch.setenv("STRIX_RUN_NAME", bad)
        assert _requested_run_name() is None
    (tmp_path / "strix_runs" / "taken").mkdir(parents=True)
    monkeypatch.setenv("STRIX_RUN_NAME", "taken")
    assert _requested_run_name() is None, "an existing run must never be reused"


# -- scope import, MCP servers, skills ------------------------------------------


SCOPE_TEXT = """Acme Bug Bounty
In Scope
*.acme.com
https://api.acme.io/v2
10.1.0.0/24
iOS app: com.acme.mobile
Out of scope
blog.acme.com
Rules
No denial of service.
"""


def test_heuristic_scope_parse_and_instructions() -> None:
    parsed = normalize(heuristic_parse(SCOPE_TEXT))
    by_asset = {e["asset"]: e for e in parsed["in_scope"]}
    assert by_asset["*.acme.com"]["kind"] == "wildcard"
    assert by_asset["*.acme.com"]["target"] == "acme.com"
    assert by_asset["https://api.acme.io/v2"]["selected"] is True
    # Ranges stay in scope but cannot be a starting target.
    assert by_asset["10.1.0.0/24"]["scannable"] is False
    assert by_asset["10.1.0.0/24"]["selected"] is False
    assert by_asset["com.acme.mobile"]["kind"] == "mobile"
    assert by_asset["com.acme.mobile"]["selected"] is False
    assert [e["asset"] for e in parsed["out_of_scope"]] == ["blog.acme.com"]
    assert "blog.acme.com" not in by_asset
    text = build_instructions(parsed)
    assert "OUT OF SCOPE" in text
    assert "blog.acme.com" in text
    assert "No denial of service." in text


def test_scope_endpoints_fall_back_without_llm(
    web: tuple[Client, WebState], monkeypatch: pytest.MonkeyPatch
) -> None:
    async def no_model(_text: str) -> dict[str, Any]:
        raise RuntimeError("no LLM configured")

    monkeypatch.setattr(scope_module, "_ask_model", no_model)
    client, _ = web
    client.login()
    status, body = client.post("/api/scope/parse", {"text": SCOPE_TEXT})
    assert status == 200
    assert body["method"] == "heuristic"
    assert body["warning"]
    assert "OUT OF SCOPE" in body["instructions"]

    body["in_scope"][0]["selected"] = False
    status, regen = client.post("/api/scope/instructions", {"scope": body})
    assert status == 200
    assert "*.acme.com" in regen["instructions"]

    assert client.post("/api/scope/parse", {"text": "  "})[0] == 400


def test_mcp_settings_keep_secrets(web: tuple[Client, WebState], tmp_path: Path) -> None:
    client, _ = web
    client.login()
    servers = [
        {
            "name": "recon",
            "transport": "http",
            "url": "https://mcp.example.com/mcp",
            "auth": {"kind": "bearer", "token": "tok-123"},
        },
        {"name": "local", "transport": "stdio", "command": "uvx", "env": {"API_KEY": "k-9"}},
    ]
    status, body = client.post("/api/mcp", {"servers": servers})
    assert status == 200, body
    stored = json.loads((tmp_path / "mcp-servers.json").read_text())
    assert stored[0]["auth"]["token"] == "tok-123"  # noqa: S105

    status, listed = client.get("/api/mcp")
    assert status == 200
    dumped = json.dumps(listed)
    assert "tok-123" not in dumped
    assert "k-9" not in dumped

    # Saving the masked values back keeps the stored secrets.
    status, body = client.post("/api/mcp", {"servers": listed["servers"]})
    assert status == 200, body
    stored = json.loads((tmp_path / "mcp-servers.json").read_text())
    assert stored[0]["auth"]["token"] == "tok-123"  # noqa: S105
    assert stored[1]["env"]["API_KEY"] == "k-9"

    status, body = client.post("/api/mcp", {"servers": [servers[0], servers[0]]})
    assert status == 400
    assert "duplicate" in json.dumps(body["errors"])


def test_custom_skills_crud(web: tuple[Client, WebState]) -> None:
    client, state = web
    client.login()
    status, body = client.post(
        "/api/skills/save",
        {"category": "custom", "name": "acme_notes", "content": "Use header X-BB."},
    )
    assert status == 200, body
    assert body["id"] == "custom/acme_notes"
    assert (state.data_dir / "skills" / "custom" / "acme_notes.md").is_file()

    status, listing = client.get("/api/skills")
    ids = {s["id"]: s for g in listing["groups"] for s in g["skills"]}
    assert ids["custom/acme_notes"]["custom"] is True
    assert any(not s["custom"] for s in ids.values())

    status, content = client.get("/api/skills/content?id=custom/acme_notes")
    assert status == 200
    assert "Use header X-BB." in content["content"]

    assert (
        client.post("/api/skills/save", {"category": "../x", "name": "a", "content": "x"})[0] == 400
    )
    assert (
        client.post("/api/skills/save", {"category": "scan_modes", "name": "a", "content": "x"})[0]
        == 400
    )
    assert client.post("/api/skills/delete", {"id": "custom/acme_notes"})[0] == 200
    assert client.post("/api/skills/delete", {"id": "custom/acme_notes"})[0] == 404


def test_launch_request_title_and_mcp_servers() -> None:
    request = LaunchRequest.from_payload(
        {"targets": ["acme.com"], "title": "Acme BB", "mcp_servers": ["recon"]}
    )
    assert "--mcp-server=recon" in request.argv()
    assert request.public()["title"] == "Acme BB"
    with pytest.raises(LaunchError):
        LaunchRequest.from_payload({"targets": ["a.com"], "mcp_servers": ["bad name"]})
