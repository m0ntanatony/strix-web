"""The scan's recorded traffic and a finding's screenshots."""

from __future__ import annotations

import asyncio
import io
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from strix.report import traffic
from strix.report.traffic_recorder import TrafficRecorder
from strix.tools.reporting import evidence


if TYPE_CHECKING:
    from pathlib import Path

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


def _row(i: int, **extra: Any) -> dict[str, Any]:
    row = {
        "id": i,
        "created_at": f"2026-12-11T10:00:{i:02d}+00:00",
        "method": "GET",
        "tls": True,
        "host": "app.test",
        "port": 443,
        "path": f"/p{i}",
        "query": "",
        "req_raw": f"GET /p{i} HTTP/1.1\r\nHost: app.test\r\n\r\n".encode(),
        "status": 200,
        "resp_len": 5,
        "resp_raw": b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello",
    }
    row.update(extra)
    return row


def test_exchanges_are_stored_listed_and_read_back(tmp_path: Path) -> None:
    store = traffic.TrafficStore(tmp_path)
    session = store.new_session()
    store.save(session, [_row(1), _row(2, method="POST", status=403, port=8443), _row(3)])
    store.save(session, [_row(4, status=None, resp_raw=None)])

    listing = traffic.list_exchanges(tmp_path)
    assert listing["total"] == 4
    assert [i["id"] for i in listing["items"]] == [4, 3, 2, 1]
    assert listing["items"][2]["url"] == "https://app.test:8443/p2"
    assert listing["items"][3]["url"] == "https://app.test/p1"
    assert traffic.list_exchanges(tmp_path, method="post")["total"] == 1
    assert traffic.list_exchanges(tmp_path, status="4xx")["total"] == 1
    assert traffic.list_exchanges(tmp_path, status="none")["total"] == 1
    assert traffic.list_exchanges(tmp_path, q="/P3")["total"] == 1
    assert traffic.list_exchanges(tmp_path, q="hello")["total"] == 3  # response bodies
    assert traffic.list_exchanges(tmp_path, refs=["1:2", "1:9", "bad"])["total"] == 1
    assert store.awaiting_response(session) == [4]

    item = traffic.get_exchange(tmp_path, "1:2")
    assert item is not None
    assert item["request"]["head"].startswith("GET /p2 HTTP/1.1")
    assert item["response"]["body"] == "hello"
    assert traffic.get_exchange(tmp_path, "1:99") is None
    assert traffic.get_exchange(tmp_path, "../etc") is None

    # A response that arrives later fills the row in.
    store.save(session, [_row(4)])
    assert store.awaiting_response(session) == []
    assert traffic.get_raw(tmp_path, "1:4", "response") == _row(4)["resp_raw"]
    store.close()


def test_big_bodies_are_cut_and_a_full_file_keeps_only_the_lines(
    tmp_path: Path, monkeypatch: Any
) -> None:
    monkeypatch.setattr(traffic, "MAX_RAW_BYTES", 100)
    store = traffic.TrafficStore(tmp_path)
    session = store.new_session()
    store.save(session, [_row(1, resp_raw=b"HTTP/1.1 200 OK\r\n\r\n" + b"x" * 500)])
    item = traffic.get_exchange(tmp_path, "1:1")
    assert item is not None
    assert (item["response"]["cut"], item["response"]["size"]) == (traffic.CUT_TRUNCATED, 100)

    monkeypatch.setattr(store, "_limit", 1)
    store.save(session, [_row(2, resp_raw=b"HTTP/1.1 200 OK\r\n\r\n\x00\x01binary")])
    item = traffic.get_exchange(tmp_path, "1:2")
    assert item is not None
    assert item["request"] == {"present": False, "cut": traffic.CUT_DROPPED}
    assert item["path"] == "/p2"
    store.close()


def test_a_findings_ids_are_read_in_its_own_session(tmp_path: Path) -> None:
    store = traffic.TrafficStore(tmp_path)
    first = store.new_session()
    store.save(first, [_row(1), _row(2)])
    # A resumed scan: a new Caido project whose ids start at 1 again.
    with store._db:
        store._db.execute("UPDATE sessions SET started_at = '2026-12-11T09:00:00+00:00'")
    second = store.new_session()
    store.save(second, [_row(1)])
    store.close()

    assert traffic.finding_refs(tmp_path, {"http_exchange_ids": ["1"], "traffic_session": 1}) == [
        "1:1"
    ]
    # An older finding without a session: the last session started before it was filed.
    early = {"http_exchange_ids": ["1", "2"], "timestamp": "2026-12-11 09:30:00 UTC"}
    assert traffic.finding_refs(tmp_path, early) == ["1:1", "1:2"]
    late = {"http_exchange_ids": ["1"], "timestamp": "2099-01-01 00:00:00 UTC"}
    assert traffic.finding_refs(tmp_path, late) == [f"{second}:1"]
    # The operator's links apply on top.
    edited = {**early, "traffic_added": ["2:1", "bad"], "traffic_removed": ["1:2"]}
    assert traffic.finding_refs(tmp_path, edited) == ["1:1", "2:1"]


@dataclass
class _Req:
    id: str
    raw: bytes
    host: str = "app.test"
    port: int = 80
    method: str = "GET"
    path: str = "/"
    query: str = ""
    is_tls: bool = False
    created_at: datetime = field(default_factory=lambda: datetime(2026, 12, 11, tzinfo=UTC))


@dataclass
class _Resp:
    status_code: int
    length: int
    raw: bytes
    roundtrip_time: int = 0


@dataclass
class _Node:
    request: _Req
    response: _Resp | None


class _FakeCaido:
    """Answers the recorder's HTTPQL the way Caido does, from a list of nodes."""

    def __init__(self) -> None:
        self.nodes: dict[int, _Node] = {}
        self.filters: list[str] = []
        self.request = self

    def list(self) -> _FakeCaido:
        self._first = 100
        return self

    def first(self, n: int) -> _FakeCaido:
        self._first = n
        return self

    def filter(self, httpql: str) -> _FakeCaido:
        self._filter = httpql
        return self

    def ascending(self, *_: str) -> _FakeCaido:
        return self

    async def execute(self) -> Any:
        self.filters.append(self._filter)
        if self._filter.startswith("row.id.gt:"):
            low = int(self._filter.split(":", 1)[1])
            ids = [i for i in sorted(self.nodes) if i > low]
        else:
            ids = [int(c.split(":")[1]) for c in self._filter.split(" OR ")]
        page = ids[: self._first]

        @dataclass
        class Edge:
            node: _Node

        @dataclass
        class Info:
            has_next_page: bool

        @dataclass
        class Page:
            edges: list[Edge]
            page_info: Info

        return Page([Edge(self.nodes[i]) for i in page], Info(len(ids) > len(page)))


def test_the_recorder_copies_new_traffic_and_late_responses(tmp_path: Path) -> None:
    caido = _FakeCaido()

    async def scenario() -> None:
        recorder = TrafficRecorder(caido, tmp_path, interval=60)
        assert await recorder._resolve()
        caido.nodes[1] = _Node(_Req("1", b"GET / HTTP/1.1\r\n\r\n"), _Resp(200, 2, b"ok"))
        caido.nodes[2] = _Node(_Req("2", b"GET /slow HTTP/1.1\r\n\r\n"), None)
        assert await recorder.poll() == 2
        assert traffic.list_exchanges(tmp_path, status="none")["total"] == 1
        caido.nodes[2].response = _Resp(201, 4, b"HTTP/1.1 201 Created\r\n\r\nlate")
        await recorder.poll()
        assert caido.filters[-1] == "row.id.eq:2"
        item = traffic.get_exchange(tmp_path, "1:2")
        assert item is not None
        assert (item["status"], item["response"]["body"]) == (201, "late")
        caido.nodes[3] = _Node(_Req("3", b"GET /last HTTP/1.1\r\n\r\n"), _Resp(200, 0, b""))
        await recorder.stop()  # the final flush keeps the end of the scan

    asyncio.run(scenario())
    assert traffic.list_exchanges(tmp_path)["total"] == 3


class _Sandbox:
    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = files

    async def read(self, path: Any) -> io.BytesIO:
        try:
            return io.BytesIO(self.files[str(path)])
        except KeyError:
            raise FileNotFoundError(str(path)) from None


class _Ctx:
    def __init__(self, context: dict[str, Any]) -> None:
        self.context = context


def test_screenshots_are_checked_copied_and_named(tmp_path: Path) -> None:
    items, errors = evidence.normalize(
        ["shots/a.png", {"path": "/workspace/b.txt", "caption": "  b  "}, 5]
    )
    assert errors == ["screenshots[2] must be a path or a {path, caption} object"]
    assert [i["path"] for i in items] == ["/workspace/shots/a.png", "/workspace/b.txt"]
    assert evidence.normalize(["x"] * 9)[1] == ["at most 8 screenshots per finding"]

    sandbox = _Sandbox({"/workspace/shots/a.png": PNG, "/workspace/b.txt": b"text"})
    ctx: Any = _Ctx({"sandbox_session": sandbox})
    loaded, errors = asyncio.run(evidence.load(ctx, items))
    assert [x["ext"] for x in loaded] == ["png"]
    assert errors == ["screenshots: /workspace/b.txt is not a PNG, JPEG, WebP or GIF image"]
    missing = asyncio.run(evidence.load(ctx, [{"path": "/workspace/none.png", "caption": ""}]))
    assert "cannot read /workspace/none.png" in missing[1][0]

    stored = evidence.store(tmp_path, "vuln-0001", loaded, [])
    assert stored == [
        {"file": "vuln-0001-1.png", "caption": "", "source": "/workspace/shots/a.png"}
    ]
    again = evidence.store(tmp_path, "vuln-0001", loaded, stored)
    assert [s["file"] for s in again] == ["vuln-0001-1.png", "vuln-0001-2.png"]
    assert evidence.evidence_path(tmp_path, "vuln-0001-2.png") is not None
    assert evidence.evidence_path(tmp_path, "../run.json") is None
