"""The scan's HTTP traffic, kept in the run directory.

Caido records every request the agents send, but it lives inside the scan's
sandbox: a finished scan's traffic would be gone with the container, and a
resumed scan starts a fresh Caido project whose request ids begin at 1 again.
The scan therefore copies the traffic, as it goes, into
``<run dir>/traffic.sqlite``, which the web UI reads.

Each sandbox start is one *session* of that file. An exchange is named by
``"<session>:<caido id>"`` (a *ref*). The ids agents quote in findings are bare
Caido ids from the session they were working in, so a finding also records
that session (``traffic_session``).
"""

from __future__ import annotations

import contextlib
import os
import re
import sqlite3
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator
    from pathlib import Path


FILE_NAME = "traffic.sqlite"

# A request or response body larger than this is kept cut to this size.
MAX_RAW_BYTES = 2 * 1024 * 1024
# Past this file size only the request line, status and sizes are kept.
_DEFAULT_MAX_MB = 1024

CUT_NONE, CUT_TRUNCATED, CUT_DROPPED = 0, 1, 2

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    session INTEGER PRIMARY KEY,
    started_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS exchanges (
    session INTEGER NOT NULL,
    id INTEGER NOT NULL,
    created_at TEXT,
    method TEXT,
    tls INTEGER,
    host TEXT,
    port INTEGER,
    path TEXT,
    query TEXT,
    status INTEGER,
    resp_len INTEGER,
    roundtrip_ms INTEGER,
    req_len INTEGER,
    req_raw BLOB,
    resp_raw BLOB,
    req_cut INTEGER NOT NULL DEFAULT 0,
    resp_cut INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (session, id)
);
CREATE INDEX IF NOT EXISTS exchanges_time ON exchanges (created_at);
"""

_REF = re.compile(r"^(\d{1,6}):(\d{1,12})$")


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def max_bytes() -> int:
    raw = os.environ.get("STRIX_TRAFFIC_MAX_MB", "").strip()
    try:
        mb = int(raw) if raw else _DEFAULT_MAX_MB
    except ValueError:
        mb = _DEFAULT_MAX_MB
    return max(mb, 1) * 1024 * 1024


def make_ref(session: int, exchange_id: int | str) -> str:
    return f"{int(session)}:{int(exchange_id)}"


def parse_ref(ref: Any) -> tuple[int, int] | None:
    if not isinstance(ref, str):
        return None
    match = _REF.match(ref.strip())
    return (int(match.group(1)), int(match.group(2))) if match else None


# -- writing (the scan) ------------------------------------------------------------


class TrafficStore:
    """The writer side, used by the scan's recorder."""

    def __init__(self, run_dir: Path) -> None:
        self.path = run_dir / FILE_NAME
        run_dir.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.path, timeout=10, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.executescript(_SCHEMA)
        self._db.commit()
        with contextlib.suppress(OSError):
            self.path.chmod(0o600)
        self._limit = max_bytes()

    def close(self) -> None:
        with contextlib.suppress(sqlite3.Error):
            self._db.close()

    def new_session(self) -> int:
        cur = self._db.execute(
            "INSERT INTO sessions (session, started_at) "
            "VALUES ((SELECT COALESCE(MAX(session), 0) + 1 FROM sessions), ?)",
            (_now(),),
        )
        self._db.commit()
        return int(cur.lastrowid or 0)

    def last_id(self, session: int) -> int:
        row = self._db.execute(
            "SELECT COALESCE(MAX(id), 0) FROM exchanges WHERE session = ?", (session,)
        ).fetchone()
        return int(row[0])

    def awaiting_response(self, session: int, limit: int = 50) -> list[int]:
        """Recent exchanges captured before their response arrived."""
        rows = self._db.execute(
            "SELECT id FROM exchanges WHERE session = ? AND status IS NULL "
            "ORDER BY id DESC LIMIT ?",
            (session, limit),
        ).fetchall()
        return [int(r[0]) for r in rows]

    def _full(self) -> bool:
        try:
            size = self.path.stat().st_size
            wal = self.path.with_name(self.path.name + "-wal")
            size += wal.stat().st_size if wal.exists() else 0
        except OSError:
            return False
        return size >= self._limit

    def save(self, session: int, rows: Iterable[dict[str, Any]]) -> int:
        """Insert or refresh exchanges; return how many were written."""
        full = self._full()
        count = 0
        for row in rows:
            req_raw, req_cut = _bounded(row.get("req_raw"), drop=full)
            resp_raw, resp_cut = _bounded(row.get("resp_raw"), drop=full)
            self._db.execute(
                """
                INSERT INTO exchanges (session, id, created_at, method, tls, host, port,
                    path, query, status, resp_len, roundtrip_ms, req_len, req_raw, resp_raw,
                    req_cut, resp_cut)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (session, id) DO UPDATE SET
                    status = excluded.status, resp_len = excluded.resp_len,
                    roundtrip_ms = excluded.roundtrip_ms,
                    resp_raw = excluded.resp_raw, resp_cut = excluded.resp_cut
                """,
                (
                    session,
                    int(row["id"]),
                    row.get("created_at"),
                    row.get("method"),
                    1 if row.get("tls") else 0,
                    row.get("host"),
                    row.get("port"),
                    row.get("path"),
                    row.get("query"),
                    row.get("status"),
                    row.get("resp_len"),
                    row.get("roundtrip_ms"),
                    len(row["req_raw"]) if isinstance(row.get("req_raw"), bytes) else None,
                    req_raw,
                    resp_raw,
                    req_cut,
                    resp_cut,
                ),
            )
            count += 1
        self._db.commit()
        return count


def _bounded(raw: Any, *, drop: bool) -> tuple[bytes | None, int]:
    if not isinstance(raw, bytes):
        return None, CUT_NONE
    if drop:
        return None, CUT_DROPPED
    if len(raw) > MAX_RAW_BYTES:
        return raw[:MAX_RAW_BYTES], CUT_TRUNCATED
    return raw, CUT_NONE


# -- reading (the web UI) ------------------------------------------------------------


@contextlib.contextmanager
def _reader(run_dir: Path) -> Iterator[sqlite3.Connection | None]:
    path = run_dir / FILE_NAME
    if not path.is_file():
        yield None
        return
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
    db.row_factory = sqlite3.Row
    try:
        yield db
    finally:
        db.close()


_SUMMARY_COLUMNS = (
    "session, id, created_at, method, tls, host, port, path, query, status, resp_len, "
    "roundtrip_ms, req_len"
)


def _summary(row: sqlite3.Row) -> dict[str, Any]:
    tls = bool(row["tls"])
    port = row["port"]
    default_port = 443 if tls else 80
    host = row["host"] or ""
    authority = host if port in (None, default_port) else f"{host}:{port}"
    query = row["query"] or ""
    return {
        "ref": make_ref(row["session"], row["id"]),
        "session": row["session"],
        "id": row["id"],
        "created_at": row["created_at"],
        "method": row["method"],
        "host": host,
        "port": port,
        "tls": tls,
        "path": row["path"] or "/",
        "query": query,
        "url": f"{'https' if tls else 'http'}://{authority}{row['path'] or '/'}"
        + (f"?{query}" if query else ""),
        "status": row["status"],
        "resp_len": row["resp_len"],
        "req_len": row["req_len"],
        "roundtrip_ms": row["roundtrip_ms"] or None,
    }


_STATUS_CLASSES = {"1xx": 100, "2xx": 200, "3xx": 300, "4xx": 400, "5xx": 500}


def list_exchanges(
    run_dir: Path,
    *,
    q: str = "",
    method: str = "",
    status: str = "",
    host: str = "",
    refs: list[str] | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    """Exchanges newest first, filtered. ``q`` matches the URL or either raw message."""
    with _reader(run_dir) as db:
        if db is None:
            return {"items": [], "total": 0, "sessions": [], "hosts": [], "recorded": False}
        where: list[str] = []
        args: list[Any] = []
        if q:
            needle = q.encode("utf-8")
            where.append(
                "(instr(lower(host || path || '?' || COALESCE(query, '')), ?) > 0 "
                "OR instr(req_raw, ?) > 0 OR instr(resp_raw, ?) > 0)"
            )
            args.extend([q.lower(), needle, needle])
        if method:
            where.append("method = ?")
            args.append(method.upper())
        if host:
            where.append("host = ?")
            args.append(host)
        if status == "none":
            where.append("status IS NULL")
        elif status in _STATUS_CLASSES:
            low = _STATUS_CLASSES[status]
            where.append("status >= ? AND status < ?")
            args.extend([low, low + 100])
        if refs is not None:
            pairs = [p for p in (parse_ref(r) for r in refs) if p]
            if not pairs:
                where.append("0")
            else:
                where.append("(" + " OR ".join("(session = ? AND id = ?)" for _ in pairs) + ")")
                for pair in pairs:
                    args.extend(pair)
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        total = db.execute(f"SELECT COUNT(*) FROM exchanges {clause}", args).fetchone()[0]  # noqa: S608
        rows = db.execute(
            f"SELECT {_SUMMARY_COLUMNS} FROM exchanges {clause} "  # noqa: S608
            "ORDER BY session DESC, id DESC LIMIT ? OFFSET ?",
            [*args, max(1, min(limit, 500)), max(0, offset)],
        ).fetchall()
        sessions = [
            {"session": r["session"], "started_at": r["started_at"]}
            for r in db.execute("SELECT session, started_at FROM sessions ORDER BY session")
        ]
        hosts = [
            r[0]
            for r in db.execute(
                "SELECT host FROM exchanges GROUP BY host ORDER BY COUNT(*) DESC LIMIT 50"
            )
            if r[0]
        ]
        return {
            "items": [_summary(r) for r in rows],
            "total": int(total),
            "sessions": sessions,
            "hosts": hosts,
            "recorded": True,
        }


def _message(raw: bytes | None, cut: int) -> dict[str, Any]:
    if raw is None:
        return {"present": False, "cut": cut}
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = raw.partition(b"\n\n")
    binary = b"\x00" in body[:4096]
    return {
        "present": True,
        "cut": cut,
        "size": len(raw),
        "head": head.decode("utf-8", errors="replace"),
        "body": "" if binary else body.decode("utf-8", errors="replace"),
        "body_size": len(body),
        "binary": binary,
    }


def get_exchange(run_dir: Path, ref: str) -> dict[str, Any] | None:
    pair = parse_ref(ref)
    if pair is None:
        return None
    with _reader(run_dir) as db:
        if db is None:
            return None
        row = db.execute(
            f"SELECT {_SUMMARY_COLUMNS}, req_raw, resp_raw, req_cut, resp_cut "  # noqa: S608
            "FROM exchanges WHERE session = ? AND id = ?",
            pair,
        ).fetchone()
        if row is None:
            return None
        return {
            **_summary(row),
            "request": _message(row["req_raw"], row["req_cut"]),
            "response": _message(row["resp_raw"], row["resp_cut"]),
        }


def get_raw(run_dir: Path, ref: str, part: str) -> bytes | None:
    pair = parse_ref(ref)
    if pair is None or part not in {"request", "response"}:
        return None
    column = "req_raw" if part == "request" else "resp_raw"
    with _reader(run_dir) as db:
        if db is None:
            return None
        row = db.execute(
            f"SELECT {column} FROM exchanges WHERE session = ? AND id = ?",  # noqa: S608
            pair,
        ).fetchone()
        return bytes(row[0]) if row and row[0] is not None else None


def finding_refs(run_dir: Path, finding: dict[str, Any]) -> list[str]:
    """The exchanges a finding links to, as refs.

    The agent's bare ``http_exchange_ids`` are read in the session the finding
    recorded; an older finding without one is matched to the last session that
    started before it was filed and holds the id. The operator's own links
    (``traffic_added`` / ``traffic_removed``) apply on top.
    """
    removed = {r for r in finding.get("traffic_removed") or [] if isinstance(r, str)}
    refs = [r for r in _agent_refs(run_dir, finding) if r not in removed]
    for ref in finding.get("traffic_added") or []:
        if parse_ref(ref) and ref not in refs and ref not in removed:
            refs.append(ref)
    return refs


def _agent_refs(run_dir: Path, finding: dict[str, Any]) -> list[str]:
    ids = [
        int(i)
        for i in finding.get("http_exchange_ids") or []
        if isinstance(i, str | int) and str(i).isdigit()
    ]
    if not ids:
        return []
    session = finding.get("traffic_session")
    if isinstance(session, int) and session > 0:
        return [make_ref(session, i) for i in ids]
    with _reader(run_dir) as db:
        if db is None:
            return []
        filed = _iso(finding.get("timestamp"))
        refs = []
        for exchange_id in ids:
            rows = db.execute(
                "SELECT e.session, s.started_at FROM exchanges e "
                "JOIN sessions s ON s.session = e.session WHERE e.id = ? "
                "ORDER BY e.session DESC",
                (exchange_id,),
            ).fetchall()
            chosen = next(
                (r[0] for r in rows if not filed or (r[1] or "") <= filed),
                rows[-1][0] if rows else None,
            )
            if chosen is not None:
                refs.append(make_ref(chosen, exchange_id))
        return refs


def _iso(stamp: Any) -> str:
    """``2026-12-11 10:00:00 UTC`` (the reports' format) as ISO, else ''."""
    if not isinstance(stamp, str):
        return ""
    try:
        return (
            datetime.strptime(stamp.strip(), "%Y-%m-%d %H:%M:%S UTC")
            .replace(tzinfo=UTC)
            .isoformat(timespec="seconds")
        )
    except ValueError:
        return stamp.strip()
