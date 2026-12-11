"""Screenshots and traffic attached to a finding.

Screenshots are files the agents saved in the sandbox (``agent-browser
screenshot``, a PoC script). They are copied out into ``<run dir>/evidence``
when the finding is filed or revised, so they outlive the sandbox and show in
the web UI and the PDF. The finding keeps a list of
``{"file", "caption", "source"}`` entries.

The traffic recorder's session is stored beside ``http_exchange_ids``
(``traffic_session``): Caido ids restart when a scan is resumed into a new
sandbox, and the session says which run of the sandbox the ids belong to.
"""

from __future__ import annotations

import posixpath
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from agents import RunContextWrapper


MAX_SCREENSHOTS = 8
MAX_SCREENSHOT_BYTES = 8 * 1024 * 1024
_MAX_CAPTION = 300
_WORKSPACE = "/workspace"
EVIDENCE_DIR = "evidence"
_FILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")


def image_kind(data: bytes) -> str | None:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if data[:4] == b"GIF8":
        return "gif"
    return None


def normalize(raw: Any) -> tuple[list[dict[str, str]], list[str]]:
    """``["/workspace/a.png", {"path": ..., "caption": ...}]`` as entries, with errors."""
    if raw is None:
        return [], []
    if not isinstance(raw, list):
        return [], ["screenshots must be a list of file paths or {path, caption} objects"]
    items: list[dict[str, str]] = []
    errors: list[str] = []
    for index, entry in enumerate(raw):
        path: Any
        caption: Any
        if isinstance(entry, str):
            path, caption = entry, ""
        elif isinstance(entry, dict):
            path = entry.get("path")
            caption = entry.get("caption") or ""
        else:
            errors.append(f"screenshots[{index}] must be a path or a {{path, caption}} object")
            continue
        if not isinstance(path, str) or not path.strip():
            errors.append(f"screenshots[{index}] needs a path")
            continue
        caption = caption if isinstance(caption, str) else str(caption)
        path = path.strip()
        if not path.startswith("/"):
            path = posixpath.join(_WORKSPACE, path)
        items.append({"path": posixpath.normpath(path), "caption": caption.strip()[:_MAX_CAPTION]})
    if len(items) > MAX_SCREENSHOTS:
        errors.append(f"at most {MAX_SCREENSHOTS} screenshots per finding")
    return items, errors


async def load(
    ctx: RunContextWrapper, items: list[dict[str, str]]
) -> tuple[list[dict[str, Any]], list[str]]:
    """Read each screenshot from the sandbox. Returns entries with ``data`` and ``ext``."""
    if not items:
        return [], []
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    session = inner.get("sandbox_session")
    if session is None:
        return [], ["screenshots: the sandbox is not available to read them from"]
    loaded: list[dict[str, Any]] = []
    errors: list[str] = []
    for item in items:
        path = item["path"]
        try:
            handle = await session.read(Path(path))
            data = handle.read(MAX_SCREENSHOT_BYTES + 1)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"screenshots: cannot read {path} in the sandbox ({exc})")
            continue
        if isinstance(data, str):
            data = data.encode("latin-1", errors="replace")
        if len(data) > MAX_SCREENSHOT_BYTES:
            errors.append(f"screenshots: {path} is larger than 8 MB")
            continue
        ext = image_kind(data)
        if ext is None:
            errors.append(f"screenshots: {path} is not a PNG, JPEG, WebP or GIF image")
            continue
        loaded.append({**item, "data": data, "ext": ext})
    return loaded, errors


def store(
    run_dir: Path, report_id: str, loaded: list[dict[str, Any]], existing: list[Any]
) -> list[dict[str, str]]:
    """Write the images under ``<run dir>/evidence`` and return the finding's new list."""
    kept = [e for e in existing if isinstance(e, dict) and _FILE_NAME.match(str(e.get("file")))]
    folder = run_dir / EVIDENCE_DIR
    folder.mkdir(parents=True, exist_ok=True)
    taken = {e["file"] for e in kept}
    number = len(kept)
    for item in loaded:
        number += 1
        name = f"{report_id}-{number}.{item['ext']}"
        while name in taken or (folder / name).exists():
            number += 1
            name = f"{report_id}-{number}.{item['ext']}"
        (folder / name).write_bytes(item["data"])
        taken.add(name)
        kept.append({"file": name, "caption": item["caption"], "source": item["path"]})
    return kept[-MAX_SCREENSHOTS * 2 :]


def evidence_path(run_dir: Path, name: str) -> Path | None:
    """The stored file for ``name``, or None for anything that is not one."""
    if not _FILE_NAME.match(name):
        return None
    path = run_dir / EVIDENCE_DIR / name
    return path if path.is_file() else None


def traffic_session(ctx: RunContextWrapper) -> int | None:
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    recorder = inner.get("traffic")
    session = getattr(recorder, "session", None)
    return session if isinstance(session, int) else None
