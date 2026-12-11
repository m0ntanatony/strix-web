"""Operator triage of a run's findings: edits, a comment thread, and follow-up work.

The scan owns ``vulnerabilities.json`` and rewrites it as it goes, so nothing
here touches it. Edits, dismissals and the activity thread live beside the run
in ``<data>/.web/issues/<run>.json`` and are merged in whenever findings are
served::

    {"edits": {"<id>": {...}}, "hidden": ["<id>"], "activity": {"<id>": [...]}}

A follow-up is extra work on one finding -- *retest* checks whether it still
reproduces, *escalate* establishes how far its impact really goes. It is given
to the scan that found it rather than started as a separate scan, so the
agents keep everything they already know and the results land in the same run.
"""

from __future__ import annotations

import json
import re
import secrets
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from strix.utils.secret_files import write_secret_text


if TYPE_CHECKING:
    from pathlib import Path


SEVERITIES = ("critical", "high", "medium", "low", "info")

# Triage states. The engine has no notion of these; they are the operator's.
STATUSES = (
    "open",
    "confirmed",
    "in_progress",
    "retesting",
    "fixed",
    "duplicate",
    "false_positive",
    "accepted",
)

PRIORITIES = ("none", "low", "medium", "high", "urgent")

CONFIDENCES = ("tentative", "firm", "certain")

# "ask" is a free-form task: a comment that mentions @strix.
FOLLOW_UPS = ("retest", "escalate", "ask")

# The scan's markdown sections the operator may rewrite.
TEXT_FIELDS = ("description", "impact", "technical_analysis", "remediation_steps")

EDITABLE = ("severity", "status", "title", "priority", "confidence", "tags", *TEXT_FIELDS)

# A comment that starts with or contains this hands its text to the scan.
MENTION = re.compile(r"(?<![\w@])@strix\b", re.IGNORECASE)

_MAX_COMMENT = 10_000
_MAX_TITLE = 300
_MAX_TEXT = 50_000
_MAX_TAGS = 30
_TAG = re.compile(r"[a-z0-9][a-z0-9._:+-]{0,39}")
_MAX_ACTIVITY = 500
_MAX_LINKS = 50
_MAX_SHOTS = 20
# How much of a rewritten section the history keeps, each side of the diff.
_MAX_LOGGED_TEXT = 20_000


class IssueError(Exception):
    """An edit or follow-up the server refused."""


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _store_path(data_dir: Path, run: str) -> Path:
    return data_dir / ".web" / "issues" / f"{run}.json"


def overlay_path(data_dir: Path, run: str) -> Path:
    """Where a run's operator edits live (watched by the server's read cache)."""
    return _store_path(data_dir, run)


def read_overlay(data_dir: Path, run: str) -> dict[str, Any]:
    try:
        data = json.loads(_store_path(data_dir, run).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    edits = data.get("edits")
    hidden = data.get("hidden")
    activity = data.get("activity")
    evidence = data.get("evidence")
    return {
        "edits": edits if isinstance(edits, dict) else {},
        "hidden": [h for h in hidden if isinstance(h, str)] if isinstance(hidden, list) else [],
        "activity": activity if isinstance(activity, dict) else {},
        "evidence": evidence if isinstance(evidence, dict) else {},
    }


def _write_overlay(data_dir: Path, run: str, overlay: dict[str, Any]) -> None:
    path = _store_path(data_dir, run)
    path.parent.mkdir(parents=True, exist_ok=True)
    write_secret_text(path, json.dumps(overlay, indent=2))


def _log(overlay: dict[str, Any], issue_id: str, entry: dict[str, Any]) -> dict[str, Any]:
    entry = {"id": secrets.token_hex(6), "at": _now(), **entry}
    thread = [*(overlay["activity"].get(issue_id) or []), entry][-_MAX_ACTIVITY:]
    overlay["activity"][issue_id] = thread
    return entry


def apply_overlay(
    findings: list[Any], overlay: dict[str, Any], *, include_hidden: bool = False
) -> list[Any]:
    """Merge operator edits into the scan's findings.

    Edited fields replace the scan's own, with the original kept under
    ``web.original`` so the UI can show what the agents actually reported.
    Dismissed findings are dropped unless ``include_hidden``, which the UI uses
    to offer them back.
    """
    edits = overlay.get("edits") or {}
    hidden = set(overlay.get("hidden") or [])
    activity = overlay.get("activity") or {}
    out = []
    for finding in findings:
        if not isinstance(finding, dict):
            out.append(finding)
            continue
        fid = str(finding.get("id") or "")
        is_hidden = fid in hidden
        if is_hidden and not include_hidden:
            continue
        edit = edits.get(fid)
        fields = {k: v for k, v in (edit or {}).items() if k in EDITABLE}
        merged = {**finding, **fields}
        _merge_evidence(merged, (overlay.get("evidence") or {}).get(fid))
        merged["web"] = {
            "edited": bool(fields),
            "hidden": is_hidden,
            "edited_at": (edit or {}).get("edited_at"),
            # A section the scan left empty is recorded too, so "revert" clears it.
            "original": {k: finding.get(k) for k in fields if k in finding or k in TEXT_FIELDS},
            "activity": activity.get(fid) or [],
        }
        out.append(merged)
    return out


def _merge_evidence(finding: dict[str, Any], own: Any) -> None:
    """Apply the operator's screenshot and traffic changes on top of the scan's.

    Kept as additions and removals rather than a replacement list, so evidence an
    agent attaches after the operator's change still shows.
    """
    if not isinstance(own, dict):
        return
    shots = [s for s in finding.get("screenshots") or [] if isinstance(s, dict)]
    removed = set(own.get("shots_removed") or [])
    shots = [s for s in shots if s.get("file") not in removed]
    shots.extend(s for s in own.get("shots_added") or [] if s.get("file") not in removed)
    finding["screenshots"] = shots
    finding["traffic_added"] = list(own.get("traffic_added") or [])
    finding["traffic_removed"] = list(own.get("traffic_removed") or [])


def _evidence(overlay: dict[str, Any], issue_id: str) -> dict[str, list[Any]]:
    entry: dict[str, list[Any]] = overlay.setdefault("evidence", {}).setdefault(issue_id, {})
    for key in ("shots_added", "shots_removed", "traffic_added", "traffic_removed"):
        entry.setdefault(key, [])
    return entry


def link_traffic(
    data_dir: Path, run: str, issue_id: str, ref: str, *, linked: bool, label: str = ""
) -> None:
    """Link one recorded exchange to a finding as evidence, or unlink it."""
    from strix.report.traffic import parse_ref  # noqa: PLC0415

    if not issue_id or len(issue_id) > 128 or parse_ref(ref) is None:
        raise IssueError("Invalid finding or request.")
    overlay = read_overlay(data_dir, run)
    entry = _evidence(overlay, issue_id)
    added, removed = entry["traffic_added"], entry["traffic_removed"]
    if linked:
        if ref in removed:
            removed.remove(ref)
        if ref not in added:
            if len(added) >= _MAX_LINKS:
                raise IssueError(f"At most {_MAX_LINKS} linked requests.")
            added.append(ref)
    else:
        if ref in added:
            added.remove(ref)
        if ref not in removed:
            removed.append(ref)
    label = " ".join(label.split())[:200] or ref
    change = [None, label] if linked else [label, None]
    _log(overlay, issue_id, {"kind": "edit", "changes": {"http_evidence": change}})
    _write_overlay(data_dir, run, overlay)


def add_screenshot(
    data_dir: Path, run: str, issue_id: str, file_name: str, caption: str
) -> dict[str, str]:
    """Record an image the operator uploaded (already saved) as a finding's screenshot."""
    overlay = read_overlay(data_dir, run)
    entry = _evidence(overlay, issue_id)
    if len(entry["shots_added"]) >= _MAX_SHOTS:
        raise IssueError(f"At most {_MAX_SHOTS} added screenshots.")
    shot = {"file": file_name, "caption": " ".join(caption.split())[:300], "source": "operator"}
    entry["shots_added"].append(shot)
    _log(overlay, issue_id, {"kind": "edit", "changes": {"screenshots": [None, file_name]}})
    _write_overlay(data_dir, run, overlay)
    return shot


def remove_screenshot(data_dir: Path, run: str, issue_id: str, file_name: str) -> None:
    if not issue_id or len(issue_id) > 128 or not file_name or len(file_name) > 200:
        raise IssueError("Invalid finding or screenshot.")
    overlay = read_overlay(data_dir, run)
    entry = _evidence(overlay, issue_id)
    entry["shots_added"] = [s for s in entry["shots_added"] if s.get("file") != file_name]
    if file_name not in entry["shots_removed"]:
        entry["shots_removed"].append(file_name)
    _log(overlay, issue_id, {"kind": "edit", "changes": {"screenshots": [file_name, None]}})
    _write_overlay(data_dir, run, overlay)


_CHOICES = {
    "severity": SEVERITIES,
    "status": STATUSES,
    "priority": PRIORITIES,
    "confidence": CONFIDENCES,
}


def _clean(key: str, raw: Any) -> Any:
    if key in _CHOICES:
        value = str(raw or "").lower().strip()
        if value not in _CHOICES[key]:
            raise IssueError(f"{key} must be one of {', '.join(_CHOICES[key])}")
        return value
    if key == "tags":
        return _clean_tags(raw)
    if key in TEXT_FIELDS:
        text = str(raw or "").replace("\r\n", "\n").strip()
        if len(text) > _MAX_TEXT:
            raise IssueError(f"Sections are limited to {_MAX_TEXT} characters.")
        if key == "description" and not text:
            raise IssueError("The description must not be empty.")
        return text
    value = " ".join(str(raw or "").split())[:_MAX_TITLE]
    if not value:
        raise IssueError("Title must not be empty.")
    return value


def _clean_tags(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        raise IssueError("tags must be a list.")
    tags: list[str] = []
    for item in raw:
        tag = "-".join(str(item or "").lower().split())
        if not tag:
            continue
        if not _TAG.fullmatch(tag):
            raise IssueError(
                f"Invalid tag {tag[:40]!r}: letters, digits and . _ : + - only, up to 40."
            )
        if tag not in tags:
            tags.append(tag)
    if len(tags) > _MAX_TAGS:
        raise IssueError(f"At most {_MAX_TAGS} tags.")
    return tags


def _logged(key: str, value: Any) -> Any:
    if key in TEXT_FIELDS and isinstance(value, str) and len(value) > _MAX_LOGGED_TEXT:
        return value[:_MAX_LOGGED_TEXT] + "\n…"
    return value


def update_issue(
    data_dir: Path,
    run: str,
    issue_id: str,
    changes: dict[str, Any],
    current: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate and store edits to one finding, recording what changed."""
    if not issue_id or len(issue_id) > 128:
        raise IssueError("Invalid finding id.")
    cleaned = {k: _clean(k, v) for k, v in changes.items() if k in EDITABLE}
    if not cleaned:
        raise IssueError("Nothing to change.")

    overlay = read_overlay(data_dir, run)
    before = current or {}
    diff = {
        key: [_logged(key, before.get(key)), _logged(key, value)]
        for key, value in cleaned.items()
        if (before.get(key) or None) != (value or None)
    }
    stored = {**(overlay["edits"].get(issue_id) or {}), **cleaned, "edited_at": _now()}
    overlay["edits"][issue_id] = stored
    if diff:
        _log(overlay, issue_id, {"kind": "edit", "changes": diff})
    _write_overlay(data_dir, run, overlay)
    return stored


def set_hidden(data_dir: Path, run: str, issue_id: str, *, hidden: bool) -> None:
    """Dismiss a finding (a false positive, say), or bring it back."""
    overlay = read_overlay(data_dir, run)
    current = set(overlay["hidden"])
    if hidden == (issue_id in current):
        return
    if hidden:
        current.add(issue_id)
    else:
        current.discard(issue_id)
    overlay["hidden"] = sorted(current)
    _log(overlay, issue_id, {"kind": "dismissed" if hidden else "restored"})
    _write_overlay(data_dir, run, overlay)


def add_comment(data_dir: Path, run: str, issue_id: str, text: str) -> dict[str, Any]:
    body = text.strip()
    if not body:
        raise IssueError("Write something first.")
    if len(body) > _MAX_COMMENT:
        raise IssueError(f"Comments are limited to {_MAX_COMMENT} characters.")
    overlay = read_overlay(data_dir, run)
    entry = _log(overlay, issue_id, {"kind": "comment", "text": body})
    _write_overlay(data_dir, run, overlay)
    return entry


def delete_comment(data_dir: Path, run: str, issue_id: str, entry_id: str) -> bool:
    """Remove one comment. What the system recorded is not removable."""
    overlay = read_overlay(data_dir, run)
    thread = overlay["activity"].get(issue_id) or []
    kept = [e for e in thread if not (e.get("id") == entry_id and e.get("kind") == "comment")]
    if len(kept) == len(thread):
        return False
    overlay["activity"][issue_id] = kept
    _write_overlay(data_dir, run, overlay)
    return True


def log_follow_up(data_dir: Path, run: str, issue_id: str, kind: str, delivery: str) -> None:
    overlay = read_overlay(data_dir, run)
    _log(overlay, issue_id, {"kind": "task", "task": kind, "delivery": delivery})
    _write_overlay(data_dir, run, overlay)


def find_issue(findings: list[Any], issue_id: str) -> dict[str, Any] | None:
    for finding in findings:
        if isinstance(finding, dict) and str(finding.get("id") or "") == issue_id:
            return finding
    return None


def _reference(finding: dict[str, Any]) -> str:
    """Enough of the finding to identify it, for an agent that may have lost context."""
    parts = [f"Finding {finding.get('id')}: {finding.get('title') or 'untitled'}"]
    for label, key in (
        ("Severity", "severity"),
        ("Target", "target"),
        ("Endpoint", "endpoint"),
        ("Method", "method"),
    ):
        value = finding.get(key)
        if value:
            parts.append(f"{label}: {value}")
    for label, key, limit in (
        ("Proof of concept", "poc_description", 3000),
        ("Evidence", "evidence", 2000),
    ):
        value = finding.get(key)
        if isinstance(value, str) and value.strip():
            parts.append(f"\n{label}:\n{value.strip()[:limit]}")
    return "\n".join(parts)


_RETEST = """RETEST ONE OF YOUR FINDINGS.

{reference}

Reproduce this finding again, now, and report back:
1. Whether it still reproduces: CONFIRMED or NOT REPRODUCIBLE.
2. If it does, the exact request and response from this attempt.
3. If it does not, what happens instead and what appears to have changed.

Update the finding with what you learn. Do not start new work beyond this, and
do not report it as confirmed on the strength of the earlier run alone."""


_ESCALATE = """ESTABLISH THE REAL IMPACT OF ONE OF YOUR FINDINGS.

{reference}

Work out how far this actually goes, so it is reported at its true severity:
1. Reproduce it first. Everything else rests on that.
2. Push on the access it gives you, and chain it with anything else in scope
   that it unlocks. Follow where the primitive leads.
3. Stop at the point that proves the impact. Demonstrating access is enough;
   do not destroy or alter data, degrade the service, or persist on the host.
4. Update the finding with the strongest impact you actually demonstrated and
   the evidence for it, and say what you tried that did not work.

Stay inside the scope you were given. Claims are not impact: report only what
this attempt demonstrated. If it does not escalate past the current severity,
say so and leave the severity alone."""


_ASK = """THE OPERATOR HAS A TASK ABOUT ONE OF YOUR FINDINGS.

{reference}

Their request is below. Do what it asks about this finding, stay inside the
scope you were given, and update the finding with what you learn. Report only
what you actually demonstrated."""


def mentions_strix(text: str) -> bool:
    return bool(MENTION.search(text))


def follow_up_message(kind: str, finding: dict[str, Any], extra: str = "") -> str:
    """The task to hand to the scan's root agent for ``kind`` on ``finding``."""
    if kind not in FOLLOW_UPS:
        raise IssueError(f"kind must be one of {', '.join(FOLLOW_UPS)}")
    if kind == "ask" and not MENTION.sub("", extra).strip():
        raise IssueError("Say what the scan should do.")
    template = {"retest": _RETEST, "escalate": _ESCALATE, "ask": _ASK}[kind]
    message = template.format(reference=_reference(finding))
    note = extra.strip()
    if note:
        message = f"{message}\n\nFROM THE OPERATOR:\n{note[:4000]}"
    return message


__all__ = [
    "CONFIDENCES",
    "EDITABLE",
    "FOLLOW_UPS",
    "PRIORITIES",
    "SEVERITIES",
    "STATUSES",
    "TEXT_FIELDS",
    "IssueError",
    "add_comment",
    "add_screenshot",
    "apply_overlay",
    "delete_comment",
    "find_issue",
    "follow_up_message",
    "link_traffic",
    "log_follow_up",
    "mentions_strix",
    "read_overlay",
    "remove_screenshot",
    "set_hidden",
    "update_issue",
]
