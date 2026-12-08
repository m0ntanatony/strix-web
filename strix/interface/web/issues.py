"""Operator edits to a run's findings, plus follow-up scans aimed at one finding.

The scan owns ``vulnerabilities.json`` and rewrites it as it goes, so edits made
in the web UI never touch it. They live beside the run in
``<data>/.web/issues/<run>.json`` and are merged in whenever findings are
served::

    {"edits": {"<finding id>": {...}}, "hidden": ["<finding id>"]}

A follow-up is a fresh scan aimed at a single finding: *retest* checks whether
it still reproduces, *escalate* probes how far its impact really goes. Both
inherit the original scan's targets and instructions, so the program's scope
and rules carry over.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from strix.interface.web.jobs import LaunchError, LaunchRequest
from strix.utils.secret_files import write_secret_text


if TYPE_CHECKING:
    from pathlib import Path


SEVERITIES = ("critical", "high", "medium", "low", "info")

# Triage states. The engine does not track these; they are the operator's.
STATUSES = ("open", "confirmed", "retesting", "fixed", "duplicate", "false_positive", "accepted")

FOLLOW_UPS = ("retest", "escalate")

_MAX_NOTE = 10_000
_MAX_TITLE = 300


class IssueError(Exception):
    """An edit or follow-up the server refused."""


def _store_path(data_dir: Path, run: str) -> Path:
    return data_dir / ".web" / "issues" / f"{run}.json"


def read_overlay(data_dir: Path, run: str) -> dict[str, Any]:
    try:
        data = json.loads(_store_path(data_dir, run).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"edits": {}, "hidden": []}
    edits = data.get("edits") if isinstance(data, dict) else None
    hidden = data.get("hidden") if isinstance(data, dict) else None
    return {
        "edits": edits if isinstance(edits, dict) else {},
        "hidden": [h for h in hidden if isinstance(h, str)] if isinstance(hidden, list) else [],
    }


def _write_overlay(data_dir: Path, run: str, overlay: dict[str, Any]) -> None:
    path = _store_path(data_dir, run)
    path.parent.mkdir(parents=True, exist_ok=True)
    write_secret_text(path, json.dumps(overlay, indent=2))


def apply_overlay(
    findings: list[Any], overlay: dict[str, Any], *, include_hidden: bool = False
) -> list[Any]:
    """Merge operator edits into the scan's findings.

    Edited fields replace the scan's own, and the original is kept under
    ``web.original`` so the UI can show what the agents actually reported.
    Findings the operator hid are dropped unless ``include_hidden``, which the
    UI uses to offer them back.
    """
    edits = overlay.get("edits") or {}
    hidden = set(overlay.get("hidden") or [])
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
        edit = edit if isinstance(edit, dict) else {}
        fields = {k: v for k, v in edit.items() if k not in {"edited_at", "follow_ups"}}
        merged = {**finding, **fields}
        merged["web"] = {
            "edited": bool(fields),
            "hidden": is_hidden,
            "edited_at": edit.get("edited_at"),
            "original": {k: finding.get(k) for k in fields if k in finding},
            "follow_ups": edit.get("follow_ups") or [],
        }
        out.append(merged)
    return out


def update_issue(
    data_dir: Path, run: str, issue_id: str, changes: dict[str, Any]
) -> dict[str, Any]:
    """Validate and store one finding's edits. Returns the stored edit."""
    if not issue_id or len(issue_id) > 128:
        raise IssueError("Invalid finding id.")
    cleaned: dict[str, Any] = {}
    for key, raw in changes.items():
        if key == "severity":
            value = str(raw or "").lower().strip()
            if value not in SEVERITIES:
                raise IssueError(f"severity must be one of {', '.join(SEVERITIES)}")
            cleaned["severity"] = value
        elif key == "status":
            value = str(raw or "").lower().strip()
            if value not in STATUSES:
                raise IssueError(f"status must be one of {', '.join(STATUSES)}")
            cleaned["status"] = value
        elif key == "title":
            value = " ".join(str(raw or "").split())[:_MAX_TITLE]
            if not value:
                raise IssueError("Title must not be empty.")
            cleaned["title"] = value
        elif key == "note":
            value = str(raw or "")
            if len(value) > _MAX_NOTE:
                raise IssueError(f"Note is limited to {_MAX_NOTE} characters.")
            cleaned["note"] = value
        elif key in {"cvss", "cve"}:
            cleaned[key] = None if raw in (None, "") else str(raw)[:64]
    if not cleaned:
        raise IssueError("Nothing to change.")

    overlay = read_overlay(data_dir, run)
    stored = {**(overlay["edits"].get(issue_id) or {}), **cleaned}
    stored["edited_at"] = datetime.now(UTC).isoformat(timespec="seconds")
    overlay["edits"][issue_id] = stored
    _write_overlay(data_dir, run, overlay)
    return stored


def set_hidden(data_dir: Path, run: str, issue_id: str, *, hidden: bool) -> None:
    """Hide a finding from the run's list (a false positive), or bring it back."""
    overlay = read_overlay(data_dir, run)
    current = set(overlay["hidden"])
    if hidden:
        current.add(issue_id)
    else:
        current.discard(issue_id)
    overlay["hidden"] = sorted(current)
    _write_overlay(data_dir, run, overlay)


def record_follow_up(data_dir: Path, run: str, issue_id: str, entry: dict[str, Any]) -> None:
    overlay = read_overlay(data_dir, run)
    stored = overlay["edits"].get(issue_id) or {}
    stored["follow_ups"] = [*(stored.get("follow_ups") or []), entry][-20:]
    overlay["edits"][issue_id] = stored
    _write_overlay(data_dir, run, overlay)


def find_issue(findings: list[Any], issue_id: str) -> dict[str, Any] | None:
    for finding in findings:
        if isinstance(finding, dict) and str(finding.get("id") or "") == issue_id:
            return finding
    return None


def _summarize(finding: dict[str, Any]) -> str:
    """The finding, as much of it as is useful to hand to a fresh agent."""
    parts = [f"Title: {finding.get('title') or 'Untitled finding'}"]
    for label, key in (
        ("Severity", "severity"),
        ("Target", "target"),
        ("Endpoint", "endpoint"),
        ("HTTP method", "method"),
        ("CWE", "cwe"),
    ):
        value = finding.get(key)
        if value:
            parts.append(f"{label}: {value}")
    for label, key, limit in (
        ("Description", "description", 4000),
        ("Technical analysis", "technical_analysis", 6000),
        ("Proof of concept", "poc_description", 6000),
        ("Reproduction script", "poc_script_code", 6000),
        ("Evidence", "evidence", 4000),
    ):
        value = finding.get(key)
        if isinstance(value, str) and value.strip():
            parts.append(f"\n{label}:\n{value.strip()[:limit]}")
    return "\n".join(parts)


_RETEST = """FOLLOW-UP SCAN: RETEST ONE FINDING.

Do not look for new issues. Verify this one finding, already reported by an
earlier scan on this target, and nothing else.

{finding}

Do this:
1. Reproduce the finding exactly as described above.
2. State plainly whether it still reproduces: CONFIRMED or NOT REPRODUCIBLE.
3. If it does, report it with fresh evidence from this run: the exact request
   and response, and what in them proves it.
4. If it does not, say what happens instead and what looks to have changed
   (fixed, rate limited, endpoint gone, needed state missing). Report nothing.

Do not report a finding you could not reproduce in this run."""

_ESCALATE = """FOLLOW-UP SCAN: ESTABLISH THE REAL IMPACT OF ONE FINDING.

An earlier scan found the issue below. Work out how far it actually goes, so it
can be reported at its true severity, and stay on this one issue.

{finding}

Do this:
1. Reproduce it first. Everything below rests on that.
2. Push on what it gives you, and chain it with anything else in scope that it
   unlocks. Follow where the primitive leads rather than a fixed list.
3. Stop at the point that proves the impact. Demonstrating read access is
   enough; do not damage data, degrade the service, or persist on the host.
4. Report the strongest impact you actually demonstrated, with the evidence for
   it, and say what you tried that did not work.

Claims are not impact: report only what this run demonstrated. If it does not
escalate past the original severity, say so."""


def build_follow_up(
    kind: str,
    finding: dict[str, Any],
    origin_request: dict[str, Any] | None,
) -> LaunchRequest:
    """A LaunchRequest that retests or escalates ``finding``.

    Targets, scope instructions, skills and MCP selection come from the scan the
    finding belongs to, so the program's scope and rules carry over. A run whose
    launch parameters are unknown (started from the CLI) cannot be followed up:
    its scope is not ours to guess.
    """
    if kind not in FOLLOW_UPS:
        raise IssueError(f"kind must be one of {', '.join(FOLLOW_UPS)}")
    if not origin_request:
        raise IssueError("Only scans started from the web UI can be followed up.")

    template = _RETEST if kind == "retest" else _ESCALATE
    instruction = template.format(finding=_summarize(finding))
    scope = str(origin_request.get("instruction") or "").strip()
    if scope:
        instruction = f"{instruction}\n\n--- SCOPE AND RULES OF THE ORIGINAL SCAN ---\n{scope}"

    title = str(finding.get("title") or "finding")[:80]
    try:
        return LaunchRequest.from_payload(
            {
                **origin_request,
                "instruction": instruction,
                "title": f"{kind.capitalize()}: {title}",
                "run_name": None,
                # A single finding is narrow work; the mode of the original scan
                # would spend its budget re-exploring the whole target.
                "scan_mode": "standard" if kind == "escalate" else "quick",
            }
        )
    except LaunchError as exc:
        raise IssueError(str(exc)) from exc


def follow_up_entry(kind: str, run: str) -> dict[str, Any]:
    return {
        "kind": kind,
        "run": run,
        "started_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }


__all__ = [
    "FOLLOW_UPS",
    "SEVERITIES",
    "STATUSES",
    "IssueError",
    "apply_overlay",
    "build_follow_up",
    "find_issue",
    "follow_up_entry",
    "read_overlay",
    "record_follow_up",
    "set_hidden",
    "update_issue",
]
