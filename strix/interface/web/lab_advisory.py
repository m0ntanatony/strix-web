"""Turn a CVE, GHSA or fix-commit link into what a 1-day hunt starts from.

Advisory IDs are looked up in OSV (https://osv.dev), which aggregates GitHub
security advisories, PyPA, Go, RustSec and more and, for most entries, records
the fixing commit. A CVE that OSV does not index under its own ID is matched
through GitHub's advisory database by its CVE alias. Only the public advisory
ID is ever sent.

The result names the upstream repository and the fixing commit(s); the lab
then checks out the parent of each fix as the vulnerable version.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from strix.interface.web.lab_projects import LabError


_OSV_URL = "https://api.osv.dev/v1/vulns/"
_GITHUB_ADVISORIES = "https://api.github.com/advisories"
_TIMEOUT = 15
_USER_AGENT = "strix-web-lab"
_ID_RE = re.compile(
    r"^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|[A-Z][A-Za-z0-9]{1,15}-[\w.-]{1,60})$"
)
_COMMIT_URL = re.compile(
    r"^https://(?P<host>github\.com|gitlab\.com|codeberg\.org|bitbucket\.org)/"
    r"(?P<path>[\w.-]+(?:/[\w.-]+){1,4}?)/(?:-/)?commits?/(?P<sha>[0-9a-f]{7,40})\b",
    re.IGNORECASE,
)
_PULL_URL = re.compile(
    r"^https://(github\.com/[\w.-]+/[\w.-]+/pull|gitlab\.com/.+/-/merge_requests)/\d+", re.I
)


def _fetch_json(url: str) -> Any:
    request = urllib.request.Request(  # noqa: S310 - fixed https endpoints
        url, headers={"User-Agent": _USER_AGENT, "Accept": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=_TIMEOUT) as response:  # noqa: S310
            return json.loads(response.read(4 * 1024 * 1024))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise LabError(f"Advisory lookup failed (HTTP {exc.code}).") from exc
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise LabError("Advisory lookup failed: the advisory database is unreachable.") from exc


def parse_commit_url(url: str) -> dict[str, str] | None:
    """``https://github.com/o/r/commit/<sha>`` → repository URL and commit."""
    match = _COMMIT_URL.match(url.strip())
    if not match:
        return None
    # A commit viewed inside a pull request: .../pull/123/commits/<sha>
    path = re.sub(r"/pull/\d+$", "", re.sub(r"\.git$", "", match["path"]))
    return {"repo_url": f"https://{match['host'].lower()}/{path}", "sha": match["sha"].lower()}


def resolve(query: str, *, fetch: Any = None) -> dict[str, Any]:
    """Describe an advisory or a fix commit for the 1-day launcher."""
    fetch = fetch or _fetch_json
    text = query.strip()
    if not text or len(text) > 500:
        raise LabError("Paste a CVE or GHSA ID, or the URL of the fixing commit.")
    if text.lower().startswith("http"):
        commit = parse_commit_url(text)
        if commit:
            return {"source": "commit", "id": None, "summary": None, "details": None,
                    "aliases": [], "cwes": [], "severity": [], "packages": [], "references": [],
                    "fixes": [commit]}  # fmt: skip
        if _PULL_URL.match(text):
            raise LabError(
                "That is a pull request. Open it and paste the merge commit (or the fix commit) "
                "URL instead."
            )
        raise LabError("Paste a commit URL like https://github.com/org/repo/commit/<sha>.")

    advisory_id = text.upper() if text.upper().startswith(("CVE-", "GHSA-")) else text
    if advisory_id.startswith("GHSA-"):
        advisory_id = "GHSA-" + advisory_id[5:].lower()
    if not _ID_RE.match(advisory_id):
        raise LabError(
            "That is not an advisory ID (for example CVE-2024-12345 or GHSA-xxxx-xxxx-xxxx)."
        )
    record = fetch(_OSV_URL + urllib.parse.quote(advisory_id))
    if record is None and advisory_id.startswith("CVE-"):
        listing = fetch(f"{_GITHUB_ADVISORIES}?cve_id={urllib.parse.quote(advisory_id)}")
        for item in listing or []:
            ghsa = item.get("ghsa_id") if isinstance(item, dict) else None
            if ghsa:
                record = fetch(_OSV_URL + urllib.parse.quote(ghsa))
                if record:
                    break
    if not isinstance(record, dict):
        raise LabError(f"No advisory found for {advisory_id}. Paste the fix commit URL instead.")
    return describe_osv(record)


def describe_osv(record: dict[str, Any]) -> dict[str, Any]:
    """The fields of an OSV record the lab uses, with the fix commits pulled out."""
    fixes: list[dict[str, str]] = []

    def add(repo_url: str, sha: str) -> None:
        sha = sha.lower()
        repo = re.sub(r"\.git$", "", repo_url.strip().rstrip("/"))
        if not re.fullmatch(r"[0-9a-f]{7,40}", sha) or not repo.startswith("https://"):
            return
        if not any(f["sha"] == sha for f in fixes):
            fixes.append({"repo_url": repo, "sha": sha})

    packages = []
    for affected in record.get("affected") or []:
        package = affected.get("package") or {}
        ranges = []
        for rng in affected.get("ranges") or []:
            events = rng.get("events") or []
            if rng.get("type") == "GIT" and rng.get("repo"):
                for event in events:
                    if event.get("fixed"):
                        add(str(rng["repo"]), str(event["fixed"]))
            ranges.append(
                {
                    "type": rng.get("type"),
                    "introduced": next(
                        (e["introduced"] for e in events if "introduced" in e), None
                    ),
                    "fixed": next((e["fixed"] for e in events if "fixed" in e), None),
                }
            )
        if package or ranges:
            packages.append(
                {
                    "ecosystem": package.get("ecosystem"),
                    "name": package.get("name"),
                    "ranges": ranges,
                }
            )
    references = []
    for ref in record.get("references") or []:
        url = str(ref.get("url") or "")
        references.append({"type": ref.get("type"), "url": url})
        commit = parse_commit_url(url)
        if commit:
            add(commit["repo_url"], commit["sha"])
    database = record.get("database_specific") or {}
    return {
        "source": "osv",
        "id": record.get("id"),
        "summary": (record.get("summary") or "").strip() or None,
        "details": (record.get("details") or "").strip()[:6000] or None,
        "aliases": list(record.get("aliases") or [])[:20],
        "cwes": list(database.get("cwe_ids") or [])[:10],
        "severity": [
            {"type": s.get("type"), "score": s.get("score")} for s in record.get("severity") or []
        ][:4],
        "published": record.get("published"),
        "packages": packages[:10],
        "references": references[:40],
        "fixes": fixes[:10],
    }


__all__ = ["describe_osv", "parse_commit_url", "resolve"]
