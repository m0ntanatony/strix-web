"""Which strix web and engine versions run here, and whether newer ones exist.

Three versions matter:

- the running build: the strix web commit the image was built from and the
  engine version inside it (``BUILD_INFO.json``, written by the Dockerfile);
- the newest commit on the strix web repository (the user's fork), which is
  what an update installs;
- the newest release of the engine, usestrix/strix, and whether the fork has
  merged it yet (the fork's CI merges releases; see
  .github/workflows/engine-release-sync.yml).

Checks run every few hours in the background and on demand. They send only
public repository names and commit ids to github.com.
"""

from __future__ import annotations

import base64
import contextlib
import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.config.settings import RuntimeSettings
from strix.telemetry._common import get_version
from strix.utils.secret_files import write_secret_text


if TYPE_CHECKING:
    from collections.abc import Callable


logger = logging.getLogger(__name__)

UPSTREAM_REPO = "usestrix/strix"
CHECK_INTERVAL_SECONDS = 6 * 3600
MODES = ("off", "check", "auto")
_TIMEOUT = 20
_USER_AGENT = "strix-web"
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,100}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_GITHUB_RE = re.compile(
    r"^(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)"
    r"(?P<owner>[A-Za-z0-9-]{1,39})/(?P<repo>[A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$"
)
_HTTPS_RE = re.compile(r"^https://[A-Za-z0-9.-]+(?::\d+)?/[A-Za-z0-9._~/-]+$")


def build_info_path() -> Path:
    return Path(os.environ.get("STRIX_WEB_BUILD_INFO", "/app/BUILD_INFO.json"))


def engine_version() -> str:
    return get_version()


def sandbox_image() -> str:
    image = RuntimeSettings.model_fields["image"].default
    return os.environ.get("STRIX_IMAGE") or str(image)


def normalize_repo(url: str | None) -> str | None:
    """A repository as an https URL (GitHub SSH remotes included), or None if unusable."""
    url = (url or "").strip()
    if not url:
        return None
    if re.fullmatch(r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}", url):
        url = f"https://github.com/{url}"
    match = _GITHUB_RE.match(url)
    if match:
        return f"https://github.com/{match['owner']}/{match['repo']}"
    # Other hosts: plain https only, and never with credentials in the URL.
    return url.rstrip("/") if _HTTPS_RE.match(url) else None


def github_slug(url: str | None) -> str | None:
    match = _GITHUB_RE.match(url or "")
    return f"{match['owner']}/{match['repo']}" if match else None


def version_key(value: str | None) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", value or "")[:4])


def build_info() -> dict[str, Any]:
    """The running build: from BUILD_INFO.json in an image, from git in a checkout."""
    info: dict[str, Any] = {}
    with contextlib.suppress(OSError, json.JSONDecodeError):
        data = json.loads(build_info_path().read_text(encoding="utf-8"))
        if isinstance(data, dict):
            info.update(data)
    if not info.get("commit") or info.get("commit") == "unknown":
        info["commit"] = _checkout_commit()
        info.setdefault("source", "checkout")
    info["repo"] = normalize_repo(info.get("repo"))
    info["engine_version"] = engine_version()
    info["sandbox_image"] = sandbox_image()
    return info


def checkout_root() -> Path:
    """The source tree this server runs from (a git checkout when not in an image)."""
    return Path(__file__).resolve().parents[3]


def _checkout_commit() -> str | None:
    root = checkout_root()
    if not (root / ".git").exists():
        return None
    try:
        out = subprocess.run(  # noqa: S603
            ["git", "-C", str(root), "rev-parse", "HEAD"],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return out if _SHA_RE.match(out) else None


def write_build_info(path: Path, commit: str, repo: str) -> dict[str, Any]:
    """Called by the Dockerfile: record what this image was built from."""
    info = {
        "commit": commit if _SHA_RE.match(commit or "") else None,
        "repo": normalize_repo(repo),
        "built_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "engine_version": engine_version(),
        "sandbox_image": sandbox_image(),
    }
    path.write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    return info


# -- network -----------------------------------------------------------------------


class CheckError(Exception):
    pass


def _auth_headers(token: str | None) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"} if token else {}


def http_get(url: str, token: str | None = None, *, accept: str = "application/json") -> bytes:
    request = urllib.request.Request(  # noqa: S310 - fixed https endpoints
        url, headers={"User-Agent": _USER_AGENT, "Accept": accept, **_auth_headers(token)}
    )
    try:
        with urllib.request.urlopen(request, timeout=_TIMEOUT) as response:  # noqa: S310
            data: bytes = response.read(2 * 1024 * 1024)
            return data
    except urllib.error.HTTPError as exc:
        raise CheckError(f"HTTP {exc.code} from {url.split('?', maxsplit=1)[0]}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise CheckError(f"{urllib.parse.urlsplit(url).hostname} is unreachable") from exc


def git_env(token: str | None) -> dict[str, str]:
    """Environment for git: no prompts, and the token (if any) as a header, never in argv."""
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "true"}
    if token:
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        env.update(
            GIT_CONFIG_COUNT="1",
            GIT_CONFIG_KEY_0="http.https://github.com/.extraheader",
            GIT_CONFIG_VALUE_0=f"Authorization: Basic {basic}",
        )
    return env


def ls_remote(repo: str, branch: str, token: str | None = None) -> str:
    try:
        out = subprocess.run(  # noqa: S603
            ["git", "ls-remote", "--", repo, f"refs/heads/{branch}"],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=_TIMEOUT,
            env=git_env(token),
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise CheckError("git is unavailable or timed out") from exc
    if out.returncode != 0:
        raise CheckError(f"cannot read {repo} (private repository without a token?)")
    sha = out.stdout.split("\t", 1)[0].strip()
    if not _SHA_RE.match(sha):
        raise CheckError(f"branch {branch} not found in {repo}")
    return sha


# -- configuration and status --------------------------------------------------------


@dataclass
class UpdateConfig:
    mode: str = "check"
    repo: str | None = None
    branch: str = "main"
    token: str | None = None

    def public(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "repo": self.repo,
            "branch": self.branch,
            "token_set": bool(self.token),
        }


class VersionService:
    def __init__(
        self,
        data_dir: Path,
        *,
        get: Callable[..., bytes] = http_get,
        remote_head: Callable[[str, str, str | None], str] = ls_remote,
    ) -> None:
        self.dir = data_dir / ".web" / "update"
        self._get = get
        self._remote_head = remote_head
        self._lock = threading.Lock()
        self._check_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        # Called with the status on every tick of the background loop (the
        # updater's install-when-idle).
        self.on_tick: Callable[[dict[str, Any]], None] | None = None

    # -- config ----------------------------------------------------------------

    @property
    def _config_path(self) -> Path:
        return self.dir / "config.json"

    @property
    def _status_path(self) -> Path:
        return self.dir / "status.json"

    def config(self) -> UpdateConfig:
        try:
            data = json.loads(self._config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        mode = data.get("mode") if data.get("mode") in MODES else "check"
        branch = data.get("branch") if _BRANCH_RE.match(str(data.get("branch") or "")) else "main"
        token = data.get("token") if isinstance(data.get("token"), str) else None
        return UpdateConfig(
            mode=str(mode),
            repo=normalize_repo(data.get("repo")),
            branch=str(branch),
            token=token or None,
        )

    def save_config(self, values: dict[str, Any]) -> UpdateConfig:
        """Change the settings given; a token of "" clears it, an absent one keeps it."""
        with self._lock:
            config = self.config()
            if "mode" in values:
                if values["mode"] not in MODES:
                    raise ValueError(f"mode must be one of {', '.join(MODES)}")
                config.mode = values["mode"]
            if "repo" in values:
                raw = values["repo"]
                repo = normalize_repo(raw) if raw else None
                if raw and repo is None:
                    raise ValueError("repository must be an https URL or owner/name on GitHub")
                config.repo = repo
            if "branch" in values:
                if not _BRANCH_RE.match(str(values["branch"] or "")):
                    raise ValueError("invalid branch name")
                config.branch = str(values["branch"])
            if "token" in values:
                token = str(values["token"] or "").strip()
                if token and not re.fullmatch(r"[A-Za-z0-9_.-]{20,255}", token):
                    raise ValueError("that does not look like a GitHub token")
                config.token = token or None
            self.dir.mkdir(parents=True, exist_ok=True)
            write_secret_text(
                self._config_path,
                json.dumps({**config.public(), "token": config.token}, indent=2),
            )
            return config

    def repo(self, info: dict[str, Any] | None = None) -> str | None:
        """The repository updates come from: the setting, else what the image was built from."""
        return self.config().repo or (info or build_info()).get("repo")

    # -- status ----------------------------------------------------------------

    def last_check(self) -> dict[str, Any]:
        try:
            data = json.loads(self._status_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def status(self) -> dict[str, Any]:
        info = build_info()
        check = self.last_check()
        config = self.config()
        web = dict(check.get("web") or {})
        # A check made before the running build changed (an update) is re-judged.
        head, running = web.get("head"), info.get("commit")
        if head and running:
            if web.get("checked_commit") != running:
                # Checked against an earlier build (the server was updated since).
                web["relation"] = "identical" if head == running else None
                web.pop("commits", None)
                web.pop("ahead_by", None)
            web["update_available"] = head != running and web.get("relation") not in {
                "behind",
                "identical",
            }
        engine = dict(check.get("engine") or {})
        if engine.get("latest_version"):
            engine["update_available"] = version_key(engine["latest_version"]) > version_key(
                info.get("engine_version")
            )
        return {
            "running": info,
            "config": {**config.public(), "repo": self.repo(info)},
            "checked_at": check.get("checked_at"),
            "errors": check.get("errors") or [],
            "web": web,
            "engine": engine,
        }

    def update_available(self) -> bool:
        status = self.status()
        return bool(status["web"].get("update_available"))

    def check(self) -> dict[str, Any]:
        """Ask GitHub now. Only one check runs at a time; a second caller waits for it."""
        with self._check_lock:
            result = self._check()
            self.dir.mkdir(parents=True, exist_ok=True)
            tmp = self._status_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(result, indent=2), encoding="utf-8")
            tmp.replace(self._status_path)
        return self.status()

    def _check(self) -> dict[str, Any]:
        info = build_info()
        config = self.config()
        errors: list[str] = []
        engine: dict[str, Any] = {}
        try:
            release = json.loads(
                self._get(f"https://api.github.com/repos/{UPSTREAM_REPO}/releases/latest")
            )
            tag = str(release.get("tag_name") or "")
            engine = {
                "latest": tag,
                "latest_version": tag.lstrip("v"),
                "published_at": release.get("published_at"),
                "url": release.get("html_url"),
            }
        except (CheckError, json.JSONDecodeError, AttributeError) as exc:
            errors.append(f"Engine release: {exc}")

        web: dict[str, Any] = {}
        repo = self.repo(info)
        if not repo:
            errors.append("No repository to update from: set it below.")
        else:
            web = {"repo": repo, "branch": config.branch, "checked_commit": info.get("commit")}
            try:
                web["head"] = self._remote_head(repo, config.branch, config.token)
            except CheckError as exc:
                errors.append(f"Repository: {exc}")
            slug = github_slug(repo)
            head = web.get("head")
            running = info.get("commit")
            if slug and head:
                self._compare(web, slug, running, head, config.token, errors)
                with contextlib.suppress(CheckError, UnicodeDecodeError):
                    raw = self._get(
                        f"https://raw.githubusercontent.com/{slug}/{head}/pyproject.toml",
                        config.token,
                        accept="text/plain",
                    ).decode("utf-8")
                    match = re.search(r'^version\s*=\s*"([^"]+)"', raw, re.MULTILINE)
                    if match:
                        web["engine_version"] = match.group(1)
            if head:
                web["update_available"] = head != running and web.get("relation") not in {
                    "behind",
                    "identical",
                }
        if engine.get("latest_version") and web.get("engine_version"):
            engine["in_repo"] = version_key(web["engine_version"]) >= version_key(
                engine["latest_version"]
            )
        return {
            "checked_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "errors": errors,
            "engine": engine,
            "web": web,
        }

    def _compare(
        self,
        web: dict[str, Any],
        slug: str,
        running: str | None,
        head: str,
        token: str | None,
        errors: list[str],
    ) -> None:
        if not running:
            return
        if running == head:
            web["relation"], web["ahead_by"], web["commits"] = "identical", 0, []
            return
        try:
            data = json.loads(
                self._get(f"https://api.github.com/repos/{slug}/compare/{running}...{head}", token)
            )
        except CheckError as exc:
            # The running commit is not in that repository (a local build).
            errors.append(f"Compare: {exc}")
            return
        except json.JSONDecodeError:
            return
        web["relation"] = data.get("status")  # ahead / behind / diverged / identical
        web["ahead_by"] = data.get("ahead_by")
        commits = data.get("commits") if isinstance(data.get("commits"), list) else []
        web["commits"] = [
            {
                "sha": str(c.get("sha", ""))[:12],
                "title": str((c.get("commit") or {}).get("message", "")).split("\n", 1)[0][:200],
                "date": ((c.get("commit") or {}).get("committer") or {}).get("date"),
            }
            for c in reversed(commits[-30:])
        ]

    # -- background ------------------------------------------------------------

    def start(self, interval: float = CHECK_INTERVAL_SECONDS) -> None:
        if self._thread is not None:
            return

        def loop() -> None:
            # A moment after start-up, then on the interval; the last check's
            # time survives restarts so a crash loop does not hammer GitHub.
            self._stop.wait(30)
            while not self._stop.is_set():
                if self.config().mode != "off":
                    try:
                        if self._due(interval):
                            self.check()
                        if self.on_tick is not None:
                            self.on_tick(self.status())
                    except Exception:
                        logger.exception("version check failed")
                self._stop.wait(min(interval, 600))

        self._thread = threading.Thread(target=loop, name="strix-web-versions", daemon=True)
        self._thread.start()

    def _due(self, interval: float) -> bool:
        checked = self.last_check().get("checked_at")
        if not checked:
            return True
        try:
            age = time.time() - datetime.fromisoformat(checked).timestamp()
        except ValueError:
            return True
        return age >= interval

    def stop(self) -> None:
        self._stop.set()


def main(argv: list[str] | None = None) -> int:
    """``python -m strix.interface.web.versions --write-build-info PATH COMMIT REPO``."""
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) >= 2 and args[0] == "--write-build-info":
        commit = args[2] if len(args) > 2 else ""
        repo = args[3] if len(args) > 3 else ""
        info = write_build_info(Path(args[1]), commit, repo)
        print(json.dumps(info))  # noqa: T201
        return 0
    print("usage: --write-build-info PATH [COMMIT] [REPO]", file=sys.stderr)  # noqa: T201
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
