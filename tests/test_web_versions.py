"""Settings -> Version: the version check, the updater and its helper."""

# The helper tests drive real git (from PATH) on throwaway repositories.
# ruff: noqa: S603, S607

from __future__ import annotations

import json
import os
import stat
import subprocess
import threading
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import update_helper, updater, versions
from strix.interface.web.jobs import JobManager
from strix.interface.web.updater import Deployment, ScansActive, UpdateError, Updater
from strix.interface.web.versions import CheckError, VersionService, normalize_repo


if TYPE_CHECKING:
    from pathlib import Path


RUNNING = "a" * 40
HEAD = "b" * 40
TOKEN = "ghp_" + "x" * 36


@pytest.fixture
def built(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    info = tmp_path / "BUILD_INFO.json"
    info.write_text(json.dumps({"commit": RUNNING, "repo": "git@github.com:someone/strix-web.git"}))
    monkeypatch.setenv("STRIX_WEB_BUILD_INFO", str(info))
    return info


class FakeGitHub:
    def __init__(self, *, offline: bool = False) -> None:
        self.offline = offline
        self.calls: list[tuple[str, str | None]] = []

    def get(self, url: str, token: str | None = None, *, accept: str = "") -> bytes:
        del accept
        self.calls.append((url, token))
        if self.offline:
            raise CheckError("api.github.com is unreachable")
        if url.endswith("/repos/usestrix/strix/releases/latest"):
            return json.dumps(
                {"tag_name": "v1.9.0", "published_at": "2026-12-01T00:00:00Z", "html_url": "u"}
            ).encode()
        if "/compare/" in url:
            return json.dumps(
                {
                    "status": "ahead",
                    "ahead_by": 2,
                    "commits": [
                        {"sha": "c" * 40, "commit": {"message": "First\n\nbody"}},
                        {"sha": "d" * 40, "commit": {"message": "Second"}},
                    ],
                }
            ).encode()
        if url.endswith("/pyproject.toml"):
            return b'[project]\nname = "strix-agent"\nversion = "1.8.0"\n'
        raise CheckError("HTTP 404")

    def head(self, repo: str, branch: str, token: str | None) -> str:
        self.calls.append((f"ls-remote {repo} {branch}", token))
        if self.offline:
            raise CheckError("cannot read")
        return HEAD


def test_repositories_are_normalized() -> None:
    https = "https://github.com/o/r"
    assert normalize_repo("git@github.com:o/r.git") == https
    assert normalize_repo("ssh://git@github.com/o/r.git") == https
    assert normalize_repo("https://github.com/o/r.git") == https
    assert normalize_repo("o/r") == https
    assert normalize_repo("https://git.example.com/team/strix-web") == (
        "https://git.example.com/team/strix-web"
    )
    assert normalize_repo("https://user:secret@github.com/o/r") is None
    assert normalize_repo("file:///etc") is None
    assert normalize_repo("--upload-pack=x") is None


def test_a_newer_commit_and_engine_release_are_reported(tmp_path: Path, built: Path) -> None:
    gh = FakeGitHub()
    service = VersionService(tmp_path, get=gh.get, remote_head=gh.head)
    status = service.check()
    assert status["running"]["commit"] == RUNNING
    assert status["config"]["repo"] == "https://github.com/someone/strix-web"
    web = status["web"]
    assert (web["head"], web["relation"], web["ahead_by"]) == (HEAD, "ahead", 2)
    assert web["update_available"] is True
    assert [c["title"] for c in web["commits"]] == ["Second", "First"]
    engine = status["engine"]
    assert engine["latest"] == "v1.9.0"
    assert engine["in_repo"] is False  # the fork is still on 1.8.0
    assert status["errors"] == []
    # Only public repository names and commit ids went out.
    assert all("someone/strix-web" in u or "usestrix/strix" in u for u, _ in gh.calls)

    # After an update to that head, the same check no longer offers it.
    built.write_text(json.dumps({"commit": HEAD, "repo": "https://github.com/someone/strix-web"}))
    again = service.status()
    assert again["web"]["update_available"] is False
    assert "commits" not in again["web"]


@pytest.mark.usefixtures("built")
def test_offline_checks_fail_softly(tmp_path: Path) -> None:
    gh = FakeGitHub(offline=True)
    status = VersionService(tmp_path, get=gh.get, remote_head=gh.head).check()
    assert status["web"].get("update_available") is None
    assert len(status["errors"]) == 2
    assert status["checked_at"]


@pytest.mark.usefixtures("built")
def test_the_token_is_stored_privately_and_sent_only_for_the_repository(tmp_path: Path) -> None:
    gh = FakeGitHub()
    service = VersionService(tmp_path, get=gh.get, remote_head=gh.head)
    service.save_config({"token": TOKEN, "mode": "auto", "branch": "main"})
    path = tmp_path / ".web" / "update" / "config.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    status = service.check()
    assert TOKEN not in json.dumps(status)
    assert status["config"]["token_set"] is True
    for url, token in gh.calls:
        assert (token == TOKEN) == ("someone/strix-web" in url), url
    # git gets it as a header through its environment, never on the command line,
    # and this process's own environment (inherited by scans) never holds it.
    env = versions.git_env(TOKEN)
    assert TOKEN not in json.dumps(env.get("GIT_CONFIG_VALUE_0"))  # base64 inside a header
    assert not any(TOKEN in v for v in os.environ.values())
    # Saving without a token keeps it; an empty one clears it.
    service.save_config({"mode": "check"})
    assert service.config().token == TOKEN
    service.save_config({"token": ""})
    assert service.config().token is None
    with pytest.raises(ValueError, match="mode"):
        service.save_config({"mode": "sometimes"})
    with pytest.raises(ValueError, match="repository"):
        service.save_config({"repo": "file:///etc/passwd"})


# -- updater -----------------------------------------------------------------------


@pytest.fixture
def deployment(tmp_path: Path) -> Deployment:
    return Deployment(
        container="c" * 64,
        image="sha256:" + "e" * 64,
        project="web",
        service="strix-web",
        working_dir=str(tmp_path / "checkout" / "deploy" / "web"),
        config_files=[str(tmp_path / "checkout" / "deploy" / "web" / "docker-compose.yml")],
        checkout=str(tmp_path / "checkout"),
        socket="/var/run/docker.sock",
        data_dir=str(tmp_path),
    )


def _updater(
    tmp_path: Path, deployment: Deployment, monkeypatch: pytest.MonkeyPatch
) -> tuple[Updater, JobManager, list[tuple[Any, ...]]]:
    jobs = JobManager(tmp_path)
    service = VersionService(tmp_path, get=FakeGitHub().get, remote_head=FakeGitHub().head)
    up = Updater(tmp_path, jobs, service)
    monkeypatch.setattr(up, "locate", lambda: deployment)
    calls: list[tuple[Any, ...]] = []

    def docker(*args: str, **_: Any) -> str:
        calls.append(args)
        return "f" * 64 + "\n"

    monkeypatch.setattr(updater, "_docker", docker)
    return up, jobs, calls


@pytest.mark.usefixtures("built")
def test_update_refuses_while_scans_run_unless_told_to_stop_them(
    tmp_path: Path, deployment: Deployment, monkeypatch: pytest.MonkeyPatch
) -> None:
    up, jobs, calls = _updater(tmp_path, deployment, monkeypatch)
    up.versions.save_config({"token": TOKEN})
    stopped: list[str] = []
    monkeypatch.setattr(jobs, "active_jobs", lambda: ["scan-1"])
    monkeypatch.setattr(jobs, "stop", lambda name: stopped.append(name) or True)
    with pytest.raises(ScansActive) as refused:
        up.start()
    assert refused.value.names == ["scan-1"]
    assert calls == []

    record = up.start(stop_scans=True)
    assert stopped == ["scan-1"]
    assert record["state"] == "running"
    assert record["from"] == RUNNING
    [run] = calls
    assert run[:3] == ("run", "-d", "--rm")
    assert deployment.image in run
    assert f"{deployment.checkout}:{deployment.checkout}" in run
    # The token travels in a private file the helper deletes, not in argv or env.
    assert not any(TOKEN in a for a in run)
    spec_path = tmp_path / ".web" / "update" / "spec.json"
    assert stat.S_IMODE(spec_path.stat().st_mode) == 0o600
    spec = json.loads(spec_path.read_text())
    assert spec["token"] == TOKEN
    assert spec["repo"] == "https://github.com/someone/strix-web"
    # One update at a time.
    with pytest.raises(UpdateError, match="already running"):
        up.start(stop_scans=True)
    assert up.status()["busy"] is True


@pytest.mark.usefixtures("built")
def test_the_updater_explains_when_it_cannot_run(tmp_path: Path) -> None:
    up = Updater(tmp_path, JobManager(tmp_path), VersionService(tmp_path))
    status = up.status()
    assert status["available"] is False
    assert status["reason"]


@pytest.mark.usefixtures("built")
def test_auto_update_waits_for_the_night_and_an_idle_server(
    tmp_path: Path, deployment: Deployment, monkeypatch: pytest.MonkeyPatch
) -> None:
    up, jobs, calls = _updater(tmp_path, deployment, monkeypatch)
    status = {"config": {"mode": "auto"}, "web": {"update_available": True, "head": HEAD}}
    monkeypatch.setattr(updater, "_local_hour", lambda: 14)
    up.maybe_auto(status)
    assert calls == []  # daytime
    monkeypatch.setattr(updater, "_local_hour", lambda: 4)
    monkeypatch.setattr(jobs, "active_jobs", lambda: ["busy"])
    up.maybe_auto(status)
    assert calls == []  # a scan is running
    monkeypatch.setattr(jobs, "active_jobs", list)
    monkeypatch.setattr(up, "_launch", lambda *a: calls.append(("launch", a[4])) or {})
    up.maybe_auto(status)
    assert calls == [("launch", "automatic")]
    up.maybe_auto({**status, "config": {"mode": "check"}})
    assert len(calls) == 1


def test_only_the_containers_own_mounts_identify_it() -> None:
    mine, other = "1" * 64, "2" * 64
    host_view = [
        f"50 30 0:47 / /var/lib/docker/containers/{other}/mounts/shm rw - tmpfs shm rw",
    ]
    assert updater.container_id_from_mountinfo(host_view) is None
    inside = [
        *host_view,
        f"60 40 8:1 /var/lib/docker/containers/{mine}/hostname /etc/hostname rw - ext4 /dev/sda1",
    ]
    assert updater.container_id_from_mountinfo(inside) == mine


# -- the helper, against real git ------------------------------------------------


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
        cwd=cwd, check=True, capture_output=True, text=True,
    ).stdout.strip()  # fmt: skip


@pytest.fixture
def repos(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
    work = tmp_path / "work"
    subprocess.run(["git", "clone", "-q", str(origin), str(work)], check=True)
    (work / "deploy" / "web").mkdir(parents=True)
    (work / "deploy" / "web" / "docker-compose.yml").write_text("services: {}\n")
    (work / "app.txt").write_text("v1\n")
    _git(work, "add", ".")
    _git(work, "commit", "-qm", "v1")
    _git(work, "push", "-q", "origin", "HEAD:main")
    checkout = tmp_path / "checkout"
    subprocess.run(["git", "clone", "-q", str(origin), str(checkout)], check=True)
    (work / "app.txt").write_text("v2\n")
    _git(work, "commit", "-qam", "v2")
    _git(work, "push", "-q", "origin", "HEAD:main")
    # A fake docker CLI that records what compose was asked to do.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    record = tmp_path / "docker-calls.txt"
    fake = bin_dir / "docker"
    fake.write_text(
        f'#!/bin/sh\necho "$STRIX_WEB_COMMIT $*" >> {record}\n'
        '[ -n "$FAIL_BUILD" ] && case "$*" in *" build "*) exit 3;; esac\n'
        "exit 0\n"
    )
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    update_dir = tmp_path / "update"
    update_dir.mkdir()
    (update_dir / "lock").write_text("")
    (update_dir / "last.json").write_text(json.dumps({"state": "running", "from": "x"}))
    spec = {
        "repo": str(origin),
        "branch": "main",
        "token": None,
        "checkout": str(checkout),
        "project": "web",
        "service": "strix-web",
        "working_dir": str(checkout / "deploy" / "web"),
        "config_files": [str(checkout / "deploy" / "web" / "docker-compose.yml")],
        "update_dir": str(update_dir),
    }
    return {"checkout": checkout, "work": work, "spec": spec, "record": record, "dir": update_dir}


def _run_helper(repos: dict[str, Any]) -> dict[str, Any]:
    spec_path = repos["dir"] / "spec.json"
    spec_path.write_text(json.dumps(repos["spec"]))
    code = update_helper.main([str(spec_path)])
    assert not spec_path.exists()
    assert not (repos["dir"] / "lock").exists()
    result = json.loads((repos["dir"] / "last.json").read_text())
    result["code"] = code
    return result


def test_the_helper_fast_forwards_then_rebuilds(repos: dict[str, Any]) -> None:
    result = _run_helper(repos)
    head = _git(repos["work"], "rev-parse", "HEAD")
    assert (result["code"], result["state"], result["to"]) == (0, "ok", head)
    assert (repos["checkout"] / "app.txt").read_text() == "v2\n"
    calls = repos["record"].read_text().splitlines()
    assert calls[0].startswith(f"{head} compose -p web --project-directory ")
    assert calls[0].endswith("build strix-web")
    assert calls[1].endswith("up -d --no-build strix-web")
    assert "FAILED" not in (repos["dir"] / "last.log").read_text()


def test_the_helper_leaves_a_modified_checkout_alone(repos: dict[str, Any]) -> None:
    (repos["checkout"] / "app.txt").write_text("my local edit\n")
    result = _run_helper(repos)
    assert (result["code"], result["state"]) == (1, "failed")
    assert "local changes" in result["error"]
    assert (repos["checkout"] / "app.txt").read_text() == "my local edit\n"
    assert not repos["record"].exists()


def test_the_helper_refuses_a_diverged_checkout(repos: dict[str, Any]) -> None:
    (repos["checkout"] / "mine.txt").write_text("x\n")
    _git(repos["checkout"], "add", ".")
    _git(repos["checkout"], "commit", "-qm", "local commit")
    result = _run_helper(repos)
    assert result["state"] == "failed"
    assert "fast-forwarded" in result["error"]
    assert not repos["record"].exists()


def test_a_failed_build_keeps_the_running_container(
    repos: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAIL_BUILD", "1")
    result = _run_helper(repos)
    assert (result["state"], result["step"]) == ("failed", "build")
    calls = repos["record"].read_text().splitlines()
    assert len(calls) == 1  # built, never restarted


# -- a server run from the checkout itself -------------------------------------


def _helper(repos: dict[str, Any]) -> tuple[update_helper.Helper, Any]:
    log = (repos["dir"] / "last.log").open("a", encoding="utf-8")
    return update_helper.Helper(repos["spec"], log), log


def test_a_checkout_install_pulls_then_restarts(repos: dict[str, Any], tmp_path: Path) -> None:
    helper, log = _helper(repos)
    with log:
        assert helper.update_checkout(tmp_path / "elsewhere-venv") is True
    result = json.loads((repos["dir"] / "last.json").read_text())
    assert (result["state"], result["step"]) == ("ok", "restart")
    assert (repos["checkout"] / "app.txt").read_text() == "v2\n"
    assert not repos["record"].exists()  # no docker involved
    helper, log = _helper(repos)
    with log:
        assert helper.update_checkout(tmp_path / "elsewhere-venv") is False  # up to date


def test_a_checkout_install_puts_code_back_when_dependencies_cannot_be_installed(
    repos: dict[str, Any], tmp_path: Path
) -> None:
    (repos["work"] / "uv.lock").write_text("changed\n")
    _git(repos["work"], "add", ".")
    _git(repos["work"], "commit", "-qm", "deps")
    _git(repos["work"], "push", "-q", "origin", "HEAD:main")
    before = _git(repos["checkout"], "rev-parse", "HEAD")
    helper, log = _helper(repos)
    with log, pytest.raises(update_helper.StepError, match="dependencies changed"):
        helper.update_checkout(tmp_path / "not-the-checkout-venv")
    assert _git(repos["checkout"], "rev-parse", "HEAD") == before
    assert (repos["checkout"] / "app.txt").read_text() == "v1\n"


@pytest.mark.usefixtures("built")
def test_the_updater_updates_a_checkout_in_place(
    repos: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(updater, "own_container_id", lambda: None)
    monkeypatch.setattr(updater, "checkout_root", lambda: repos["checkout"])
    data = tmp_path / "data"
    up = Updater(data, JobManager(data), VersionService(data))
    assert up.status()["available"] is False  # cannot restart itself
    restarted: list[bool] = []
    up.restart = lambda: restarted.append(True)
    assert up.status() | {"busy": False, "last": None} == {
        "available": True,
        "mode": "checkout",
        "checkout": str(repos["checkout"]),
        "busy": False,
        "last": None,
    }
    monkeypatch.setattr(up.versions, "repo", lambda: repos["spec"]["repo"])
    record = up.start()
    assert record["state"] == "running"
    for thread in [t for t in threading.enumerate() if t.name == "strix-web-update"]:
        thread.join(30)
    assert restarted == [True]
    assert up.last()["state"] == "ok"
    assert up.busy() is False
    assert (repos["checkout"] / "app.txt").read_text() == "v2\n"
