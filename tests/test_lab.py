"""Tests for the open-source research lab (strix.interface.web.lab*)."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
import yaml

from strix.interface.web import lab_advisory
from strix.interface.web.auth import WebAuth
from strix.interface.web.jobs import JobManager
from strix.interface.web.lab import Lab
from strix.interface.web.lab_deploy import (
    DeployRefusedError,
    image_compose,
    pick_port,
    run_command,
    sanitize_compose,
)
from strix.interface.web.lab_projects import LabError, check_ref, normalize_repo_url
from strix.interface.web.lab_watch import looks_like_security_fix
from strix.interface.web.server import WebState, serve_in_thread
from tests.test_web import PASSWORD, Client


if TYPE_CHECKING:
    from collections.abc import Iterator


# -- compose sanitizer ------------------------------------------------------------


def _sanitize(doc: dict[str, Any], tree: Path, entry: str | None = "web") -> dict[str, Any]:
    clean, _ = sanitize_compose(
        doc, tree=tree, project_id="demo-ab12", slot="patched", entry_service=entry,
        network="strixlab-demo-ab12",
    )  # fmt: skip
    return clean


def test_sanitizer_refuses_what_reaches_the_host(tmp_path: Path) -> None:
    doc = {
        "name": "strixlab-demo-ab12-patched",
        "services": {
            "web": {
                "image": "app",
                "privileged": True,
                "cap_add": ["SYS_ADMIN", "NET_BIND_SERVICE"],
                "volumes": [
                    {"type": "bind", "source": "/var/run/docker.sock", "target": "/s"},
                    {"type": "bind", "source": "/etc", "target": "/host-etc"},
                ],
            },
            "agent": {"image": "x", "network_mode": "host", "pid": "host"},
        },
        "volumes": {"data": {"external": True}},
    }
    with pytest.raises(DeployRefusedError) as excinfo:
        _sanitize(doc, tmp_path)
    reasons = " | ".join(excinfo.value.reasons)
    for expected in ("privileged", "SYS_ADMIN", "Docker socket", "/etc", "network_mode: host",
                     "pid namespace", "external"):  # fmt: skip
        assert expected in reasons, (expected, reasons)
    assert "NET_BIND_SERVICE" not in reasons


def test_sanitizer_strips_ports_and_puts_the_entry_on_the_lab_network(tmp_path: Path) -> None:
    (tmp_path / "data").mkdir()
    doc = {
        "name": "strixlab-demo-ab12-patched",
        "services": {
            "web": {
                "image": "app",
                "container_name": "fixed",
                "ports": [{"target": 80, "published": "8080"}],
                "volumes": [{"type": "bind", "source": str(tmp_path / "data"), "target": "/d"}],
                "networks": {"default": None},
            },
            "db": {"image": "postgres", "ports": [{"target": 5432, "published": "5432"}]},
        },
        "networks": {"default": {"name": "strixlab-demo-ab12-patched_default"}},
        "volumes": {"pg": {"name": "strixlab-demo-ab12-patched_pg"}},
    }
    clean = _sanitize(doc, tmp_path)
    web, db = clean["services"]["web"], clean["services"]["db"]
    assert "ports" not in web and "ports" not in db and "container_name" not in web
    assert web["networks"]["strixlab"] == {"aliases": ["patched.demo-ab12.lab"]}
    assert "strixlab" not in (db.get("networks") or {})
    assert clean["networks"]["strixlab"] == {"external": True, "name": "strixlab-demo-ab12"}
    assert "name" not in clean["networks"]["default"] and "name" not in clean["volumes"]["pg"]
    assert web["mem_limit"] and web["labels"]["strix.lab.slot"] == "patched"


def test_sanitizer_refuses_build_contexts_outside_the_repository(tmp_path: Path) -> None:
    doc = {"services": {"web": {"build": {"context": "/", "network": "host"}}}}
    with pytest.raises(DeployRefusedError) as excinfo:
        _sanitize(doc, tmp_path)
    assert any("outside the repository" in r for r in excinfo.value.reasons)
    assert any("host networking" in r for r in excinfo.value.reasons)


def test_image_mode_goes_through_the_same_sanitizer(tmp_path: Path) -> None:
    clean = _sanitize(image_compose("nginx:alpine", {"A": "1"}), tmp_path, entry="app")
    app = clean["services"]["app"]
    assert app["image"] == "nginx:alpine" and app["environment"] == {"A": "1"}
    assert app["networks"]["strixlab"]["aliases"] == ["patched.demo-ab12.lab"]


# -- validation and advisories -------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    ["file:///etc", "ext::sh -c id", "http://github.com/a/b", "https://u:p@github.com/a/b",
     "-uhttps://x", "https://github.com/onlyone", "/srv/not-allowed"],
)  # fmt: skip
def test_repository_urls_must_be_plain_https(url: str) -> None:
    with pytest.raises(LabError):
        normalize_repo_url(url, allow_local=False)


def test_repository_urls_are_normalized() -> None:
    assert normalize_repo_url("https://GitHub.com/o/r.git/", allow_local=False) == (
        "https://github.com/o/r"
    )


@pytest.mark.parametrize("ref", ["-x", "--upload-pack=sh", "a..b", "a b", ""])
def test_refs_are_validated(ref: str) -> None:
    with pytest.raises(LabError):
        check_ref(ref)


_OSV = {
    "id": "GHSA-abcd-efgh-ijkm",
    "summary": "Path traversal in upload",
    "details": "An attacker can write files outside the upload directory.",
    "aliases": ["CVE-2026-1234"],
    "database_specific": {"cwe_ids": ["CWE-22"]},
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L"}],
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "demo"},
            "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.3"}]},
                {
                    "type": "GIT",
                    "repo": "https://github.com/acme/demo.git",
                    "events": [{"introduced": "0"}, {"fixed": "a" * 40}],
                },
            ],
        }
    ],
    "references": [
        {"type": "FIX", "url": "https://github.com/acme/demo/commit/" + "b" * 40},
        {"type": "WEB", "url": "https://example.com/blog"},
    ],
}


def test_osv_record_yields_fix_commits() -> None:
    described = lab_advisory.describe_osv(_OSV)
    assert [f["sha"] for f in described["fixes"]] == ["a" * 40, "b" * 40]
    assert {f["repo_url"] for f in described["fixes"]} == {"https://github.com/acme/demo"}
    assert described["cwes"] == ["CWE-22"] and described["aliases"] == ["CVE-2026-1234"]


def test_cve_without_osv_entry_is_found_through_its_ghsa() -> None:
    calls: list[str] = []

    def fetch(url: str) -> Any:
        calls.append(url)
        if "api.github.com" in url:
            return [{"ghsa_id": "GHSA-abcd-efgh-ijkm"}]
        if url.endswith("CVE-2026-1234"):
            return None
        return _OSV

    described = lab_advisory.resolve("cve-2026-1234", fetch=fetch)
    assert described["id"] == "GHSA-abcd-efgh-ijkm"
    assert any("cve_id=CVE-2026-1234" in c for c in calls)


def test_commit_and_pull_request_links() -> None:
    commit = lab_advisory.resolve("https://github.com/acme/demo/commit/" + "c" * 40)
    assert commit["fixes"] == [{"repo_url": "https://github.com/acme/demo", "sha": "c" * 40}]
    with pytest.raises(LabError, match="merge commit"):
        lab_advisory.resolve("https://github.com/acme/demo/pull/12")


def test_security_fix_heuristic() -> None:
    fix = {"subject": "Fix path traversal in upload handler", "files": ["app/upload.py"]}
    docs = {"subject": "Security: update SECURITY.md", "files": ["SECURITY.md", "docs/x.md"]}
    plain = {"subject": "Add dark mode", "files": ["app/ui.py"]}
    assert looks_like_security_fix(fix)
    assert not looks_like_security_fix(docs)
    assert not looks_like_security_fix(plain)


# -- the lab end to end (local repository, fake docker, fake strix) --------------------

_FAKE_SCAN = r"""
import json, os, signal, sys, time, pathlib
resume = [a.split("=", 1)[1] for a in sys.argv if a.startswith("--resume=")]
name = os.environ.get("STRIX_RUN_NAME") or resume[0]
run = pathlib.Path("strix_runs") / name
run.mkdir(parents=True, exist_ok=True)
(run / "run.json").write_text(json.dumps({"run_name": name, "status": "running",
    "end_time": None, "llm_usage": {"cost": 1.5}}))
record = {"argv": sys.argv[1:], "network": os.environ.get("STRIX_DOCKER_SANDBOX_NETWORK")}
calls = pathlib.Path("scans") / f"{name}-{len(resume)}-{time.time_ns()}.json"
calls.parent.mkdir(exist_ok=True)
calls.write_text(json.dumps(record))
def stop(*_):
    (run / "run.json").write_text(json.dumps({"run_name": name, "status": "interrupted",
        "end_time": "x", "llm_usage": {"cost": 1.5}}))
    sys.exit(1)
signal.signal(signal.SIGINT, stop)
time.sleep(float(os.environ.get("FAKE_SCAN_SECONDS", "60")))
"""


class FakeDocker:
    """Answers the docker CLI calls the lab makes; records every call."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.networks: set[str] = set()
        self.envs: list[dict[str, str] | None] = []
        # Images "on Docker Hub" by their declared ports; pulling makes them local.
        self.registry: dict[str, dict[str, Any]] = {}
        self.local: set[str] = set()
        self.probes: list[list[str]] = []
        self.answers = True

    def __call__(  # noqa: PLR0911
        self, argv: list[str], timeout: int, env: dict[str, str] | None, log: Path | None
    ) -> tuple[int, str]:
        del timeout
        self.calls.append(argv)
        if log is not None:
            with log.open("a") as handle:
                handle.write("fake docker " + " ".join(argv[1:4]) + "\n")
        if argv[1:3] == ["network", "inspect"]:
            return (0, "[]") if argv[3] in self.networks else (1, "No such network")
        if argv[1:3] == ["network", "create"]:
            self.networks.add(argv[-1])
            return 0, ""
        if argv[1:3] == ["image", "inspect"]:
            image = argv[-1]
            if image in self.local:
                return 0, json.dumps(self.registry[image]) + "\n"
            return 1, f"Error: No such image: {image}"
        if argv[1] == "pull":
            if argv[-1] in self.registry:
                self.local.add(argv[-1])
                return 0, ""
            return 1, "pull access denied"
        if argv[1] == "run" and "nc -z" in " ".join(argv):
            self.probes.append(argv)
            return (0, "") if self.answers else (1, "")
        if "config" in argv:
            self.envs.append(env)
            path = Path(argv[argv.index("-f") + 1])
            doc = yaml.safe_load(path.read_text())
            doc["name"] = argv[argv.index("-p") + 1]
            return 0, json.dumps(doc)
        if "ps" in argv:
            return 0, json.dumps({"Service": "web", "State": "running"}) + "\n"
        return 0, ""


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), *args],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _commit(repo: Path, files: dict[str, str], message: str) -> str:
    for name, content in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", message)
    return _git(repo, "rev-parse", "HEAD")


@pytest.fixture
def upstream(tmp_path: Path) -> Path:
    repo = tmp_path / "upstream"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    compose = {
        "services": {
            "web": {"image": "nginx:alpine", "ports": ["8080:80"]},
            "db": {"image": "postgres:16"},
        }
    }
    _commit(repo, {"docker-compose.yml": yaml.safe_dump(compose), "app/upload.py": "v1\n"},
            "initial")  # fmt: skip
    return repo


@pytest.fixture
def lab_web(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[Client, WebState, FakeDocker]]:
    # WebState exports its custom skills dir. Setting it first makes monkeypatch
    # restore the variable (to unset) afterwards; delenv alone records nothing.
    monkeypatch.setenv("STRIX_SKILLS_DIR", "")
    monkeypatch.delenv("STRIX_SKILLS_DIR")
    monkeypatch.setenv("STRIX_MCP_CONFIG", str(tmp_path / "mcp-servers.json"))
    monkeypatch.setenv("STRIX_LAB_MIN_FREE_GB", "0")
    monkeypatch.setenv("FAKE_SCAN_SECONDS", "60")
    monkeypatch.setenv("LLM_API_KEY", "server-secret")
    script = tmp_path / "fake_scan.py"
    script.write_text(_FAKE_SCAN, encoding="utf-8")
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    jobs = JobManager(data_dir, strix_command=[sys.executable, str(script)])
    docker = FakeDocker()
    lab = Lab(data_dir, jobs, runner=docker, allow_local_repos=True, advisory_fetch=lambda _: None)
    state = WebState(
        data_dir=data_dir, auth=WebAuth(secret=b"s" * 48, password=PASSWORD), jobs=jobs, lab=lab
    )
    httpd, url = serve_in_thread(state)
    client = Client(url)
    client.login()
    try:
        yield client, state, docker
    finally:
        jobs.shutdown()
        httpd.shutdown()
        httpd.server_close()


def _wait(predicate: Any, timeout: float = 15.0) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.1)
    raise AssertionError("condition not met in time")


def _scans(state: WebState) -> list[dict[str, Any]]:
    folder = state.data_dir / "scans"
    if not folder.is_dir():
        return []
    files = sorted(folder.glob("*.json"), key=lambda p: p.stat().st_mtime_ns)
    return [json.loads(p.read_text()) for p in files]


def _add_project(client: Client, upstream: Path, **deploy: Any) -> str:
    status, payload = client.post("/api/lab/projects/create", {"repo_url": str(upstream)})
    assert status == 200, payload
    project_id = payload["project"]["id"]
    _wait(lambda: client.get(f"/api/lab/project?id={project_id}")[1]["project"]["state"] == "ready")
    if deploy:
        status, payload = client.post(
            "/api/lab/projects/update", {"id": project_id, "deploy": deploy}
        )
        assert status == 200, payload
    return project_id


def test_project_clone_refs_and_compose_detection(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    client, _, _ = lab_web
    project_id = _add_project(client, upstream)
    status, refs = client.get(f"/api/lab/refs?id={project_id}")
    assert status == 200 and refs["default_branch"] == "main"
    assert [b["name"] for b in refs["branches"]] == ["main"]
    status, found = client.get(f"/api/lab/compose?id={project_id}")
    assert status == 200, found
    (candidate,) = found["candidates"]
    assert candidate["file"] == "docker-compose.yml"
    web = next(s for s in candidate["services"] if s["name"] == "web")
    assert web["ports"] == [80]
    # The same repository cannot be added twice.
    status, payload = client.post("/api/lab/projects/create", {"repo_url": str(upstream)})
    assert status == 400 and "already" in payload["error"]


def test_one_day_deploys_both_versions_then_starts_the_scan(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    client, state, docker = lab_web
    fix = _commit(upstream, {"app/upload.py": "v2 checks paths\n"}, "Fix path traversal")
    project_id = _add_project(
        client, upstream, mode="compose", compose_file="docker-compose.yml",
        entry_service="web", port=80, env="ADMIN_PASSWORD=lab",
    )  # fmt: skip
    status, payload = client.post(
        "/api/lab/launch",
        {"id": project_id, "kind": "one_day", "fix": fix, "max_budget_usd": 3,
         "advisory": {"id": "GHSA-abcd-efgh-ijkm", "summary": "Traversal", "cwes": ["CWE-22"]}},
    )  # fmt: skip
    assert status == 200, payload
    run = payload["run"]
    scan = _wait(lambda: _scans(state))[0]
    argv = scan["argv"]
    assert scan["network"] == f"strixlab-{project_id}"
    assert f"--target=http://patched.{project_id}.lab:80" in argv
    assert f"--target=http://vulnerable.{project_id}.lab:80" in argv
    trees = [a for a in argv if a.startswith("--target=/")]
    assert len(trees) == 2 and all(Path(t.split("=", 1)[1]).is_dir() for t in trees)
    assert "--skills=research/one_day" in argv and "--scope-mode=full" in argv
    instruction = next(a for a in argv if a.startswith("--instruction="))
    assert "GHSA-abcd-efgh-ijkm" in instruction and "+v2 checks paths" in instruction
    # Both versions went up through the sanitized file, nothing was published,
    # and compose never saw the server's own secrets.
    ups = [c for c in docker.calls if "up" in c]
    assert len(ups) == 2
    for env in docker.envs:
        assert env == {"ADMIN_PASSWORD": "lab"}
    compose = json.loads(
        (state.data_dir / ".web/lab/deploy" / f"{project_id}-patched.compose.json").read_text()
    )
    assert "ports" not in compose["services"]["web"]
    _, project = client.get(f"/api/lab/project?id={project_id}")
    assert {r["run"] for r in project["runs"]} == {run}
    assert project["project"]["deployments"]["patched"]["state"] == "up"
    # The run list shows it as a lab run.
    _, runs = client.get("/api/runs")
    entry = next(r for r in runs["runs"] if r["name"] == run)
    assert entry["lab"]["kind"] == "one_day"


def test_a_failed_deployment_fails_the_run_with_the_reason(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    client, state, _ = lab_web
    bad = {"services": {"web": {"image": "x", "privileged": True}}}
    _commit(upstream, {"docker-compose.yml": yaml.safe_dump(bad)}, "privileged")
    project_id = _add_project(
        client, upstream, mode="compose", compose_file="docker-compose.yml", entry_service="web"
    )
    status, payload = client.post("/api/lab/launch", {"id": project_id, "kind": "zero_day"})
    assert status == 200, payload
    run = payload["run"]
    _wait(lambda: state.jobs.read_job(run)["state"] == "failed")
    job = state.jobs.read_job(run)
    assert "privileged" in job["error"]
    assert "privileged" in state.jobs.read_log(run)
    assert _scans(state) == []


def test_resuming_a_lab_run_brings_its_app_back_first(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state, docker = lab_web
    monkeypatch.setenv("FAKE_SCAN_SECONDS", "0.5")
    project_id = _add_project(client, upstream, mode="image", image="nginx:alpine", port=80)
    status, payload = client.post("/api/lab/launch", {"id": project_id, "kind": "zero_day"})
    assert status == 200, payload
    run = payload["run"]
    _wait(lambda: _scans(state))
    # When the scan ends its deployment is torn down to free the disk.
    _wait(lambda: not client.get(f"/api/lab/project?id={project_id}")[1]["project"]["deployments"])
    assert any("down" in c for c in docker.calls)
    ups_before = sum(1 for c in docker.calls if "up" in c)
    status, payload = client.post("/api/scans/resume", {"run": run})
    assert status == 200, payload
    _wait(lambda: len(_scans(state)) == 2)
    assert sum(1 for c in docker.calls if "up" in c) == ups_before + 1
    resumed = _scans(state)[-1]
    assert f"--resume={run}" in resumed["argv"]
    assert resumed["network"] == f"strixlab-{project_id}"


def test_the_web_port_is_picked_from_what_an_image_declares() -> None:
    assert pick_port(["22/tcp", "3000/tcp"]) == 3000  # gitea
    assert pick_port(["80/tcp", "3000/tcp"]) == 80
    assert pick_port(["22/tcp", "8443/tcp"]) == 8443
    assert pick_port(["53/udp", "9999/tcp"]) == 9999
    assert pick_port(["5432/tcp"]) is None
    assert pick_port([]) is None


def test_an_image_without_a_port_is_reached_on_the_port_it_declares(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    client, state, docker = lab_web
    docker.registry["gitea/gitea:latest"] = {"22/tcp": {}, "3000/tcp": {}}
    project_id = _add_project(client, upstream, mode="image", image="gitea/gitea:latest")
    status, payload = client.post("/api/lab/launch", {"id": project_id, "kind": "zero_day"})
    assert status == 200, payload
    scan = _wait(lambda: _scans(state))[0]
    assert f"--target=http://target.{project_id}.lab:3000" in scan["argv"]
    # The scan started only after the app answered on that port.
    assert docker.probes and all(p[-3:-1] == [f"target.{project_id}.lab", "3000"]
                                 for p in docker.probes)  # fmt: skip
    _, project = client.get(f"/api/lab/project?id={project_id}")
    deploy = project["project"]["deploy"]
    assert deploy["port"] is None and deploy["detected_port"] == 3000
    assert deploy["exposed_ports"] == ["22/tcp", "3000/tcp"]
    deployment = project["project"]["deployments"]["target"]
    assert deployment["url"] == f"http://target.{project_id}.lab:3000"
    # Another image forgets what was read from the first one.
    client.post("/api/lab/projects/update", {"id": project_id, "deploy": {"image": "x/y:1"}})
    _, project = client.get(f"/api/lab/project?id={project_id}")
    assert state.lab.deployer.port_for(project["project"]) == 80


def test_an_app_that_never_answers_fails_its_run_with_the_reason(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state, docker = lab_web
    monkeypatch.setenv("STRIX_LAB_READY_TIMEOUT", "10")
    docker.answers = False
    project_id = _add_project(client, upstream, mode="image", image="nginx:alpine", port=8080)
    status, payload = client.post("/api/lab/launch", {"id": project_id, "kind": "zero_day"})
    assert status == 200, payload
    run = payload["run"]
    _wait(lambda: state.jobs.read_job(run)["state"] == "failed")
    error = state.jobs.read_job(run)["error"]
    assert f"Nothing answered at target.{project_id}.lab:8080 within 10s" in error
    assert "Set the port" in error
    assert _scans(state) == []
    _, project = client.get(f"/api/lab/project?id={project_id}")
    assert project["project"]["deployments"]["target"]["state"] == "failed"
    assert "=== app logs" in state.lab.deployer.read_log(project_id, "target")


def test_resuming_after_the_port_changed_says_so(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state, _ = lab_web
    monkeypatch.setenv("FAKE_SCAN_SECONDS", "0.5")
    project_id = _add_project(client, upstream, mode="image", image="nginx:alpine", port=80)
    _, payload = client.post("/api/lab/launch", {"id": project_id, "kind": "zero_day"})
    run = payload["run"]
    _wait(lambda: _scans(state))
    _wait(lambda: not client.get(f"/api/lab/project?id={project_id}")[1]["project"]["deployments"])
    _wait(lambda: not state.jobs.is_active(run))
    client.post("/api/lab/projects/update", {"id": project_id, "deploy": {"port": 8080}})
    status, payload = client.post("/api/scans/resume", {"run": run})
    assert status == 200, payload
    _wait(lambda: state.jobs.read_job(run)["state"] == "failed")
    assert "its port changed" in state.jobs.read_job(run)["error"]
    assert len(_scans(state)) == 1


def test_watch_reviews_new_commits_and_chases_silent_fixes(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    client, state, _ = lab_web
    project_id = _add_project(client, upstream)
    client.post(
        "/api/lab/projects/update",
        {"id": project_id, "watch": {"per_scan_budget": 2, "daily_budget": 10}},
    )
    status, payload = client.post("/api/lab/watch", {"id": project_id, "enabled": True})
    assert status == 200, payload
    head = _git(upstream, "rev-parse", "HEAD")
    assert payload["project"]["watch"]["last_reviewed"] == head
    # Turning it on reviews nothing from the past.
    status, payload = client.post("/api/lab/watch/check", {"id": project_id})
    assert payload["entry"]["status"] == "idle"

    _commit(upstream, {"app/ui.py": "dark\n"}, "Add dark mode")
    fix = _commit(upstream, {"app/upload.py": "safe\n"}, "Sanitize upload paths (traversal)")
    status, payload = client.post("/api/lab/watch/check", {"id": project_id})
    assert status == 200, payload
    entry = payload["entry"]
    assert entry["status"] == "launched" and len(entry["runs"]) == 2
    assert [s["sha"] for s in entry["suspects"]] == [fix]
    _wait(lambda: len(_scans(state)) == 2)
    scans = _scans(state)
    diff = next(s for s in scans if "--scope-mode=diff" in s["argv"])
    assert f"--diff-base={head}" in diff["argv"]
    silent = next(s for s in scans if s is not diff)
    assert any(fix in a for a in silent["argv"] if a.startswith("--instruction="))
    assert diff["network"] is None  # source only: the watch does not deploy by default
    # While those run, the next check waits instead of piling scans up.
    status, payload = client.post("/api/lab/watch/check", {"id": project_id})
    assert payload["entry"]["status"] == "skipped"


def test_watch_respects_the_daily_budget(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    client, state, _ = lab_web
    project_id = _add_project(client, upstream)
    client.post(
        "/api/lab/projects/update",
        {"id": project_id, "watch": {"per_scan_budget": 5, "daily_budget": 1}},
    )
    client.post("/api/lab/watch", {"id": project_id, "enabled": True})
    base = _git(upstream, "rev-parse", "HEAD")
    _commit(upstream, {"app/ui.py": "x\n"}, "Feature")
    _, payload = client.post("/api/lab/watch/check", {"id": project_id})
    assert payload["entry"]["runs"] == []
    assert "budget" in payload["entry"]["message"]
    project = state.lab.projects.require(project_id)
    assert project["watch"]["last_reviewed"] == base  # the commits wait for tomorrow


def test_lab_routes_need_a_login(lab_web: tuple[Client, WebState, FakeDocker]) -> None:
    client, _, _ = lab_web
    anonymous = Client(client.base)
    status, _ = anonymous.get("/api/lab")
    assert status == 401
    status, _ = anonymous.post("/api/lab/projects/create", {"repo_url": "https://github.com/a/b"})
    assert status == 401


def test_compose_warnings_on_stderr_do_not_break_rendering() -> None:
    # Compose prints e.g. "the attribute `version` is obsolete" on stderr.
    code, output = run_command(
        ["sh", "-c", 'echo \'{"services": {}}\'; echo "level=warning msg=obsolete" >&2'], 10
    )
    assert code == 0 and json.loads(output) == {"services": {}}
    code, output = run_command(["sh", "-c", "echo boom >&2; exit 3"], 10)
    assert code == 3 and "boom" in output


def test_a_service_with_a_build_is_built_from_the_checkout(tmp_path: Path) -> None:
    doc = {
        "services": {
            "web": {
                "build": {"context": str(tmp_path)},
                "image": "ghcr.io/acme/app:latest",
                "pull_policy": "always",
            },
            "db": {"image": "mariadb:10"},
        }
    }
    clean, notes = sanitize_compose(
        doc, tree=tmp_path, project_id="demo-ab12", slot="vulnerable", entry_service="web",
        network="strixlab-demo-ab12",
    )  # fmt: skip
    web = clean["services"]["web"]
    assert "image" not in web and "pull_policy" not in web
    assert clean["services"]["db"]["image"] == "mariadb:10"
    assert any("built from this version" in n for n in notes)


def test_compose_detection_marks_supporting_services(
    lab_web: tuple[Client, WebState, FakeDocker], upstream: Path
) -> None:
    client, _, _ = lab_web
    infra_only = {"services": {"postgres": {"image": "postgres", "ports": ["5432:5432"]},
                               "mysql": {"image": "mysql:8", "ports": ["3306:3306"]}}}  # fmt: skip
    _commit(upstream, {"docker-compose.dev.yml": yaml.safe_dump(infra_only)}, "dev dbs")
    project_id = _add_project(client, upstream)
    _, found = client.get(f"/api/lab/compose?id={project_id}")
    files = {c["file"]: {s["name"]: s["infra"] for s in c["services"]} for c in found["candidates"]}
    assert files["docker-compose.dev.yml"] == {"postgres": True, "mysql": True}
    assert files["docker-compose.yml"] == {"web": False, "db": True}
