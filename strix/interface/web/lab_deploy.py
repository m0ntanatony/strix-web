"""Run a version of an open-source project for the lab, without trusting it.

A compose file from an arbitrary repository is untrusted input that the host
Docker daemon would happily execute: ``privileged: true``, ``network_mode:
host``, a bind mount of ``/`` or of the Docker socket, or an ``external``
volume that is really another application's data. So the lab never runs the
project's file. It renders it with ``docker compose config`` (in a scrubbed
environment, so interpolation cannot read the web server's secrets), passes
the result through :func:`sanitize_compose`, and runs the sanitized document.

The sanitizer **refuses** anything that reaches outside the project (and names
each reason) rather than quietly dropping it, and strips what would collide
with the host: published ports and fixed container names. Every deployment
joins one private Docker network per project, ``strixlab-<id>``, where its
entry service answers as ``<slot>.<project>.lab``; the scan's sandbox joins
the same network (``STRIX_DOCKER_SANDBOX_NETWORK``). Nothing is published on
the host.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from strix.interface.web.lab_projects import LabError, now_iso, require_disk, valid_slot


if TYPE_CHECKING:
    from collections.abc import Callable

    from strix.interface.web.lab_projects import Projects

    # (argv, timeout, extra env, log file to stream to) -> (exit code, output)
    Runner = Callable[[list[str], int, dict[str, str] | None, Path | None], tuple[int, str]]


logger = logging.getLogger(__name__)

SLOTS = ("vulnerable", "patched", "target", "watch")
_UP_TIMEOUT = 1800
_CMD_TIMEOUT = 120
_LOG_TAIL = 64 * 1024
# A tiny container on the lab network checks that the app answers; pinned so
# the check never runs an image that changed under the same tag.
_PROBE_IMAGE = (
    "busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
)
_PROBE_SCRIPT = (
    'end=$(( $(date +%s) + $3 )); while :; do nc -z -w 3 "$1" "$2" && exit 0; '
    '[ "$(date +%s)" -ge "$end" ] && exit 1; sleep 2; done'
)
# Ports an image declares that are never the web app (SSH, mail, databases, ...).
_NON_HTTP_PORTS = frozenset(
    {21, 22, 23, 25, 53, 110, 143, 465, 587, 993, 995, 1433, 1521, 2375, 2376, 3306,
     5432, 5672, 6379, 9042, 11211, 27017}
)  # fmt: skip
_HTTP_PORTS = (80, 8080, 3000, 8000, 5000, 8081, 8888, 9000)

# Capabilities a normal application may ask for. Anything else (SYS_ADMIN,
# SYS_PTRACE, SYS_MODULE, DAC_READ_SEARCH, BPF, ALL, ...) reaches the host.
_SAFE_CAPS = frozenset(
    {
        "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "IPC_LOCK", "KILL",
        "MKNOD", "NET_ADMIN", "NET_BIND_SERVICE", "NET_RAW", "SETFCAP", "SETGID", "SETPCAP",
        "SETUID", "SYS_CHROOT", "SYS_NICE", "SYS_RESOURCE",
    }
)  # fmt: skip
_HOST_NAMESPACES = ("pid", "ipc", "uts", "userns_mode", "cgroup")
# Keys that let a container escape its sandbox or reach the host directly.
_REFUSED_KEYS = (
    "privileged", "devices", "device_cgroup_rules", "cgroup_parent", "runtime",
    "volume_driver", "external_links", "gpus", "credential_spec", "provider",
)  # fmt: skip
_STRIPPED_KEYS = ("ports", "container_name", "develop", "oom_kill_disable")


class DeployRefusedError(LabError):
    """The project's compose file asks for something the lab will not run."""

    def __init__(self, reasons: list[str]) -> None:
        self.reasons = reasons
        super().__init__("The lab will not run this compose file: " + "; ".join(reasons))


def network_name(project_id: str) -> str:
    return f"strixlab-{project_id}"


def compose_project(project_id: str, slot: str) -> str:
    return f"strixlab-{project_id}-{slot}"


def alias_for(project_id: str, slot: str) -> str:
    return f"{slot}.{project_id}.lab"


def _within(path: str, root: Path) -> bool:
    try:
        resolved = Path(path).resolve()
    except (OSError, RuntimeError):
        return False
    return resolved == root or root in resolved.parents


def _limits() -> tuple[str, float]:
    memory = os.environ.get("STRIX_LAB_MEM_LIMIT", "2g")
    try:
        cpus = float(os.environ.get("STRIX_LAB_CPUS", "2"))
    except ValueError:
        cpus = 2.0
    return memory, cpus


def sanitize_compose(  # noqa: PLR0915
    doc: dict[str, Any],
    *,
    tree: Path,
    project_id: str,
    slot: str,
    entry_service: str | None,
    network: str,
) -> tuple[dict[str, Any], list[str]]:
    """A copy of a rendered compose document that is safe to run, plus notes.

    Raises :class:`DeployRefusedError` listing every problem at once.
    """
    root = tree.resolve()
    reasons: list[str] = []
    notes: list[str] = []
    services = doc.get("services")
    if not isinstance(services, dict) or not services:
        raise DeployRefusedError(["it defines no services"])
    if entry_service and entry_service not in services:
        raise DeployRefusedError([f"there is no service named '{entry_service}'"])
    memory, cpus = _limits()
    clean_services: dict[str, Any] = {}

    for name, raw in services.items():
        spec = dict(raw) if isinstance(raw, dict) else {}
        where = f"service '{name}'"
        for key in _REFUSED_KEYS:
            if spec.get(key):
                reasons.append(f"{where} sets {key}")
        network_mode = spec.get("network_mode")
        if network_mode and not (
            network_mode == "none"
            or (network_mode.startswith("service:") and network_mode[8:] in services)
        ):
            reasons.append(f"{where} uses network_mode: {network_mode}")
        for key in _HOST_NAMESPACES:
            value = str(spec.get(key) or "")
            if value == "host" or value.startswith("container:"):
                reasons.append(
                    f"{where} shares the {key.removesuffix('_mode')} namespace ({value})"
                )
        for option in spec.get("security_opt") or []:
            text = str(option).lower()
            if "unconfined" in text or "disable" in text:
                reasons.append(f"{where} weakens confinement ({option})")
        bad_caps = sorted(
            str(c).upper().removeprefix("CAP_")
            for c in spec.get("cap_add") or []
            if str(c).upper().removeprefix("CAP_") not in _SAFE_CAPS
        )
        if bad_caps:
            reasons.append(f"{where} adds capabilities {', '.join(bad_caps)}")
        for volume in spec.get("volumes") or []:
            problem = _volume_problem(volume, root)
            if problem:
                reasons.append(f"{where} {problem}")
        for source in spec.get("volumes_from") or []:
            if str(source).startswith("container:") or str(source).split(":")[0] not in services:
                reasons.append(f"{where} mounts volumes from outside the project ({source})")
        build = spec.get("build")
        if isinstance(build, dict):
            reasons.extend(f"{where} {p}" for p in _build_problems(build, root))
        for item in spec.get("secrets") or []:
            if isinstance(item, dict) and str(item.get("source", "")).startswith("/"):
                reasons.append(f"{where} reads a secret from the host")
        if spec.get("build"):
            # Build this version from the checkout. A published image name
            # (often with ``pull_policy: always``) would run upstream's latest
            # release in every slot and share one tag between slots; without
            # it compose names the image per slot and ``down --rmi local``
            # removes it again.
            if spec.pop("image", None):
                notes.append(f"'{name}': built from this version's source, not the published image")
            spec.pop("pull_policy", None)
        for key in _STRIPPED_KEYS:
            if key in spec:
                spec.pop(key)
                if key == "ports":
                    notes.append(
                        f"'{name}': published ports removed (reached over the lab network)"
                    )
        spec["labels"] = {
            **_as_mapping(spec.get("labels")),
            "strix.lab.project": project_id,
            "strix.lab.slot": slot,
        }
        spec["restart"] = "on-failure:5" if spec.get("restart") not in (None, "no") else "no"
        spec["logging"] = {"driver": "json-file", "options": {"max-size": "10m", "max-file": "2"}}
        limits = ((spec.get("deploy") or {}).get("resources") or {}).get("limits") or {}
        if not spec.get("mem_limit") and not limits.get("memory"):
            spec["mem_limit"] = memory
        if not spec.get("cpus") and not limits.get("cpus"):
            spec["cpus"] = cpus
        spec.setdefault("pids_limit", 2048)
        if name == entry_service and not network_mode:
            nets = _as_mapping(spec.get("networks")) or {"default": None}
            nets["strixlab"] = {"aliases": [alias_for(project_id, slot)]}
            spec["networks"] = nets
        clean_services[name] = spec

    for key, label in (("networks", "network"), ("volumes", "volume")):
        for name, raw in (doc.get(key) or {}).items():
            spec = raw if isinstance(raw, dict) else {}
            if spec.get("external"):
                reasons.append(f"{label} '{name}' is external (belongs to something else)")
            explicit = spec.get("name")
            if explicit and explicit != f"{doc.get('name', '')}_{name}":
                reasons.append(f"{label} '{name}' has a fixed name ({explicit})")
            if spec.get("driver") not in (None, "", "local", "bridge", "default"):
                reasons.append(f"{label} '{name}' uses driver {spec.get('driver')}")
            if spec.get("driver_opts"):
                reasons.append(f"{label} '{name}' sets driver_opts")
    for key in ("secrets", "configs"):
        for name, raw in (doc.get(key) or {}).items():
            spec = raw if isinstance(raw, dict) else {}
            if spec.get("external") or spec.get("environment"):
                reasons.append(f"{key[:-1]} '{name}' reads from outside the project")
            if spec.get("file") and not _within(str(spec["file"]), root):
                reasons.append(f"{key[:-1]} '{name}' reads a file outside the repository")

    if reasons:
        raise DeployRefusedError(sorted(set(reasons)))

    networks = {
        name: {k: v for k, v in (spec or {}).items() if k != "name"}
        for name, spec in (doc.get("networks") or {}).items()
    }
    networks["strixlab"] = {"external": True, "name": network}
    volumes = {
        name: {k: v for k, v in (spec or {}).items() if k != "name"}
        for name, spec in (doc.get("volumes") or {}).items()
    }
    clean: dict[str, Any] = {
        "name": compose_project(project_id, slot),
        "services": clean_services,
        "networks": networks,
    }
    if volumes:
        clean["volumes"] = volumes
    for key in ("secrets", "configs"):
        if doc.get(key):
            clean[key] = doc[key]
    return clean, notes


def _as_mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, list):
        out: dict[str, Any] = {}
        for item in value:
            key, _, val = str(item).partition("=")
            out[key] = val
        return out
    return {}


def _volume_problem(volume: Any, root: Path) -> str | None:
    if isinstance(volume, str):
        source = volume.split(":", 1)[0] if ":" in volume else ""
        kind = "bind" if source.startswith(("/", ".", "~")) else "volume"
    elif isinstance(volume, dict):
        source = str(volume.get("source") or "")
        kind = str(volume.get("type") or "volume")
    else:
        return "has an unreadable volume entry"
    if "docker.sock" in source or "docker.sock" in str(volume):
        return "mounts the Docker socket"
    if kind == "bind":
        if not source or not _within(source, root):
            return f"mounts a host path outside the repository ({source or '?'})"
    elif kind not in {"volume", "tmpfs"}:
        return f"uses a {kind} mount"
    return None


def _build_problems(build: dict[str, Any], root: Path) -> list[str]:
    problems = []
    contexts = [str(build.get("context") or "")]
    contexts += [str(v) for v in (build.get("additional_contexts") or {}).values()]
    for context in contexts:
        remote = re.match(r"^[a-z][a-z0-9+.-]*://|^git@", context)
        if (
            context
            and not remote
            and not context.startswith(("docker-image:", "service:"))
            and (not _within(context, root))
        ):
            problems.append(f"builds from outside the repository ({context})")
    if str(build.get("network") or "") == "host":
        problems.append("builds with host networking")
    if build.get("privileged"):
        problems.append("builds privileged")
    if build.get("ssh"):
        problems.append("forwards SSH keys into the build")
    if build.get("entitlements"):
        problems.append("asks for build entitlements")
    for secret in build.get("secrets") or []:
        if isinstance(secret, dict) and str(secret.get("source", "")).startswith("/"):
            problems.append("reads a host secret during the build")
    return problems


def ready_timeout() -> int:
    """Seconds a fresh deployment gets to start answering on its port."""
    try:
        return max(10, int(os.environ.get("STRIX_LAB_READY_TIMEOUT", "300")))
    except ValueError:
        return 300


def pick_port(exposed: list[str]) -> int | None:
    """The web port among an image's declared ports (``["22/tcp", "3000/tcp"]`` -> 3000)."""
    ports = set()
    for item in exposed:
        number, _, proto = str(item).partition("/")
        if (proto or "tcp") == "tcp" and number.isdigit():
            ports.add(int(number))
    for port in _HTTP_PORTS:
        if port in ports:
            return port
    candidates = sorted(ports - _NON_HTTP_PORTS)
    return candidates[0] if candidates else None


def image_compose(image: str, env: dict[str, str]) -> dict[str, Any]:
    """The compose document for a single published image."""
    return {"services": {"app": {"image": image, "environment": dict(env)}}}


# -- docker ------------------------------------------------------------------------


def run_command(
    argv: list[str], timeout: int, env: dict[str, str] | None = None, log: Path | None = None
) -> tuple[int, str]:
    """Run docker without a shell; stream output to ``log`` when given."""
    base_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),  # noqa: S108
    }
    for key in ("DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY"):
        if key in os.environ:
            base_env[key] = os.environ[key]
    full_env = {**base_env, **(env or {})}
    try:
        if log is not None:
            with log.open("ab") as handle:
                handle.write(f"\n$ {' '.join(argv[:6])} ...\n".encode())
                handle.flush()
                proc = subprocess.run(  # noqa: S603 - fixed binary, no shell
                    argv, stdout=handle, stderr=subprocess.STDOUT, env=full_env,
                    timeout=timeout, check=False,
                )  # fmt: skip
            return proc.returncode, ""
        result = subprocess.run(  # noqa: S603 - fixed binary, no shell
            argv, capture_output=True, text=True, env=full_env, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    except FileNotFoundError:
        return 127, "docker is not installed"
    # On success only stdout is the answer: compose prints warnings (such as an
    # obsolete ``version:`` key) on stderr, which must not corrupt its JSON.
    if result.returncode == 0:
        return 0, result.stdout or ""
    return result.returncode, (result.stdout or "") + (result.stderr or "")


class Deployer:
    """Deploy, inspect and tear down project versions on the lab network."""

    def __init__(self, projects: Projects, runner: Runner | None = None) -> None:
        self.projects = projects
        self.run = runner or run_command
        self.logs_dir = projects.data_dir / ".web" / "lab" / "deploy"
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._busy: set[tuple[str, str]] = set()

    def log_path(self, project_id: str, slot: str) -> Path:
        return self.logs_dir / f"{project_id}-{slot}.log"

    def compose_path(self, project_id: str, slot: str) -> Path:
        return self.logs_dir / f"{project_id}-{slot}.compose.json"

    @staticmethod
    def port_for(project: dict[str, Any]) -> int:
        """The port the app answers on: the one set, else the image's own, else 80."""
        deploy = project.get("deploy") or {}
        if deploy.get("port"):
            return int(deploy["port"])
        if (
            deploy.get("mode") == "image"
            and deploy.get("detected_for") == deploy.get("image")
            and deploy.get("detected_port")
        ):
            return int(deploy["detected_port"])
        return 80

    def url_for(self, project: dict[str, Any], slot: str) -> str | None:
        deploy = project.get("deploy") or {}
        if deploy.get("mode") == "none":
            return None
        return f"http://{alias_for(project['id'], slot)}:{self.port_for(project)}"

    def image_ports(self, image: str, *, pull: bool) -> list[str] | None:
        """The ports ``image`` declares, pulling it first when asked; None if unreadable."""
        argv = ["docker", "image", "inspect", "--format", "{{json .Config.ExposedPorts}}", image]
        code, output = self.run(argv, _CMD_TIMEOUT, None, None)
        if code != 0 and pull:
            pulled, _ = self.run(["docker", "pull", "--quiet", image], _UP_TIMEOUT, None, None)
            if pulled == 0:
                code, output = self.run(argv, _CMD_TIMEOUT, None, None)
        if code != 0:
            return None
        try:
            data = json.loads(output.strip() or "null")
        except json.JSONDecodeError:
            return None
        return sorted(data) if isinstance(data, dict) else []

    def detect_port(self, project_id: str, *, pull: bool = True) -> int | None:
        """For an image with no port set, read and remember the port it declares."""
        project = self.projects.get(project_id) or {}
        deploy = project.get("deploy") or {}
        image = deploy.get("image")
        if deploy.get("mode") != "image" or not image or deploy.get("port"):
            return None
        if deploy.get("detected_for") == image:
            return deploy.get("detected_port")
        ports = self.image_ports(str(image), pull=pull)
        if ports is None:
            return None
        port = pick_port(ports)

        def mutate(p: dict[str, Any]) -> None:
            p.setdefault("deploy", {}).update(
                detected_port=port, detected_for=image, exposed_ports=ports
            )

        self.projects.update(project_id, mutate)
        logger.info("lab: %s declares ports %s; using %s", image, ports, port)
        return port

    def probe(self, project_id: str, url: str | None, seconds: int | None = None) -> str | None:
        """Wait for ``url`` to accept connections on the lab network.

        Returns None once it does, else a sentence saying why not.
        """
        parts = urlsplit(url or "")
        host = parts.hostname
        if not host:
            return None
        port = parts.port or 80
        seconds = seconds or ready_timeout()
        code, output = self.run(
            ["docker", "run", "--rm", "--network", network_name(project_id),
             "--label", "strix.lab=1", "--label", f"strix.lab.project={project_id}",
             _PROBE_IMAGE, "sh", "-c", _PROBE_SCRIPT, "probe", host, str(port), str(seconds)],
            seconds + _CMD_TIMEOUT, None, None,
        )  # fmt: skip
        if code == 0:
            return None
        if code in (1, 124):
            return f"Nothing answered at {host}:{port} within {seconds}s."
        return f"Could not run the readiness check: {output.strip()[-300:]}"

    def port_hint(self, project: dict[str, Any]) -> str:
        deploy = project.get("deploy") or {}
        if deploy.get("mode") == "image":
            declared = (
                deploy.get("exposed_ports")
                if deploy.get("detected_for") == deploy.get("image")
                else None
            )
            if declared:
                return f"The image declares {', '.join(declared)}; set the app's port in Setup."
            return "Set the port the app listens on in Setup."
        entry = deploy.get("entry_service") or "the entry service"
        return f"Check that {entry} listens on that port (Setup), and read the app logs."

    # -- deployment lifecycle -----------------------------------------------------

    def deploy(self, project_id: str, slot: str, sha: str, *, wait: bool = False) -> dict[str, Any]:
        """Bring ``sha`` up in ``slot``. Reuses a deployment of the same commit."""
        if not valid_slot(slot):
            raise LabError("Invalid slot.")
        project = self.projects.require(project_id)
        current = (project.get("deployments") or {}).get(slot) or {}
        if current.get("sha") == sha and current.get("state") in {"up", "deploying"}:
            if wait:
                self.wait_until_settled(project_id, slot)
            return self._deployment(project_id, slot)
        with self._lock:
            if (project_id, slot) in self._busy:
                raise LabError(f"The {slot} deployment is busy; try again in a moment.")
            self._busy.add((project_id, slot))
        try:
            tree = self.projects.checkout(project_id, slot, sha)
        except LabError:
            with self._lock:
                self._busy.discard((project_id, slot))
            raise
        entry: dict[str, Any] = {
            "slot": slot, "sha": sha, "tree": str(tree), "state": "deploying", "error": None,
            "url": self.url_for(project, slot), "notes": [], "started_at": now_iso(),
        }  # fmt: skip
        previous_tree = current.get("tree") if current.get("sha") != sha else None
        self._set(project_id, slot, entry)
        log = self.log_path(project_id, slot)
        log.write_text(f"=== {now_iso()} deploying {slot} at {sha[:12]}\n", encoding="utf-8")
        worker = threading.Thread(
            target=self._deploy_worker,
            args=(project_id, slot, sha, tree, previous_tree),
            name=f"lab-deploy-{project_id}-{slot}",
            daemon=True,
        )
        worker.start()
        if wait:
            worker.join()
        return self._deployment(project_id, slot)

    def _deploy_worker(
        self, project_id: str, slot: str, sha: str, tree: Path, previous_tree: str | None
    ) -> None:
        log = self.log_path(project_id, slot)
        logger.info("lab: deploying %s/%s at %s", project_id, slot, sha[:12])
        try:
            project = self.projects.require(project_id)
            mode = (project.get("deploy") or {}).get("mode") or "none"
            # A different commit in this slot replaces the old deployment.
            self._compose_down(project_id, slot, log)
            if previous_tree:
                self.projects.remove_tree(project_id, Path(previous_tree))
            if mode == "none":
                self._update(project_id, slot, state="up", error=None)
                return
            require_disk(self.projects.data_dir, "build and start the app")
            self.ensure_network(project_id)
            clean, notes = self.render(project, slot, tree)
            path = self.compose_path(project_id, slot)
            path.write_text(json.dumps(clean, indent=2), encoding="utf-8")
            self._update(project_id, slot, notes=notes)
            code, _ = self.run(
                ["docker", "compose", "-p", compose_project(project_id, slot), "-f", str(path),
                 "--project-directory", str(tree), "up", "-d", "--build", "--remove-orphans"],
                _UP_TIMEOUT, None, log,
            )  # fmt: skip
            if code != 0:
                raise LabError(f"docker compose up failed (exit {code}); see the deploy log.")
            # The image is local now, so its declared port is cheap to read.
            self.detect_port(project_id, pull=False)
            project = self.projects.require(project_id)
            url = self.url_for(project, slot)
            self._update(project_id, slot, url=url)
            seconds = ready_timeout()
            with log.open("a", encoding="utf-8") as handle:
                handle.write(f"\n=== waiting up to {seconds}s for {url} to answer\n")
            problem = self.probe(project_id, url, seconds)
            if problem:
                with log.open("a", encoding="utf-8") as handle:
                    handle.write("\n=== app logs\n" + self.app_logs(project_id, slot, 60))
                raise LabError(f"{problem} {self.port_hint(project)}")
            self._update(project_id, slot, state="up", error=None, up_at=now_iso())
        except LabError as exc:
            with log.open("a", encoding="utf-8") as handle:
                handle.write(f"\n!! {exc}\n")
            self._update(project_id, slot, state="failed", error=str(exc))
        except Exception as exc:
            logger.exception("lab deployment %s/%s crashed", project_id, slot)
            self._update(project_id, slot, state="failed", error=f"Unexpected error: {exc}")
        finally:
            with self._lock:
                self._busy.discard((project_id, slot))

    def render(
        self, project: dict[str, Any], slot: str, tree: Path
    ) -> tuple[dict[str, Any], list[str]]:
        """The project's compose document (or image), rendered and sanitized."""
        deploy = project.get("deploy") or {}
        env = {str(k): str(v) for k, v in (deploy.get("env") or {}).items()}
        if deploy.get("mode") == "image":
            if not deploy.get("image"):
                raise LabError("Set the image to deploy.")
            doc = image_compose(str(deploy["image"]), env)
            entry: str | None = "app"
        else:
            compose_file = deploy.get("compose_file")
            if not compose_file:
                raise LabError("Pick the compose file to deploy.")
            source = (tree / compose_file).resolve()
            if tree.resolve() not in source.parents or not source.is_file():
                raise LabError(f"{compose_file} does not exist in this version.")
            # Interpolation sees only the operator's variables, never the
            # server's own environment (API keys, the web password).
            code, output = self.run(
                ["docker", "compose", "-p", compose_project(project["id"], slot), "-f",
                 str(source), "--project-directory", str(source.parent), "config",
                 "--format", "json"],
                _CMD_TIMEOUT, env, None,
            )  # fmt: skip
            if code != 0:
                raise LabError(
                    f"docker compose could not read {compose_file}: {output.strip()[-400:]}"
                )
            try:
                # raw_decode tolerates anything printed after the document.
                doc, _ = json.JSONDecoder().raw_decode(output, output.index("{"))
            except (ValueError, json.JSONDecodeError) as exc:
                raise LabError(
                    f"docker compose config returned unreadable output: {output.strip()[:300]}"
                ) from exc
            entry = str(deploy.get("entry_service") or "") or None
        return sanitize_compose(
            doc,
            tree=tree,
            project_id=project["id"],
            slot=slot,
            entry_service=entry,
            network=network_name(project["id"]),
        )

    def ensure_network(self, project_id: str) -> None:
        name = network_name(project_id)
        code, _ = self.run(["docker", "network", "inspect", name], _CMD_TIMEOUT, None, None)
        if code == 0:
            return
        code, output = self.run(
            ["docker", "network", "create", "--driver", "bridge", "--label", "strix.lab=1",
             "--label", f"strix.lab.project={project_id}", name],
            _CMD_TIMEOUT, None, None,
        )  # fmt: skip
        if code != 0 and "already exists" not in output:
            raise LabError(f"Could not create the lab network: {output.strip()[-300:]}")

    def teardown(self, project_id: str, slot: str, *, keep_tree: bool = False) -> None:
        project = self.projects.require(project_id)
        current = (project.get("deployments") or {}).get(slot)
        if not current:
            raise LabError("Nothing is deployed in that slot.")
        with self._lock:
            if (project_id, slot) in self._busy:
                raise LabError(f"The {slot} deployment is busy; try again in a moment.")
            self._busy.add((project_id, slot))
        self._update(project_id, slot, state="stopping")
        try:
            log = self.log_path(project_id, slot)
            self._compose_down(project_id, slot, log)
            if not keep_tree and current.get("tree"):
                self.projects.remove_tree(project_id, Path(current["tree"]))
        finally:
            with self._lock:
                self._busy.discard((project_id, slot))

        def drop(p: dict[str, Any]) -> None:
            (p.get("deployments") or {}).pop(slot, None)

        project = self.projects.update(project_id, drop)
        if not project.get("deployments"):
            self.run(
                ["docker", "network", "rm", network_name(project_id)], _CMD_TIMEOUT, None, None
            )

    def _compose_down(self, project_id: str, slot: str, log: Path) -> None:
        path = self.compose_path(project_id, slot)
        if not path.is_file():
            return
        self.run(
            ["docker", "compose", "-p", compose_project(project_id, slot), "-f", str(path),
             "down", "--volumes", "--rmi", "local", "--remove-orphans", "--timeout", "20"],
            _UP_TIMEOUT, None, log,
        )  # fmt: skip
        with contextlib.suppress(FileNotFoundError):
            path.unlink()

    # -- inspection ----------------------------------------------------------------

    def status(self, project_id: str, slot: str) -> list[dict[str, Any]]:
        """Containers of a deployment as ``docker compose ps`` reports them."""
        code, output = self.run(
            ["docker", "compose", "-p", compose_project(project_id, slot), "ps", "--all",
             "--format", "json"],
            _CMD_TIMEOUT, None, None,
        )  # fmt: skip
        if code != 0:
            return []
        rows: list[dict[str, Any]] = []
        text = output.strip()
        try:
            parsed = json.loads(text) if text.startswith("[") else None
        except json.JSONDecodeError:
            parsed = None
        items = parsed if isinstance(parsed, list) else []
        if parsed is None:
            for line in text.splitlines():
                with contextlib.suppress(json.JSONDecodeError):
                    items.append(json.loads(line))
        for item in items:
            if isinstance(item, dict):
                rows.append(
                    {
                        "service": item.get("Service"),
                        "state": item.get("State"),
                        "health": item.get("Health") or None,
                        "status": item.get("Status"),
                        "exit_code": item.get("ExitCode"),
                        "publishers": item.get("Publishers") or [],
                    }
                )
        return rows

    def is_up(self, project_id: str, slot: str) -> bool:
        project = self.projects.get(project_id) or {}
        deployment = (project.get("deployments") or {}).get(slot) or {}
        if deployment.get("state") != "up":
            return False
        if (project.get("deploy") or {}).get("mode") == "none":
            return True
        return any(row.get("state") == "running" for row in self.status(project_id, slot))

    def read_log(self, project_id: str, slot: str) -> str:
        path = self.log_path(project_id, slot)
        try:
            size = path.stat().st_size
            with path.open("rb") as handle:
                if size > _LOG_TAIL:
                    handle.seek(size - _LOG_TAIL)
                data = handle.read()
        except OSError:
            return ""
        return re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", data.decode("utf-8", errors="replace"))

    def app_logs(self, project_id: str, slot: str, tail: int = 200) -> str:
        path = self.compose_path(project_id, slot)
        if not path.is_file():
            return ""
        _, output = self.run(
            ["docker", "compose", "-p", compose_project(project_id, slot), "-f", str(path),
             "logs", "--no-color", "--tail", str(max(1, min(tail, 2000)))],
            _CMD_TIMEOUT, None, None,
        )  # fmt: skip
        return output[-_LOG_TAIL:]

    def wait_until_settled(self, project_id: str, slot: str, timeout: float = _UP_TIMEOUT) -> str:
        """Block until a deployment is no longer 'deploying'; returns its state."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            project = self.projects.get(project_id) or {}
            state = ((project.get("deployments") or {}).get(slot) or {}).get("state")
            if state != "deploying":
                return str(state)
            time.sleep(2)
        return "deploying"

    # -- bookkeeping ---------------------------------------------------------------

    def _deployment(self, project_id: str, slot: str) -> dict[str, Any]:
        project = self.projects.require(project_id)
        return dict((project.get("deployments") or {}).get(slot) or {})

    def _set(self, project_id: str, slot: str, entry: dict[str, Any]) -> None:
        self.projects.update(
            project_id, lambda p: p.setdefault("deployments", {}).update({slot: entry})
        )

    def _update(self, project_id: str, slot: str, **changes: Any) -> None:
        def mutate(p: dict[str, Any]) -> None:
            deployment = p.setdefault("deployments", {}).get(slot)
            if deployment is not None:
                deployment.update(changes)

        self.projects.update(project_id, mutate)


__all__ = [
    "SLOTS",
    "DeployRefusedError",
    "Deployer",
    "alias_for",
    "compose_project",
    "image_compose",
    "network_name",
    "pick_port",
    "ready_timeout",
    "sanitize_compose",
]
