"""The update helper: runs in a one-shot container started by ``updater``.

``python -m strix.interface.web.update_helper <spec.json>``

1. Fast-forward the host checkout to the newest commit of the configured
   branch (as the checkout's owner, so no file ends up owned by root).
2. Rebuild and restart the strix web service with docker compose.

Progress goes to ``last.json`` and output to ``last.log`` in the update
directory. Nothing is changed if the checkout has local changes or cannot be
fast-forwarded; a failed build leaves the running container in place.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from strix.interface.web.versions import git_env


class StepError(Exception):
    pass


class Helper:
    def __init__(self, spec: dict[str, Any], log: IO[str]) -> None:
        self.spec = spec
        self.log = log
        self.update_dir = Path(spec["update_dir"])
        self.checkout = Path(spec["checkout"])
        self.record: dict[str, Any] = {}
        try:
            self.record = json.loads((self.update_dir / "last.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self.record = {}
        st = self.checkout.stat()
        self.owner = (st.st_uid, st.st_gid)

    def save(self, **changes: Any) -> None:
        self.record.update(changes)
        tmp = self.update_dir / "last.json.tmp"
        tmp.write_text(json.dumps(self.record, indent=2), encoding="utf-8")
        tmp.replace(self.update_dir / "last.json")

    def say(self, message: str) -> None:
        self.log.write(f"\n[{datetime.now(UTC).strftime('%H:%M:%S')}] {message}\n")
        self.log.flush()

    def run(self, argv: list[str], *, as_owner: bool = False, env: dict[str, str] | None = None,
            timeout: float = 3600, capture: bool = False) -> str:  # fmt: skip
        self.say("$ " + " ".join(argv))
        kwargs: dict[str, Any] = {}
        if as_owner and self.owner != (0, 0) and os.getuid() == 0:
            kwargs.update(user=self.owner[0], group=self.owner[1], extra_groups=[])
        result = subprocess.run(  # noqa: S603
            argv,
            cwd=self.checkout,
            env=env,
            stdout=subprocess.PIPE if capture else self.log,
            stderr=self.log,
            text=True,
            timeout=timeout,
            check=False,
            **kwargs,
        )
        if result.returncode != 0:
            raise StepError(
                f"{argv[0]} {argv[1] if len(argv) > 1 else ''} failed ({result.returncode})"
            )
        return result.stdout if capture else ""

    def git(self, *args: str, token: str | None = None, capture: bool = False) -> str:
        env = git_env(token)
        env["HOME"] = tempfile.gettempdir()
        return self.run(
            ["git", "-c", "safe.directory=*", *args], as_owner=True, env=env, capture=capture
        )

    def update(self) -> None:
        commit = self.pull()
        self.rebuild(commit)

    def pull(self) -> str:
        """Fast-forward the checkout to the branch's newest commit; return it."""
        spec = self.spec
        self.save(step="fetch")
        if not (self.checkout / ".git").exists():
            raise StepError(f"{self.checkout} is not a git checkout")
        dirty = self.git("status", "--porcelain", "--untracked-files=no", capture=True).strip()
        if dirty:
            self.say(dirty)
            raise StepError("the checkout has local changes: commit or discard them first")
        before = self.git("rev-parse", "HEAD", capture=True).strip()
        self.git("fetch", "--no-tags", "--", spec["repo"], spec["branch"], token=spec.get("token"))
        target = self.git("rev-parse", "FETCH_HEAD", capture=True).strip()
        self.save(step="merge", target=target, checkout_before=before)
        if target != before:
            try:
                self.git("merge", "--ff-only", "FETCH_HEAD")
            except StepError as exc:
                raise StepError(
                    "the checkout has commits that are not in the repository, so it "
                    "cannot be fast-forwarded"
                ) from exc
        commit = self.git("rev-parse", "HEAD", capture=True).strip()
        self.save(step="build", to=commit)
        return commit

    def update_checkout(self, venv: Path) -> bool:
        """A server run from the checkout itself: pull, sync dependencies if they
        changed. True when the server should now restart to run the new code."""
        commit = self.pull()
        before = str(self.record.get("checkout_before") or "")
        if commit == before:
            self.say("Already at the newest commit.")
            self.save(state="ok", step="done", finished_at=_now())
            return False
        changed = self.git(
            "diff", "--name-only", before, commit, "--", "pyproject.toml", "uv.lock", capture=True
        ).split()
        if changed:
            self.save(step="dependencies")
            try:
                self.sync_dependencies(venv)
            except StepError:
                self.say(f"Putting the checkout back at {before[:12]}.")
                self.git("reset", "--keep", before)
                raise
        self.save(state="ok", step="restart", finished_at=_now())
        self.say("Restarting the server.")
        return True

    def sync_dependencies(self, venv: Path) -> None:
        if venv.resolve() != (self.checkout / ".venv").resolve():
            raise StepError(
                "the dependencies changed and this server's Python is not the checkout's .venv: "
                "install them yourself, then restart"
            )
        uv = shutil.which("uv")
        if not uv:
            raise StepError(
                "the dependencies changed and uv is not installed: run uv sync in the "
                "checkout, then restart"
            )
        self.run(
            [uv, "sync", "--frozen", "--inexact"], env={**os.environ, "VIRTUAL_ENV": str(venv)}
        )

    def rebuild(self, commit: str) -> None:
        """Docker deployment: build the image, then recreate only the service."""
        spec = self.spec
        compose = ["docker", "compose", "-p", spec["project"],
                   "--project-directory", spec["working_dir"]]  # fmt: skip
        for path in spec["config_files"]:
            compose += ["-f", path]
        env = {**os.environ, "STRIX_WEB_COMMIT": commit, "STRIX_WEB_REPO": spec["repo"]}
        # Build first: a failed build leaves the running container untouched.
        self.run([*compose, "build", spec["service"]], env=env)
        self.save(step="restart")
        self.run([*compose, "up", "-d", "--no-build", spec["service"]], env=env, timeout=600)


def main(argv: list[str]) -> int:
    spec_path = Path(argv[0])
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    spec_path.unlink()  # it holds the token
    update_dir = Path(spec["update_dir"])
    with (update_dir / "last.log").open("a", encoding="utf-8") as log:
        helper = Helper(spec, log)
        started = time.monotonic()
        try:
            helper.update()
        except (StepError, OSError, subprocess.SubprocessError, KeyError) as exc:
            helper.say(f"FAILED: {exc}")
            helper.save(state="failed", error=str(exc), finished_at=_now())
            code = 1
        else:
            helper.say(f"Done in {time.monotonic() - started:.0f}s.")
            helper.save(state="ok", step="done", finished_at=_now())
            code = 0
        finally:
            (update_dir / "lock").unlink(missing_ok=True)
    return code


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
