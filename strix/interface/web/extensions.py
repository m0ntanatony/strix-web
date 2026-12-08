"""MCP servers and skills, as managed from the web Settings page.

MCP servers live in the file the engine already reads
(``~/.strix/mcp-servers.json``, a JSON list of ``McpConnectionConfig``).
Custom skills live in ``<data-dir>/skills/<category>/<name>.md``; the web
server puts that directory on ``STRIX_SKILLS_DIR`` for itself and every scan,
so custom skills appear next to the built-in ones and a custom skill with a
built-in's path overrides it.

Secrets (MCP bearer tokens and env values) are never sent to the browser. The
editor sends back the sentinel ``KEEP_SECRET`` for an unchanged secret.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from strix.utils.secret_files import write_secret_text


KEEP_SECRET = "__strix_keep_secret__"  # noqa: S105 - sentinel, not a secret
_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_MAX_SKILL_BYTES = 256 * 1024


# -- MCP -----------------------------------------------------------------------


def mcp_path() -> Path:
    from strix.tools.mcp import loader

    return loader._resolve_path(None)


def _read_mcp_raw() -> list[dict[str, Any]]:
    try:
        data = json.loads(mcp_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return [entry for entry in data if isinstance(entry, dict)] if isinstance(data, list) else []


def describe_mcp() -> dict[str, Any]:
    servers = []
    for entry in _read_mcp_raw():
        public = dict(entry)
        auth = public.get("auth")
        if isinstance(auth, dict) and auth.get("token"):
            public["auth"] = {**auth, "token": KEEP_SECRET}
        env = public.get("env")
        if isinstance(env, dict):
            public["env"] = dict.fromkeys(env, KEEP_SECRET)
        servers.append(public)
    return {"path": str(mcp_path()), "servers": servers, "keep_secret": KEEP_SECRET}


def save_mcp(servers: Any) -> dict[str, Any]:
    from strix.tools.mcp.config import McpConnectionConfig

    if not isinstance(servers, list):
        return {"ok": False, "errors": {"_": "servers must be a list"}}
    previous = {str(e.get("name")): e for e in _read_mcp_raw()}
    errors: dict[str, str] = {}
    cleaned: list[dict[str, Any]] = []
    names: set[str] = set()
    for index, entry in enumerate(servers):
        label = (
            str(entry.get("name") or f"#{index + 1}")
            if isinstance(entry, dict)
            else f"#{index + 1}"
        )
        if not isinstance(entry, dict):
            errors[label] = "must be an object"
            continue
        entry = {k: v for k, v in entry.items() if v not in (None, "", [], {})}
        old = previous.get(str(entry.get("name")), {})
        auth = entry.get("auth")
        if isinstance(auth, dict):
            # ``kind`` is the discriminator; files written with defaults
            # excluded may omit it.
            auth = entry["auth"] = {"kind": "bearer", **auth}
        if isinstance(auth, dict) and auth.get("token") == KEEP_SECRET:
            old_token = (old.get("auth") or {}).get("token")
            if old_token:
                entry["auth"] = {**auth, "token": old_token}
            else:
                entry.pop("auth")
        env = entry.get("env")
        if isinstance(env, dict):
            old_env = old.get("env") or {}
            entry["env"] = {
                k: (old_env.get(k, "") if v == KEEP_SECRET else v) for k, v in env.items()
            }
        try:
            config = McpConnectionConfig.model_validate(entry)
        except ValidationError as exc:
            first = exc.errors()[0] if exc.errors() else {"msg": "invalid", "loc": ()}
            loc = ".".join(str(p) for p in first.get("loc", ()))
            errors[label] = f"{loc}: {first.get('msg')}" if loc else str(first.get("msg"))
            continue
        if config.name in names:
            errors[label] = "duplicate name"
            continue
        names.add(config.name)
        dumped = config.model_dump(mode="json", exclude_defaults=True)
        if config.auth is not None:
            dumped["auth"] = config.auth.model_dump(mode="json")
        cleaned.append(dumped)
    if errors:
        return {"ok": False, "errors": errors}
    write_secret_text(mcp_path(), json.dumps(cleaned, indent=2))
    return {"ok": True, "errors": {}}


def mcp_server_names() -> list[str]:
    return [str(e["name"]) for e in _read_mcp_raw() if e.get("name")]


# -- skills --------------------------------------------------------------------


class SkillError(ValueError):
    pass


def custom_skills_dir(data_dir: Path) -> Path:
    return data_dir / "skills"


def register_custom_skills_dir(data_dir: Path) -> None:
    """Expose ``<data>/skills`` to this process and every scan it launches."""
    from strix.skills import SKILLS_DIR_ENV

    directory = custom_skills_dir(data_dir)
    directory.mkdir(parents=True, exist_ok=True)
    existing = [p for p in os.environ.get(SKILLS_DIR_ENV, "").split(os.pathsep) if p]
    if str(directory) not in existing:
        os.environ[SKILLS_DIR_ENV] = os.pathsep.join([str(directory), *existing])


def _check(category: str, name: str) -> None:
    if not _NAME_RE.fullmatch(category) or not _NAME_RE.fullmatch(name):
        raise SkillError("Category and name: lowercase letters, digits, '_' and '-' only.")
    if category in {"scan_modes", "coordination", "analysis"}:
        raise SkillError("That category is reserved for internal skills.")


def list_skills(data_dir: Path) -> dict[str, Any]:
    from strix.skills import get_available_skills

    custom_root = custom_skills_dir(data_dir)
    custom = {f"{p.parent.name}/{p.stem}" for p in custom_root.glob("*/*.md") if p.is_file()}
    groups = []
    for category, skills in sorted(get_available_skills().items()):
        groups.append(
            {
                "category": category,
                "skills": [
                    {
                        "name": s["name"],
                        "id": f"{category}/{s['name']}",
                        "description": s.get("description") or "",
                        "custom": f"{category}/{s['name']}" in custom,
                    }
                    for s in skills
                ],
            }
        )
    return {"directory": str(custom_root), "groups": groups}


def read_skill(data_dir: Path, skill_id: str) -> dict[str, Any]:
    from strix.skills import _qualified_skill_file_for_name

    category, _, name = skill_id.partition("/")
    _check(category, name)
    custom_file = custom_skills_dir(data_dir) / category / f"{name}.md"
    if custom_file.is_file():
        return {"id": skill_id, "custom": True, "content": custom_file.read_text(encoding="utf-8")}
    path = _qualified_skill_file_for_name(skill_id)
    if path is None or not path.is_file():
        raise SkillError("Unknown skill.")
    return {"id": skill_id, "custom": False, "content": path.read_text(encoding="utf-8")}


def write_skill(data_dir: Path, category: str, name: str, content: str) -> str:
    _check(category, name)
    if len(content.encode()) > _MAX_SKILL_BYTES:
        raise SkillError("Skill is too large (256 KB max).")
    if not content.strip():
        raise SkillError("Skill content is empty.")
    if not content.lstrip().startswith("---"):
        # The engine lists skills by their frontmatter description.
        content = f"---\nname: {name}\ndescription: {name.replace('_', ' ')}\n---\n\n{content}"
    path = custom_skills_dir(data_dir) / category / f"{name}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return f"{category}/{name}"


def delete_skill(data_dir: Path, skill_id: str) -> bool:
    category, _, name = skill_id.partition("/")
    _check(category, name)
    path = custom_skills_dir(data_dir) / category / f"{name}.md"
    if not path.is_file():
        return False
    path.unlink()
    if not any(path.parent.iterdir()):
        path.parent.rmdir()
    return True


__all__ = [
    "KEEP_SECRET",
    "SkillError",
    "delete_skill",
    "describe_mcp",
    "list_skills",
    "mcp_server_names",
    "read_skill",
    "register_custom_skills_dir",
    "save_mcp",
    "write_skill",
]
