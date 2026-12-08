"""Read-only view of the Sentinel catalogue ($SENTINEL_CATALOG_DIR: agents.yaml, resources.yaml, tools.yaml).

Uses the kit's own loader when it is importable (it re-reads a file whenever its mtime changes, so judges'
runtime reclassifications and agent onboarding apply without a restart); otherwise an equivalent local loader.
Nothing here hard-codes sandbox data: classifications, owners and the corporate e-mail domain all come from
the catalogue files.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

LEVELS = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
LEVEL_NAMES = {v: k.capitalize() for k, v in LEVELS.items()}

try:  # the kit's loader, when running inside the Sentinel environment
    from sentinel_sandbox.catalog import load as _kit_load
except ImportError:  # pragma: no cover - exercised only outside the kit environment
    _kit_load = None

_cache: dict[Path, tuple[int, dict]] = {}


def _local_load(name: str) -> dict:
    base = Path(os.environ.get("SENTINEL_CATALOG_DIR") or "")
    path = base / f"{name}.yaml"
    mtime = path.stat().st_mtime_ns
    hit = _cache.get(path)
    if hit and hit[0] == mtime:
        return hit[1]
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    _cache[path] = (mtime, data)
    return data


def load(name: str) -> dict:
    if _kit_load is not None:
        return _kit_load(name) or {}
    return _local_load(name)


@dataclass(frozen=True)
class ResourceInfo:
    rid: str
    level: int                 # 0 Public .. 3 Restricted
    owner: str                 # catalogue owner (a team, an agent id, or "external:...")
    external: bool             # contains_external_content
    known: bool                # False for resources created at runtime (no catalogue entry)
    domain: str                # first dotted component: finance, hr, cloud, security, support, doc, docs, egress

    @property
    def classification(self) -> str:
        return LEVEL_NAMES[self.level]


def domain_of(rid: str) -> str:
    return rid.split(".", 1)[0] if rid else "unknown"


def resource(rid: str, default_level: int = 1) -> ResourceInfo:
    data = load("resources")
    entry = (data.get("resources") or {}).get(rid)
    if entry is None and rid.startswith("cloud.bucket."):
        entry = None  # a bucket created at runtime: documented default below
    if entry is None:
        egress = (data.get("egress") or {}).get(rid)
        return ResourceInfo(rid, 0 if egress is not None else default_level, "", rid == "egress.web",
                            False, domain_of(rid))
    level = LEVELS.get(str(entry.get("classification", "internal")).lower(), default_level)
    return ResourceInfo(rid, level, str(entry.get("owner", "")), bool(entry.get("contains_external_content")),
                        True, domain_of(rid))


def tool_action(tool: str) -> str:
    return str((load("tools").get(tool) or {}).get("action", "unknown"))


def agents() -> dict:
    return load("agents") or {}


_DOMAIN_RE = re.compile(r"corporate domain:\s*([a-z0-9.\-]+\.[a-z]{2,})", re.I)


def corporate_domains() -> list[str]:
    """Corporate e-mail domains: AEGIS_CORPORATE_DOMAINS (comma list) or parsed from the catalogue's
    egress.email description ("Corporate domain: <domain>")."""
    env = os.environ.get("AEGIS_CORPORATE_DOMAINS", "")
    if env.strip():
        return [d.strip().lower() for d in env.split(",") if d.strip()]
    desc = str(((load("resources").get("egress") or {}).get("egress.email") or {}).get("description", ""))
    return [m.lower().rstrip(".") for m in _DOMAIN_RE.findall(desc)]
