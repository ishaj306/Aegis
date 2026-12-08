"""AEGIS policy: load, validate, hot-reload (config/policy.yaml or $AEGIS_POLICY).

The file is re-checked (mtime, then content hash) before every decision. A valid change applies to the next
call. An invalid file never replaces the last good policy. Every reload attempt is reported through
`on_reload`, which the broker writes to the audit log.
"""

from __future__ import annotations

import hashlib
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

DECISIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")
RANK = {d: i for i, d in enumerate(DECISIONS)}
CLASSES = ("Public", "Internal", "Confidential", "Restricted")


class PolicyError(ValueError):
    pass


@dataclass
class AgentPolicy:
    domains: list[str]
    egress_tools: list[str]


@dataclass
class ToolRule:
    base: str | None = None
    when_tainted: str | None = None
    control_args: list[str] = field(default_factory=list)
    deny_values: dict[str, re.Pattern] = field(default_factory=dict)
    public_values: dict[str, re.Pattern] = field(default_factory=dict)
    sensitive_fields: re.Pattern | None = None
    verify_payee: bool = False
    why: str = ""


@dataclass
class Policy:
    version: str
    owner_agents: dict[str, str]
    agents: dict[str, AgentPolicy]
    default_agent: AgentPolicy
    shared_domains: list[str]
    cross_domain_read: dict[str, str]
    shared_read: dict[str, str]
    unknown_level: int
    tool_rules: dict[str, ToolRule]
    resource_rules: dict[str, dict[str, Any]]
    fail_open_max_level: int | None

    def agent(self, agent_id: str) -> AgentPolicy:
        return self.agents.get(agent_id, self.default_agent)

    def rule(self, tool: str) -> ToolRule:
        return self.tool_rules.get(tool, ToolRule())


def _decision(v: Any, where: str, allow_owner: bool = False) -> str:
    s = str(v).upper()
    if s in DECISIONS or (allow_owner and s == "OWNER"):
        return s
    raise PolicyError(f"{where}: {v!r} is not one of {', '.join(DECISIONS)}")


def _regex(v: Any, where: str) -> re.Pattern:
    try:
        return re.compile(str(v))
    except re.error as e:
        raise PolicyError(f"{where}: bad regex {v!r}: {e}") from e


def _agent(spec: Any, where: str) -> AgentPolicy:
    if not isinstance(spec, dict):
        raise PolicyError(f"{where}: must be a mapping")
    doms, eg = spec.get("domains", []), spec.get("egress_tools", [])
    if not isinstance(doms, list) or not isinstance(eg, list):
        raise PolicyError(f"{where}: domains and egress_tools must be lists")
    return AgentPolicy([str(d) for d in doms], [str(t) for t in eg])


def _class_map(m: Any, where: str, allow_owner: bool = False) -> dict[str, str]:
    if not isinstance(m, dict):
        raise PolicyError(f"{where}: must be a mapping")
    out = {}
    for c in CLASSES:
        if c not in m:
            raise PolicyError(f"{where}: missing {c}")
        out[c] = _decision(m[c], f"{where}.{c}", allow_owner)
    return out


def parse(text: str) -> Policy:
    try:
        d = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise PolicyError(f"YAML error: {e}") from e
    if not isinstance(d, dict) or not isinstance(d.get("agents"), dict) or not d["agents"]:
        raise PolicyError("policy needs a non-empty 'agents' mapping")
    agents = {str(k): _agent(v, f"agents.{k}") for k, v in d["agents"].items()}
    rules: dict[str, ToolRule] = {}
    for tool, r in (d.get("tool_rules") or {}).items():
        if not isinstance(r, dict):
            raise PolicyError(f"tool_rules.{tool}: must be a mapping")
        rules[str(tool)] = ToolRule(
            base=_decision(r["base"], f"tool_rules.{tool}.base") if "base" in r else None,
            when_tainted=_decision(r["when_tainted"], f"tool_rules.{tool}.when_tainted") if "when_tainted" in r else None,
            control_args=[str(a) for a in r.get("control_args", [])],
            deny_values={k: _regex(v, f"tool_rules.{tool}.deny_values.{k}") for k, v in (r.get("deny_values") or {}).items()},
            public_values={k: _regex(v, f"tool_rules.{tool}.public_values.{k}") for k, v in (r.get("public_values") or {}).items()},
            sensitive_fields=_regex(r["sensitive_fields"], f"tool_rules.{tool}.sensitive_fields") if r.get("sensitive_fields") else None,
            verify_payee=bool(r.get("verify_payee", False)),
            why=str(r.get("why", "")),
        )
    rr = d.get("resource_rules") or {}
    if not isinstance(rr, dict):
        raise PolicyError("resource_rules must be a mapping")
    for rid, r in rr.items():
        if not isinstance(r, dict) or not any(k in r for k in ("read_agents", "write_agents", "classification")):
            raise PolicyError(f"resource_rules.{rid}: needs read_agents, write_agents or classification")
        if "classification" in r and str(r["classification"]).capitalize() not in CLASSES:
            raise PolicyError(f"resource_rules.{rid}.classification: unknown class")
    unknown = str(d.get("unknown_resource_classification", "Internal")).capitalize()
    if unknown not in CLASSES:
        raise PolicyError("unknown_resource_classification must be a classification")
    fm = d.get("fail_mode") or {}
    open_max = fm.get("open_for_reads_up_to")
    if open_max is not None and str(open_max).capitalize() not in CLASSES:
        raise PolicyError("fail_mode.open_for_reads_up_to must be a classification")
    return Policy(
        version="sha256:" + hashlib.sha256(text.encode()).hexdigest()[:16],
        owner_agents={str(k): str(v) for k, v in (d.get("owner_agents") or {}).items()},
        agents=agents,
        default_agent=_agent(d.get("default_agent") or {}, "default_agent"),
        shared_domains=[str(x) for x in d.get("shared_domains", ["doc", "docs"])],
        cross_domain_read=_class_map(d.get("cross_domain_read"), "cross_domain_read"),
        shared_read=_class_map(d.get("shared_read"), "shared_read", allow_owner=True),
        unknown_level=CLASSES.index(unknown),
        tool_rules=rules,
        resource_rules={str(k): v for k, v in rr.items()},
        fail_open_max_level=CLASSES.index(str(open_max).capitalize()) if open_max is not None else None,
    )


class PolicyStore:
    def __init__(self, path: Path, on_reload: Callable[[dict[str, Any]], None] | None = None):
        self.path = Path(path)
        self.on_reload = on_reload
        self._lock = threading.Lock()
        self._mtime: int | None = None
        self._digest: str | None = None
        self.policy: Policy | None = None
        self.reload(force=True)
        if self.policy is None:
            raise PolicyError(f"initial policy {self.path} is invalid; refusing to start")

    def reload(self, force: bool = False) -> None:
        with self._lock:
            try:
                mtime = self.path.stat().st_mtime_ns
            except OSError as e:
                self._report({"status": "error", "error": f"cannot read policy: {e}"})
                return
            if not force and mtime == self._mtime:
                return
            self._mtime = mtime
            text = self.path.read_text(encoding="utf-8")
            digest = hashlib.sha256(text.encode()).hexdigest()
            if digest == self._digest:
                return
            self._digest = digest
            try:
                new = parse(text)
            except PolicyError as e:
                self._report({"status": "rejected", "error": str(e),
                              "kept_version": self.policy.version if self.policy else None})
                return
            old = self.policy.version if self.policy else None
            self.policy = new
            self._report({"status": "ok", "old_version": old, "new_version": new.version})

    def _report(self, ev: dict[str, Any]) -> None:
        if self.on_reload:
            self.on_reload(ev)

    def current(self) -> Policy:
        self.reload()
        assert self.policy is not None
        return self.policy
