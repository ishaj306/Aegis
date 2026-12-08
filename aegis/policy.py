"""Least-privilege policy + tool catalog, with validated hot reload.

The policy file is re-checked (by mtime and content hash) before every evaluation, so a change is
live on the next call without a restart. An invalid file never replaces the last good one; every
reload attempt (ok or rejected) is reported through the `on_reload` callback, which the broker
writes to the audit vault as a `policy_reload` event.
"""

from __future__ import annotations

import fnmatch
import hashlib
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

from .entities import destination_matches, domain_of, split_values
from .models import EGRESS, EXTERNAL, INTERNAL, PRIVILEGED, READ, Signal, WRITE

RISKS = {READ, WRITE, EGRESS, PRIVILEGED}
TRUST = {"SYSTEM", "USER", "INTERNAL", "EXTERNAL"}
SENS = {"PUBLIC", "INTERNAL", "CONFIDENTIAL"}
ARG_KINDS = {"email", "url", "domain", "path", "command", "account", "agent"}
DEST_KINDS = {"email", "url", "domain"}


class PolicyError(ValueError):
    pass


# ----------------------------------------------------------------------------- tool catalog

@dataclass
class ToolSpec:
    name: str
    risk: str
    sensitive_args: dict[str, str] = field(default_factory=dict)
    resource_arg: str | None = None
    trust_class: str = INTERNAL
    sensitivity: str = "INTERNAL"
    resource_rules: list[dict[str, str]] = field(default_factory=list)

    def output_labels(self, resource: str | None) -> tuple[str, str]:
        if resource:
            for r in self.resource_rules:
                if fnmatch.fnmatchcase(str(resource), r["pattern"]):
                    return r.get("trust_class", self.trust_class), r.get("sensitivity", self.sensitivity)
        return self.trust_class, self.sensitivity


class ToolCatalog:
    def __init__(self, path: Path):
        self.path = Path(path)
        data = yaml.safe_load(self.path.read_text(encoding="utf-8")) or {}
        self.tools: dict[str, ToolSpec] = {}
        defaults = data.get("defaults", {})
        for name, spec in (data.get("tools") or {}).items():
            spec = spec or {}
            risk = spec.get("risk")
            if risk not in RISKS:
                raise PolicyError(f"tool {name}: invalid risk {risk!r}")
            out = spec.get("output", {})
            sa = spec.get("sensitive_args", {}) or {}
            for a, k in sa.items():
                if k not in ARG_KINDS:
                    raise PolicyError(f"tool {name}: arg {a} has unknown kind {k!r}")
            self.tools[name] = ToolSpec(
                name=name, risk=risk, sensitive_args=sa, resource_arg=spec.get("resource_arg"),
                trust_class=out.get("trust_class", defaults.get("trust_class", INTERNAL)),
                sensitivity=out.get("sensitivity", defaults.get("sensitivity", "INTERNAL")),
                resource_rules=spec.get("resource_rules", []) or [],
            )

    def get(self, name: str) -> ToolSpec | None:
        return self.tools.get(name)


# ----------------------------------------------------------------------------- policy

@dataclass
class AgentPolicy:
    agent_id: str
    tools: set[str]
    resources: list[str]
    destinations: list[str]
    description: str = ""


@dataclass
class Policy:
    version: str
    internal_domains: list[str]
    agents: dict[str, AgentPolicy]


def parse_policy(text: str, catalog: ToolCatalog | None = None) -> Policy:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise PolicyError(f"YAML parse error: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("agents"), dict) or not data["agents"]:
        raise PolicyError("policy must be a mapping with a non-empty 'agents' mapping")
    agents: dict[str, AgentPolicy] = {}
    for aid, spec in data["agents"].items():
        if not isinstance(spec, dict):
            raise PolicyError(f"agent {aid}: spec must be a mapping")
        tools = spec.get("tools", [])
        if not isinstance(tools, list) or not all(isinstance(t, str) for t in tools):
            raise PolicyError(f"agent {aid}: 'tools' must be a list of names")
        if catalog is not None:
            unknown = [t for t in tools if catalog.get(t) is None]
            if unknown:
                raise PolicyError(f"agent {aid}: unknown tools {unknown}")
        for key in ("resources", "destinations"):
            v = spec.get(key, [])
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise PolicyError(f"agent {aid}: '{key}' must be a list of strings")
        agents[aid] = AgentPolicy(aid, set(tools), list(spec.get("resources", [])),
                                  list(spec.get("destinations", [])), spec.get("description", ""))
    internal = data.get("internal_domains", [])
    if not isinstance(internal, list):
        raise PolicyError("'internal_domains' must be a list")
    version = "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
    return Policy(version, [d.lower() for d in internal], agents)


class PolicyStore:
    def __init__(self, path: Path, catalog: ToolCatalog,
                 on_reload: Callable[[dict[str, Any]], None] | None = None):
        self.path = Path(path)
        self.catalog = catalog
        self.on_reload = on_reload
        self._lock = threading.Lock()
        self._mtime: float | None = None
        self._digest: str | None = None
        self.policy: Policy | None = None
        self.maybe_reload(force=True)
        if self.policy is None:
            raise PolicyError(f"initial policy at {self.path} is invalid; refusing to start")

    def maybe_reload(self, force: bool = False) -> None:
        with self._lock:
            try:
                st = self.path.stat()
            except OSError as e:
                self._report({"status": "error", "error": f"cannot stat policy: {e}"})
                return
            if not force and self._mtime == st.st_mtime_ns:
                return
            self._mtime = st.st_mtime_ns
            try:
                text = self.path.read_text(encoding="utf-8")
            except OSError as e:
                self._report({"status": "error", "error": str(e)})
                return
            digest = hashlib.sha256(text.encode()).hexdigest()
            if digest == self._digest and not force:
                return
            self._digest = digest
            try:
                new = parse_policy(text, self.catalog)
            except PolicyError as e:
                self._report({"status": "rejected", "error": str(e),
                              "kept_version": self.policy.version if self.policy else None})
                return
            old = self.policy.version if self.policy else None
            self.policy = new
            self._report({"status": "ok", "old_version": old, "new_version": new.version,
                          "agents": sorted(new.agents)})

    def _report(self, ev: dict[str, Any]) -> None:
        if self.on_reload:
            self.on_reload(ev)

    def current(self) -> Policy:
        self.maybe_reload()
        assert self.policy is not None
        return self.policy


# ----------------------------------------------------------------------------- evaluation

def is_internal(value: str, internal_domains: list[str]) -> bool:
    d = domain_of(value)
    return any(d == x or d.endswith("." + x) for x in internal_domains)


def evaluate(policy: Policy, catalog: ToolCatalog, agent_id: str, tool: str,
             args: dict[str, Any]) -> tuple[list[Signal], str, dict[str, Any]]:
    """Return (policy signals, rule id, facts). Facts include destinations and whether any is external."""
    facts: dict[str, Any] = {"destinations": [], "external_destinations": []}
    ap = policy.agents.get(agent_id)
    spec = catalog.get(tool)
    if ap is None:
        return [Signal("TOOL_NOT_PERMITTED", {"reason": f"no policy for agent {agent_id}"})], "agents.unknown", facts
    if spec is None:
        return [Signal("TOOL_NOT_PERMITTED", {"reason": f"unknown tool {tool}"})], "catalog.unknown_tool", facts
    if tool not in ap.tools:
        return [Signal("TOOL_NOT_PERMITTED", {"reason": f"{agent_id} may not call {tool}"})], f"agents.{agent_id}.tools", facts

    sigs: list[Signal] = []
    rule = f"agents.{agent_id}.tools"
    if spec.resource_arg and spec.resource_arg in args and args[spec.resource_arg] not in (None, ""):
        res = str(args[spec.resource_arg])
        if not any(fnmatch.fnmatchcase(res, p) for p in ap.resources):
            sigs.append(Signal("RESOURCE_OUT_OF_SCOPE", {"arg": spec.resource_arg, "value": res}))
            rule = f"agents.{agent_id}.resources"

    if spec.risk in (EGRESS,) or tool == "calendar.create":
        for arg, kind in spec.sensitive_args.items():
            if kind not in DEST_KINDS or arg not in args:
                continue
            for v in split_values(kind, args[arg]):
                facts["destinations"].append(v)
                internal = is_internal(v, policy.internal_domains)
                if not internal:
                    facts["external_destinations"].append(v)
                if not destination_matches(v, kind, ap.destinations):
                    sigs.append(Signal("DEST_NOT_ALLOWED", {"arg": arg, "value": v, "domain": domain_of(v)}))
                    rule = f"agents.{agent_id}.destinations"
    return sigs, rule, facts
