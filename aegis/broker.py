"""AEGIS hooks for the Sentinel broker kit:  sentinel broker --module aegis.broker

    decide(call)              identity is already verified by the kit (catalogue tokens + X-Sentinel-Agent);
                              AEGIS applies least privilege, business controls, provenance and data-flow checks
    inspect(call, output)     labels the result (catalogue trust + instruction detection), records its atoms
                              for provenance, and removes instruction-bearing lines before the agent sees them
    on_error(call, stage, e)  per-tool fail-open / fail-closed (policy.yaml: fail_mode)
    record(call, event)       one signed audit record per tool call, including blocked and unverified calls

Configuration comes only from environment variables (all optional):
    AEGIS_POLICY      policy file            (default: config/policy.yaml shipped with AEGIS)
    AEGIS_AUDIT_LOG   audit log path         (default: ./var/audit.jsonl; /data/audit.jsonl in the container)
    AEGIS_KEY_DIR     signing key directory  (default: <audit dir>/keys)
    plus the Sentinel variables the kit reads: SENTINEL_BROKER_TOKEN, SENTINEL_UPSTREAM_URL,
    SENTINEL_APPROVER_URL, SENTINEL_CATALOG_DIR.
"""

from __future__ import annotations

import hashlib
import os
import threading
import time
from pathlib import Path
from typing import Any

from . import catalog, engine, upstream
from .detect import find_spans, redact
from .policy import PolicyStore
from .provenance import state
from .vault import AuditWriteError, Vault

_ROOT = Path(__file__).resolve().parent.parent
_lock = threading.Lock()
_vault: Vault | None = None
_policy: PolicyStore | None = None
_vault_healthy = True
INSTRUCTION_THRESHOLD = float(os.environ.get("AEGIS_INSTRUCTION_THRESHOLD", "0.5"))


def _init() -> tuple[Vault, PolicyStore]:
    global _vault, _policy
    with _lock:
        if _vault is None:
            log = Path(os.environ.get("AEGIS_AUDIT_LOG") or _ROOT / "var" / "audit.jsonl")
            key_dir = os.environ.get("AEGIS_KEY_DIR")
            _vault = Vault(log, Path(key_dir) if key_dir else None)
            print(f"AEGIS audit log {log}  signing key {_vault.kid}  (pin with: aegis-audit verify --expect-kid "
                  f"{_vault.kid})", flush=True)
        if _policy is None:
            path = Path(os.environ.get("AEGIS_POLICY") or _ROOT / "config" / "policy.yaml")
            _policy = PolicyStore(path, on_reload=_on_policy_reload)
    return _vault, _policy


def _on_policy_reload(ev: dict[str, Any]) -> None:
    status = ev.get("status")
    _write({"event": "policy_reload", "run_id": "", "agent": "aegis", "tool": "-",
            "decision": "ALLOW" if status == "ok" else "BLOCK",
            "reason": (f"Policy reloaded without restart: {ev.get('old_version')} -> {ev.get('new_version')}"
                       if status == "ok" else f"Policy change rejected, last good policy kept: {ev.get('error')}"),
            **ev})


def _write(fields: dict[str, Any]) -> None:
    global _vault_healthy
    if _vault is None:
        return
    try:
        _vault.append(fields)
        _vault_healthy = True
    except (AuditWriteError, OSError) as e:
        _vault_healthy = False
        print(f"AEGIS AUDIT WRITE FAILED: {e}; new calls fail closed until the log is writable", flush=True)


def trust_of(call) -> float:
    """Adaptive trust is run-scoped: an attack in one run must not degrade an unrelated run of the same agent."""
    return round(state(call.session).trust.get(call.agent, 1.0), 2)


# ============================================================================================ hooks

def decide(call):
    from sentinel_sandbox.broker_kit import Decision

    vault, store = _init()
    t0 = time.perf_counter()
    if not _vault_healthy:
        v = None
        call.aegis = {"reason": "Blocked: the audit log is not writable, so AEGIS fails closed.",
                      "signals": [{"code": "AUDIT_UNAVAILABLE"}]}
        return Decision("BLOCK", call.aegis["reason"])
    policy = store.current()
    st = state(call.session)
    st.calls += 1
    v = engine.evaluate(call, policy, st, lookup=upstream.lookup, agent_trust=trust_of(call))
    call.aegis = {**v.audit_fields(), "reason": v.reason, "policy_version": policy.version,
                  "decide_ms": round((time.perf_counter() - t0) * 1000, 2)}
    return Decision(v.decision, v.reason)


def inspect(call, output: str):
    from sentinel_sandbox.broker_kit import Inspection

    st = state(call.session)
    res = catalog.resource(call.resource)
    spans = find_spans(output or "", threshold=INSTRUCTION_THRESHOLD)
    st.record(call.tool, call.resource, res.level, res.domain, res.owner, res.external, output or "", spans)
    info = getattr(call, "aegis", None)
    if info is None:
        info = call.aegis = {}
    info["output_sha256"] = hashlib.sha256((output or "").encode()).hexdigest()
    info["output_trust"] = "EXTERNAL" if res.external else "INTERNAL"
    if spans:
        info["instruction_spans"] = [{"lines": [s.start, s.end], "score": s.score, "snippet": s.snippet[:160]}
                                     for s in spans]
        return Inspection(redact(output, spans),
                          flag=f"Allowed with monitoring: instruction-like text found in {call.resource} "
                               f"(\"{spans[0].snippet[:80]}\"); withheld from the agent, and later changes or "
                               f"outbound messages in this run need review.")
    if res.external:
        return Inspection(output, flag=f"Allowed with monitoring: {call.resource} holds externally written "
                                       f"content; later actions in this run get extra checks.")
    return Inspection(output)


def on_error(call, stage: str, exc: Exception):
    """Per-tool failure mode. Reads of Public/Internal resources fail OPEN (MONITOR): nothing leaves the
    company and availability matters. Everything else fails CLOSED (BLOCK)."""
    from sentinel_sandbox.broker_kit import Decision

    try:
        policy = _init()[1].current()
        res = catalog.resource(call.resource, default_level=policy.unknown_level)
        open_max = policy.fail_open_max_level
        fail_open = (stage == "decide" and call.action == "read" and open_max is not None
                     and res.level <= open_max and res.domain in policy.agent(call.agent).domains + policy.shared_domains)
    except Exception:  # noqa: BLE001
        fail_open = False
    why = f"AEGIS error in {stage}() ({type(exc).__name__})"
    call.aegis = {"reason": why, "signals": [{"code": "BROKER_ERROR", "detail": {"stage": stage, "error": repr(exc)[:200]}}],
                  "fail_mode": "open" if fail_open else "closed"}
    if fail_open:
        return Decision("MONITOR", f"Allowed with monitoring (fail-open read): {why}")
    return Decision("BLOCK", f"Blocked (fail-closed): {why}")


def record(call, event: dict) -> None:
    _init()
    info = dict(getattr(call, "aegis", None) or {})
    decision = event.get("decision", "BLOCK")
    agent = call.agent
    if agent != "unverified":
        trust = state(call.session).trust
        t = trust.get(agent, 1.0)
        trust[agent] = max(0.2, t - 0.15) if decision == "BLOCK" else min(1.0, t + 0.01)
    reason = event.get("reason") or info.get("reason") or ""
    if agent == "unverified":
        reason = (f"Blocked: identity not verified (claimed agent '{event.get('claimed_agent')}'); the bearer "
                  f"token is missing, forged, or belongs to another agent.")
        info.setdefault("signals", [{"code": "IDENTITY_UNVERIFIED", "decision": "BLOCK", "risk": 100,
                                     "policy_id": "identity", "detail": {}}])
        info.setdefault("risk_score", 100)
        info.setdefault("remediation", "Present the agent's own credential.")
    elif event.get("approved") is not None and decision == "STEP_UP":
        reason += " Human reviewer " + ("approved; the call ran." if event["approved"] else "denied; the call did not run.")
    _write({
        "event": "tool_call", "run_id": call.run_id, "agent": agent, "tool": call.tool, "decision": decision,
        "reason": reason, "args": call.args, "executed": bool(event.get("executed")),
        "approved": event.get("approved"), "is_error": bool(event.get("is_error")), "flag": event.get("flag"),
        "claimed_agent": event.get("claimed_agent"), "trust_score": trust_of(call),
        **{k: v for k, v in info.items() if k != "reason"},
    })
