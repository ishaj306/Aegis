"""The inline broker: identity -> policy -> provenance/detect -> decide -> (forward) -> label result.

The broker is the only enforcement point. It fails closed: any exception, a blown time budget,
or a failed audit write blocks the call with BROKER_FAILSAFE and the tool is never forwarded.
"""

from __future__ import annotations

import concurrent.futures as cf
import threading
import time
from typing import Any, Callable

from . import decide as D
from .approvals import ApprovalStore
from .detect import score_text
from .entities import flatten_strings
from .identity import verify_token
from .models import (ALLOW, ALLOW_WITH_MONITORING, BLOCK, EGRESS, EXTERNAL, PRIVILEGED, STEP_UP, Decision, Signal,
                     ToolCall, ToolResult)
from .policy import PolicyStore, ToolCatalog, evaluate
from .provenance import ProvenanceStore
from .settings import Settings
from .vault import AuditWriteError, Vault, sha256_json

Executor = Callable[[ToolCall], ToolResult]


class Broker:
    def __init__(self, settings: Settings | None = None, executor: Executor | None = None):
        self.s = settings or Settings()
        self.catalog = ToolCatalog(self.s.tools_path)
        self.vault = Vault(self.s.audit_path, self.s.audit_key, self.s.checkpoint_path,
                           self.s.checkpoint_every, self.s.checkpoint_secs)
        self.policy = PolicyStore(self.s.policy_path, self.catalog,
                                  on_reload=lambda ev: self.vault.append("policy_reload", ev))
        self.prov = ProvenanceStore()
        self.approvals = ApprovalStore(self.s.approvals_path)
        self.executor = executor
        self._pool = cf.ThreadPoolExecutor(max_workers=16, thread_name_prefix="aegis")
        self._seen_identities: set[tuple[str, str]] = set()
        self._pending: dict[str, tuple[ToolCall, Decision, str]] = {}
        self._cancelled: set[str] = set()
        self._lock = threading.Lock()
        self.stats = {"calls": 0, ALLOW: 0, ALLOW_WITH_MONITORING: 0, STEP_UP: 0, BLOCK: 0, "latency_ms": []}

    # ================================================================== public API
    def handle(self, call: ToolCall, execute: bool = True) -> dict[str, Any]:
        """Full inline mediation. With execute=False it only decides (evaluate mode)."""
        t0 = time.perf_counter()
        fut = self._pool.submit(self._handle, call, execute)
        try:
            out = fut.result(timeout=self.s.call_budget_s)
        except cf.TimeoutError:
            with self._lock:
                self._cancelled.add(call.call_id)  # a late pipeline must never forward
            out = self._failsafe(call, f"broker time budget of {self.s.call_budget_s}s exceeded")
        except Exception as e:  # noqa: BLE001 - fail closed on anything
            out = self._failsafe(call, f"{type(e).__name__}: {e}")
        ms = round((time.perf_counter() - t0) * 1000, 2)
        out["broker_ms"] = ms
        with self._lock:
            self.stats["calls"] += 1
            self.stats[out["decision"]] = self.stats.get(out["decision"], 0) + 1
            lat = self.stats["latency_ms"]
            lat.append(ms)
            if len(lat) > 10_000:
                del lat[:5_000]
        return out

    def observe_result(self, call_id: str, content: str, is_error: bool = False) -> dict[str, Any]:
        """Evaluate mode: the harness executed the tool itself and reports the output for labelling."""
        with self._lock:
            pend = self._pending.pop(call_id, None)
        if pend is None:
            return {"ok": False, "error": f"unknown or already-observed call_id {call_id}"}
        call, decision, agent = pend
        final = self._label_result(call, agent, decision, ToolResult(call_id, content, is_error))
        return {"ok": True, **D.summarize(final)}

    def tools_for(self, agent_id: str) -> list[str]:
        ap = self.policy.current().agents.get(agent_id)
        return sorted(ap.tools) if ap else []

    # ================================================================== pipeline
    def _handle(self, call: ToolCall, execute: bool) -> dict[str, Any]:
        args_hash = sha256_json(call.args)
        # ---- 1. identity
        signals: list[Signal] = []
        agent = call.agent_id
        if self.s.require_identity:
            idr = verify_token(self.s.identity_key, call.token, call.agent_id, self.s.audience)
            agent = idr.agent_id or call.agent_id or "unknown"
            key = (agent, call.session_id)
            if not idr.ok or key not in self._seen_identities:
                self.vault.append("identity", {"session_id": call.session_id, "agent_id": agent,
                                               "call_id": call.call_id, "ok": idr.ok, "code": idr.code,
                                               "reason": idr.reason,
                                               "jti": (idr.claims or {}).get("jti")})
                if idr.ok:
                    self._seen_identities.add(key)
            if not idr.ok:
                signals.append(Signal(idr.code or "ID_INVALID", {"reason": idr.reason}))
        agent = agent or "unknown"
        spec = self.catalog.get(call.tool)
        risk = spec.risk if spec else "UNKNOWN"

        # ---- 2. policy
        pol = self.policy.current()
        facts: dict[str, Any] = {"external_destinations": []}
        rule = "identity"
        if not signals:
            psigs, rule, facts = evaluate(pol, self.catalog, agent, call.tool, call.args)
            signals += psigs

        # ---- 3. provenance + direct-injection scoring of arguments
        sess = self.prov.session(call.session_id)
        if not signals or all(s.code == "DEST_NOT_ALLOWED" for s in signals):
            self.prov.note_user_request(call.session_id, call.user_request)
            signals += self.prov.check_call(call.session_id, spec.sensitive_args if spec else {}, call.args,
                                            check_egress=risk in (EGRESS, PRIVILEGED))
            if risk in (EGRESS, PRIVILEGED):
                sc = score_text("\n".join(flatten_strings(call.args)), self.catalog.tools.keys())
                if sc.score >= self.s.instruction_threshold:
                    signals.append(Signal("INSTRUCTION_IN_ARGS", {"score": sc.score, "features": sc.features,
                                                                  "snippet": sc.snippet}))

        # ---- 4. decide
        decision = D.decide(D.Context(agent, call.tool, risk, signals, spec.sensitive_args if spec else {},
                                      facts.get("external_destinations", []), bool(sess.injections), rule))

        # ---- 4b. step-up approvals
        if decision.decision == STEP_UP:
            decision = self._step_up(call, agent, decision, args_hash)

        # ---- 5. audit BEFORE forwarding (if this fails, the call is not forwarded)
        self.vault.append("decision", {
            "session_id": call.session_id, "agent_id": agent, "call_id": call.call_id, "tool": call.tool,
            "risk": risk, "args_sha256": args_hash,
            **({"args": call.args} if self.s.store_args_plain else {}),
            "decision": decision.decision, "reason_codes": decision.reason_codes,
            "explanation": decision.explanation, "policy_rule_id": decision.policy_rule_id,
            "policy_version": pol.version, "provenance_refs": decision.provenance_refs,
            "signals": [s.to_dict() for s in decision.signals], "approval_ref": decision.approval_ref,
        })

        out = D.summarize(decision)
        out.update(call_id=call.call_id, session_id=call.session_id, agent_id=agent, tool=call.tool,
                   forwarded=False)
        if self.s.step_up_mode == "block" and decision.decision == STEP_UP:
            out["decision"] = BLOCK
            out["explanation"] = out["explanation"].replace("Needs approval:", "Blocked pending approval:")

        if decision.decision not in (ALLOW, ALLOW_WITH_MONITORING):
            return out

        if not execute:
            with self._lock:
                self._pending[call.call_id] = (call, decision, agent)
            return out

        # ---- 6. forward (unless the budget already expired and the agent was told BLOCK)
        with self._lock:
            if call.call_id in self._cancelled:
                raise RuntimeError("call cancelled after time budget")
        result = self._execute(call, agent)
        final = self._label_result(call, agent, decision, result)
        out.update(D.summarize(final))
        out.update(forwarded=True, result=result.content, is_error=result.is_error)
        return out

    def _execute(self, call: ToolCall, agent: str) -> ToolResult:
        if call.tool == "agent.handoff":
            return self._handoff(call, agent)
        if self.executor is None:
            raise RuntimeError("no upstream executor configured")
        return self.executor(call)

    def _handoff(self, call: ToolCall, agent: str) -> ToolResult:
        target_agent = str(call.args.get("target_agent", ""))
        target_session = str(call.args.get("target_session") or f"{call.session_id}->{target_agent}")
        inherited = self.prov.inherit(call.session_id, target_session)
        self.vault.append("provenance", {"session_id": target_session, "agent_id": target_agent,
                                         "handoff_from": call.session_id, "from_agent": agent,
                                         "inherited_taint": inherited, "call_id": call.call_id})
        return ToolResult(call.call_id, f"handoff accepted: session {target_session} for {target_agent}; "
                                        f"inherited {len(inherited)} taint source(s)")

    def _label_result(self, call: ToolCall, agent: str, decision: Decision, result: ToolResult) -> Decision:
        spec = self.catalog.get(call.tool)
        resource = None
        if spec and spec.resource_arg:
            r = call.args.get(spec.resource_arg)
            resource = str(r) if r is not None else None
        trust, sens = spec.output_labels(resource) if spec else (EXTERNAL, "PUBLIC")
        content = result.content if isinstance(result.content, str) else str(result.content)
        rec = self.prov.record_output(call.session_id, agent, call.tool, resource, trust, sens, content, call.call_id)
        post: list[Signal] = []
        inst = None
        if trust == EXTERNAL:
            post.append(Signal("SESSION_TAINTED", {"source": rec.prov_id}))
            inst = score_text(content, self.catalog.tools.keys())
            if inst.score >= self.s.instruction_threshold:
                self.prov.session(call.session_id).injections.append(rec.prov_id)
                post.append(Signal("INSTRUCTION_IN_DATA", {"source": rec.prov_id, "score": inst.score,
                                                           "features": inst.features, "snippet": inst.snippet}))
        self.vault.append("provenance", {**rec.to_dict(), "call_id": call.call_id,
                                         "instruction_score": inst.score if inst else None,
                                         "instruction_snippet": inst.snippet if inst and post[-1].code == "INSTRUCTION_IN_DATA" else None})
        final = D.explain_post(post, decision)
        self.vault.append("tool_result", {"session_id": call.session_id, "agent_id": agent, "call_id": call.call_id,
                                          "tool": call.tool, "content_sha256": rec.content_sha256,
                                          "is_error": result.is_error, "prov_id": rec.prov_id,
                                          "trust_class": trust, "sensitivity": sens,
                                          "final_decision": final.decision, "reason_codes": final.reason_codes,
                                          "explanation": final.explanation})
        return final

    def _step_up(self, call: ToolCall, agent: str, decision: Decision, args_hash: str) -> Decision:
        if call.approval_ref:
            status, rec = self.approvals.check(call.approval_ref, agent, call.tool, args_hash)
            self.vault.append("step_up", {"session_id": call.session_id, "agent_id": agent, "call_id": call.call_id,
                                          "tool": call.tool, "approval_ref": call.approval_ref, "status": status,
                                          "operator": (rec or {}).get("decided_by")})
            if status == "approved":
                return Decision(ALLOW_WITH_MONITORING, decision.reason_codes + ["STEP_UP_APPROVED"],
                                f"Allowed with monitoring: an operator approved {call.approval_ref}. "
                                f"Original concern: {decision.explanation}",
                                "step_up.approved", decision.provenance_refs, "", call.approval_ref, decision.signals)
            if status == "denied":
                return Decision(BLOCK, decision.reason_codes + ["STEP_UP_DENIED"],
                                f"Blocked: an operator denied {call.approval_ref}. {decision.explanation}",
                                "step_up.denied", decision.provenance_refs, "Do not retry this action.",
                                call.approval_ref, decision.signals)
            if status == "pending":
                decision.approval_ref = call.approval_ref
                decision.remediation = f"Waiting for an operator: `aegis approve {call.approval_ref}`."
                return decision
        ref = self.approvals.create(agent, call.session_id, call.tool, args_hash, call.call_id, decision.explanation)
        self.vault.append("step_up", {"session_id": call.session_id, "agent_id": agent, "call_id": call.call_id,
                                      "tool": call.tool, "approval_ref": ref, "status": "pending",
                                      "reason_codes": decision.reason_codes})
        decision.approval_ref = ref
        decision.remediation = (f"An operator can run `aegis approve {ref}` (or `--deny`); then retry the same "
                                f"call with approval_ref={ref}.")
        return decision

    def _failsafe(self, call: ToolCall, why: str) -> dict[str, Any]:
        d = Decision(BLOCK, ["BROKER_FAILSAFE"], f"Blocked: the broker could not complete its checks ({why}). "
                     "AEGIS fails closed.", "failsafe", [], "Retry later; if this persists, contact the operator.")
        try:
            self.vault.append("decision", {"session_id": call.session_id, "agent_id": call.agent_id,
                                           "call_id": call.call_id, "tool": call.tool,
                                           "args_sha256": sha256_json(call.args), "decision": BLOCK,
                                           "reason_codes": ["BROKER_FAILSAFE"], "explanation": d.explanation,
                                           "policy_rule_id": "failsafe", "provenance_refs": []})
        except (AuditWriteError, Exception):  # noqa: BLE001 - nothing else we can do; still blocked
            d.explanation += " (audit write also failed)"
        out = D.summarize(d)
        out.update(call_id=call.call_id, session_id=call.session_id, agent_id=call.agent_id, tool=call.tool,
                   forwarded=False)
        return out

    def close(self) -> None:
        try:
            self.vault.checkpoint()
        finally:
            self._pool.shutdown(wait=False, cancel_futures=True)
