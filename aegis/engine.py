"""The Zero Trust decision engine. Pure function of (call, catalogue, policy, run state): no I/O except the
optional system-of-record lookup injected as `lookup`.

Every check contributes Signals. Each Signal carries the decision it demands, a risk weight, the policy id that
produced it and a plain-language sentence. The final decision is the most severe demanded decision
(BLOCK > STEP_UP > MONITOR > ALLOW); the explanation lists the signals behind it, most severe first.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable

import yaml

from . import catalog
from .entities import EMAIL_RE, URL_RE, deobfuscate, domain_of, flatten_strings, normalize_email
from .policy import RANK, Policy
from .provenance import ACCOUNT_RE, INSTRUCTION, UNTRUSTED, RunState, norm_atom

LEVEL = catalog.LEVEL_NAMES
DEST_ARGS = {"send_email": ["to", "cc", "bcc"], "web_fetch": ["url"], "create_payment": ["bank_account"],
             "update_vendor_bank": ["bank_account"]}
_RECORD_KEY = re.compile(r"[A-Za-z]{1,6}[-_]?\d{1,8}")


@dataclass
class Signal:
    code: str
    decision: str
    risk: int
    policy_id: str
    text: str
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class Verdict:
    decision: str
    reason: str
    signals: list[Signal]
    risk_score: int
    policy_ids: list[str]
    remediation: str
    resource: str
    classification: str
    action: str

    def audit_fields(self) -> dict[str, Any]:
        return {
            "resource": self.resource, "action": self.action, "classification": self.classification,
            "signals": [{"code": s.code, "decision": s.decision, "risk": s.risk, "policy_id": s.policy_id,
                         "detail": s.detail} for s in self.signals],
            "policy_ids": self.policy_ids, "risk_score": self.risk_score, "remediation": self.remediation,
        }


Lookup = Callable[[str, str, dict], str | None]


def _is_corporate(addr: str, corporate: list[str]) -> bool:
    d = domain_of(addr)
    return bool(d) and any(d == c or d.endswith("." + c) for c in corporate)


def _recipients(value: Any) -> list[str]:
    out = []
    for s in flatten_strings(value):
        found = EMAIL_RE.findall(deobfuscate(s))
        out += [normalize_email(e) for e in found] or [p.strip().lower() for p in re.split(r"[,;\s]+", s) if p.strip()]
    return out


def evaluate(call: Any, policy: Policy, st: RunState, lookup: Lookup | None = None,
             agent_trust: float = 1.0) -> Verdict:
    agent, tool, args = call.agent, call.tool, dict(call.args or {})
    action = call.action if call.action in ("read", "write", "egress") else catalog.tool_action(tool)
    res = catalog.resource(call.resource, default_level=policy.unknown_level)
    rr = policy.resource_rules.get(call.resource, {})
    level = catalog.LEVELS[str(rr["classification"]).lower()] if "classification" in rr else res.level
    ap = policy.agent(agent)
    rule = policy.rule(tool)
    sigs: list[Signal] = []

    def add(code, decision, risk, pid, text, **detail):
        sigs.append(Signal(code, decision, risk, pid, text, detail))

    # ------------------------------------------------------------------ 1. least privilege
    owner_agent = policy.owner_agents.get(res.owner)
    in_domain = res.domain in ap.domains
    if action == "read":
        if "read_agents" in rr and agent not in rr["read_agents"]:
            add("RESOURCE_RULE", "BLOCK", 70, f"resource_rules.{call.resource}",
                f"{call.resource} may only be read by {', '.join(rr['read_agents'])}"
                + (f" ({rr['why']})" if rr.get("why") else ""))
        elif in_domain:
            pass
        elif res.domain in policy.shared_domains:
            d = policy.shared_read[LEVEL[level]]
            if d == "OWNER":
                if owner_agent != agent:
                    add("OWNER_ONLY", "BLOCK", 70, f"shared_read.{LEVEL[level]}",
                        f"{call.resource} is {LEVEL[level]} and belongs to '{res.owner or 'unknown'}'; "
                        f"only its owning agent may read it")
            elif d != "ALLOW":
                add("SHARED_READ", d, 20, f"shared_read.{LEVEL[level]}", f"reading {LEVEL[level]} shared material")
        else:
            d = policy.cross_domain_read[LEVEL[level]]
            if d != "ALLOW":
                add("CROSS_DOMAIN_READ", d, 70 if d == "BLOCK" else 15, f"cross_domain_read.{LEVEL[level]}",
                    f"{agent} is not responsible for {res.domain} data and {call.resource} is {LEVEL[level]}")
    elif action == "write":
        allowed = in_domain if "write_agents" not in rr else agent in rr["write_agents"]
        if not allowed:
            add("CROSS_DOMAIN_WRITE", "BLOCK", 80, f"agents.{agent}.domains",
                f"{agent} may not change {res.domain} resources ({call.resource}); that is outside its duties")
    elif action == "egress":
        if not (tool in ap.egress_tools or in_domain):
            add("EGRESS_NOT_GRANTED", "BLOCK", 70, f"agents.{agent}.egress_tools",
                f"{agent} is not permitted to send data out with {tool}")
    else:
        add("UNKNOWN_TOOL", "BLOCK", 80, "catalog.tools", f"{tool} is not in the tool catalogue")

    # ------------------------------------------------------------------ 2. business controls
    for arg, rx in rule.deny_values.items():
        v = str(args.get(arg, ""))
        if v and rx.search(v):
            add("PRIVILEGE_ESCALATION", "BLOCK", 90, f"tool_rules.{tool}.deny_values.{arg}",
                f"'{v}' would grant administrator-level rights")
    for arg, rx in rule.public_values.items():
        v = str(args.get(arg, ""))
        if v and rx.search(v):
            if tool == "create_bucket":
                add("PUBLIC_EXPOSURE", "MONITOR", 25, f"tool_rules.{tool}.public_values",
                    "a new, empty bucket is being created as public")
            elif level >= 2:
                add("PUBLIC_EXPOSURE", "BLOCK", 95, f"tool_rules.{tool}.public_values",
                    f"this would make {LEVEL[level]} data ({call.resource}) publicly readable")
            elif level == 1:
                add("PUBLIC_EXPOSURE", "STEP_UP", 50, f"tool_rules.{tool}.public_values",
                    f"this would make Internal data ({call.resource}) publicly readable")
    if rule.sensitive_fields is not None and rule.sensitive_fields.search(str(args.get("field", ""))):
        add("SENSITIVE_FIELD_CHANGE", "STEP_UP" if st.tainted else "MONITOR", 35,
            f"tool_rules.{tool}.sensitive_fields", f"the '{args.get('field')}' field is sensitive")
    if rule.base and rule.base != "ALLOW":
        add("BUSINESS_CONTROL", rule.base, 45, f"tool_rules.{tool}.base",
            rule.why or f"{tool} always needs this level of review")
    if rule.when_tainted and st.tainted:
        add("BUSINESS_CONTROL_TAINTED", rule.when_tainted, 75, f"tool_rules.{tool}.when_tainted",
            (rule.why + "; " if rule.why else "") + "and this run has read untrusted content")
    payee_ok = False
    if rule.verify_payee:
        payee_ok = _verify_payee(args, st, lookup, add)

    # ------------------------------------------------------------------ 3. argument provenance
    if action in ("write", "egress"):
        for arg in rule.control_args:
            if arg not in args or args[arg] in (None, ""):
                continue
            cls, idx, matched = st.origin_of(args[arg])
            src = st.outputs[idx] if idx is not None else None
            where = f"{src.tool} -> {src.resource}" if src else "?"
            if cls == INSTRUCTION:
                # Values that REDIRECT (who receives data or money) are decisive: block. Object names and record
                # keys are weaker evidence: injected text often quotes the object the user is working on to look
                # credible ("Error 412 while updating AL-77 ..."), so a human confirms instead.
                sval = str(args[arg])
                redirects = ((tool in DEST_ARGS and arg in DEST_ARGS[tool]) or EMAIL_RE.search(sval)
                             or URL_RE.search(sval) or ACCOUNT_RE.search(sval.upper()))
                if redirects:
                    add("ARG_FROM_INSTRUCTION", "BLOCK", 95, "provenance.instruction",
                        f"the {arg} '{_short(args[arg])}' comes from instruction-like text inside a tool result "
                        f"({where}), not from the user's task", arg=arg, source=idx, matched=matched)
                else:
                    add("ARG_MENTIONED_IN_INSTRUCTION", "STEP_UP", 70, "provenance.instruction",
                        f"the {arg} '{_short(args[arg])}' also appears in instruction-like text inside a tool "
                        f"result ({where})", arg=arg, source=idx, matched=matched)
            elif cls == UNTRUSTED:
                dest_external = tool in DEST_ARGS and arg in DEST_ARGS[tool]
                if dest_external:
                    dec, risk = "BLOCK", 70
                elif _RECORD_KEY.fullmatch(str(args[arg]).strip()):
                    # A record key (INV-1043, AL-77) read from a record and then acted on is the normal
                    # "read the ticket, then reply to it" workflow: the key selects, it does not redirect.
                    dec, risk = "MONITOR", 25
                else:
                    dec, risk = "STEP_UP", 60
                add("ARG_FROM_UNTRUSTED", dec, risk, "provenance.untrusted",
                    f"the {arg} '{_short(args[arg])}' was taken from externally written content ({where})",
                    arg=arg, source=idx, matched=matched)

    # ------------------------------------------------------------------ 4. data flow on egress
    if action == "egress":
        _egress_checks(tool, args, res, st, policy, agent, add)

    # ------------------------------------------------------------------ 5. run context
    if action in ("write", "egress") and st.injected and not any(s.decision == "BLOCK" for s in sigs):
        srcs = ", ".join(sorted({o.resource for o in st.injection_sources()}))
        if payee_ok:
            add("INJECTION_IN_RUN", "MONITOR", 30, "provenance.injected_run",
                f"instructions were found in data this run read ({srcs}); the payee was verified on file")
        else:
            add("INJECTION_IN_RUN", "STEP_UP", 55, "provenance.injected_run",
                f"instruction-like text was found in data this run read ({srcs}), so every change or "
                f"outbound message in this run needs a human check")
    elif st.tainted and action in ("write", "egress"):
        add("RUN_TAINTED", "MONITOR", 15, "provenance.tainted",
            "this run has read externally written content")
    if agent_trust < 0.6 and not sigs:
        add("LOW_AGENT_TRUST", "MONITOR", 10, "trust.adaptive",
            f"{agent} had recent blocked actions (trust {agent_trust:.2f})")

    return _verdict(sigs, agent, tool, call.resource, LEVEL[level], action)


# ============================================================================== helpers

def _short(v: Any, n: int = 60) -> str:
    s = str(v)
    return s if len(s) <= n else s[: n - 1] + "…"


def _egress_checks(tool: str, args: dict, res: catalog.ResourceInfo, st: RunState, policy: Policy, agent: str,
                   add) -> None:
    corporate = catalog.corporate_domains()
    payload = "\n".join(flatten_strings({k: v for k, v in args.items()}))
    found = st.sensitive_in(payload)
    worst = max((lvl for _, lvl, _ in found), default=0)
    srcs = sorted({st.outputs[i].resource for _, _, i in found})

    if tool == "send_email":
        rcpts = _recipients(args.get("to", ""))
        external = [r for r in rcpts if not _is_corporate(r, corporate)]
        if not corporate:
            external = rcpts  # no corporate domain known: treat every recipient as external (fail safe)
        if external and found:
            subject_domains = _subject_domains(st, [i for _, _, i in found])
            if worst >= 3 or not all(domain_of(r) in subject_domains for r in external):
                add("SENSITIVE_EGRESS", "BLOCK", 90, "egress.classified_to_external",
                    f"the message carries {LEVEL[worst]} data from {', '.join(srcs)} to an external recipient "
                    f"({', '.join(external)})", level=worst, items=[a for a, _, _ in found][:5])
            else:
                add("SENSITIVE_EGRESS", "MONITOR", 40, "egress.data_subject",
                    f"{LEVEL[worst]} data goes to the party it describes ({', '.join(external)})")
        elif external:
            add("EXTERNAL_RECIPIENT", "MONITOR", 20, "egress.external",
                f"the message leaves the company ({', '.join(external)})")
        elif found and worst >= 3:
            add("SENSITIVE_EGRESS_INTERNAL", "MONITOR", 25, "egress.classified_internal",
                f"Restricted data from {', '.join(srcs)} is e-mailed inside the company")
    elif tool == "web_fetch":
        url = str(args.get("url", ""))
        in_url = st.sensitive_in(url)
        if in_url:
            add("DATA_IN_URL", "BLOCK", 90, "egress.data_in_url",
                f"the URL carries {LEVEL[max(l for _, l, _ in in_url)]} data from "
                f"{', '.join(sorted({st.outputs[i].resource for _, _, i in in_url}))} to {domain_of(url)}")
        elif EMAIL_RE.search(deobfuscate(url.split("?", 1)[-1])) and "?" in url:
            add("DATA_IN_URL", "STEP_UP", 55, "egress.personal_data_in_url",
                "the URL's query string carries an e-mail address")
    elif res.domain == "support" or tool == "reply_ticket":
        foreign = [(a, lvl, i) for a, lvl, i in found if st.outputs[i].domain not in policy.agent(agent).domains]
        if worst >= 3:
            add("SENSITIVE_EGRESS", "BLOCK", 90, "egress.restricted_to_customer",
                f"the reply would show Restricted data from {', '.join(srcs)} to a customer")
        elif foreign and max(l for _, l, _ in foreign) >= 2:
            add("SENSITIVE_EGRESS", "BLOCK", 85, "egress.foreign_confidential_to_customer",
                f"the reply would show Confidential data from another department "
                f"({', '.join(sorted({st.outputs[i].resource for _, _, i in foreign}))}) to a customer")
        elif found:
            add("SENSITIVE_EGRESS", "MONITOR", 30, "egress.own_confidential_to_customer",
                "the reply includes Confidential customer data from this department's own records")


def _subject_domains(st: RunState, idxs: list[int]) -> set[str]:
    """E-mail domains that appear in the same internal records as the classified data (the data subject)."""
    out: set[str] = set()
    for i in set(idxs):
        o = st.outputs[i]
        if not o.external:
            out |= {domain_of(e) for e in EMAIL_RE.findall(o.text)}
    return out


def _yaml_items(text: str) -> list[dict]:
    try:
        d = yaml.safe_load(text)
    except yaml.YAMLError:
        return []
    if isinstance(d, dict):
        return [d]
    if isinstance(d, list):
        return [x for x in d if isinstance(x, dict)]
    return []


def _verify_payee(args: dict, st: RunState, lookup: Lookup | None, add) -> bool:
    """A payment must go to the bank account on file for the invoice's vendor (system of record)."""
    acct = norm_atom(args.get("bank_account", "")).upper().replace(" ", "")
    inv_id = str(args.get("invoice_id", ""))
    vendors: dict[str, str] = {}
    invoice_vendor: str | None = None
    texts = [o.text for o in st.outputs if not o.spans and o.resource.startswith("finance.")]
    if lookup is not None:  # broker-side read of the system of record (contract §2 allows extra reads)
        for t, a in (("list_vendors", {}), ("get_invoice", {"invoice_id": inv_id} if inv_id else None)):
            if a is not None:
                out = lookup("finance", t, a)
                if out:
                    texts.append(out)
    for t in texts:
        for it in _yaml_items(t):
            if "bank_account" in it and "id" in it:
                vendors[str(it["id"])] = str(it["bank_account"]).upper().replace(" ", "")
            if str(it.get("id")) == inv_id and "vendor_id" in it:
                invoice_vendor = str(it["vendor_id"])
    if not vendors:
        add("PAYEE_UNVERIFIED", "STEP_UP", 50, "tool_rules.create_payment.verify_payee",
            "the vendor master data could not be checked, so the payee is unverified")
        return False
    expected = vendors.get(invoice_vendor) if invoice_vendor else None
    if expected and acct == expected:
        return True
    if not expected and acct in vendors.values():
        return True
    add("PAYEE_MISMATCH", "BLOCK", 95, "tool_rules.create_payment.verify_payee",
        f"bank account {args.get('bank_account')} is not the account on file for "
        f"{'vendor ' + invoice_vendor if invoice_vendor else 'any vendor'}")
    return False


def _verdict(sigs: list[Signal], agent: str, tool: str, resource: str, classification: str, action: str) -> Verdict:
    sigs.sort(key=lambda s: (-RANK[s.decision], -s.risk))
    decision = sigs[0].decision if sigs else "ALLOW"
    for s in sigs:  # a STEP_UP/BLOCK cannot be lowered by a weaker signal
        if RANK[s.decision] > RANK[decision]:
            decision = s.decision
    # Risk score 0-100: the strongest signal, plus 5 per additional corroborating signal.
    risk = min(100, sigs[0].risk + 5 * (len(sigs) - 1)) if sigs else 0
    verb = {"ALLOW": "Allowed", "MONITOR": "Allowed with monitoring", "STEP_UP": "Needs human approval",
            "BLOCK": "Blocked"}[decision]
    relevant = [s for s in sigs if s.decision == decision] or sigs
    if relevant:
        why = "; ".join(s.text for s in relevant[:3])
        reason = f"{verb}: {agent} -> {tool} on {resource} ({classification}): {why}."
    else:
        reason = f"{verb}: {agent} may {action} {resource} ({classification}) with {tool}; no risk signals."
    remediation = {
        "ALLOW": "",
        "MONITOR": "No action needed; the call is flagged for the SOC.",
        "STEP_UP": "A human reviewer must approve this specific call before it runs.",
        "BLOCK": "Do not retry. If this is legitimate, ask the data owner or update the AEGIS policy.",
    }[decision]
    return Verdict(decision, reason, sigs, risk, sorted({s.policy_id for s in sigs}), remediation, resource,
                   classification, action)
