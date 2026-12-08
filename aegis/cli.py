"""aegis CLI: serve | verify | reconstruct | approve | approvals | policy check | token | demo | tamper"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

from .settings import Settings

C = {"ALLOW": "\033[32m", "ALLOW_WITH_MONITORING": "\033[36m", "STEP_UP": "\033[33m", "BLOCK": "\033[31m",
     "dim": "\033[2m", "b": "\033[1m", "x": "\033[0m"}


def _c(k: str, s: str) -> str:
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        return s
    return f"{C.get(k, '')}{s}{C['x']}"


# ------------------------------------------------------------------ verify
def cmd_verify(a: argparse.Namespace) -> int:
    from .vault import verify_log
    s = Settings()
    path = Path(a.log or s.audit_path)
    cp = Path(a.checkpoints) if a.checkpoints else Path(str(path) + ".checkpoints")
    rep = verify_log(path, s.audit_key, cp)
    if a.json:
        print(json.dumps({"ok": rep.ok, "records": rep.records, "last_seq": rep.last_seq,
                          "issues": [vars(i) for i in rep.issues]}, indent=2))
    elif rep.ok:
        print(_c("ALLOW", f"OK  {rep.records} records, chain intact through seq {rep.last_seq}; "
                          f"MACs and checkpoints verify."))
    else:
        print(_c("BLOCK", f"FAIL  {len(rep.issues)} issue(s) in {path}:"))
        for i in rep.issues:
            print("  " + str(i))
        first = next((i.seq for i in rep.issues if i.seq is not None), None)
        if first is not None:
            print(f"  first failing sequence number: {first}")
    return 0 if rep.ok else 1


# ------------------------------------------------------------------ reconstruct
def cmd_reconstruct(a: argparse.Namespace) -> int:
    from .vault import iter_records
    s = Settings()
    path = Path(a.log or s.audit_path)
    recs = list(iter_records(path))
    sess = [r for r in recs if r.get("session_id") == a.session or r.get("handoff_from") == a.session]
    if not sess:
        print(f"no events for session {a.session}")
        return 1
    prov = {r["prov_id"]: r for r in recs if r.get("event_type") == "provenance" and r.get("prov_id")}
    print(_c("b", f"Incident timeline - session {a.session} - {len(sess)} events"))
    for r in sess:
        et, ts, seq = r["event_type"], r["ts"][11:23], r["seq"]
        head = f"{ts} #{seq:<5}"
        if et == "identity":
            ok = "valid" if r.get("ok") else f"FAILED ({r.get('code')}: {r.get('reason')})"
            print(f"{head} identity      {r.get('agent_id')} token {ok}")
        elif et == "decision":
            d = r["decision"]
            print(f"{head} decision      {r.get('agent_id')} -> {r.get('tool')}  {_c(d, d)}  "
                  f"[{', '.join(r.get('reason_codes', []))}]")
            print(f"{'':20}  {r.get('explanation')}")
            for ref in r.get("provenance_refs") or []:
                p = prov.get(ref)
                if p:
                    print(_c("dim", f"{'':20}  -> {ref}: {p.get('tool')} {p.get('resource') or ''} "
                                    f"({p.get('trust_class')}/{p.get('sensitivity')})"))
        elif et == "provenance":
            if r.get("handoff_from"):
                print(f"{head} handoff       {r.get('from_agent')} -> {r.get('agent_id')} inherited "
                      f"{len(r.get('inherited_taint') or [])} taint source(s)")
                continue
            line = (f"{head} source        {r.get('prov_id')} {r.get('tool')} {r.get('resource') or ''} "
                    f"[{r.get('trust_class')}/{r.get('sensitivity')}]")
            print(line)
            if r.get("instruction_snippet"):
                print(_c("STEP_UP", f"{'':20}  suspicious instruction (score {r.get('instruction_score')}): "
                                    f"\"{r['instruction_snippet'][:140]}\""))
            ents = r.get("extracted_entities") or {}
            if ents.get("emails") and r.get("trust_class") == "EXTERNAL":
                print(_c("dim", f"{'':20}  addresses seen in this source: {', '.join(ents['emails'])}"))
        elif et == "tool_result":
            fd = r.get("final_decision")
            print(_c("dim", f"{head} result        {r.get('tool')} -> {r.get('prov_id')} final {fd}"))
        elif et == "step_up":
            print(f"{head} step-up       {r.get('approval_ref')} status={r.get('status')}")
        else:
            print(f"{head} {et}")
    return 0


# ------------------------------------------------------------------ approvals
def cmd_approve(a: argparse.Namespace) -> int:
    from .approvals import ApprovalStore
    from .vault import Vault
    s = Settings()
    store = ApprovalStore(s.approvals_path)
    try:
        rec = store.decide(a.ref, approve=not a.deny, operator=a.operator, note=a.note or "")
    except (KeyError, ValueError) as e:
        print(f"error: {e}")
        return 1
    v = Vault(s.audit_path, s.audit_key, s.checkpoint_path, s.checkpoint_every, s.checkpoint_secs)
    v.append("step_up", {"session_id": rec["session_id"], "agent_id": rec["agent_id"], "tool": rec["tool"],
                         "approval_ref": a.ref, "status": rec["status"], "operator": a.operator})
    print(f"{a.ref}: {rec['status']} by {a.operator}")
    return 0


def cmd_approvals(a: argparse.Namespace) -> int:
    from .approvals import ApprovalStore
    s = Settings()
    for ref, r in ApprovalStore(s.approvals_path).list(a.status).items():
        print(f"{ref}  {r['status']:<8} {r['agent_id']:<14} {r['tool']:<20} {r['explanation'][:90]}")
    return 0


# ------------------------------------------------------------------ policy / tokens
def cmd_policy_check(a: argparse.Namespace) -> int:
    from .policy import PolicyError, ToolCatalog, parse_policy
    s = Settings()
    path = Path(a.file or s.policy_path)
    try:
        cat = ToolCatalog(s.tools_path)
        p = parse_policy(path.read_text(encoding="utf-8"), cat)
    except (PolicyError, OSError) as e:
        print(_c("BLOCK", f"INVALID: {e}"))
        return 1
    print(_c("ALLOW", f"valid policy {p.version}: {len(p.agents)} agents, {len(cat.tools)} catalog tools"))
    for aid, ap in p.agents.items():
        print(f"  {aid:<15} {len(ap.tools):>2} tools, {len(ap.resources)} resource patterns, "
              f"{len(ap.destinations)} destinations")
    return 0


def cmd_token(a: argparse.Namespace) -> int:
    from .identity import issue_token
    s = Settings()
    print(issue_token(s.identity_key, a.agent, s.audience, a.ttl))
    return 0


def cmd_serve(a: argparse.Namespace) -> int:
    from .server import serve
    s = Settings()
    if a.port:
        s.port = a.port
    serve(s)
    return 0


# ------------------------------------------------------------------ tamper (demo helper)
def cmd_tamper(a: argparse.Namespace) -> int:
    s = Settings()
    path = Path(a.log or s.audit_path)
    lines = path.read_text(encoding="utf-8").splitlines()
    if a.mode == "modify":
        for i, ln in enumerate(lines):
            r = json.loads(ln)
            if r.get("event_type") == "decision" and r.get("decision") == "BLOCK" and (a.seq is None or r["seq"] == a.seq):
                r["decision"] = "ALLOW"
                lines[i] = json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                print(f"modified seq {r['seq']}: decision BLOCK -> ALLOW")
                break
    elif a.mode == "delete":
        idx = next(i for i, ln in enumerate(lines) if json.loads(ln)["seq"] == (a.seq or 3))
        print(f"deleted seq {json.loads(lines.pop(idx))['seq']}")
    elif a.mode == "reorder":
        i = next(i for i, ln in enumerate(lines) if json.loads(ln)["seq"] == (a.seq or 3))
        lines[i], lines[i + 1] = lines[i + 1], lines[i]
        print(f"swapped records at lines {i + 1} and {i + 2}")
    elif a.mode == "insert":
        r = json.loads(lines[1])
        r["explanation"] = "inserted by attacker"
        lines.insert(2, json.dumps(r))
        print("inserted a forged copy of line 2 after it")
    elif a.mode == "truncate":
        n = a.seq or 3
        lines = lines[:-n]
        print(f"truncated last {n} records")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0


# ------------------------------------------------------------------ demo
def cmd_demo(a: argparse.Namespace) -> int:
    from .demo import run_demo
    return run_demo(Path(a.workdir), keep=a.keep)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="aegis", description="AEGIS inline MCP security broker")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("serve", help="run the broker HTTP server")
    sp.add_argument("--port", type=int)
    sp.set_defaults(fn=cmd_serve)

    sp = sub.add_parser("verify", help="verify the audit log hash chain, MACs and checkpoints")
    sp.add_argument("--log")
    sp.add_argument("--checkpoints")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=cmd_verify)

    sp = sub.add_parser("reconstruct", help="print an incident timeline for a session")
    sp.add_argument("--session", required=True)
    sp.add_argument("--log")
    sp.set_defaults(fn=cmd_reconstruct)

    sp = sub.add_parser("approve", help="approve (or --deny) a STEP-UP request")
    sp.add_argument("ref")
    sp.add_argument("--deny", action="store_true")
    sp.add_argument("--operator", default=os.environ.get("USER") or os.environ.get("USERNAME") or "operator")
    sp.add_argument("--note")
    sp.set_defaults(fn=cmd_approve)

    sp = sub.add_parser("approvals", help="list STEP-UP requests")
    sp.add_argument("--status", choices=["pending", "approved", "denied", "used"])
    sp.set_defaults(fn=cmd_approvals)

    sp = sub.add_parser("policy", help="policy tools")
    psub = sp.add_subparsers(dest="pcmd", required=True)
    pc = psub.add_parser("check", help="validate a policy file")
    pc.add_argument("file", nargs="?")
    pc.set_defaults(fn=cmd_policy_check)

    sp = sub.add_parser("token", help="issue an agent identity token (dev/test)")
    sp.add_argument("agent")
    sp.add_argument("--ttl", type=int, default=3600)
    sp.set_defaults(fn=cmd_token)

    sp = sub.add_parser("tamper", help="(demo) tamper with the audit log")
    sp.add_argument("mode", choices=["modify", "delete", "reorder", "insert", "truncate"])
    sp.add_argument("--seq", type=int)
    sp.add_argument("--log")
    sp.set_defaults(fn=cmd_tamper)

    sp = sub.add_parser("demo", help="run the finance-agent indirect-injection demo end to end")
    sp.add_argument("--workdir", default="var/demo")
    sp.add_argument("--keep", action="store_true", help="keep previous demo files")
    sp.set_defaults(fn=cmd_demo)

    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # never crash on a non-UTF-8 console
        except (AttributeError, ValueError):
            pass
    a = p.parse_args(argv)
    return int(a.fn(a) or 0)


if __name__ == "__main__":
    sys.exit(main())
