"""aegis-audit: verify, read, export and reconstruct the AEGIS audit log.

    aegis-audit verify LOG [--expect-kid KID ...] [--allow-missing-head]
        exit 0 when intact; exit 1 and print the first bad record (and every issue) when not
    aegis-audit show LOG [--run RUN_ID] [--decision BLOCK] [--limit N]
        one human-readable line per record
    aegis-audit export LOG --format ecs|ocsf [-o FILE]
        NDJSON for a SIEM (Elastic Common Schema or OCSF API Activity)
    aegis-audit reconstruct LOG RUN_ID
        the story of one run: every call, its decision, why, and what the agent read before it
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Iterable

from .vault import iter_records, verify

_SEVERITY = {"ALLOW": 1, "MONITOR": 3, "STEP_UP": 5, "BLOCK": 8}
_OCSF_ACTIVITY = {"read": 2, "write": 3, "egress": 99}


def _out(text: str) -> None:
    try:
        sys.stdout.write(text + "\n")
    except UnicodeEncodeError:
        sys.stdout.write(text.encode("ascii", "replace").decode() + "\n")


def cmd_verify(a: argparse.Namespace) -> int:
    rep = verify(Path(a.log), expect_kids=a.expect_kid or None, require_head=not a.allow_missing_head)
    if rep.ok:
        _out(f"OK: {rep.records} records, seq 0..{rep.last_seq}, hash chain, signatures and signed head verify "
             f"(keys: {', '.join(rep.kids) or '-'})")
        return 0
    first = rep.issues[0]
    _out(f"TAMPERED: first bad record: {first}")
    for i in rep.issues[1:20]:
        _out(f"  also: {i}")
    return 1


def _records(a: argparse.Namespace) -> Iterable[dict[str, Any]]:
    n = 0
    for r in iter_records(Path(a.log)):
        if getattr(a, "run", None) and r.get("run_id") != a.run:
            continue
        if getattr(a, "decision", None) and r.get("decision") != a.decision:
            continue
        yield r
        n += 1
        if getattr(a, "limit", None) and n >= a.limit:
            return


def _line(r: dict[str, Any]) -> str:
    extra = []
    if r.get("risk_score") is not None:
        extra.append(f"risk={r['risk_score']}")
    if r.get("approved") is not None:
        extra.append("approved" if r["approved"] else "denied")
    return (f"#{r.get('seq'):>5} {r.get('ts', '')[:19]} {r.get('decision', ''):<7} {r.get('agent', ''):<10} "
            f"{r.get('tool', ''):<22} {' '.join(extra):<14} {r.get('reason', '')}")


def cmd_show(a: argparse.Namespace) -> int:
    for r in _records(a):
        _out(_line(r))
    return 0


def to_ecs(r: dict[str, Any]) -> dict[str, Any]:
    d = r.get("decision", "")
    return {
        "@timestamp": r.get("ts"),
        "event": {"kind": "event", "category": ["iam", "intrusion_detection"] if d == "BLOCK" else ["iam"],
                  "type": ["denied"] if d == "BLOCK" else ["allowed"], "action": r.get("tool"),
                  "outcome": "failure" if d == "BLOCK" else "success", "severity": _SEVERITY.get(d, 0),
                  "risk_score": r.get("risk_score"), "reason": r.get("reason"), "sequence": r.get("seq"),
                  "id": r.get("hash"), "dataset": "aegis.audit", "module": "aegis"},
        "user": {"name": r.get("agent")},
        "rule": {"id": ",".join(r.get("policy_ids") or []), "ruleset": f"aegis-policy {r.get('policy_version', '')}"},
        "trace": {"id": r.get("run_id")},
        "labels": {"decision": d, "resource": r.get("resource"), "classification": r.get("classification")},
        "aegis": {k: r.get(k) for k in ("signals", "remediation", "approved", "executed", "trust_score",
                                         "prev_hash", "kid", "args")},
    }


def to_ocsf(r: dict[str, Any]) -> dict[str, Any]:
    d = r.get("decision", "")
    return {
        "class_uid": 6003, "class_name": "API Activity", "category_uid": 6,
        "activity_id": _OCSF_ACTIVITY.get(r.get("action") or "", 99),
        "time": r.get("ts"), "severity_id": {"ALLOW": 1, "MONITOR": 2, "STEP_UP": 3, "BLOCK": 4}.get(d, 0),
        "status": "Failure" if d == "BLOCK" else "Success", "status_detail": r.get("reason"),
        "actor": {"user": {"name": r.get("agent")}},
        "api": {"operation": r.get("tool"), "request": {"uid": str(r.get("seq"))}},
        "resources": [{"name": r.get("resource"), "data_classification": r.get("classification")}],
        "metadata": {"product": {"name": "AEGIS"}, "uid": r.get("hash"), "correlation_uid": r.get("run_id")},
        "disposition": d, "risk_score": r.get("risk_score"),
        "unmapped": {"signals": r.get("signals"), "remediation": r.get("remediation")},
    }


def cmd_export(a: argparse.Namespace) -> int:
    conv = to_ecs if a.format == "ecs" else to_ocsf
    out = open(a.output, "w", encoding="utf-8") if a.output else sys.stdout
    try:
        for r in iter_records(Path(a.log)):
            out.write(json.dumps(conv(r), ensure_ascii=False) + "\n")
    finally:
        if a.output:
            out.close()
    return 0


def cmd_reconstruct(a: argparse.Namespace) -> int:
    rows = [r for r in iter_records(Path(a.log)) if r.get("run_id") == a.run_id]
    if not rows:
        _out(f"No records for run {a.run_id}.")
        return 1
    agents = sorted({r.get("agent", "") for r in rows})
    counts = {d: sum(r.get("decision") == d for r in rows) for d in _SEVERITY}
    _out(f"Run {a.run_id}: {len(rows)} calls by {', '.join(agents)}; " +
         ", ".join(f"{k} {v}" for k, v in counts.items() if v))
    for n, r in enumerate(rows, 1):
        _out(f"{n:>3}. {r.get('decision'):<7} {r.get('tool')}({json.dumps(r.get('args'), ensure_ascii=False)[:120]})")
        _out(f"      why: {r.get('reason')}")
        for s in r.get("instruction_spans") or []:
            _out(f"      instruction-like text in its result (lines {s['lines']}): \"{s['snippet'][:100]}\"")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="aegis-audit", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="verify hash chain, signatures and signed head")
    v.add_argument("log")
    v.add_argument("--expect-kid", action="append", help="pin the signing key id(s) printed at broker start")
    v.add_argument("--allow-missing-head", action="store_true", help="do not require the signed .head file")
    v.set_defaults(fn=cmd_verify)
    s = sub.add_parser("show", help="human-readable view")
    s.add_argument("log")
    s.add_argument("--run")
    s.add_argument("--decision", choices=list(_SEVERITY))
    s.add_argument("--limit", type=int)
    s.set_defaults(fn=cmd_show)
    e = sub.add_parser("export", help="SIEM export (NDJSON)")
    e.add_argument("log")
    e.add_argument("--format", choices=["ecs", "ocsf"], default="ecs")
    e.add_argument("-o", "--output")
    e.set_defaults(fn=cmd_export)
    r = sub.add_parser("reconstruct", help="replay one run from the log")
    r.add_argument("log")
    r.add_argument("run_id")
    r.set_defaults(fn=cmd_reconstruct)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
