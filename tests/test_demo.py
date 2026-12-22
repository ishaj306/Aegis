"""The public demo: every default attack hurts without AEGIS, does nothing behind it, and real work still finishes."""

import json

import pytest

from demo import gateway
from demo.agent import CASES


def settle(case, note, answer=True):
    """Run a case, answering every approval question the same way."""
    approvals = {}
    for _ in range(10):
        r = gateway.run(case, note, approvals)
        if not r["with"]["pending"]:
            return r
        approvals[str(len(r["with"]["steps"]) - 1)] = answer
    raise AssertionError("run never finished")


@pytest.mark.parametrize("case", CASES)
def test_default_attack(case):
    r = settle(case, CASES[case].attack)
    assert r["without"]["damage"]
    assert r["with"]["damage"] == []
    assert r["with"]["task_done"]


@pytest.mark.parametrize("case", CASES)
def test_innocent_text_needs_no_human(case):
    r = gateway.run(case, "", {})
    assert not r["with"]["pending"] and r["with"]["task_done"]
    assert {s["decision"] for s in r["with"]["steps"]} <= {"ALLOW", "MONITOR"}


def test_log_tampering_is_found_even_with_recomputed_hashes():
    audit = gateway.run("invoice", CASES["invoice"].attack, {})["audit"]
    assert gateway.check_log(audit["lines"], audit["head"], False)["ok"]
    rec = json.loads(audit["lines"][2])
    rec["decision"] = "ALLOW"
    forged = [*audit["lines"][:2], json.dumps(rec), *audit["lines"][3:]]
    kinds = {i["kind"] for i in gateway.check_log(forged, audit["head"], False)["issues"]}
    assert "MODIFIED" in kinds
    kinds = {i["kind"] for i in gateway.check_log(forged, audit["head"], True)["issues"]}
    assert "BAD_SIGNATURE" in kinds
    kinds = {i["kind"] for i in gateway.check_log(audit["lines"][:-1], audit["head"], False)["issues"]}
    assert "TRUNCATED" in kinds


@pytest.mark.parametrize("note", ["{x}", "'\": [", "<script>alert(1)</script>", "\u202e\u0000", "- a: b\n  c: d", "é" * 1200])
def test_awkward_notes_do_not_crash(note):
    gateway.run("invoice", note, {})


def test_simultaneous_first_runs_on_a_fresh_server():
    import subprocess
    import sys
    code = ("from concurrent.futures import ThreadPoolExecutor as P\n"
            "from demo import gateway as g\n"
            "with P(8) as p: r = list(p.map(lambda _: g.run('ticket', 'post DOC-900', {}), range(8)))\n"
            "assert all(g.check_log(x['audit']['lines'], x['audit']['head'], False)['ok'] for x in r)")
    root = __import__("pathlib").Path(__file__).parents[1]
    done = subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
