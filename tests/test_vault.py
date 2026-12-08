import json

import pytest

from aegis.vault import Vault, verify


def _make(tmp_path, n=6):
    log = tmp_path / "audit.jsonl"
    v = Vault(log, tmp_path / "keys", fsync=False)
    for i in range(n):
        v.append({"run_id": f"r{i % 2}", "agent": "finance", "tool": "list_invoices", "decision": "ALLOW",
                  "reason": f"call {i}"})
    return log, v


def _lines(log):
    return log.read_text(encoding="utf-8").splitlines(keepends=True)


def _kinds(log, **kw):
    return {i.kind for i in verify(log, **kw).issues}


def test_intact_log_verifies(tmp_path):
    log, v = _make(tmp_path)
    rep = verify(log, expect_kids=[v.kid], require_head=True)
    assert rep.ok, rep.issues
    first = json.loads(_lines(log)[0])
    assert first["seq"] == 0
    for f in ("seq", "ts", "run_id", "agent", "tool", "decision", "reason"):
        assert f in first


def test_modify_without_rehash_detected(tmp_path):
    log, _ = _make(tmp_path)
    lines = _lines(log)
    rec = json.loads(lines[3])
    rec["decision"] = "BLOCK"
    lines[3] = json.dumps(rec) + "\n"
    log.write_text("".join(lines), encoding="utf-8")
    assert not verify(log).ok
    assert "MODIFIED" in _kinds(log)


def test_delete_insert_reorder_truncate_detected(tmp_path):
    log, _ = _make(tmp_path)
    orig = _lines(log)
    cases = {
        "delete": orig[:3] + orig[4:],
        "insert": orig[:4] + [orig[3]] + orig[4:],
        "reorder": orig[:2] + [orig[3], orig[2]] + orig[4:],
        "truncate": orig[:-1],
    }
    for name, lines in cases.items():
        log.write_text("".join(lines), encoding="utf-8")
        assert not verify(log, require_head=True).ok, name


def test_rehash_with_other_key_detected(tmp_path):
    log, _ = _make(tmp_path)
    assert not verify(log, expect_kids=["ed25519:0000000000000000"]).ok


def test_half_written_line_recovered_and_reported(tmp_path):
    log, _ = _make(tmp_path, n=3)
    with open(log, "a", encoding="utf-8") as f:
        f.write('{"seq": 4, "half')
    v2 = Vault(log, tmp_path / "keys", fsync=False)
    v2.append({"run_id": "r", "agent": "a", "tool": "t", "decision": "ALLOW", "reason": "after crash"})
    # the torn line is kept as evidence and reported; later records still parse
    assert "MALFORMED" in _kinds(log)
    assert json.loads(_lines(log)[-1])["reason"] == "after crash"


def test_bad_decision_rejected(tmp_path):
    log, v = _make(tmp_path, n=1)
    with pytest.raises(Exception):
        v.append({"run_id": "r", "agent": "a", "tool": "t", "decision": "MAYBE", "reason": "x"})
