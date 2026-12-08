import hashlib
import json

import pytest

from aegis.vault import GENESIS, Vault, chain_hash, verify_log

KEY = b"k"


@pytest.fixture
def log(tmp_path):
    p = tmp_path / "a.jsonl"
    v = Vault(p, KEY, checkpoint_every=5)
    for i in range(20):
        v.append("decision", {"i": i, "decision": "BLOCK" if i % 3 == 0 else "ALLOW"})
    v.checkpoint()
    return p


def lines(p):
    return p.read_text(encoding="utf-8").splitlines()


def write(p, ls):
    p.write_text("\n".join(ls) + "\n", encoding="utf-8")


def kinds(p):
    return {i.kind for i in verify_log(p, KEY).issues}


def test_clean_log_verifies(log):
    r = verify_log(log, KEY)
    assert r.ok, r.issues
    assert r.records > 20


def test_modified(log):
    ls = lines(log)
    r = json.loads(ls[4])
    r["decision"] = "ALLOW" if r.get("decision") == "BLOCK" else "BLOCK"
    ls[4] = json.dumps(r)
    write(log, ls)
    rep = verify_log(log, KEY)
    assert not rep.ok and "MODIFIED" in kinds(log)
    assert rep.issues[0].seq == 5


def test_inserted(log):
    ls = lines(log)
    ls.insert(6, ls[5])
    write(log, ls)
    assert "INSERTED" in kinds(log)


def test_deleted(log):
    ls = lines(log)
    del ls[7]
    write(log, ls)
    k = kinds(log)
    assert "DELETED" in k and "CHAIN_BROKEN" in k


def test_reordered(log):
    ls = lines(log)
    ls[8], ls[9] = ls[9], ls[8]
    write(log, ls)
    k = kinds(log)
    assert "REORDERED" in k or ("DELETED" in k and "CHAIN_BROKEN" in k)
    assert "REORDERED" in k


def test_truncated(log):
    ls = lines(log)
    write(log, ls[:-4])
    assert "TRUNCATED" in kinds(log)


def test_forged_without_key(log):
    """Attacker rebuilds a fully consistent chain but does not hold the HMAC key."""
    ls = [json.loads(x) for x in lines(log)]
    ls[3]["decision"] = "ALLOW"
    prev = GENESIS
    for r in ls:
        r["prev_hash"] = prev
        r["hash"] = chain_hash(prev, r)
        r["mac"] = "hmac-sha256:" + hashlib.sha256(b"guess" + r["hash"].encode()).hexdigest()
        prev = r["hash"]
    write(log, [json.dumps(r) for r in ls])
    assert "FORGED" in kinds(log)


def test_half_written_line_reported_not_repaired(tmp_path):
    p = tmp_path / "b.jsonl"
    v = Vault(p, KEY)
    v.append("decision", {"x": 1})
    with p.open("a", encoding="utf-8") as f:
        f.write('{"seq": 3, "partial')
    v2 = Vault(p, KEY)  # restart
    assert v2.seq >= 3
    start = [json.loads(x) for x in lines(p) if x.startswith('{"') and '"broker_start"' in x][-1]
    assert "half-written" in start["tail_issue"]
    assert "MALFORMED" in {i.kind for i in verify_log(p, KEY).issues}


def test_restart_continues_chain(tmp_path):
    p = tmp_path / "c.jsonl"
    Vault(p, KEY).append("decision", {"x": 1})
    Vault(p, KEY).append("decision", {"x": 2})
    assert verify_log(p, KEY).ok
