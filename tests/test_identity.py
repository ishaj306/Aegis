import time

from aegis.identity import issue_token, verify_token
from aegis.models import ToolCall

K, AUD = b"k", "aegis-broker"


def test_valid():
    t = issue_token(K, "finance-agent", AUD)
    r = verify_token(K, t, "finance-agent", AUD)
    assert r.ok and r.agent_id == "finance-agent"


def test_forged_signature():
    t = issue_token(b"attacker-key", "finance-agent", AUD)
    assert verify_token(K, t, "finance-agent", AUD).code == "ID_INVALID"


def test_tampered_claims():
    h, c, s = issue_token(K, "hr-agent", AUD).split(".")
    t2 = issue_token(K, "it-ops-agent", AUD).split(".")[1]
    assert verify_token(K, f"{h}.{t2}.{s}", None, AUD).code == "ID_INVALID"


def test_expired():
    t = issue_token(K, "finance-agent", AUD, ttl_s=10, now=time.time() - 100)
    assert verify_token(K, t, "finance-agent", AUD).code == "ID_EXPIRED"


def test_swapped_token():
    t = issue_token(K, "finance-agent", AUD)
    assert verify_token(K, t, "hr-agent", AUD).code == "ID_AGENT_MISMATCH"


def test_wrong_audience_and_missing():
    assert verify_token(K, issue_token(K, "a", "other"), "a", AUD).code == "ID_INVALID"
    assert verify_token(K, None, "a", AUD).code == "ID_INVALID"
    assert verify_token(K, "garbage", "a", AUD).code == "ID_INVALID"


def test_broker_blocks_bad_identity(broker):
    out = broker.handle(ToolCall("docs.read", {"path": "docs://finance/q3-financials"}, "finance-agent", "s", "bad"))
    assert out["decision"] == "BLOCK" and out["reason_codes"] == ["ID_INVALID"] and not out["forwarded"]
