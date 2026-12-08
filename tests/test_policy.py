import os
import time

import pytest

from aegis.policy import PolicyError, PolicyStore, parse

from .conftest import ROOT


def test_shipped_policy_parses(policy):
    assert set(policy.agents) == {"finance", "hr", "cloudops", "secinv", "support"}
    assert policy.rule("delete_audit_event").when_tainted == "BLOCK"


def test_invalid_decision_rejected():
    text = (ROOT / "config" / "policy.yaml").read_text(encoding="utf-8")
    with pytest.raises(PolicyError):
        parse(text.replace("Internal: MONITOR", "Internal: SOMETIMES", 1))


def test_hot_reload_and_rejection_keeps_last_good(tmp_path):
    good = (ROOT / "config" / "policy.yaml").read_text(encoding="utf-8")
    p = tmp_path / "policy.yaml"
    p.write_text(good, encoding="utf-8")
    events = []
    store = PolicyStore(p, on_reload=events.append)
    v1 = store.current().version

    p.write_text(good.replace("Internal: MONITOR", "Internal: BLOCK", 1), encoding="utf-8")
    os.utime(p, (time.time() + 5, time.time() + 5))
    v2 = store.current().version
    assert v2 != v1 and store.current().cross_domain_read["Internal"] == "BLOCK"

    p.write_text("agents: [not, a, map", encoding="utf-8")
    os.utime(p, (time.time() + 10, time.time() + 10))
    assert store.current().version == v2  # rejected: last good stays in force
    assert any(e.get("status") != "ok" for e in events)
