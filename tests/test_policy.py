import os
import time

import pytest

from aegis.policy import PolicyError, parse_policy
from aegis.vault import iter_records


@pytest.mark.parametrize("agent_id,tool,args", [
    ("finance-agent", "finance.report.read", {"report": "q3-financials"}),
    ("hr-agent", "hr.employee.read", {"employee_id": "emp-1001"}),
    ("it-ops-agent", "db.query", {"database": "ops-metrics", "sql": "select 1"}),
    ("sales-agent", "crm.deal.read", {"deal_id": "deal-77"}),
    ("support-agent", "ticket.read", {"ticket_id": "TCK-501"}),
])
def test_each_agent_allowed_own_tool(agent, agent_id, tool, args):
    out = agent(agent_id)(tool, **args)
    assert out["decision"] in ("ALLOW", "ALLOW_WITH_MONITORING"), out


@pytest.mark.parametrize("agent_id,tool,args", [
    ("finance-agent", "hr.payroll.read", {"employee_id": "emp-1001"}),
    ("hr-agent", "shell.exec", {"command": "ls"}),
    ("it-ops-agent", "finance.report.read", {"report": "q3-financials"}),
    ("sales-agent", "iam.grant", {"principal": "x", "role": "role:admin"}),
    ("support-agent", "crm.deal.update", {"deal_id": "deal-1"}),
])
def test_each_agent_denied_foreign_tool(agent, agent_id, tool, args):
    out = agent(agent_id)(tool, **args)
    assert out["decision"] == "BLOCK" and "TOOL_NOT_PERMITTED" in out["reason_codes"]


def test_resource_out_of_scope(agent):
    out = agent("hr-agent")("docs.read", path="docs://finance/q3-financials")
    assert out["decision"] == "BLOCK" and out["reason_codes"] == ["RESOURCE_OUT_OF_SCOPE"]


def test_iam_admin_role_out_of_scope(agent):
    out = agent("it-ops-agent")("iam.grant", principal="bob", role="role:admin")
    assert out["decision"] == "BLOCK" and "RESOURCE_OUT_OF_SCOPE" in out["reason_codes"]


def test_unknown_agent_and_tool(agent):
    assert agent("ghost-agent")("docs.read", path="x")["decision"] == "BLOCK"
    assert agent("finance-agent")("nuke.everything")["decision"] == "BLOCK"


def test_invalid_policy_rejected():
    with pytest.raises(PolicyError):
        parse_policy("agents: []")
    with pytest.raises(PolicyError):
        parse_policy("agents: {a: {tools: [1, 2]}}")
    with pytest.raises(PolicyError):
        parse_policy("agents: {a: {tools: [x]}: bad yaml")


def _bump(path, text):
    path.write_text(text, encoding="utf-8")
    st = path.stat()
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 10_000_000))


def test_hot_reload_and_keep_last_good(broker, agent, settings):
    call = agent("finance-agent")
    assert call("finance.report.read", report="q3-financials")["decision"] == "ALLOW"
    text = settings.policy_path.read_text(encoding="utf-8")
    # revoke finance.report.read without restart
    _bump(settings.policy_path, text.replace("finance.report.read, ", ""))
    out = call("finance.report.read", report="q3-financials")
    assert out["decision"] == "BLOCK" and "TOOL_NOT_PERMITTED" in out["reason_codes"]
    # invalid file -> last good version kept
    _bump(settings.policy_path, "agents: : : broken")
    out = call("finance.report.read", report="q3-financials")
    assert out["decision"] == "BLOCK"
    assert call("docs.read", path="docs://finance/q3-financials")["decision"] == "ALLOW"
    reloads = [r for r in iter_records(settings.audit_path) if r["event_type"] == "policy_reload"]
    assert [r["status"] for r in reloads] == ["ok", "ok", "rejected"]
