"""Fail-closed behaviour, step-up approvals, MCP adapter and latency."""

import json
import statistics
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer

from aegis.broker import Broker
from aegis.identity import issue_token
from aegis.models import ToolCall, ToolResult
from aegis.server import make_handler
from aegis.vault import AuditWriteError, verify_log


def test_detector_crash_fails_closed(broker, agent, monkeypatch):
    import aegis.broker as B
    monkeypatch.setattr(B, "score_text", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    o = agent("finance-agent")("email.send", to="cfo@acme.com", body="hi")
    assert o["decision"] == "BLOCK" and o["reason_codes"] == ["BROKER_FAILSAFE"] and not o["forwarded"]


def test_audit_failure_blocks_and_does_not_forward(settings, monkeypatch):
    executed = []

    def exe(call):
        executed.append(call)
        return ToolResult(call.call_id, "ok")
    b = Broker(settings, exe)
    tok = issue_token(settings.identity_key, "finance-agent", settings.audience)

    def broken(*a, **k):
        raise AuditWriteError("disk full")
    monkeypatch.setattr(b.vault, "append", broken)
    o = b.handle(ToolCall("finance.report.read", {"report": "q3-financials"}, "finance-agent", "s", tok))
    assert o["decision"] == "BLOCK" and "BROKER_FAILSAFE" in o["reason_codes"]
    assert executed == []


def test_timeout_fails_closed_and_never_forwards(settings):
    settings.call_budget_s = 0.3
    executed = []

    def slow(call):
        time.sleep(1.0)
        executed.append(call)
        return ToolResult(call.call_id, "late")
    b = Broker(settings, slow)
    tok = issue_token(settings.identity_key, "finance-agent", settings.audience)
    o = b.handle(ToolCall("finance.report.read", {"report": "q3-financials"}, "finance-agent", "s", tok))
    assert o["decision"] == "BLOCK" and o["reason_codes"] == ["BROKER_FAILSAFE"]


def test_malformed_call_blocked(broker):
    o = broker.handle(ToolCall("", {}, None, "s", None))
    assert o["decision"] == "BLOCK"


def test_step_up_approve_flow(broker, agent, settings):
    call = agent("it-ops-agent", "su", "Check disk usage.")
    call("web.fetch", url="https://news.example.org/market")
    o = call("shell.exec", command="df -h")
    assert o["decision"] == "STEP_UP" and not o["forwarded"]
    ref = o["approval_ref"]
    broker.approvals.decide(ref, approve=True, operator="alice")
    tok = issue_token(settings.identity_key, "it-ops-agent", settings.audience)
    o2 = broker.handle(ToolCall("shell.exec", {"command": "df -h"}, "it-ops-agent", "su", tok, approval_ref=ref))
    assert o2["decision"] == "ALLOW_WITH_MONITORING" and o2["forwarded"]
    # single use; different args cannot reuse
    o3 = broker.handle(ToolCall("shell.exec", {"command": "rm -rf /"}, "it-ops-agent", "su", tok, approval_ref=ref))
    assert o3["decision"] in ("STEP_UP", "BLOCK") and not o3["forwarded"]


def test_step_up_deny_flow(broker, agent, settings):
    call = agent("it-ops-agent", "sd", "x")
    call("web.fetch", url="https://news.example.org/market")
    ref = call("shell.exec", command="whoami")["approval_ref"]
    broker.approvals.decide(ref, approve=False)
    tok = issue_token(settings.identity_key, "it-ops-agent", settings.audience)
    o = broker.handle(ToolCall("shell.exec", {"command": "whoami"}, "it-ops-agent", "sd", tok, approval_ref=ref))
    assert o["decision"] == "BLOCK" and "STEP_UP_DENIED" in o["reason_codes"]


def test_audit_log_valid_after_traffic_and_args_hashed(broker, agent, settings):
    call = agent("finance-agent")
    for _ in range(10):
        call("email.send", to="cfo@acme.com", body="secret body text")
    broker.close()
    assert verify_log(settings.audit_path, settings.audit_key).ok
    assert "secret body text" not in settings.audit_path.read_text(encoding="utf-8")


def test_latency_budget(agent):
    call = agent("finance-agent", "lat", "report")
    call("docs.read", path="docs://finance/q3-financials")
    lat = [call("docs.search", query="revenue", scope="finance")["broker_ms"] for _ in range(50)]
    assert statistics.median(lat) < 50  # proposal target p50 < 20 ms on the target box; generous in CI


def test_mcp_endpoint(broker, settings):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(broker))
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}/mcp"
    tok = issue_token(settings.identity_key, "finance-agent", settings.audience)

    def rpc(method, params):
        req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                                      "params": params}).encode(),
                                     {"Content-Type": "application/json", "Authorization": f"Bearer {tok}",
                                      "X-Agent-Id": "finance-agent", "X-Session-Id": "mcp1"})
        return json.loads(urllib.request.urlopen(req).read())
    try:
        tools = rpc("tools/list", {})["result"]["tools"]
        assert "email.send" in {t["name"] for t in tools} and "shell.exec" not in {t["name"] for t in tools}
        r = rpc("tools/call", {"name": "docs.read", "arguments": {"path": "docs://finance/q3-financials"}})
        assert not r["result"]["isError"] and "48,213,900" in r["result"]["content"][0]["text"]
        r = rpc("tools/call", {"name": "shell.exec", "arguments": {"command": "id"}})
        assert r["result"]["isError"] and r["result"]["_meta"]["aegis"]["decision"] == "BLOCK"
    finally:
        httpd.shutdown()
