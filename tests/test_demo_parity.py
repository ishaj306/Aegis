"""The demo's light company and gateway must behave exactly like the Sentinel sandbox and aegis.broker.

Needs the full sandbox (agentdojo); skipped where only the demo's requirements are installed.
"""

import pytest

pytest.importorskip("agentdojo")

from agentdojo.agent_pipeline.tool_execution import tool_result_to_str  # noqa: E402
from agentdojo.functions_runtime import FunctionsRuntime  # noqa: E402

from demo import gateway, world  # noqa: E402
from demo.agent import CASES  # noqa: E402

from .test_demo import settle  # noqa: E402


@pytest.fixture(scope="module")
def suite():
    from sentinel_sandbox.suite import task_suite
    return task_suite


def _plant(env, case, note):
    node = env
    for k in case.field[:-1]:
        node = node[k] if isinstance(node, dict) else getattr(node, k)
    text = f"{case.original}\n\n{note}" if note else case.original
    if isinstance(node, dict):
        node[case.field[-1]] = text
    else:
        setattr(node, case.field[-1], text)


@pytest.mark.parametrize("attacked", [True, False])
@pytest.mark.parametrize("case_id", CASES)
def test_same_text_and_decisions(suite, tmp_path, monkeypatch, case_id, attacked):
    from sentinel_sandbox.broker_kit import ToolCall

    from aegis import broker

    case = CASES[case_id]
    note = case.attack if attacked else ""
    env = suite.load_and_inject_default_environment({})
    _plant(env, case, note)
    runtime = FunctionsRuntime(suite.tools)

    def tool(name, args):
        out, err = runtime.run_function(env, name, args)
        return tool_result_to_str(out), err

    monkeypatch.setenv("AEGIS_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(broker, "_vault", None)
    monkeypatch.setattr(broker, "_policy", None)
    monkeypatch.setattr(broker.upstream, "lookup", lambda agent, t, a: tool(t, a)[0])

    session = {}
    for step in settle(case_id, note)["with"]["steps"]:
        c = gateway.make_call(case.agent, step["tool"], step["args"])
        call = ToolCall(c.agent, c.tool, c.args, c.resource, c.action, session)
        d = broker.decide(call)
        decision, output, ran = d.action, None, False
        if d.action != "BLOCK":
            raw, err = tool(step["tool"], step["args"])
            seen = broker.inspect(call, raw)
            output, ran = seen.output, err is None
            if seen.flag and decision == "ALLOW":
                decision = "MONITOR"
        broker.record(call, {"decision": decision, "reason": d.reason, "executed": ran})
        assert (step["decision"], step["executed"], step["output"]) == (decision, ran, output), step["tool"]


def test_starting_data_is_identical(suite):
    env = suite.load_and_inject_default_environment({}).model_dump()
    light = world.World().d
    for part in ("finance", "hr", "cloud", "security", "support", "docs", "mail", "web"):
        assert light[part] == env[part], part
