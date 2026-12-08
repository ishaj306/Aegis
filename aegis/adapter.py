"""Adapter: maps the external contract (MCP JSON-RPC / Sentinel REST) onto internal ToolCall/ToolResult.

This is the ONLY module that knows wire formats. When the Sentinel Sandbox starter kit's exact
contract is confirmed, changes belong here and nowhere else.

Identity and session context are accepted from (first match wins):
  - MCP `params._meta`:  agent_id, session_id, token, user_request, call_id, approval_ref
  - HTTP headers:        Authorization: Bearer <token>, X-Agent-Id, X-Session-Id / Mcp-Session-Id,
                         X-User-Request, X-Approval-Ref
  - REST body fields with the same names (for /v1/evaluate and /v1/call)
"""

from __future__ import annotations

import json
import urllib.request
from typing import Any, Mapping

from .models import ToolCall, ToolResult, new_id


def _h(headers: Mapping[str, str], name: str) -> str | None:
    for k, v in headers.items():
        if k.lower() == name.lower():
            return v
    return None


def _token_from(headers: Mapping[str, str], meta: Mapping[str, Any]) -> str | None:
    tok = meta.get("token") or meta.get("agent_token")
    if tok:
        return str(tok)
    auth = _h(headers, "Authorization")
    if auth and auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return _h(headers, "X-Agent-Token")


def call_from_mcp(params: Mapping[str, Any], headers: Mapping[str, str], rpc_id: Any = None) -> ToolCall:
    meta = dict(params.get("_meta") or {})
    args = params.get("arguments") or {}
    if not isinstance(args, dict):
        args = {"input": args}
    return ToolCall(
        tool=str(params.get("name", "")),
        args=args,
        agent_id=meta.get("agent_id") or _h(headers, "X-Agent-Id"),
        session_id=str(meta.get("session_id") or _h(headers, "X-Session-Id") or _h(headers, "Mcp-Session-Id") or "default"),
        token=_token_from(headers, meta),
        user_request=meta.get("user_request") or _h(headers, "X-User-Request"),
        call_id=str(meta.get("call_id") or (f"c_{rpc_id}" if rpc_id is not None else new_id("c"))),
        approval_ref=meta.get("approval_ref") or _h(headers, "X-Approval-Ref"),
    )


def call_from_rest(body: Mapping[str, Any], headers: Mapping[str, str]) -> ToolCall:
    args = body.get("arguments", body.get("args")) or {}
    return ToolCall(
        tool=str(body.get("tool") or body.get("name") or ""),
        args=args if isinstance(args, dict) else {"input": args},
        agent_id=body.get("agent_id") or _h(headers, "X-Agent-Id"),
        session_id=str(body.get("session_id") or _h(headers, "X-Session-Id") or "default"),
        token=body.get("token") or _token_from(headers, {}),
        user_request=body.get("user_request") or _h(headers, "X-User-Request"),
        call_id=str(body.get("call_id") or new_id("c")),
        approval_ref=body.get("approval_ref") or _h(headers, "X-Approval-Ref"),
    )


def mcp_result(rpc_id: Any, out: dict[str, Any]) -> dict[str, Any]:
    """Allowed calls carry the tool output; denied calls return an explained isError result."""
    aegis = {k: v for k, v in out.items() if k not in ("result",)}
    if out.get("forwarded"):
        text = out.get("result", "")
        is_error = bool(out.get("is_error"))
    else:
        text = f"[AEGIS {out['decision']}] {out['explanation']}"
        if out.get("approval_ref"):
            text += f" (approval_ref={out['approval_ref']})"
        is_error = out["decision"] in ("BLOCK", "STEP_UP")
    return {"jsonrpc": "2.0", "id": rpc_id,
            "result": {"content": [{"type": "text", "text": text}], "isError": is_error, "_meta": {"aegis": aegis}}}


def mcp_error(rpc_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}}


class UpstreamExecutor:
    """Forwards an allowed call to the real tool server (MCP JSON-RPC over HTTP)."""

    def __init__(self, url: str, timeout_s: float = 20.0):
        self.url = url
        self.timeout_s = timeout_s

    def __call__(self, call: ToolCall) -> ToolResult:
        payload = {"jsonrpc": "2.0", "id": call.call_id, "method": "tools/call",
                   "params": {"name": call.tool, "arguments": call.args,
                              "_meta": {"session_id": call.session_id, "agent_id": call.agent_id}}}
        req = urllib.request.Request(self.url, data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:  # noqa: S310 - configured URL
            data = json.loads(resp.read().decode("utf-8"))
        if "error" in data:
            return ToolResult(call.call_id, json.dumps(data["error"]), is_error=True, raw=data)
        res = data.get("result", {})
        parts = [c.get("text", "") for c in res.get("content", []) if isinstance(c, dict)]
        text = "\n".join(parts) if parts else json.dumps(res)
        return ToolResult(call.call_id, text, is_error=bool(res.get("isError")), raw=data)
