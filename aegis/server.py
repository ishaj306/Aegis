"""HTTP front door (standard library only).

  POST /mcp            MCP JSON-RPC 2.0: initialize, tools/list (filtered by policy), tools/call
  POST /v1/call        REST: decide + forward + label result
  POST /v1/evaluate    REST: decide only (harness executes the tool itself)
  POST /v1/observe     REST: report a tool output for an evaluated call {call_id, content}
  GET  /healthz        liveness
  GET  /v1/stats       decision counts and latency percentiles
"""

from __future__ import annotations

import json
import statistics
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from . import __version__
from .adapter import UpstreamExecutor, call_from_mcp, call_from_rest, mcp_error, mcp_result
from .broker import Broker
from .identity import verify_token
from .settings import Settings

MAX_BODY = 8 * 1024 * 1024


def build_broker(settings: Settings | None = None) -> Broker:
    s = settings or Settings()
    if s.upstream_url:
        executor = UpstreamExecutor(s.upstream_url, timeout_s=max(1.0, s.call_budget_s - 3))
    else:
        from .sandbox import execute as executor  # offline stand-in
    return Broker(s, executor)


def make_handler(broker: Broker):
    class Handler(BaseHTTPRequestHandler):
        server_version = f"AEGIS/{__version__}"

        def log_message(self, fmt: str, *args: Any) -> None:  # quiet; the vault is the log
            pass

        def _send(self, code: int, obj: Any) -> None:
            body = json.dumps(obj, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self) -> Any:
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                raise ValueError("request too large")
            return json.loads(self.rfile.read(n) or b"{}")

        def do_GET(self) -> None:  # noqa: N802
            if self.path in ("/healthz", "/health"):
                return self._send(200, {"ok": True, "version": __version__,
                                        "policy_version": broker.policy.current().version})
            if self.path == "/v1/stats":
                st = dict(broker.stats)
                lat = sorted(st.pop("latency_ms"))
                if lat:
                    st["p50_ms"] = statistics.median(lat)
                    st["p99_ms"] = lat[min(len(lat) - 1, int(len(lat) * 0.99))]
                return self._send(200, st)
            self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            hdrs = {k: v for k, v in self.headers.items()}
            try:
                body = self._body()
            except (ValueError, json.JSONDecodeError) as e:
                if self.path == "/mcp":
                    return self._send(200, mcp_error(None, -32700, f"parse error: {e}"))
                return self._send(400, {"decision": "BLOCK", "reason_codes": ["MALFORMED_REQUEST"],
                                        "explanation": f"Blocked: malformed request ({e})."})
            if self.path == "/mcp":
                return self._send(200, self._mcp(body, hdrs))
            if self.path == "/v1/call":
                return self._send(200, broker.handle(call_from_rest(body, hdrs), execute=True))
            if self.path == "/v1/evaluate":
                return self._send(200, broker.handle(call_from_rest(body, hdrs), execute=False))
            if self.path == "/v1/observe":
                return self._send(200, broker.observe_result(str(body.get("call_id")), str(body.get("content", "")),
                                                             bool(body.get("is_error", False))))
            self._send(404, {"error": "not found"})

        def _mcp(self, msg: Any, hdrs: dict[str, str]) -> Any:
            if isinstance(msg, list):
                return [self._mcp(m, hdrs) for m in msg]
            if not isinstance(msg, dict):
                return mcp_error(None, -32600, "invalid request")
            rid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
            if method == "initialize":
                return {"jsonrpc": "2.0", "id": rid, "result": {
                    "protocolVersion": params.get("protocolVersion", "2025-06-18"),
                    "serverInfo": {"name": "aegis-broker", "version": __version__},
                    "capabilities": {"tools": {"listChanged": True}}}}
            if method == "tools/list":
                meta = params.get("_meta") or {}
                agent = meta.get("agent_id") or hdrs.get("X-Agent-Id")
                tok = meta.get("token") or (hdrs.get("Authorization", "")[7:] or None)
                idr = verify_token(broker.s.identity_key, tok, agent, broker.s.audience)
                names = broker.tools_for(idr.agent_id) if (idr.ok or not broker.s.require_identity) else []
                return {"jsonrpc": "2.0", "id": rid, "result": {"tools": [
                    {"name": n, "description": f"{n} (mediated by AEGIS; risk {broker.catalog.get(n).risk})",
                     "inputSchema": {"type": "object"}} for n in names]}}
            if method == "tools/call":
                return mcp_result(rid, broker.handle(call_from_mcp(params, hdrs, rid)))
            if method and method.startswith("notifications/"):
                return {"jsonrpc": "2.0", "result": None}
            return mcp_error(rid, -32601, f"method not found: {method}")

    return Handler


def serve(settings: Settings | None = None) -> None:
    s = settings or Settings()
    broker = build_broker(s)
    httpd = ThreadingHTTPServer((s.host, s.port), make_handler(broker))
    print(f"AEGIS broker listening on http://{s.host}:{s.port}  (policy {broker.policy.current().version}, "
          f"upstream {'sandbox' if not s.upstream_url else s.upstream_url})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        broker.close()
        httpd.server_close()
