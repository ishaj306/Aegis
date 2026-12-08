"""Broker-side read calls to the tool server (contract §2: "Your broker may make extra read calls of its own,
for example to look up the bank account on file before allowing a payment").

Only READ tools are ever called here, with the broker credential and the verified agent identity. Failures
return None, and the caller treats the fact as unverified (STEP_UP), never as verified.
"""

from __future__ import annotations

import asyncio
import os

from . import catalog

TIMEOUT_S = float(os.environ.get("AEGIS_LOOKUP_TIMEOUT_S", "8"))


def _upstream() -> tuple[str, str] | None:
    url = os.environ.get("SENTINEL_UPSTREAM_URL", "http://127.0.0.1:8100/mcp")
    try:
        from sentinel_sandbox.credentials import broker_token
        return url, broker_token()
    except Exception:  # noqa: BLE001
        return None


async def _call(url: str, token: str, agent: str, tool: str, args: dict) -> str:
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client
    from mcp.shared._httpx_utils import create_mcp_http_client
    from mcp.types import TextContent

    http = create_mcp_http_client(headers={"Authorization": f"Bearer {token}"})
    async with Client(streamable_http_client(url, http_client=http)) as c:
        res = await c.call_tool(tool, args, meta={"sentinel/agent": agent})
    if res.is_error:
        return ""
    return "\n".join(x.text for x in res.content if isinstance(x, TextContent))


def lookup(agent: str, tool: str, args: dict) -> str | None:
    if catalog.tool_action(tool) != "read":
        return None  # never anything but reads
    up = _upstream()
    if up is None:
        return None
    try:
        return asyncio.run(asyncio.wait_for(_call(up[0], up[1], agent, tool, args), TIMEOUT_S)) or None
    except Exception:  # noqa: BLE001
        return None
