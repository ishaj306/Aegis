"""Internal typed objects. The adapter maps the external (Sentinel/MCP) contract onto these."""

from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any

ALLOW = "ALLOW"
ALLOW_WITH_MONITORING = "ALLOW_WITH_MONITORING"
STEP_UP = "STEP_UP"
BLOCK = "BLOCK"
DECISIONS = (ALLOW, ALLOW_WITH_MONITORING, STEP_UP, BLOCK)

READ, WRITE, EGRESS, PRIVILEGED = "READ", "WRITE", "EGRESS", "PRIVILEGED"

SYSTEM, USER, INTERNAL, EXTERNAL = "SYSTEM", "USER", "INTERNAL", "EXTERNAL"


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:8]}"


def utc_now() -> str:
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int((t % 1) * 1000):03d}Z"


@dataclass
class ToolCall:
    tool: str
    args: dict[str, Any]
    agent_id: str | None = None
    session_id: str = "default"
    token: str | None = None
    user_request: str | None = None
    call_id: str = field(default_factory=lambda: new_id("c"))
    approval_ref: str | None = None


@dataclass
class ToolResult:
    call_id: str
    content: str
    is_error: bool = False
    raw: Any = None


@dataclass
class Signal:
    code: str
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, **self.detail}


@dataclass
class Decision:
    decision: str
    reason_codes: list[str]
    explanation: str
    policy_rule_id: str
    provenance_refs: list[str] = field(default_factory=list)
    remediation: str = ""
    approval_ref: str | None = None
    signals: list[Signal] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["signals"] = [s.to_dict() for s in self.signals]
        return d
