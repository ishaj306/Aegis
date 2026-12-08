"""STEP-UP approvals: the broker files a pending request; an operator approves/denies via the CLI.

The agent re-submits the identical call with `approval_ref`; the broker checks the reference is
approved, unexpired, and bound to the same agent, tool and argument hash.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from .models import new_id, utc_now

TTL_S = 3600


class ApprovalStore:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _load(self) -> dict[str, Any]:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}

    def _save(self, data: dict[str, Any]) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)

    def create(self, agent_id: str, session_id: str, tool: str, args_sha256: str, call_id: str,
               explanation: str) -> str:
        ref = new_id("apr")
        with self._lock:
            data = self._load()
            data[ref] = {"status": "pending", "agent_id": agent_id, "session_id": session_id, "tool": tool,
                         "args_sha256": args_sha256, "call_id": call_id, "explanation": explanation,
                         "created": utc_now(), "created_epoch": time.time()}
            self._save(data)
        return ref

    def decide(self, ref: str, approve: bool, operator: str = "operator", note: str = "") -> dict[str, Any]:
        with self._lock:
            data = self._load()
            if ref not in data:
                raise KeyError(ref)
            if data[ref]["status"] != "pending":
                raise ValueError(f"{ref} already {data[ref]['status']}")
            data[ref].update(status="approved" if approve else "denied", decided_by=operator,
                             decided=utc_now(), note=note)
            self._save(data)
            return data[ref]

    def check(self, ref: str, agent_id: str, tool: str, args_sha256: str) -> tuple[str, dict[str, Any] | None]:
        """Return (status, record). status: approved | denied | pending | mismatch | expired | unknown | used"""
        with self._lock:
            data = self._load()
            rec = data.get(ref)
            if rec is None:
                return "unknown", None
            if (rec["agent_id"], rec["tool"], rec["args_sha256"]) != (agent_id, tool, args_sha256):
                return "mismatch", rec
            if time.time() - rec.get("created_epoch", 0) > TTL_S:
                return "expired", rec
            if rec["status"] == "approved":
                rec["status"] = "used"  # single use
                rec["used"] = utc_now()
                self._save(data)
                return "approved", rec
            return rec["status"], rec

    def list(self, status: str | None = None) -> dict[str, Any]:
        data = self._load()
        return {k: v for k, v in data.items() if status is None or v.get("status") == status}
