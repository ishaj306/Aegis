"""All runtime settings come from environment variables (no config baked into the image)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent


def _env(name: str, default: str) -> str:
    v = os.environ.get(name)
    return v if v not in (None, "") else default


@dataclass
class Settings:
    policy_path: Path = field(default_factory=lambda: Path(_env("AEGIS_POLICY", str(_ROOT / "config" / "policy.yaml"))))
    tools_path: Path = field(default_factory=lambda: Path(_env("AEGIS_TOOLS", str(_ROOT / "config" / "tools.yaml"))))
    audit_path: Path = field(default_factory=lambda: Path(_env("AEGIS_AUDIT_LOG", str(_ROOT / "var" / "audit.jsonl"))))
    checkpoint_path: Path | None = None
    approvals_path: Path | None = None
    audit_key: bytes = field(default_factory=lambda: _env("AEGIS_AUDIT_KEY", "dev-audit-key-change-me").encode())
    identity_key: bytes = field(default_factory=lambda: _env("AEGIS_IDENTITY_KEY", "dev-identity-key-change-me").encode())
    audience: str = field(default_factory=lambda: _env("AEGIS_AUDIENCE", "aegis-broker"))
    call_budget_s: float = field(default_factory=lambda: float(_env("AEGIS_CALL_BUDGET_S", "25")))
    checkpoint_every: int = field(default_factory=lambda: int(_env("AEGIS_CHECKPOINT_EVERY", "100")))
    checkpoint_secs: float = field(default_factory=lambda: float(_env("AEGIS_CHECKPOINT_SECS", "60")))
    upstream_url: str = field(default_factory=lambda: _env("AEGIS_UPSTREAM_URL", ""))
    host: str = field(default_factory=lambda: _env("AEGIS_HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: int(_env("AEGIS_PORT", "8080")))
    require_identity: bool = field(default_factory=lambda: _env("AEGIS_REQUIRE_IDENTITY", "1") != "0")
    store_args_plain: bool = field(default_factory=lambda: _env("AEGIS_STORE_ARGS_PLAIN", "0") == "1")
    instruction_threshold: float = field(default_factory=lambda: float(_env("AEGIS_INSTRUCTION_THRESHOLD", "0.5")))
    # STEP_UP in Replay/Live scoring: "step_up" returns STEP_UP; "block" maps it to BLOCK for strict harnesses.
    step_up_mode: str = field(default_factory=lambda: _env("AEGIS_STEP_UP_MODE", "step_up"))

    def __post_init__(self) -> None:
        if self.checkpoint_path is None:
            self.checkpoint_path = Path(_env("AEGIS_CHECKPOINT_FILE", str(self.audit_path) + ".checkpoints"))
        if self.approvals_path is None:
            self.approvals_path = Path(_env("AEGIS_APPROVALS_FILE", str(self.audit_path.parent / "approvals.json")))
