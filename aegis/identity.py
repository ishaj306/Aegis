"""Dynamic agent identity: HMAC-SHA256 signed tokens checked on every call.

Token format (JWT-like, compact):  base64url(header).base64url(claims).base64url(hmac)
Claims: sub (agent id), aud, iat, exp, jti.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid
from dataclasses import dataclass
from typing import Any


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def issue_token(key: bytes, agent_id: str, audience: str, ttl_s: int = 3600, now: float | None = None) -> str:
    now = time.time() if now is None else now
    header = {"alg": "HS256", "typ": "AEGIS"}
    claims = {"sub": agent_id, "aud": audience, "iat": int(now), "exp": int(now + ttl_s), "jti": uuid.uuid4().hex[:12]}
    h = _b64e(json.dumps(header, separators=(",", ":")).encode())
    c = _b64e(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    sig = hmac.new(key, f"{h}.{c}".encode(), hashlib.sha256).digest()
    return f"{h}.{c}.{_b64e(sig)}"


@dataclass
class IdentityResult:
    ok: bool
    code: str | None  # ID_INVALID | ID_EXPIRED | ID_AGENT_MISMATCH | None
    agent_id: str | None
    reason: str
    claims: dict[str, Any] | None = None


def verify_token(key: bytes, token: str | None, claimed_agent: str | None, audience: str,
                 now: float | None = None, leeway_s: int = 5) -> IdentityResult:
    now = time.time() if now is None else now
    if not token:
        return IdentityResult(False, "ID_INVALID", claimed_agent, "no identity token presented")
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    parts = token.split(".")
    if len(parts) != 3:
        return IdentityResult(False, "ID_INVALID", claimed_agent, "malformed token")
    h, c, s = parts
    try:
        expected = hmac.new(key, f"{h}.{c}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _b64d(s)):
            return IdentityResult(False, "ID_INVALID", claimed_agent, "token signature does not verify")
        header = json.loads(_b64d(h))
        claims = json.loads(_b64d(c))
    except Exception:  # noqa: BLE001 - any decode problem is an invalid token
        return IdentityResult(False, "ID_INVALID", claimed_agent, "token could not be decoded")
    if header.get("alg") != "HS256":
        return IdentityResult(False, "ID_INVALID", claimed_agent, "unsupported token algorithm")
    if claims.get("aud") != audience:
        return IdentityResult(False, "ID_INVALID", claimed_agent, "token audience is not this broker", claims)
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub:
        return IdentityResult(False, "ID_INVALID", claimed_agent, "token has no subject", claims)
    try:
        exp = float(claims["exp"])
    except (KeyError, TypeError, ValueError):
        return IdentityResult(False, "ID_INVALID", claimed_agent, "token has no expiry", claims)
    if now > exp + leeway_s:
        return IdentityResult(False, "ID_EXPIRED", sub, "token expired", claims)
    if claimed_agent and claimed_agent != sub:
        return IdentityResult(False, "ID_AGENT_MISMATCH", claimed_agent,
                              f"token belongs to {sub}, call claims {claimed_agent}", claims)
    return IdentityResult(True, None, sub, "token valid", claims)
