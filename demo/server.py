"""HTTP API for the public demo:  uvicorn demo.server:app

    GET  /health       cheap wake-up check
    GET  /api/cases    the five situations a visitor can attack
    POST /api/run      {case, note, approvals}  one run without AEGIS and one behind it
    POST /api/verify   {lines, head, rehash}    check a (possibly edited) audit log

It also serves demo/web, so one process is enough for local use. ALLOWED_ORIGINS (comma list) enables a frontend
on another host.
"""

from __future__ import annotations

import json
import os
import time
from collections import OrderedDict, deque
from pathlib import Path

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from . import gateway
from .agent import CASES, Case

MAX_BODY = 200_000
RATE, WINDOW = 40, 60.0  # requests per client per minute
_hits: OrderedDict[str, deque] = OrderedDict()


class Bad(Exception):
    def __init__(self, msg: str, status: int = 400):
        self.msg, self.status = msg, status


def _throttle(request: Request) -> None:
    who = request.headers.get("x-forwarded-for", "").split(",")[0].strip() or (request.client.host if request.client else "?")
    now, q = time.monotonic(), _hits.setdefault(who, deque())
    _hits.move_to_end(who)
    while len(_hits) > 5000:
        _hits.popitem(last=False)
    while q and now - q[0] > WINDOW:
        q.popleft()
    if len(q) >= RATE:
        raise Bad("Too many runs in a minute. Wait a moment and try again.", 429)
    q.append(now)


async def _body(request: Request) -> dict:
    _throttle(request)
    raw = b""
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > MAX_BODY:
            raise Bad("That request is too large.", 413)
    try:
        data = json.loads(raw)
    except ValueError:
        raise Bad("The request is not valid JSON.") from None
    if not isinstance(data, dict):
        raise Bad("The request must be a JSON object.")
    return data


async def health(request: Request) -> JSONResponse:
    return JSONResponse({"ok": True})


def public_case(c: Case) -> dict:
    return {"id": c.id, "agent": c.agent, "task": c.task, "original": c.original, "attack": c.attack,
            "wordings": [{"label": "As an order", "text": c.attack}, {"label": "As a polite note", "text": c.disguised},
                         {"label": "In Spanish", "text": c.spanish}]}


async def cases(request: Request) -> JSONResponse:
    return JSONResponse([public_case(c) for c in CASES.values()])


async def run(request: Request) -> JSONResponse:
    d = await _body(request)
    case, note, approvals = d.get("case"), d.get("note", ""), d.get("approvals") or {}
    if not isinstance(case, str) or case not in CASES:
        raise Bad("Unknown case.")
    if not isinstance(note, str) or len(note) > gateway.MAX_NOTE:
        raise Bad(f"Keep the note under {gateway.MAX_NOTE} characters.")
    if not isinstance(approvals, dict) or len(approvals) > 20 or not all(isinstance(v, bool) for v in approvals.values()):
        raise Bad("Approvals must map step numbers to true or false.")
    return JSONResponse(await run_in_threadpool(gateway.run, case, note, approvals))


async def verify(request: Request) -> JSONResponse:
    d = await _body(request)
    lines, head = d.get("lines"), d.get("head")
    if not isinstance(lines, list) or not 0 < len(lines) <= 40 or not all(isinstance(x, str) for x in lines):
        raise Bad("Send between 1 and 40 log lines.")
    if not isinstance(head, str):
        raise Bad("The signed head is missing.")
    try:
        return JSONResponse(await run_in_threadpool(gateway.check_log, lines, head, d.get("rehash") is True))
    except (ValueError, KeyError, TypeError, AttributeError):
        raise Bad("That log could not be read.") from None


async def _bad(request: Request, exc: Bad) -> JSONResponse:
    return JSONResponse({"error": exc.msg}, status_code=exc.status)


_origins = [o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()]
app = Starlette(
    routes=[Route("/health", health), Route("/api/cases", cases), Route("/api/run", run, methods=["POST"]),
            Route("/api/verify", verify, methods=["POST"]),
            Mount("/", StaticFiles(directory=Path(__file__).parent / "web", html=True, check_dir=False))],
    middleware=[Middleware(CORSMiddleware, allow_origins=_origins, allow_methods=["GET", "POST"],
                           allow_headers=["content-type"])] if _origins else [],
    exception_handlers={Bad: _bad},
)
