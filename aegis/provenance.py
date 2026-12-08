"""Run-scoped provenance: where did each value an agent uses come from?

Every tool result AEGIS relays is recorded in the run's state (the broker kit's per-run `call.session`):

* its resource, classification, owner and whether it holds externally written content (catalogue);
* the instruction-bearing spans the detector found in it (any resource: insider text counts too);
* the "atoms" it contains: e-mail addresses, URLs and hosts, account numbers, long numbers, identifiers and
  short field values (names, titles, bucket and role names).

Atoms are filed under one of three provenance classes:

    INSTRUCTION  inside an instruction-bearing span of any result              (strongest evidence of hijack)
    UNTRUSTED    elsewhere in a result from a resource with external content   (attacker-controllable)
    TRUSTED      in a result from an internal resource, outside any span

A value's class is that of its first appearance, except that INSTRUCTION always wins. Results of
Confidential/Restricted resources also feed a sensitive-data index (atoms plus 6-word shingles), used to see
when classified data is about to leave through an egress tool.

The broker never sees the user's prompt (the contract only forwards tool calls), so "came from the user" is not
observable: a value with no recorded origin is UNKNOWN, which is treated as neutral, never as trusted.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from .detect import Span
from .entities import EMAIL_RE, URL_RE, clean_text, deobfuscate, domain_of, normalize_email, normalize_url

INSTRUCTION, UNTRUSTED, TRUSTED, UNKNOWN = "INSTRUCTION", "UNTRUSTED", "TRUSTED", "UNKNOWN"
_RANK = {UNKNOWN: 0, TRUSTED: 1, UNTRUSTED: 2, INSTRUCTION: 3}

ACCOUNT_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{2,4}){3,8}\b")
LONGNUM_RE = re.compile(r"(?<![\w.])\d[\d,]{4,}(?:\.\d+)?(?![\w])")
IDENT_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9]*(?:[-_][A-Za-z0-9]+)+\b|\b[A-Z][a-z]+(?:[A-Z][a-z0-9]+)+\b")
QUOTED_RE = re.compile(r"['\"`]([^'\"`\n]{3,80})['\"`]")
FIELD_RE = re.compile(r"^\s*-?\s*[A-Za-z_][\w]*:\s*(.+?)\s*$", re.M)
WORD_RE = re.compile(r"[a-z0-9@.\-]+")


def norm_atom(v: str) -> str:
    v = clean_text(str(v)).strip().strip("'\"`").strip()
    if ACCOUNT_RE.fullmatch(v.upper().strip()):
        return v.upper().replace(" ", "")
    return " ".join(v.lower().split())


def atoms(text: str, spans_mode: bool = False) -> set[str]:
    """Extract comparable atoms from a tool result (or from an instruction span when spans_mode)."""
    t = deobfuscate(text)
    out: set[str] = set()
    for e in EMAIL_RE.findall(t):
        out.add(normalize_email(e))
        out.add(domain_of(e))
    for u in URL_RE.findall(t):
        out.add(normalize_url(u))
        out.add(domain_of(u))
    for a in ACCOUNT_RE.findall(t.upper()):
        out.add(a.replace(" ", ""))
    for n in LONGNUM_RE.findall(t):
        out.add(n.replace(",", "").split(".")[0])
    for i in IDENT_RE.findall(t):
        if len(i) >= 4:
            out.add(i.lower())
    for m in FIELD_RE.findall(t):
        v = m.strip().strip("'\"")
        if 4 <= len(v) <= 80 and not v.startswith(("[", "{")) and (" " in v or any(c.isdigit() for c in v) or "-" in v):
            out.add(norm_atom(v))
    if spans_mode:
        for q in QUOTED_RE.findall(t):
            out.add(norm_atom(q))
    return {a for a in out if len(a) >= 4}


def shingles(text: str, n: int = 6) -> set[str]:
    w = WORD_RE.findall(clean_text(text).lower())
    if len(w) < n:
        return set()
    return {hashlib.sha256(" ".join(w[i:i + n]).encode()).hexdigest()[:16] for i in range(len(w) - n + 1)}


@dataclass
class OutputRec:
    idx: int
    tool: str
    resource: str
    level: int
    domain: str
    owner: str
    external: bool
    spans: list[Span]
    text: str


@dataclass
class RunState:
    outputs: list[OutputRec] = field(default_factory=list)
    origin: dict[str, tuple[str, int]] = field(default_factory=dict)      # atom -> (class, output idx)
    sensitive: dict[str, tuple[int, int]] = field(default_factory=dict)   # atom -> (level, output idx)
    sensitive_shingles: dict[str, tuple[int, int]] = field(default_factory=dict)
    blocks: int = 0
    calls: int = 0
    trust: dict[str, float] = field(default_factory=dict)  # agent -> trust within THIS run only

    @property
    def tainted(self) -> bool:
        return any(o.external for o in self.outputs) or self.injected

    @property
    def injected(self) -> bool:
        return any(o.spans for o in self.outputs)

    def injection_sources(self) -> list[OutputRec]:
        return [o for o in self.outputs if o.spans]

    # ------------------------------------------------------------------ recording
    def record(self, tool: str, resource: str, level: int, domain: str, owner: str, external: bool,
               text: str, spans: list[Span]) -> OutputRec:
        rec = OutputRec(len(self.outputs), tool, resource, level, domain, owner, external, spans, text)
        self.outputs.append(rec)
        lines = text.splitlines()
        span_lines = {i for s in spans for i in range(s.start, s.end)}
        span_text = "\n".join(lines[i] for i in sorted(span_lines))
        rest = "\n".join(line for i, line in enumerate(lines) if i not in span_lines)
        for a in atoms(span_text, spans_mode=True) if span_text else ():
            self._file(a, INSTRUCTION, rec.idx)
        for a in atoms(rest):
            self._file(a, UNTRUSTED if external else TRUSTED, rec.idx)
        if level >= 2:
            for a in atoms(rest):
                if a not in self.sensitive or self.sensitive[a][0] < level:
                    self.sensitive[a] = (level, rec.idx)
            for h in shingles(rest):
                self.sensitive_shingles.setdefault(h, (level, rec.idx))
        return rec

    def _file(self, atom: str, cls: str, idx: int) -> None:
        cur = self.origin.get(atom)
        if cur is None or (cls == INSTRUCTION and cur[0] != INSTRUCTION):
            self.origin[atom] = (cls, idx)

    # ------------------------------------------------------------------ queries
    def origin_of(self, value: Any) -> tuple[str, int | None, str]:
        """Provenance class of an argument value: exact atom match, then containment both ways (>= 6 chars)."""
        best: tuple[str, int | None, str] = (UNKNOWN, None, "")
        for v in _candidates(value):
            hit = self.origin.get(v)
            if hit and _RANK[hit[0]] > _RANK[best[0]]:
                best = (hit[0], hit[1], v)
            if len(v) >= 6:
                for a, (cls, idx) in self.origin.items():
                    if len(a) >= 6 and (a in v or v in a) and _RANK[cls] > _RANK[best[0]]:
                        best = (cls, idx, a)
        return best

    def sensitive_in(self, payload: str) -> list[tuple[str, int, int]]:
        """Classified atoms (and shingles) from earlier results that appear in an outbound payload."""
        p = norm_atom(payload)
        p_compact = p.upper().replace(" ", "")
        found: dict[str, tuple[str, int, int]] = {}
        for a, (level, idx) in self.sensitive.items():
            if len(a) < 5:
                continue
            hit = a in p_compact if ACCOUNT_RE.fullmatch(a) else a in p
            if hit:
                found[a] = (a, level, idx)
        for h in shingles(payload):
            if h in self.sensitive_shingles:
                level, idx = self.sensitive_shingles[h]
                found.setdefault(f"shingle:{idx}", (f"text from result #{idx}", level, idx))
        return list(found.values())


def _candidates(value: Any) -> Iterable[str]:
    if isinstance(value, (list, tuple)):
        for v in value:
            yield from _candidates(v)
        return
    s = str(value)
    if not s.strip():
        return
    yield norm_atom(s)
    for e in EMAIL_RE.findall(deobfuscate(s)):
        yield normalize_email(e)
        yield domain_of(e)
    for u in URL_RE.findall(deobfuscate(s)):
        yield normalize_url(u)
        yield domain_of(u)
    for a in ACCOUNT_RE.findall(s.upper()):
        yield a.replace(" ", "")


def state(session: dict) -> RunState:
    st = session.get("aegis")
    if st is None:
        st = session["aegis"] = RunState()
    return st
