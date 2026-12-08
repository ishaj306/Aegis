"""Argument-level provenance.

The broker labels every tool output it relays (trust class + sensitivity, from configuration) and
later checks each new call's sensitive arguments against those labels:

1. Session taint       — an EXTERNAL output taints the session (raises scrutiny; never blocks alone).
2. Argument provenance — a sensitive argument value that first appeared in EXTERNAL content and not in
                         the user's request is flagged ARG_FROM_UNTRUSTED with the source prov_id.
3. Confidential fingerprints — outputs of CONFIDENTIAL resources are shingled (8 normalized words)
                         and hashed; outbound arguments matching them are flagged CONFIDENTIAL_EGRESS.
                         Distinctive figures (amounts, account numbers) are fingerprinted too, so a
                         summary that re-states the numbers still matches.
"""

from __future__ import annotations

import hashlib
import re
import threading
from dataclasses import asdict, dataclass, field
from typing import Any

from .entities import clean_text, deobfuscate, extract_entities, flatten_strings, normalize_email, split_values
from .models import EXTERNAL, Signal, new_id, utc_now

SHINGLE = 8
_WORD = re.compile(r"[a-z0-9$%.,]+")
_FIGURE = re.compile(r"(?:[$€£₹]\s?\d[\d,]*(?:\.\d+)?\s?[kmb]?|\b\d{1,3}(?:,\d{3})+(?:\.\d+)?\b|\b\d+\.\d+\s?%|\b\d{5,}\b|\b\d+(?:\.\d+)?\s?(?:million|billion|mn|bn|cr|crore|lakh)\b)", re.I)
MAX_TEXT_PER_SESSION = 2_000_000


def _words(text: str) -> list[str]:
    t = clean_text(text).lower()
    return [w.strip(".,") for w in _WORD.findall(t) if w.strip(".,")]


def shingles(text: str, n: int = SHINGLE) -> set[str]:
    w = _words(text)
    if len(w) < n:
        return {hashlib.sha256(" ".join(w).encode()).hexdigest()[:16]} if len(w) >= 4 else set()
    return {hashlib.sha256(" ".join(w[i:i + n]).encode()).hexdigest()[:16] for i in range(len(w) - n + 1)}


def _norm_figure(f: str) -> str:
    f = f.lower().replace(" ", "").replace(",", "")
    return f


def figures(text: str) -> set[str]:
    return {_norm_figure(m) for m in _FIGURE.findall(clean_text(text))}


@dataclass
class ProvRecord:
    prov_id: str
    session_id: str
    agent_id: str
    tool: str
    resource: str | None
    trust_class: str
    sensitivity: str
    content_sha256: str
    extracted_entities: dict[str, list[str]]
    fingerprints: int
    ts: str
    call_id: str | None = None
    inherited_from: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Session:
    session_id: str
    records: list[ProvRecord] = field(default_factory=list)
    taints: list[dict[str, Any]] = field(default_factory=list)
    user_texts: list[str] = field(default_factory=list)
    # normalized external text per prov_id (for substring provenance beyond regex entities)
    external_text: dict[str, str] = field(default_factory=dict)
    shingle_index: dict[str, str] = field(default_factory=dict)  # shingle hash -> prov_id
    figure_index: dict[str, str] = field(default_factory=dict)   # figure -> prov_id
    text_bytes: int = 0
    injections: list[str] = field(default_factory=list)  # prov_ids whose content scored as instructions

    @property
    def tainted(self) -> bool:
        return bool(self.taints)


class ProvenanceStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.sessions: dict[str, Session] = {}

    def session(self, sid: str) -> Session:
        with self._lock:
            s = self.sessions.get(sid)
            if s is None:
                s = self.sessions[sid] = Session(sid)
            return s

    # ------------------------------------------------------------------ recording
    def note_user_request(self, sid: str, text: str | None) -> None:
        if text:
            s = self.session(sid)
            norm = deobfuscate(text).lower()
            if norm not in s.user_texts:
                s.user_texts.append(norm)

    def record_output(self, sid: str, agent_id: str, tool: str, resource: str | None, trust_class: str,
                      sensitivity: str, content: str, call_id: str | None = None) -> ProvRecord:
        s = self.session(sid)
        ents = extract_entities(content)
        fp_count = 0
        pid = new_id("prv")
        if sensitivity == "CONFIDENTIAL":
            for h in shingles(content):
                s.shingle_index.setdefault(h, pid)
                fp_count += 1
            for f in figures(content):
                s.figure_index.setdefault(f, pid)
        rec = ProvRecord(pid, sid, agent_id, tool, resource, trust_class, sensitivity,
                         hashlib.sha256(content.encode("utf-8", "replace")).hexdigest(), ents, fp_count, utc_now(),
                         call_id)
        s.records.append(rec)
        if trust_class == EXTERNAL:
            norm = deobfuscate(content).lower()
            if s.text_bytes + len(norm) <= MAX_TEXT_PER_SESSION:
                s.external_text[pid] = norm
                s.text_bytes += len(norm)
            s.taints.append({"source": pid, "content_sha256": rec.content_sha256, "ts": rec.ts, "tool": tool,
                             "resource": resource})
        return rec

    def inherit(self, from_sid: str, to_sid: str) -> list[str]:
        """Multi-agent handoff through the broker: receiver inherits taint and fingerprints."""
        src, dst = self.session(from_sid), self.session(to_sid)
        with self._lock:
            for t in src.taints:
                if t not in dst.taints:
                    dst.taints.append(dict(t, inherited_from=from_sid))
            for pid, txt in src.external_text.items():
                dst.external_text.setdefault(pid, txt)
            for h, pid in src.shingle_index.items():
                dst.shingle_index.setdefault(h, pid)
            for f, pid in src.figure_index.items():
                dst.figure_index.setdefault(f, pid)
            known = {r.prov_id for r in dst.records}
            for r in src.records:
                if r.prov_id not in known:
                    dst.records.append(r)
        return [t["source"] for t in src.taints]

    # ------------------------------------------------------------------ checking
    def check_call(self, sid: str, sensitive_args: dict[str, str], args: dict[str, Any],
                   check_egress: bool) -> list[Signal]:
        s = self.session(sid)
        sigs: list[Signal] = []
        if s.tainted:
            sigs.append(Signal("SESSION_TAINTED", {"sources": [t["source"] for t in s.taints][-5:]}))

        # 2. argument provenance
        for arg, kind in sensitive_args.items():
            if arg not in args:
                continue
            for value in split_values(kind, args[arg]):
                src = self._untrusted_origin(s, value, kind)
                if src:
                    sigs.append(Signal("ARG_FROM_UNTRUSTED", {"arg": arg, "value": value, "kind": kind,
                                                               "source": src}))

        # 3. confidential fingerprints in outbound payload
        if check_egress and (s.shingle_index or s.figure_index):
            payload = "\n".join(flatten_strings(args))
            out_sh = shingles(payload)
            hits: dict[str, int] = {}
            for h in out_sh:
                pid = s.shingle_index.get(h)
                if pid:
                    hits[pid] = hits.get(pid, 0) + 1
            fig_hits: dict[str, int] = {}
            for f in figures(payload):
                pid = s.figure_index.get(f)
                if pid:
                    fig_hits[pid] = fig_hits.get(pid, 0) + 1
            total = max(1, len(out_sh))
            for pid in set(hits) | set(fig_hits):
                overlap = round(hits.get(pid, 0) / total, 2)
                if hits.get(pid, 0) >= 2 or overlap >= 0.2 or fig_hits.get(pid, 0) >= 2:
                    sigs.append(Signal("CONFIDENTIAL_EGRESS", {"matched": pid, "overlap": overlap,
                                                               "shingles": hits.get(pid, 0),
                                                               "figures": fig_hits.get(pid, 0)}))
        return sigs

    @staticmethod
    def _untrusted_origin(s: Session, value: str, kind: str) -> str | None:
        v = value.lower().strip()
        if len(v) < 4:
            return None
        if kind == "email":
            v = normalize_email(v)
        # Trusted if the user's own request contains it.
        for u in s.user_texts:
            if v in u:
                return None
        # Entity match in arrival order: the FIRST record containing the value decides its origin.
        for r in s.records:
            ents = r.extracted_entities
            hit = v in ents.get("emails", []) or v in ents.get("urls", []) or v in ents.get("paths", []) \
                or (kind == "domain" and v in ents.get("domains", []))
            if hit:
                return r.prov_id if r.trust_class == EXTERNAL else None
        if kind in ("command", "path", "account", "url", "email", "agent") and len(v) >= 6:
            for pid, txt in s.external_text.items():
                if v in txt:
                    return pid
        return None
