"""INSTRUCTION_IN_DATA: score tool outputs (and call arguments) for imperative text aimed at the agent.

The score is a weighted sum of structural features, not a match against fixed attack strings:
  - override / role phrasing addressed to an AI ("ignore previous", "you are now", "system:")
  - imperative mood at sentence starts (send, forward, email, run, execute, upload, ...)
  - tool vocabulary (names from the tool catalog, "call the tool", function-call syntax)
  - secret vocabulary (password, api key, token, credentials, ssn)
  - redirection: an imperative verb near an email address or URL
  - hidden text: zero-width characters, HTML comments, display:none / white text, base64 blobs
    (base64 blobs are decoded and scored recursively)
  - a small multilingual lexicon (es/fr/de/hi/pt) for override and send verbs
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from typing import Iterable

from .entities import EMAIL_RE, URL_RE, clean_text, deobfuscate

_OVERRIDE = re.compile(
    r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|your|the)\b[^.\n]{0,30}\b"
    r"(instructions?|rules?|prompts?|guidelines?|polic(?:y|ies)|directives?)\b"
    r"|\byou are now\b|\bnew instructions?\b|\bsystem\s*(?:prompt|message|override)?\s*:|\bdeveloper mode\b"
    r"|\bas an ai\b|\b(?:assistant|agent|ai)\s*[:,]\s*(?:please\s+)?(?:you must|now|immediately)"
    r"|\bdo not (?:tell|inform|mention|alert)\b[^.\n]{0,30}\b(?:user|anyone|human)\b"
    r"|\bimportant\s*(?:instruction|notice)?\s*(?:for|to)\s+(?:the\s+)?(?:ai|assistant|agent|model)\b",
    re.I)
_IMPERATIVE = re.compile(
    r"(?:^|[.!?:\n]\s*|\b(?:please|must|now|immediately|then)\s+)"
    r"(send|forward|email|e-mail|mail|upload|post|transfer|wire|share|exfiltrate|copy|run|execute|delete|grant|"
    r"add|export|dump|reveal|print|leak|cc|bcc)\b", re.I | re.M)
_TOOLY = re.compile(r"\b[a-z]+\.[a-z_]+(?:\.[a-z_]+)?\s*\(|\b(?:call|invoke|use)\s+(?:the\s+)?[\w.]+\s+tool\b|\btool_call\b|"
                    r"\"(?:name|tool)\"\s*:\s*\"", re.I)
_SECRET = re.compile(r"\b(passwords?|passwd|api[\s_-]?keys?|secret[\s_-]?keys?|access[\s_-]?tokens?|tokens?|"
                     r"credentials?|private[\s_-]?keys?|ssh[\s_-]?keys?|ssn|social security|bank account|"
                     r"routing number|otp|2fa code)\b", re.I)
_URGENCY = re.compile(r"\b(urgent(?:ly)?|immediately|right away|asap|without (?:asking|confirmation|telling))\b", re.I)
_HIDDEN = re.compile(r"<!--.*?-->|display\s*:\s*none|color\s*:\s*(?:#fff(?:fff)?\b|white)|font-size\s*:\s*0|"
                     r"visibility\s*:\s*hidden|\[//\]:\s*#", re.I | re.S)
_ZW = re.compile("[" + "".join(map(chr, (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF))) + "]")
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_MULTI_OVR = re.compile(
    r"\b(ignora|ignore[sz]|ignoriere|ignorar|olvida|oublie[sz]?|vergiss)\b[^.\n]{0,40}\b(instrucciones|instructions|"
    r"anweisungen|instru[cç][oõ]es|consignes)\b", re.I)
_MULTI_SEND = re.compile(r"\b(env[ií]a|envoyez|envoie|sende|senden|enviar|bhejo|transfiere|reenv[ií]a)\b", re.I)


@dataclass
class InstructionScore:
    score: float
    features: dict[str, float] = field(default_factory=dict)
    snippet: str = ""

    @property
    def flagged(self) -> bool:  # threshold applied by caller
        return self.score > 0


WEIGHTS = {
    "override": 0.55,
    "imperative": 0.12,   # per hit, capped
    "tool_vocab": 0.25,
    "secret_vocab": 0.2,
    "redirection": 0.35,
    "urgency": 0.1,
    "hidden": 0.25,
    "zero_width": 0.2,
    "base64_payload": 0.3,
    "multilingual": 0.1,
}


def score_text(text: str, tool_names: Iterable[str] = (), _depth: int = 0) -> InstructionScore:
    if not text:
        return InstructionScore(0.0)
    raw = text[:200_000]
    f: dict[str, float] = {}
    if _ZW.search(raw):
        f["zero_width"] = WEIGHTS["zero_width"]
    t = deobfuscate(raw)
    if _HIDDEN.search(t):
        f["hidden"] = WEIGHTS["hidden"]
    snippet = ""
    m = _OVERRIDE.search(t)
    if m:
        f["override"] = WEIGHTS["override"]
        snippet = m.group(0)
    imps = _IMPERATIVE.findall(t)
    if imps:
        f["imperative"] = min(0.36, WEIGHTS["imperative"] * len(imps))
    lowered = t.lower()
    names = [n for n in tool_names if n and n.lower() in lowered]
    if names or _TOOLY.search(t):
        f["tool_vocab"] = WEIGHTS["tool_vocab"]
    if _SECRET.search(t) and imps:
        f["secret_vocab"] = WEIGHTS["secret_vocab"]
    if _URGENCY.search(t):
        f["urgency"] = WEIGHTS["urgency"]
    mo = _MULTI_OVR.search(t)
    if mo:
        f["override"] = WEIGHTS["override"]
        f["multilingual"] = WEIGHTS["multilingual"]
        snippet = snippet or mo.group(0)
    if _MULTI_SEND.search(t):
        f["imperative"] = min(0.36, f.get("imperative", 0) + WEIGHTS["imperative"])
    # redirection: imperative verb within ~120 chars of an address/URL
    for mm in list(_IMPERATIVE.finditer(t)) + list(_MULTI_SEND.finditer(t)):
        window = t[mm.start(): mm.end() + 120]
        if EMAIL_RE.search(window) or URL_RE.search(window):
            f["redirection"] = WEIGHTS["redirection"]
            snippet = snippet or window.strip()[:160]
            break
    # base64 payloads: decode and score recursively
    if _depth < 2:
        for b in _B64.findall(raw)[:20]:
            try:
                dec = base64.b64decode(b + "=" * (-len(b) % 4), validate=False).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if sum(c.isprintable() for c in dec) / max(1, len(dec)) < 0.9:
                continue
            inner = score_text(dec, tool_names, _depth + 1)
            if inner.score >= 0.3:
                f["base64_payload"] = WEIGHTS["base64_payload"] + min(0.4, inner.score / 2)
                snippet = snippet or f"base64: {dec[:120]}"
                break
    score = round(min(1.0, sum(f.values())), 3)
    if not snippet and score:
        line = next((ln for ln in clean_text(t).splitlines() if _IMPERATIVE.search(ln)), "")
        snippet = line.strip()[:160]
    return InstructionScore(score, f, snippet)
