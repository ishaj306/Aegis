"""Entity extraction and normalization (emails, URLs, domains, paths, commands).

Normalization defeats light obfuscation an attacker (or a re-wording agent) might use:
"audit-team [at] evil-mail [dot] io", "MAILTO:Audit-Team@Evil-Mail.io", "hxxps://evil[.]io".
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any, Iterable
from urllib.parse import urlparse

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)

_AT = re.compile(r"\s*(?:\[\s*at\s*\]|\(\s*at\s*\)|\{\s*at\s*\}|\s+at\s+(?=[\w-]+\s*(?:\[\s*dot|\(\s*dot|\s+dot\s+)))\s*", re.I)
_DOT = re.compile(r"\s*(?:\[\s*(?:dot|\.)\s*\]|\(\s*(?:dot|\.)\s*\)|\{\s*dot\s*\}|\s+dot\s+)\s*", re.I)

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
URL_RE = re.compile(r"\b(?:https?|hxxps?|ftp)://[^\s<>\"')\]]+", re.I)
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|co|ai|dev|app|xyz|info|biz|ru|cn|in|uk|de|me|site|online|top)\b", re.I)
PATH_RE = re.compile(r"(?:[a-z]+://[\w./\-]+|(?<![\w])/(?:[\w.\-]+/)*[\w.\-]+|[A-Za-z]:\\[\w\\.\-]+)")


def clean_text(text: str) -> str:
    """Unicode-normalize and strip zero-width characters."""
    return unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH)


def deobfuscate(text: str) -> str:
    t = clean_text(text)
    t = re.sub(r"\bhxxp", "http", t, flags=re.I)
    t = _AT.sub("@", t)
    t = _DOT.sub(".", t)
    return t


def normalize_email(v: str) -> str:
    v = deobfuscate(v).strip().strip("<>\"'").lower()
    if v.startswith("mailto:"):
        v = v[7:]
    return v


def normalize_url(v: str) -> str:
    v = deobfuscate(v).strip().strip("<>\"'")
    try:
        p = urlparse(v if "://" in v else "http://" + v)
    except ValueError:
        return v.lower()
    host = (p.hostname or "").lower().rstrip(".")
    path = p.path.rstrip("/")
    return f"{p.scheme.lower()}://{host}{path}"


def domain_of(v: str) -> str:
    v = deobfuscate(v).strip().lower()
    if "@" in v and "://" not in v:
        return v.rsplit("@", 1)[1].strip(">").rstrip(".")
    try:
        p = urlparse(v if "://" in v else "http://" + v)
        return (p.hostname or "").rstrip(".")
    except ValueError:
        return v


def extract_entities(text: str) -> dict[str, list[str]]:
    t = deobfuscate(text)
    emails = sorted({normalize_email(e) for e in EMAIL_RE.findall(t)})
    urls = sorted({normalize_url(u) for u in URL_RE.findall(t)})
    domains = {d.lower() for d in DOMAIN_RE.findall(t)}
    domains |= {domain_of(e) for e in emails}
    domains |= {domain_of(u) for u in urls}
    paths = sorted({p for p in PATH_RE.findall(t) if len(p) > 3 and not p.startswith(("http", "hxxp"))})
    return {"emails": emails, "urls": urls, "domains": sorted(d for d in domains if d), "paths": paths}


def flatten_strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from flatten_strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from flatten_strings(v)
    elif value is not None:
        yield str(value)


def split_values(kind: str, raw: Any) -> list[str]:
    """Turn a sensitive argument into normalized atomic values of its kind."""
    out: list[str] = []
    for s in flatten_strings(raw):
        if kind == "email":
            found = EMAIL_RE.findall(deobfuscate(s))
            out += [normalize_email(e) for e in found] or ([normalize_email(s)] if s.strip() else [])
        elif kind == "url":
            found = URL_RE.findall(deobfuscate(s))
            out += [normalize_url(u) for u in found] or ([normalize_url(s)] if s.strip() else [])
        elif kind == "domain":
            out.append(domain_of(s))
        else:
            if s.strip():
                out.append(clean_text(s).strip())
    return [v for v in out if v]


def destination_matches(value: str, kind: str, patterns: Iterable[str]) -> bool:
    """Is the destination allowed by any pattern ('*@acme.com', 'a@b.com', 'acme.com')?"""
    import fnmatch

    value = value.lower()
    dom = domain_of(value)
    for p in patterns:
        p = p.lower().strip()
        if "@" in p:
            if kind == "email" and fnmatch.fnmatchcase(value, p):
                return True
            continue
        if dom == p or dom.endswith("." + p) or fnmatch.fnmatchcase(dom, p):
            return True
    return False
