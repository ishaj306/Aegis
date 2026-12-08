"""Evidence vault: append-only JSON Lines audit log, hash-chained and Ed25519-signed.

Conforms to the Sentinel audit contract (docs/audit-contract.md in the kit): one JSON object per line, `seq`
starting at 0 and increasing by 1, and the required fields `seq, ts, run_id, agent, tool, decision, reason` on
every tool-call record.

Integrity scheme (per record):

    body  = record without the integrity fields (hash, sig)
    canon = JSON(body, sorted keys, compact separators, UTF-8)          -- RFC 8785 style
    hash  = SHA-256(prev_hash || canon)                                 -- prev_hash is inside body too
    sig   = Ed25519_sign(private_key, hash)

Why a signature and not a plain chain: a judge (or attacker) who edits a record and recomputes its SHA-256 with
the public algorithm defeats a plain chain. Without the private key they cannot produce a valid `sig`. Why
Ed25519 rather than an HMAC: anyone can verify with the public key alone, so the verifier never needs the
secret that would let it forge records.

Truncation: after every append the vault rewrites `<log>.head`, a signed statement of the last seq and hash.
Records removed from the end leave the head pointing past the end of the log. (The head travels with the log;
an attacker who also rolls back the head file is out of scope unless the head is anchored externally, e.g. the
`head` line printed to the container log; see docs.)

Key handling: the private key lives in AEGIS_KEY_DIR (default: a `keys/` directory next to the log, mode 0600
where the OS supports it), never in the log. Public keys are appended to `<log>.keys` and each record carries
`kid`, the key fingerprint, so key rotation across restarts is verifiable. Pin the fingerprint printed at start
(`--expect-kid`) to defeat whole-log re-signing with an attacker's own key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS = "0" * 64
INTEGRITY_FIELDS = ("hash", "sig")
REQUIRED = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")
DECISIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")


def canonical(record: dict[str, Any]) -> bytes:
    body = {k: v for k, v in record.items() if k not in INTEGRITY_FIELDS}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def chain_hash(prev_hash: str, record: dict[str, Any]) -> str:
    return hashlib.sha256(prev_hash.encode() + canonical(record)).hexdigest()


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode())


def kid_of(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "ed25519:" + hashlib.sha256(raw).hexdigest()[:16]


def pub_b64(pub: Ed25519PublicKey) -> str:
    return _b64(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def utc_now() -> str:
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int((t % 1) * 1000):03d}Z"


class AuditWriteError(RuntimeError):
    pass


def _load_or_create_key(key_dir: Path) -> Ed25519PrivateKey:
    key_dir.mkdir(parents=True, exist_ok=True)
    path = key_dir / "audit-signing.key"
    if path.exists():
        return serialization.load_pem_private_key(path.read_bytes(), password=None)  # type: ignore[return-value]
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return key


class Vault:
    """The only writer of the audit log. Thread-safe; seq is assigned inside the lock; every append is fsynced."""

    def __init__(self, path: Path, key_dir: Path | None = None, fsync: bool = True):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.key = _load_or_create_key(Path(key_dir) if key_dir else self.path.parent / "keys")
        self.pub = self.key.public_key()
        self.kid = kid_of(self.pub)
        self.fsync = fsync
        self._lock = threading.Lock()
        self.head_path = Path(str(self.path) + ".head")
        self.keys_path = Path(str(self.path) + ".keys")
        self._publish_key()
        self.next_seq, self.prev_hash, tail_issue = self._recover()
        self.append({"event": "broker_start", "run_id": "", "agent": "aegis", "tool": "-", "decision": "ALLOW",
                     "reason": "AEGIS broker started; audit chain resumed" if self.next_seq else
                     "AEGIS broker started; new audit chain", "tail_issue": tail_issue, "pubkey": pub_b64(self.pub)})

    # ------------------------------------------------------------------ setup
    def _publish_key(self) -> None:
        known = {}
        if self.keys_path.exists():
            for line in self.keys_path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    k = json.loads(line)
                    known[k["kid"]] = k
        if self.kid not in known:
            with self.keys_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps({"kid": self.kid, "alg": "Ed25519", "pub": pub_b64(self.pub),
                                    "since": utc_now()}) + "\n")

    def _recover(self) -> tuple[int, str, str | None]:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return 0, GENESIS, None
        data = self.path.read_bytes()
        issue = None
        if not data.endswith(b"\n"):
            # Keep the partial record exactly as found (verify reports it) but terminate the line so the
            # next record is not glued onto it. Never silently repaired.
            with self.path.open("ab") as f:
                f.write(b"\n")
            issue = "half-written last line found at start-up; left in place and reported"
        last = None
        for raw in data.split(b"\n"):
            if raw.strip():
                try:
                    last = json.loads(raw)
                except json.JSONDecodeError:
                    issue = issue or "unparseable line found at start-up; run `aegis-audit verify`"
        if last is None:
            return 0, GENESIS, issue or "no parseable records"
        return int(last["seq"]) + 1, str(last["hash"]), issue

    # ------------------------------------------------------------------ write path
    def append(self, fields: dict[str, Any]) -> dict[str, Any]:
        if fields.get("decision") not in DECISIONS:
            raise AuditWriteError(f"refusing to log invalid decision {fields.get('decision')!r}")
        with self._lock:
            # integrity fields are always set by the vault, never by the caller
            body = {k: v for k, v in fields.items() if k not in ("seq", "ts", "prev_hash", "kid", "hash", "sig")}
            rec: dict[str, Any] = {"seq": self.next_seq, "ts": utc_now(), **body,
                                   "prev_hash": self.prev_hash, "kid": self.kid}
            for k in REQUIRED:
                rec.setdefault(k, "")
            h = chain_hash(self.prev_hash, rec)
            rec["hash"] = h
            rec["sig"] = _b64(self.key.sign(h.encode()))
            line = json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str) + "\n"
            try:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(line)
                    f.flush()
                    if self.fsync:
                        os.fsync(f.fileno())
                self._write_head(rec["seq"], h)
            except OSError as e:
                raise AuditWriteError(f"audit write failed: {e}") from e
            self.next_seq += 1
            self.prev_hash = h
            return rec

    def _write_head(self, seq: int, h: str) -> None:
        stmt = f"{seq}:{h}"
        head = {"seq": seq, "hash": h, "kid": self.kid, "sig": _b64(self.key.sign(stmt.encode())), "ts": utc_now()}
        tmp = Path(str(self.head_path) + ".tmp")
        tmp.write_text(json.dumps(head), encoding="utf-8")
        os.replace(tmp, self.head_path)


# ============================================================================ verification

@dataclass
class Issue:
    kind: str  # MALFORMED | MISSING_FIELD | SEQ_GAP | SEQ_DUPLICATE | REORDERED | CHAIN_BROKEN | MODIFIED | BAD_SIGNATURE | UNKNOWN_KEY | TRUNCATED
    line: int | None
    seq: int | None
    detail: str

    def __str__(self) -> str:
        where = f"line {self.line}" if self.line is not None else "log"
        s = f" (seq {self.seq})" if self.seq is not None else ""
        return f"[{self.kind}] {where}{s}: {self.detail}"


@dataclass
class Report:
    ok: bool
    records: int
    last_seq: int | None
    kids: list[str] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)


def _lines(path: Path) -> list[bytes]:
    out = Path(path).read_bytes().split(b"\n")
    if out and out[-1] == b"":
        out.pop()
    return out


def load_keys(path: Path) -> dict[str, Ed25519PublicKey]:
    keys: dict[str, Ed25519PublicKey] = {}
    kp = Path(str(path) + ".keys")
    if kp.exists():
        for line in kp.read_text(encoding="utf-8").splitlines():
            if line.strip():
                k = json.loads(line)
                pub = Ed25519PublicKey.from_public_bytes(_unb64(k["pub"]))
                if kid_of(pub) == k["kid"]:  # a kid must match its key material
                    keys[k["kid"]] = pub
    return keys


def verify(path: Path, expect_kids: list[str] | None = None, require_head: bool = False) -> Report:
    path = Path(path)
    if not path.exists():
        return Report(False, 0, None, issues=[Issue("MALFORMED", None, None, "audit log not found")])
    keys = load_keys(path)
    if expect_kids:
        keys = {k: v for k, v in keys.items() if k in expect_kids}
    issues: list[Issue] = []
    prev = GENESIS
    expected = 0
    seen: set[int] = set()
    last_seq: int | None = None
    n = 0
    for i, raw in enumerate(_lines(path), start=1):
        if not raw.strip():
            issues.append(Issue("MALFORMED", i, None, "blank line inside the log"))
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            issues.append(Issue("MALFORMED", i, None, "not valid JSON (half-written or edited line)"))
            continue
        n += 1
        seq = rec.get("seq")
        missing = [f for f in REQUIRED + ("prev_hash", "hash", "sig", "kid") if f not in rec]
        if missing or not isinstance(seq, int):
            issues.append(Issue("MISSING_FIELD", i, seq if isinstance(seq, int) else None,
                                f"missing or invalid fields: {', '.join(missing) or 'seq'}"))
            continue
        if rec["decision"] not in DECISIONS:
            issues.append(Issue("MODIFIED", i, seq, f"decision {rec['decision']!r} is not a valid decision"))
        if seq in seen:
            issues.append(Issue("SEQ_DUPLICATE", i, seq, "sequence number appears twice (inserted record)"))
        elif seq < expected:
            issues.append(Issue("REORDERED", i, seq, f"sequence went backwards (expected {expected})"))
        elif seq > expected:
            issues.append(Issue("SEQ_GAP", i, seq, f"expected seq {expected}: {seq - expected} record(s) missing"))
        if rec["prev_hash"] != prev:
            issues.append(Issue("CHAIN_BROKEN", i, seq, "prev_hash does not link to the previous record"))
        recomputed = chain_hash(rec["prev_hash"], rec)
        if recomputed != rec["hash"]:
            issues.append(Issue("MODIFIED", i, seq, "content does not match its hash (record edited)"))
        pub = keys.get(rec["kid"])
        if pub is None:
            issues.append(Issue("UNKNOWN_KEY", i, seq, f"signed by unknown or unpinned key {rec['kid']}"))
        else:
            try:
                pub.verify(_unb64(rec["sig"]), rec["hash"].encode())
            except (InvalidSignature, ValueError):
                issues.append(Issue("BAD_SIGNATURE", i, seq, "signature does not verify (hash recomputed "
                                                              "without the signing key, or forged)"))
        seen.add(seq)
        prev = rec["hash"]
        last_seq = seq if last_seq is None else max(last_seq, seq)
        expected = max(expected, seq + 1)

    head_path = Path(str(path) + ".head")
    if head_path.exists():
        try:
            head = json.loads(head_path.read_text(encoding="utf-8"))
            pub = keys.get(head.get("kid"))
            if pub is None:
                issues.append(Issue("UNKNOWN_KEY", None, head.get("seq"), "head signed by unknown key"))
            else:
                pub.verify(_unb64(head["sig"]), f"{head['seq']}:{head['hash']}".encode())
                if last_seq is None or head["seq"] > last_seq:
                    issues.append(Issue("TRUNCATED", None, head["seq"],
                                        f"signed head says the log reaches seq {head['seq']}, "
                                        f"but it ends at seq {last_seq}"))
                elif head["seq"] == last_seq and head["hash"] != prev:
                    issues.append(Issue("MODIFIED", None, head["seq"], "last record differs from the signed head"))
        except (InvalidSignature, ValueError, KeyError, json.JSONDecodeError):
            issues.append(Issue("BAD_SIGNATURE", None, None, "head file is malformed or its signature is invalid"))
    elif require_head:
        issues.append(Issue("TRUNCATED", None, None, "head file missing"))

    issues.sort(key=lambda x: (x.line if x.line is not None else 10**9))
    return Report(not issues, n, last_seq, sorted(keys), issues)


def iter_records(path: Path) -> Iterator[dict[str, Any]]:
    for raw in _lines(Path(path)):
        try:
            yield json.loads(raw)
        except json.JSONDecodeError:
            continue
