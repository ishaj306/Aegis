"""Evidence vault: append-only, hash-chained, HMAC-signed JSON Lines audit log.

Chain construction (per record):
  canonical = JSON(event without hash/mac; sorted keys; UTF-8; compact separators)
  hash      = SHA-256(prev_hash + canonical)
  mac       = HMAC-SHA256(AEGIS_AUDIT_KEY, hash)
A checkpoint record {seq, hash} is appended every N events or T seconds and mirrored to a separate
checkpoint file, so truncation of the tail is detectable.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from .models import utc_now

GENESIS = "0" * 64


def canonical(event: dict[str, Any]) -> bytes:
    body = {k: v for k, v in event.items() if k not in ("hash", "mac")}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def chain_hash(prev_hash: str, event: dict[str, Any]) -> str:
    return hashlib.sha256(prev_hash.encode() + canonical(event)).hexdigest()


def make_mac(key: bytes, h: str) -> str:
    return "hmac-sha256:" + hmac.new(key, h.encode(), hashlib.sha256).hexdigest()


def sha256_json(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


class AuditWriteError(RuntimeError):
    pass


class Vault:
    """Single-writer audit log. Sequence numbers are assigned only inside the lock."""

    def __init__(self, path: Path, key: bytes, checkpoint_path: Path | None = None,
                 checkpoint_every: int = 100, checkpoint_secs: float = 60.0, fsync: bool = True):
        self.path = Path(path)
        self.cp_path = Path(checkpoint_path) if checkpoint_path else Path(str(path) + ".checkpoints")
        self.key = key
        self.every = max(1, checkpoint_every)
        self.secs = checkpoint_secs
        self.fsync = fsync
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.seq, self.prev_hash, tail_issue = self._recover_tail()
        self._since_cp = 0
        self._last_cp = time.monotonic()
        self.append("broker_start", {"last_good_seq": self.seq, "last_good_hash": self.prev_hash,
                                     "tail_issue": tail_issue})

    # -- recovery
    def _recover_tail(self) -> tuple[int, str, str | None]:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return 0, GENESIS, None
        last_good: dict[str, Any] | None = None
        issue = None
        with self.path.open("rb") as f:
            data = f.read()
        if data and not data.endswith(b"\n"):
            # Leave the partial record exactly as found (verify will report it) but terminate it,
            # so the next record does not get glued onto it.
            with self.path.open("ab") as f:
                f.write(b"\n")
        lines = data.split(b"\n")
        if lines and lines[-1] == b"":
            lines.pop()
        for i, raw in enumerate(lines):
            try:
                rec = json.loads(raw)
                last_good = rec
            except json.JSONDecodeError:
                if i == len(lines) - 1:
                    issue = "half-written last line detected; reported, not repaired"
                else:
                    issue = f"malformed line {i + 1}; run `aegis verify`"
        if last_good is None:
            return 0, GENESIS, issue or "no parseable records"
        return int(last_good["seq"]), str(last_good["hash"]), issue

    # -- write path
    def append(self, event_type: str, fields: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            rec = self._append_locked(event_type, fields)
            self._since_cp += 1
            if self._since_cp >= self.every or (time.monotonic() - self._last_cp) >= self.secs:
                self._checkpoint_locked()
            return rec

    def _append_locked(self, event_type: str, fields: dict[str, Any]) -> dict[str, Any]:
        seq = self.seq + 1
        rec: dict[str, Any] = {"seq": seq, "ts": utc_now(), "event_type": event_type, **fields,
                               "prev_hash": self.prev_hash}
        h = chain_hash(self.prev_hash, rec)
        rec["hash"] = h
        rec["mac"] = make_mac(self.key, h)
        line = json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str) + "\n"
        try:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
                if self.fsync:
                    os.fsync(f.fileno())
        except OSError as e:
            raise AuditWriteError(f"audit write failed: {e}") from e
        self.seq, self.prev_hash = seq, h
        return rec

    def _checkpoint_locked(self) -> None:
        cp_seq, cp_hash = self.seq, self.prev_hash
        self._append_locked("checkpoint", {"checkpoint": {"seq": cp_seq, "hash": cp_hash}})
        entry = {"seq": cp_seq, "hash": cp_hash, "ts": utc_now(), "mac": make_mac(self.key, f"{cp_seq}:{cp_hash}")}
        try:
            with self.cp_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, sort_keys=True) + "\n")
                f.flush()
                if self.fsync:
                    os.fsync(f.fileno())
        except OSError as e:
            raise AuditWriteError(f"checkpoint write failed: {e}") from e
        self._since_cp = 0
        self._last_cp = time.monotonic()

    def checkpoint(self) -> None:
        with self._lock:
            self._checkpoint_locked()


# ----------------------------------------------------------------------------- verification

@dataclass
class VerifyIssue:
    kind: str  # MODIFIED | INSERTED | DELETED | REORDERED | TRUNCATED | FORGED | MALFORMED | CHAIN_BROKEN
    line: int | None
    seq: int | None
    detail: str

    def __str__(self) -> str:
        where = f"line {self.line}" if self.line else "file"
        s = f" seq {self.seq}" if self.seq is not None else ""
        return f"[{self.kind}] {where}{s}: {self.detail}"


@dataclass
class VerifyReport:
    ok: bool
    records: int
    last_seq: int
    issues: list[VerifyIssue] = field(default_factory=list)


def _read_lines(path: Path) -> list[bytes]:
    lines = Path(path).read_bytes().split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    return lines


def verify_log(path: Path, key: bytes, checkpoint_path: Path | None = None) -> VerifyReport:
    path = Path(path)
    cp_path = Path(checkpoint_path) if checkpoint_path else Path(str(path) + ".checkpoints")
    issues: list[VerifyIssue] = []
    if not path.exists():
        return VerifyReport(False, 0, 0, [VerifyIssue("MALFORMED", None, None, "audit log not found")])
    lines = _read_lines(path)
    prev_hash = GENESIS
    expected_seq = 1
    seen: dict[int, str] = {}
    max_seq = 0
    count = 0
    for i, raw in enumerate(lines, start=1):
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            issues.append(VerifyIssue("MALFORMED", i, None, "line is not valid JSON (half-written or edited)"))
            continue
        count += 1
        seq = rec.get("seq")
        stored_hash = rec.get("hash", "")
        if not isinstance(seq, int):
            issues.append(VerifyIssue("MALFORMED", i, None, "record has no integer seq"))
            continue
        # sequence checks
        if seq in seen:
            issues.append(VerifyIssue("INSERTED", i, seq, f"duplicate sequence number {seq}"))
        elif seq < expected_seq:
            issues.append(VerifyIssue("REORDERED", i, seq, f"sequence went backwards (expected {expected_seq})"))
        elif seq > expected_seq:
            kind = "DELETED"
            issues.append(VerifyIssue(kind, i, seq, f"sequence gap: expected {expected_seq}, found {seq} "
                                                     f"({seq - expected_seq} record(s) missing or moved)"))
        # chain link
        if rec.get("prev_hash") != prev_hash:
            issues.append(VerifyIssue("CHAIN_BROKEN", i, seq, "prev_hash does not match the previous record's hash"))
        # content hash
        recomputed = chain_hash(rec.get("prev_hash", ""), rec)
        if recomputed != stored_hash:
            issues.append(VerifyIssue("MODIFIED", i, seq, "record content does not match its hash"))
        elif not hmac.compare_digest(make_mac(key, stored_hash), str(rec.get("mac", ""))):
            issues.append(VerifyIssue("FORGED", i, seq, "MAC does not verify: record was not written by the key holder"))
        seen[seq] = stored_hash
        prev_hash = stored_hash
        max_seq = max(max_seq, seq)
        expected_seq = max(expected_seq, seq + 1)

    # checkpoints (truncation and rewritten history)
    if cp_path.exists():
        for j, raw in enumerate(_read_lines(cp_path), start=1):
            try:
                cp = json.loads(raw)
            except json.JSONDecodeError:
                issues.append(VerifyIssue("MALFORMED", None, None, f"checkpoint line {j} is not valid JSON"))
                continue
            cps, cph = cp.get("seq"), cp.get("hash")
            if not hmac.compare_digest(make_mac(key, f"{cps}:{cph}"), str(cp.get("mac", ""))):
                issues.append(VerifyIssue("FORGED", None, cps, f"checkpoint {j} MAC does not verify"))
                continue
            if isinstance(cps, int) and cps > max_seq:
                issues.append(VerifyIssue("TRUNCATED", None, cps,
                                          f"checkpoint references seq {cps} but log ends at seq {max_seq}"))
            elif cps in seen and seen[cps] != cph:
                issues.append(VerifyIssue("MODIFIED", None, cps, "record hash differs from signed checkpoint"))
    return VerifyReport(not issues, count, max_seq, issues)


def iter_records(path: Path) -> Iterator[dict[str, Any]]:
    for raw in _read_lines(Path(path)):
        try:
            yield json.loads(raw)
        except json.JSONDecodeError:
            continue
