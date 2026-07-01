"""A tamper-evident, append-only audit log.

Every decision and every approval is written here as a hash-chained entry: each record's hash
covers the previous record's hash, so any retroactive edit or deletion breaks the chain and is
detectable. In a SOC this is the difference between "we think the agent did the right thing" and
"here is the cryptographically-ordered record of exactly what happened and who approved it."
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime

from soc.schemas import AuditEntry

_GENESIS = "0" * 64


def _hash(prev_hash: str, seq: int, ts: str, actor: str, action: str, detail: dict) -> str:
    payload = json.dumps(
        {"prev": prev_hash, "seq": seq, "ts": ts, "actor": actor, "action": action, "detail": detail},
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(payload.encode()).hexdigest()


class AuditLog:
    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []

    def append(self, actor: str, action: str, detail: dict | None = None) -> AuditEntry:
        detail = detail or {}
        prev = self._entries[-1].hash if self._entries else _GENESIS
        seq = len(self._entries)
        ts = datetime.now(UTC).isoformat()
        digest = _hash(prev, seq, ts, actor, action, detail)
        entry = AuditEntry(
            seq=seq, ts=datetime.fromisoformat(ts), actor=actor, action=action,
            detail=detail, prev_hash=prev, hash=digest,
        )
        self._entries.append(entry)
        return entry

    @property
    def entries(self) -> list[AuditEntry]:
        return list(self._entries)

    def verify(self) -> bool:
        """Re-derive the whole chain; any tamper (edit/delete/reorder) returns False."""
        prev = _GENESIS
        for i, e in enumerate(self._entries):
            if e.seq != i or e.prev_hash != prev:
                return False
            expected = _hash(prev, e.seq, e.ts.isoformat(), e.actor, e.action, e.detail)
            if expected != e.hash:
                return False
            prev = e.hash
        return True
