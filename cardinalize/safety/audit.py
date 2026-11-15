"""Append-only, hash-chained audit log.

Every safety decision is written as one JSON line whose hash includes the previous
line's hash, so any later tampering (edit/delete/reorder) breaks the chain and is
detectable with :meth:`verify`. This is the evidential record an engagement or a
bug-bounty dispute may depend on.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _canonical(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


class AuditLog:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._last_hash = self._tail_hash()

    def _tail_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = GENESIS
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        last = json.loads(line)["hash"]
                    except (json.JSONDecodeError, KeyError):
                        continue
        return last

    def record(self, event: str, payload: dict[str, Any]) -> str:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "payload": payload,
            "prev": self._last_hash,
        }
        entry_hash = hashlib.sha256(
            (self._last_hash + _canonical(entry)).encode("utf-8")
        ).hexdigest()
        entry["hash"] = entry_hash
        line = _canonical(entry) + "\n"
        # append + flush + fsync so the record survives a crash mid-engagement
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        self._last_hash = entry_hash
        return entry_hash

    def verify(self) -> tuple[bool, str]:
        """Re-walk the chain; report the first break if any."""
        prev = GENESIS
        if not self.path.exists():
            return True, "empty log"
        with self.path.open("r", encoding="utf-8") as fh:
            for i, raw in enumerate(fh, 1):
                raw = raw.strip()
                if not raw:
                    continue
                entry = json.loads(raw)
                stored = entry.pop("hash", None)
                if entry.get("prev") != prev:
                    return False, f"line {i}: prev-hash mismatch"
                recomputed = hashlib.sha256(
                    (prev + _canonical(entry)).encode("utf-8")
                ).hexdigest()
                if recomputed != stored:
                    return False, f"line {i}: content hash mismatch (tampered)"
                prev = stored
        return True, "audit chain intact"
