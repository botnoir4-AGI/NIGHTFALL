"""Append-only hash-chained audit records.

Hash chaining makes accidental or unsophisticated edits detectable. It is not
an authenticity guarantee unless the chain head is independently anchored.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def canonical_bytes(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def record_hash(record: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(record)).hexdigest()


class AuditLedger:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def append(self, *, principal: str, action: str, outcome: str,
               details: dict[str, Any] | None = None) -> dict:
        if not principal or not action or not outcome:
            raise ValueError("principal, action, and outcome are required")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        existing = self.verify()
        if not existing["valid"]:
            raise ValueError("audit ledger integrity failure; refusing append")
        previous = existing["head"]
        payload = {
            "sequence": existing["count"] + 1,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "principal": principal,
            "action": action,
            "outcome": outcome,
            "details": details or {},
            "previous_hash": previous,
        }
        entry = {**payload, "entry_hash": record_hash(payload)}
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(canonical_bytes(entry).decode("utf-8") + "\n")
        return entry

    def verify(self) -> dict:
        if not self.path.exists():
            return {"valid": True, "count": 0, "head": GENESIS}
        previous, count = GENESIS, 0
        with self.path.open("r", encoding="utf-8") as handle:
            for line_no, line in enumerate(handle, 1):
                try:
                    entry = json.loads(line)
                    claimed = entry.pop("entry_hash")
                    if entry.get("sequence") != count + 1 or entry.get("previous_hash") != previous:
                        return {"valid": False, "count": count, "head": previous,
                                "error": f"chain discontinuity at line {line_no}"}
                    actual = record_hash(entry)
                    if claimed != actual:
                        return {"valid": False, "count": count, "head": previous,
                                "error": f"hash mismatch at line {line_no}"}
                    previous, count = claimed, count + 1
                except (ValueError, KeyError, TypeError) as exc:
                    return {"valid": False, "count": count, "head": previous,
                            "error": f"invalid record at line {line_no}: {exc}"}
        return {"valid": True, "count": count, "head": previous}
