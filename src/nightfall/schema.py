"""Canonical event schema and JSONL ingestion."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Event:
    event_id: str
    timestamp: str
    actor: str
    action: str
    target: str | None = None
    trust: str = "unknown"
    authorization: dict[str, Any] = field(default_factory=dict)
    data: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    line: int = 0

    @classmethod
    def from_dict(cls, raw: dict[str, Any], line: int = 0) -> "Event":
        required = ("event_id", "timestamp", "actor", "action")
        missing = [key for key in required if not raw.get(key)]
        if missing:
            raise ValueError(f"missing required field(s): {', '.join(missing)}")
        try:
            datetime.fromisoformat(str(raw["timestamp"]).replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("timestamp must be ISO-8601") from exc
        trust = raw.get("trust", "unknown")
        if trust not in {"trusted", "untrusted", "unknown"}:
            raise ValueError("trust must be trusted, untrusted, or unknown")
        for key in ("authorization", "data", "metadata"):
            if key in raw and not isinstance(raw[key], dict):
                raise ValueError(f"{key} must be an object")
        return cls(
            event_id=str(raw["event_id"]),
            timestamp=str(raw["timestamp"]),
            actor=str(raw["actor"]),
            action=str(raw["action"]),
            target=str(raw["target"]) if raw.get("target") is not None else None,
            trust=trust,
            authorization=raw.get("authorization", {}),
            data=raw.get("data", {}),
            metadata=raw.get("metadata", {}),
            line=line,
        )


def load_jsonl(path: str | Path) -> list[Event]:
    events: list[Event] = []
    seen: set[str] = set()
    with Path(path).open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            try:
                raw = json.loads(line)
                if not isinstance(raw, dict):
                    raise ValueError("each JSONL line must be an object")
                event = Event.from_dict(raw, line_no)
                if event.event_id in seen:
                    raise ValueError(f"duplicate event_id: {event.event_id}")
                seen.add(event.event_id)
                events.append(event)
            except (json.JSONDecodeError, ValueError) as exc:
                raise ValueError(f"line {line_no}: {exc}") from exc
    return events
