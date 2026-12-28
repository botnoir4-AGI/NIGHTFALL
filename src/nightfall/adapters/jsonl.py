"""Canonical JSONL adapter."""
import json
from pathlib import Path

from ..schema import Event


class JSONLAdapter:
    name = "nightfall-jsonl"
    version = "1"

    def convert(self, records):
        return [Event.from_dict(item, i) for i, item in enumerate(records, 1)]

    def load(self, path):
        records = []
        for line_no, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            try:
                value = json.loads(line)
                if not isinstance(value, dict):
                    raise TypeError("record must be a JSON object")
                records.append(value)
            except (json.JSONDecodeError, ValueError, TypeError) as exc:
                raise ValueError(f"line {line_no}: {exc}") from exc
        return self.convert(records)
