"""Adapter contract for loading source traces into canonical events."""
from pathlib import Path
from typing import Protocol, Iterable, Any
from ..schema import Event


class TraceAdapter(Protocol):
    name: str
    version: str

    def convert(self, records: Iterable[dict[str, Any]]) -> list[Event]:
        """Convert source records without inventing authorization or trust facts."""
        ...

    def load(self, path: str | Path) -> list[Event]:
        """Load a source artifact and return canonical events."""
        ...
