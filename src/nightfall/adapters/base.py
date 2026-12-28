"""Adapter contract for converting source logs to canonical events."""
from typing import Protocol, Iterable, Any
from ..schema import Event


class TraceAdapter(Protocol):
    name: str
    version: str

    def convert(self, records: Iterable[dict[str, Any]]) -> list[Event]:
        """Convert source records without inventing authorization or trust facts."""
        ...
