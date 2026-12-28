"""Explicit adapter registry; no dynamic code loading."""
from .jsonl import JSONLAdapter


class AdapterRegistry:
    def __init__(self):
        self._adapters = {}

    def register(self, adapter):
        if not getattr(adapter, "name", None) or not callable(getattr(adapter, "convert", None)):
            raise ValueError("adapter requires a name and convert(records) method")
        if adapter.name in self._adapters:
            raise ValueError(f"adapter already registered: {adapter.name}")
        self._adapters[adapter.name] = adapter

    def get(self, name):
        try:
            return self._adapters[name]
        except KeyError as exc:
            raise ValueError(f"unknown adapter: {name}") from exc

    def names(self):
        return sorted(self._adapters)


def default_registry():
    registry = AdapterRegistry()
    registry.register(JSONLAdapter())
    return registry
