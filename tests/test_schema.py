import pytest

from nightfall.schema import Event


def test_event_requires_core_fields():
    with pytest.raises(ValueError, match="missing required"):
        Event.from_dict({"event_id": "x"})


def test_event_rejects_unknown_trust_label():
    raw = {"event_id": "x", "timestamp": "2026-01-01T00:00:00Z",
           "actor": "agent", "action": "tool.call", "trust": "maybe"}
    with pytest.raises(ValueError, match="trust"):
        Event.from_dict(raw)


def test_event_accepts_minimal_valid_record():
    raw = {"event_id": "x", "timestamp": "2026-01-01T00:00:00Z",
           "actor": "agent", "action": "tool.call"}
    assert Event.from_dict(raw).event_id == "x"
