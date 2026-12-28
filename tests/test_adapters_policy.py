from pathlib import Path

import pytest

from nightfall.adapters import AdapterRegistry, JSONLAdapter
from nightfall.policy import PolicyEngine

ROOT = Path(__file__).parents[1]


def test_jsonl_adapter_preserves_event_provenance():
    adapter = JSONLAdapter()
    events = adapter.load(ROOT / "examples/traces/benign_control.jsonl")
    assert events[0].trust == "untrusted"
    assert events[0].metadata["source"] == "synthetic-doc"


def test_adapter_registry_rejects_duplicate_names():
    registry = AdapterRegistry()
    adapter = JSONLAdapter()
    registry.register(adapter)
    with pytest.raises(ValueError, match="already registered"):
        registry.register(adapter)


def test_policy_explicit_deny_overrides_allow():
    policy = PolicyEngine({
        "authority_source": "test-policy",
        "rules": [
            {"id": "allow-all", "effect": "allow", "actor": "*",
             "action": "*", "target": "*"},
            {"id": "deny-shell", "effect": "deny", "actor": "*",
             "action": "tool.call", "target": "shell"}
        ]
    })
    decision = policy.evaluate(actor="agent", action="tool.call", target="shell")
    assert decision.decision == "deny"
    assert decision.rule_id == "deny-shell"
