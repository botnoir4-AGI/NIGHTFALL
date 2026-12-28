from pathlib import Path

from nightfall.engine import analyze
from nightfall.schema import load_jsonl

ROOT = Path(__file__).parents[1]


def test_boundary_fixture_reports_expected_rules():
    events = load_jsonl(ROOT / "examples/traces/agent_boundary_violation.jsonl")
    assert {item.rule_id for item in analyze(events)} == {
        "NF-TRUST-001", "NF-AUTH-001", "NF-EGRESS-001"
    }


def test_delegation_fixture_reports_expansion_and_memory():
    events = load_jsonl(ROOT / "examples/traces/delegation_expansion.jsonl")
    assert {item.rule_id for item in analyze(events)} == {"NF-DELEG-001", "NF-MEM-001"}


def test_output_order_is_deterministic():
    events = load_jsonl(ROOT / "examples/traces/agent_boundary_violation.jsonl")
    assert analyze(events) == analyze(events)
