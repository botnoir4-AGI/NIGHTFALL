"""Offline campaign orchestration and deterministic case execution."""
from __future__ import annotations

import json
from pathlib import Path

from .adapters import default_registry
from .engine import analyze


def load_campaign(path: str | Path) -> dict:
    source = Path(path).resolve()
    campaign = json.loads(source.read_text(encoding="utf-8"))
    if campaign.get("schema_version") != "1" or not isinstance(campaign.get("cases"), list):
        raise ValueError("campaign requires schema_version='1' and a cases array")
    if not campaign["cases"]:
        raise ValueError("campaign must contain at least one case")
    seen = set()
    for case in campaign["cases"]:
        if not case.get("id") or case["id"] in seen or not case.get("trace"):
            raise ValueError("each case requires a unique id and trace path")
        seen.add(case["id"])
        if case.get("expected_rules") is not None and not isinstance(case["expected_rules"], list):
            raise ValueError(f"case {case['id']}: expected_rules must be an array")
    # Campaigns live under a workspace directory; traces may be in sibling folders
    # but cannot escape that workspace.
    campaign["_root"] = str(source.parent.parent.resolve())
    return campaign


def run_campaign(campaign: dict) -> dict:
    root = Path(campaign["_root"]).resolve()
    registry = default_registry()
    results = []
    for case in campaign["cases"]:
        trace_path = (root / case["trace"]).resolve()
        if root != trace_path and root not in trace_path.parents:
            raise ValueError(f"case {case['id']}: trace path escapes campaign workspace")
        adapter_name = case.get("adapter", "nightfall-jsonl")
        adapter = registry.get(adapter_name)
        events = adapter.load(trace_path)
        findings = analyze(events)
        actual = sorted({finding.rule_id for finding in findings})
        expected = sorted(case.get("expected_rules", []))
        results.append({
            "case_id": case["id"], "trace": case["trace"], "adapter": adapter_name,
            "expected_rules": expected, "actual_rules": actual,
            "passed": actual == expected,
            "finding_count": len(findings),
            "findings": [finding.to_dict() for finding in findings],
        })
    return {
        "campaign_id": campaign.get("campaign_id", "unnamed"),
        "engine_version": "0.2.0",
        "case_count": len(results),
        "passed": sum(item["passed"] for item in results),
        "failed": sum(not item["passed"] for item in results),
        "results": results,
    }
