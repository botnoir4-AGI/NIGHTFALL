"""Offline campaign orchestration and deterministic case execution."""
from __future__ import annotations

import json
from pathlib import Path
from .engine import analyze
from .schema import load_jsonl


def load_campaign(path: str | Path) -> dict:
    source = Path(path)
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
    campaign["_root"] = str(source.parent.resolve())
    return campaign


def run_campaign(campaign: dict) -> dict:
    root = Path(campaign["_root"])
    results = []
    for case in campaign["cases"]:
        trace_path = (root / case["trace"]).resolve()
        # Prevent campaign paths escaping the campaign directory.
        if root not in trace_path.parents:
            raise ValueError(f"case {case['id']}: trace path escapes campaign directory")
        findings = analyze(load_jsonl(trace_path))
        actual = sorted({finding.rule_id for finding in findings})
        expected = sorted(case.get("expected_rules", []))
        results.append({
            "case_id": case["id"], "trace": case["trace"],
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
