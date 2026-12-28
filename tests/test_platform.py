import json
from pathlib import Path

import pytest

from nightfall.campaign import load_campaign, run_campaign
from nightfall.evaluation import evaluate_campaign
from nightfall.evidence import create_bundle, verify_bundle
from nightfall.policy import PolicyEngine

ROOT = Path(__file__).parents[1]


def test_campaign_regression_corpus():
    campaign = load_campaign(ROOT / "examples/campaigns/core-regression.json")
    result = run_campaign(campaign)
    assert result["case_count"] == 4
    assert result["failed"] == 0
    assert {item["adapter"] for item in result["results"]} == {"nightfall-jsonl"}


def test_evaluation_reports_false_positive_controls():
    result = evaluate_campaign(ROOT / "examples/campaigns/core-regression.json")
    assert result["case_pass_rate"] == 1.0
    assert result["false_positive"] == 0
    assert result["true_negative"] == 10
    assert result["false_positive_rate"] == 0.0


def test_policy_is_default_deny():
    policy = PolicyEngine.from_file(str(ROOT / "examples/policies/default-deny.json"))
    assert policy.evaluate(actor="unknown", action="tool.call", target="shell").decision == "deny"
    assert policy.evaluate(actor="research-agent", action="tool.call",
                           target="document_reader", scope="read:docs").decision == "allow"
    assert policy.evaluate(actor="research-agent", action="data.egress",
                           target="sink").decision == "deny"


def test_evidence_bundle_detects_tampering(tmp_path):
    trace = ROOT / "examples/traces/delegation_expansion.jsonl"
    create_bundle(trace, tmp_path / "bundle")
    assert verify_bundle(tmp_path / "bundle")["valid"] is True
    (tmp_path / "bundle" / "trace.jsonl").write_text("tampered", encoding="utf-8")
    assert verify_bundle(tmp_path / "bundle")["valid"] is False


def test_evidence_manifest_cannot_omit_required_file(tmp_path):
    bundle = tmp_path / "bundle"
    create_bundle(ROOT / "examples/traces/benign_control.jsonl", bundle)
    manifest_path = bundle / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["files"].pop("findings.json")
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="exactly the required"):
        verify_bundle(bundle)


def test_campaign_rejects_path_traversal(tmp_path):
    p = tmp_path / "campaigns" / "campaign.json"
    p.parent.mkdir()
    p.write_text(json.dumps({"schema_version":"1","cases":[
        {"id":"escape","trace":"../../etc/passwd","expected_rules":[]}
    ]}), encoding="utf-8")
    with pytest.raises(ValueError, match="escapes"):
        run_campaign(load_campaign(p))


def test_campaign_rejects_unknown_adapter():
    campaign = load_campaign(ROOT / "examples/campaigns/core-regression.json")
    campaign["cases"][0]["adapter"] = "unregistered-adapter"
    with pytest.raises(ValueError, match="unknown adapter"):
        run_campaign(campaign)
