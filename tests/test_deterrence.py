import json

import pytest

from nightfall.audit import AuditLedger
from nightfall.deterrence import assess_deterrence
from nightfall.evidence import create_bundle

ROOT = __import__("pathlib").Path(__file__).parents[1]


def _inputs(tmp_path):
    audit = tmp_path / "audit.jsonl"
    AuditLedger(audit).append(
        principal="owner-root", action="deterrence:assessment", outcome="recorded"
    )
    evidence = tmp_path / "evidence"
    create_bundle(ROOT / "examples/traces/benign_control.jsonl", evidence)
    return {
        "policy_path": ROOT / "examples/policies/default-deny.json",
        "access_path": ROOT / "examples/access/umbra-owner-allowlist.json",
        "audit_path": audit,
        "evidence_path": evidence,
        "output_path": tmp_path / "deterrence-report.json",
    }


def test_deterrence_assessment_passes_reference_controls(tmp_path):
    report = assess_deterrence(**_inputs(tmp_path))
    assert report["score"] == 100
    assert report["posture"] == "credible_local_controls"
    assert report["summary"]["failed"] == 0
    saved = json.loads((tmp_path / "deterrence-report.json").read_text())
    assert saved["mode"] == "assessment-only"
    assert (tmp_path / "deterrence-report.json").read_bytes().endswith(bytes([10]))


def test_deterrence_assessment_detects_tampered_evidence(tmp_path):
    args = _inputs(tmp_path)
    (args["evidence_path"] / "trace.jsonl").write_text("tampered", encoding="utf-8")
    report = assess_deterrence(**args)
    assert "evidence_integrity" in report["summary"]["failed_checks"]
    assert report["score"] == 90
    assert report["posture"] == "partial_local_controls"


def test_deterrence_assessment_refuses_to_overwrite_output(tmp_path):
    args = _inputs(tmp_path)
    args["output_path"].write_text("keep", encoding="utf-8")
    with pytest.raises(FileExistsError):
        assess_deterrence(**args)



def test_deterrence_assessment_detects_tampered_audit(tmp_path):
    args = _inputs(tmp_path)
    audit = args["audit_path"]
    entry = json.loads(audit.read_text(encoding="utf-8").splitlines()[0])
    entry["outcome"] = "rewritten"
    audit.write_text(json.dumps(entry) + chr(10), encoding="utf-8")
    report = assess_deterrence(**args)
    assert "audit_chain_integrity" in report["summary"]["failed_checks"]
    assert report["posture"] == "partial_local_controls"
