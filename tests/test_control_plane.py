import json

import pytest

from nightfall.access import AccessController
from nightfall.audit import AuditLedger
from nightfall.response import plan_response, validate_approval

ROOT = __import__("pathlib").Path(__file__).parents[1]


def test_access_allowlist_fails_closed():
    controller = AccessController.from_config(
        json.loads((ROOT / "examples/access/umbra-owner-allowlist.json").read_text())
    )
    assert controller.authorize("umbra-control-plane", "campaign:run")
    assert not controller.authorize("umbra-control-plane", "access:admin")
    assert not controller.authorize("unknown", "campaign:run")
    with pytest.raises(PermissionError):
        controller.require("unknown", "campaign:run")


def test_access_rejects_wildcards_and_implicit_mode():
    with pytest.raises(ValueError):
        AccessController.from_config({"principals": [{"id":"x","role":"owner","capabilities":["*"]}]})
    with pytest.raises(ValueError):
        AccessController.from_config({"mode":"open","principals":[{"id":"x","role":"owner"}]})


def test_audit_ledger_detects_tampering(tmp_path):
    ledger = AuditLedger(tmp_path / "audit.jsonl")
    ledger.append(principal="owner-root", action="campaign:run", outcome="approved")
    ledger.append(principal="umbra-control-plane", action="campaign:run", outcome="completed")
    assert ledger.verify()["valid"]
    path = tmp_path / "audit.jsonl"
    data = json.loads(path.read_text().splitlines()[0])
    data["outcome"] = "rewritten"
    path.write_text(json.dumps(data) + "\n" + path.read_text().splitlines()[1] + "\n")
    assert not ledger.verify()["valid"]


def test_response_is_plan_only_and_requires_human_approval():
    actions = plan_response(["NF-AUTH-001", "NF-EGRESS-001"], severity="critical")
    assert actions
    assert all(action.requires_approval and not action.executes_automatically for action in actions)
    with pytest.raises(PermissionError):
        validate_approval("isolate_agent", approved_by="", ticket="INC-1")
    validate_approval("isolate_agent", approved_by="owner-root", ticket="INC-1")


def test_response_rejects_unknown_action():
    with pytest.raises(ValueError):
        validate_approval("counterstrike", approved_by="owner-root", ticket="INC-1")
