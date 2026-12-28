"""Evidence-backed local deterrence posture assessment; assessment only."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .access import AccessController
from .audit import AuditLedger
from .evidence import verify_bundle
from .policy import PolicyEngine
from .response import plan_response


def _check(check_id: str, passed: bool, weight: int, detail: str) -> dict[str, Any]:
    return {"id": check_id, "passed": bool(passed), "weight": weight, "detail": detail}


def _probe_value(rule: dict[str, Any], key: str, fallback: str) -> str:
    value = rule.get(key)
    return fallback if value in (None, "*") else str(value)


def assess_deterrence(
    *,
    policy_path: str | Path,
    access_path: str | Path,
    audit_path: str | Path,
    evidence_path: str | Path,
    output_path: str | Path,
) -> dict[str, Any]:
    """Assess local controls without changing policy, audit, evidence, or runtime state."""
    inputs = [Path(item).resolve() for item in
              (policy_path, access_path, audit_path, evidence_path)]
    output = Path(output_path).resolve()
    if output in inputs:
        raise ValueError("assessment output must not overwrite an input")
    if output.exists():
        raise FileExistsError(f"assessment output already exists: {output}")

    policy_data = json.loads(inputs[0].read_text(encoding="utf-8"))
    if not isinstance(policy_data, dict):
        raise TypeError("policy configuration must be an object")
    rules = policy_data.get("rules", [])
    if not isinstance(rules, list):
        raise TypeError("policy rules must be a list")
    if not all(isinstance(rule, dict) for rule in rules):
        raise TypeError("every policy rule must be an object")
    policy = PolicyEngine(policy_data)
    checks: list[dict[str, Any]] = []

    default_decision = policy.evaluate(
        actor="__nightfall_unlisted_actor__",
        action="__nightfall_unlisted_action__",
        target="__nightfall_unlisted_target__",
    )
    checks.append(_check(
        "policy_default_deny", default_decision.decision == "deny", 15,
        f"unmatched request decision={default_decision.decision}",
    ))

    deny_rule = next((r for r in rules if isinstance(r, dict) and r.get("effect") == "deny"), None)
    deny_passed = False
    deny_detail = "no explicit deny rule configured"
    if deny_rule is not None:
        decision = policy.evaluate(
            actor=_probe_value(deny_rule, "actor", "__nightfall_probe_actor__"),
            action=_probe_value(deny_rule, "action", "__nightfall_probe_action__"),
            target=_probe_value(deny_rule, "target", "__nightfall_probe_target__"),
        )
        deny_passed = decision.decision == "deny"
        deny_detail = f"matching explicit deny decision={decision.decision}"
    checks.append(_check("policy_explicit_deny", deny_passed, 10, deny_detail))

    allow_rule = next((r for r in rules if isinstance(r, dict) and r.get("effect") == "allow"
                       and all(r.get(k) not in (None, "*") for k in ("actor", "action", "target"))), None)
    allow_passed = False
    allow_detail = "no testable explicit allow rule configured"
    if allow_rule is not None:
        scopes = allow_rule.get("scopes") or [""]
        decision = policy.evaluate(
            actor=str(allow_rule["actor"]),
            action=str(allow_rule["action"]),
            target=str(allow_rule["target"]),
            scope=str(scopes[0]),
        )
        allow_passed = decision.decision == "allow"
        allow_detail = f"matching explicit allow decision={decision.decision}"
    checks.append(_check("policy_explicit_allow", allow_passed, 10, allow_detail))

    access_data = json.loads(inputs[1].read_text(encoding="utf-8"))
    if not isinstance(access_data, dict):
        raise TypeError("access configuration must be an object")
    controller = AccessController.from_config(access_data)
    principals = access_data.get("principals", [])
    active = next((item for item in principals if item.get("active") is True
                   and item.get("capabilities")), None)
    known_passed = False
    known_detail = "no active principal with a capability configured"
    if active is not None:
        capability = str(active["capabilities"][0])
        known_passed = controller.authorize(str(active["id"]), capability)
        known_detail = f"configured active principal authorization={known_passed}"
    checks.append(_check("access_known_principal", known_passed, 15, known_detail))

    unknown_allowed = controller.authorize(
        "__nightfall_unlisted_principal__", "__nightfall_unlisted_capability__"
    )
    checks.append(_check(
        "access_unknown_principal_denied", not unknown_allowed, 15,
        f"unlisted principal authorization={unknown_allowed}",
    ))

    audit_path = inputs[2]
    audit_result = AuditLedger(audit_path).verify() if audit_path.is_file() else {
        "valid": False, "error": "audit ledger file missing"
    }
    checks.append(_check(
        "audit_chain_integrity", audit_result.get("valid") is True, 15,
        f"valid={audit_result.get('valid')}; entries={audit_result.get('count', 0)}",
    ))

    try:
        evidence_result = verify_bundle(inputs[3]) if inputs[3].is_dir() else {
            "valid": False, "error": "evidence bundle directory missing"
        }
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        evidence_result = {"valid": False, "error": str(exc)}
    checks.append(_check(
        "evidence_integrity", evidence_result.get("valid") is True, 10,
        f"valid={evidence_result.get('valid')}; signature_checked=False; checks={evidence_result.get('checks', {})}",
    ))

    response_plan = plan_response(["NF-AUTH-DET-001"], severity="high")
    response_gated = bool(response_plan) and all(
        item.requires_approval and not item.executes_automatically for item in response_plan
    )
    checks.append(_check(
        "response_human_approval_gate", response_gated, 10,
        f"planned_actions={len(response_plan)}; all require approval; none auto-execute",
    ))

    score = sum(item["weight"] for item in checks if item["passed"])
    failed = [item["id"] for item in checks if not item["passed"]]
    posture = ("credible_local_controls" if score == 100 else
               "partial_local_controls" if score >= 70 else "weak_local_controls")
    report = {
        "schema_version": "1",
        "tool": "NIGHTFALL Deterrence Posture",
        "mode": "assessment-only",
        "score": score,
        "posture": posture,
        "summary": {"checks": len(checks), "passed": len(checks) - len(failed),
                    "failed": len(failed), "failed_checks": failed},
        "checks": checks,
        "limitations": [
            "This is a local control-readiness assessment, not a guarantee that an adversary will be deterred.",
            "Configuration checks do not prove that a production gateway enforces the same policy.",
            "Evidence bundle verification here checks hashes only; it does not verify an origin signature.",
            "A local hash chain is not independently anchored and cannot prove origin against a privileged local administrator.",
            "No network activity, containment, retaliation, or external action is performed.",
        ],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + chr(10), encoding="utf-8")
    return report
