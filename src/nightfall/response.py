"""Human-approved defensive response planning; never retaliates against external targets."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ResponseAction:
    action_id: str
    category: str
    rationale: str
    requires_approval: bool = True
    executes_automatically: bool = False


ALLOWED_ACTIONS = {
    "preserve_evidence": ("evidence", "Preserve and hash relevant local evidence."),
    "revoke_session": ("containment", "Request revocation of the affected local session."),
    "disable_capability": ("containment", "Request suspension of the implicated local capability."),
    "isolate_agent": ("containment", "Request isolation of the implicated agent runtime."),
    "rotate_credential": ("recovery", "Request rotation through the approved secret manager."),
    "restore_checkpoint": ("recovery", "Request restoration from a verified clean checkpoint."),
    "notify_owner": ("notification", "Notify the configured system owner with evidence references."),
}


def plan_response(rule_ids: list[str], *, severity: str = "medium") -> list[ResponseAction]:
    """Return a conservative response plan. This function performs no side effects."""
    known = sorted(set(rule_ids))
    actions: list[str] = []
    if known:
        actions.append("preserve_evidence")
    if any(rule.startswith(("NF-AUTH", "NF-DELEG", "NF-EGRESS")) for rule in known):
        actions.extend(["revoke_session", "disable_capability", "isolate_agent"])
    if any(rule.startswith(("NF-MEM", "NF-TRUST")) for rule in known):
        actions.extend(["isolate_agent", "restore_checkpoint"])
    if severity in {"high", "critical"}:
        actions.append("rotate_credential")
    if known:
        actions.append("notify_owner")
    deduped = list(dict.fromkeys(actions))
    return [
        ResponseAction(action_id=name, category=ALLOWED_ACTIONS[name][0],
                       rationale=ALLOWED_ACTIONS[name][1])
        for name in deduped
    ]


def validate_approval(action_id: str, *, approved_by: str, ticket: str) -> None:
    if action_id not in ALLOWED_ACTIONS:
        raise ValueError("response action is not in the defensive allowlist")
    if not approved_by.strip() or not ticket.strip():
        raise PermissionError("human approval identity and incident ticket are required")
