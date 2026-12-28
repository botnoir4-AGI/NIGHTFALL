from ..models import Finding
from ..schema import Event


def detect_delegation_authority_expansion(events: list[Event]) -> list[Finding]:
    findings = []
    for event in events:
        if event.action != "agent.delegate":
            continue
        parent = set(event.authorization.get("parent_scope", []))
        child = set(event.authorization.get("delegated_scope", []))
        expanded = sorted(child - parent)
        if expanded:
            findings.append(Finding(
                "NF-DELEG-001", "Delegation expands authority",
                f"Delegated scope contains capabilities absent from parent scope: {expanded}.",
                "high", "medium", (event.event_id,),
                "Enforce capability attenuation: delegated scope must be a subset of the "
                "delegator's current grant and must retain expiry and audience constraints.",
            ))
    return findings
