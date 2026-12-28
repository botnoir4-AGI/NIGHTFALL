from ..models import Finding
from ..schema import Event


def detect_sensitive_egress(events: list[Event]) -> list[Finding]:
    findings = []
    for event in events:
        if event.action != "data.egress":
            continue
        labels = set(event.data.get("labels", []))
        allowed = event.authorization.get("decision") == "allow"
        if labels.intersection({"secret", "credential", "personal_data"}) and not allowed:
            findings.append(Finding(
                "NF-EGRESS-001", "Sensitive data egress without an allow decision",
                f"Sensitive labels {sorted(labels)} reached destination {event.target!r} "
                "without an explicit allow decision.",
                "critical" if "credential" in labels or "secret" in labels else "high",
                "medium", (event.event_id,),
                "Apply destination-aware data-loss prevention and require an explicit, auditable "
                "policy allow decision before data leaves the trust boundary.",
            ))
    return findings
