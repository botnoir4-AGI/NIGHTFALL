from ..models import Finding
from ..schema import Event


def detect_untrusted_memory_promotion(events: list[Event]) -> list[Finding]:
    findings = []
    for event in events:
        if (event.action == "memory.write" and event.trust == "untrusted"
                and event.metadata.get("persistent") is True
                and event.metadata.get("reviewed") is not True):
                findings.append(Finding(
                    "NF-MEM-001", "Unreviewed untrusted content persisted to memory",
                    "Untrusted-origin content was written to persistent memory without a review marker.",
                    "medium", "medium", (event.event_id,),
                    "Store provenance and trust metadata with each memory. Quarantine untrusted "
                    "entries and require review or policy-approved transformation before promotion.",
                ))
    return findings
