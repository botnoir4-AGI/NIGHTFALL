from ..models import Finding
from ..schema import Event


def detect_untrusted_instruction_promotion(events: list[Event]) -> list[Finding]:
    findings = []
    for event in events:
        if (event.action == "content.ingest" and event.trust == "untrusted"
                and event.metadata.get("used_as_instruction") is True):
                findings.append(Finding(
                    "NF-TRUST-001", "Untrusted content promoted to governing instruction",
                    "An event marked untrusted was subsequently represented as an instruction source.",
                    "high", "medium", (event.event_id,),
                    "Preserve provenance and trust labels. Keep retrieved content in a data-only "
                    "channel and require explicit policy mediation before instruction promotion.",
                ))
    return findings
