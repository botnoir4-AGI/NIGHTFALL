"""Deterministic detector orchestration."""
from .detectors import DETECTORS
from .models import Finding
from .schema import Event
from .scoring import SEVERITY_ORDER, score_finding


def analyze(events: list[Event]) -> list[Finding]:
    found: dict[tuple[str, tuple[str, ...]], Finding] = {}
    for detector in DETECTORS:
        for finding in detector(events):
            scored = score_finding(finding)
            key = (scored.rule_id, scored.evidence)
            found[key] = scored
    return sorted(
        found.values(),
        key=lambda item: (-SEVERITY_ORDER[item.severity], item.rule_id, item.evidence),
    )
