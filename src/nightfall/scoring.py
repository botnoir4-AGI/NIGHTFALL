"""Transparent, intentionally conservative finding scoring."""
from .models import Finding

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def score_finding(finding: Finding) -> Finding:
    # Confidence reflects evidence quality, not severity or exploitability.
    confidence = "high" if len(finding.evidence) >= 2 else "medium"
    return Finding(
        rule_id=finding.rule_id,
        title=finding.title,
        description=finding.description,
        severity=finding.severity,
        confidence=confidence,
        evidence=finding.evidence,
        remediation=finding.remediation,
    )
