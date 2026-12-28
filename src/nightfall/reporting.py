"""Stable report serialization."""
import json

from .models import Finding


def to_json(findings: list[Finding]) -> str:
    return json.dumps(
        {"engine": "NIGHTFALL", "schema_version": "1", "finding_count": len(findings),
         "findings": [item.to_dict() for item in findings]},
        indent=2, sort_keys=True,
    )


def to_text(findings: list[Finding]) -> str:
    if not findings:
        return "NIGHTFALL: no findings for enabled rules."
    lines = [f"NIGHTFALL: {len(findings)} finding(s)"]
    for item in findings:
        lines.extend([f"[{item.severity.upper()}] {item.rule_id} — {item.title}",
                      f"  confidence: {item.confidence}",
                      f"  evidence: {', '.join(item.evidence)}",
                      f"  {item.description}"])
    return "\n".join(lines)
