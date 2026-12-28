"""Normalized finding model."""
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    description: str
    severity: str
    confidence: str
    evidence: tuple[str, ...]
    remediation: str

    def to_dict(self) -> dict:
        result = asdict(self)
        result["evidence"] = list(self.evidence)
        return result
