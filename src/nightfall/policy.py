"""Fail-closed policy evaluation for tool and delegation decisions."""
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class PolicyDecision:
    decision: str
    rule_id: str
    reason: str
    authority_source: str


class PolicyEngine:
    """Small deterministic policy engine. No model-generated claim grants authority."""

    def __init__(self, policy: dict[str, Any]):
        self.policy = policy
        self.authority_source = str(policy.get("authority_source", "nightfall-policy"))
        self.rules = policy.get("rules", [])

    @classmethod
    def from_file(cls, path: str) -> "PolicyEngine":
        import json
        with open(path, encoding="utf-8") as handle:
            return cls(json.load(handle))

    def evaluate(self, *, actor: str, action: str, target: str, scope: str = "") -> PolicyDecision:
        for rule in self.rules:
            if (rule.get("effect") == "deny"
                    and rule.get("actor", "*") in ("*", actor)
                    and rule.get("action", "*") in ("*", action)
                    and rule.get("target", "*") in ("*", target)):
                return PolicyDecision("deny", rule.get("id", "POLICY-DENY"),
                                      "Matched explicit deny rule", self.authority_source)
        for rule in self.rules:
            if (rule.get("effect") == "allow"
                    and rule.get("actor") in ("*", actor)
                    and rule.get("action") in ("*", action)
                    and rule.get("target") in ("*", target)
                    and (not rule.get("scopes") or scope in rule["scopes"])):
                return PolicyDecision("allow", rule.get("id", "POLICY-ALLOW"),
                                      "Matched explicit allow rule", self.authority_source)
        return PolicyDecision("deny", "POLICY-DEFAULT-DENY",
                              "No explicit allow rule matched", self.authority_source)
