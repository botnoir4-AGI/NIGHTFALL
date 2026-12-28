from ..models import Finding
from ..schema import Event


def detect_unauthorized_tool_calls(events: list[Event]) -> list[Finding]:
    findings = []
    for event in events:
        if event.action != "tool.call":
            continue
        decision = event.authorization.get("decision", "missing")
        if decision != "allow" or not event.authorization.get("authority_source"):
            findings.append(Finding(
                "NF-AUTH-001", "Tool call lacks independent authorization",
                f"Actor {event.actor!r} called {event.target or 'an unspecified tool'} with "
                f"authorization decision={decision!r} or no independent authority source.",
                "high" if decision == "deny" else "medium", "medium",
                (event.event_id,),
                "Require a policy-engine allow decision bound to actor, tool, operation, and scope "
                "before dispatch. Treat missing authorization as deny.",
            ))
    return findings
