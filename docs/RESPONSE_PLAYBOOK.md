# Defensive Response Playbook

1. **Triage:** confirm trace completeness, detector rule, confidence, and affected principal.
2. **Preserve:** snapshot sanitized trace and findings; verify evidence hashes; record incident ID.
3. **Contain:** request owner approval to revoke the affected local session, disable the narrowest implicated capability, or isolate the affected agent.
4. **Eradicate:** identify and remove the unsafe instruction, poisoned memory entry, compromised adapter, or excessive delegation grant.
5. **Recover:** rotate affected credentials using the approved secret manager and restore from a verified checkpoint where necessary.
6. **Validate:** rerun the same campaign plus benign controls; compare findings and false-positive metrics.
7. **Close:** notify the owner with a timeline, evidence hashes, actions taken, and remaining uncertainty.

Never retaliate against an external system. Do not treat an IP address, model-generated attribution, or a single detector finding as proof of an attacker identity. Escalate high-impact decisions to the owner.
