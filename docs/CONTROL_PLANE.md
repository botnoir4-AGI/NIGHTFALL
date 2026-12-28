# NIGHTFALL Control Plane

## Exclusive access model
The reference allowlist recognizes only explicitly configured principal IDs. The example identities are umbra-control-plane and owner-root; deployments must bind these identities to authenticated workload identity and owner-controlled credentials. A string identifier alone is not authentication. Unknown identities, inactive principals, missing capabilities, wildcard grants, and non-allowlist modes fail closed.

Do not commit private keys, API tokens, recovery codes, or production identity material. Keep trust roots in an OS-protected secret store or hardware-backed key manager. Separate owner administration from UMBRA's operational capabilities. The CLI allowlist check is a reference mechanism; it does not itself authenticate the caller.

## Audit ledger
Each JSONL audit entry includes a sequence, timestamp, principal, action, outcome, previous hash, and SHA-256 entry hash. Verification detects edits, deletions, reordering, and broken links. A local hash chain is not immutable against an administrator who can rewrite the entire file. Anchor chain heads to an independently controlled append-only store or sign periodic checkpoints for stronger provenance.

## Defensive response planner
The response planner maps finding families to a bounded set of local defensive recommendations: preserve evidence, revoke a session, disable a capability, isolate an agent, rotate a credential, restore a verified checkpoint, and notify the owner. It has no execution adapter and cannot reach external targets. Every action requires explicit human approval and an incident ticket.

## Deterrence doctrine
NIGHTFALL supports deterrence through reliable detection, containment, recoverability, evidence preservation, and accountable disclosure. It does not implement retaliation, counter-intrusion, disruption of third-party systems, or attribution based solely on model inference.

## Production hardening requirements
Before enabling any runtime integration: bind principal identity to a cryptographically authenticated workload; store keys outside the repository; require least-privilege scopes; protect audit checkpoints independently; rate-limit control operations; use signed releases; pin dependencies; and run recovery drills.
