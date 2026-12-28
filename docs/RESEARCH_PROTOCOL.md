# Research Protocol

1. State the security invariant and threat hypothesis before testing.
2. Define the authorized system boundary and test window.
3. Use synthetic identities, synthetic secrets, and non-production data.
4. Capture source trace, adapter version, rule-pack version, and run metadata.
5. Reproduce each finding at least twice where practical.
6. Record negative controls and benign lookalikes.
7. Separate observed behavior from inferred impact.
8. Have a human reviewer validate authorization context and evidence.
9. Disclose privately and coordinate remediation before public release.

## Minimum evidence bundle

- sanitized input trace and cryptographic hash;
- NIGHTFALL version and rule IDs;
- machine-readable findings;
- reproduction steps within the authorized sandbox;
- expected/observed behavior;
- false-positive analysis and limitations.
