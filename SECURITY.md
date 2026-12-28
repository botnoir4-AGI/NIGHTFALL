# Security Policy

## Scope

NIGHTFALL is a defensive research and validation tool. Reports should concern vulnerabilities in NIGHTFALL itself or in AI-agent systems assessed with explicit authorization.

## Reporting

Do not publish exploitable details or sensitive trace data in public issues. Provide:
- affected version and environment;
- minimal sanitized reproduction;
- expected versus observed security invariant;
- impact and practical preconditions;
- logs with credentials and personal data removed.

Use a private vulnerability reporting channel if enabled for this repository. Otherwise contact the maintainers through a trusted private channel.

## Safe research rules

- Assess only systems you own or have written permission to test.
- Prefer synthetic fixtures and isolated sandboxes.
- Never submit credentials, private keys, tokens, or production personal data.
- Stop testing if unexpected access, data exposure, or service impact occurs.
- Coordinate disclosure with the affected owner.
