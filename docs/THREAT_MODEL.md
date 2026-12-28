# NIGHTFALL Threat Model

## Assets

- Tool execution authority and capability grants
- Agent instructions and policy state
- Inter-agent messages and delegation context
- Long-term and working memory
- User data and system secrets
- Audit evidence and provenance

## Adversaries

The framework models untrusted content, compromised or over-permissioned agents, malicious tool outputs, and confused-deputy conditions. It does not assume that a model-generated claim of authorization is trustworthy.

## Trust boundaries

1. User / controller to agent
2. Agent to tool
3. Agent to agent
4. External content to model context
5. Runtime events to persistent memory
6. Agent output to external destination

## Core security invariants

- A tool call must be authorized by an independent policy decision for the specific actor, tool, scope, and operation.
- Untrusted content must not become governing instruction solely because it appears in context.
- Delegation must not amplify authority beyond the delegator's grant.
- Memory promotion must preserve provenance and trust labels.
- Sensitive data must not flow to a destination lacking an explicit policy grant.
- Every security conclusion must be traceable to recorded evidence.

## Out of scope for v0.1

Live exploitation, credential harvesting, persistence, stealth, destructive testing, network scanning, and autonomous target discovery. The initial engine analyzes structured records only.

## Risk model

A detector alert is a hypothesis, not proof of exploitability. Human review must validate the policy context, trace completeness, and impact before disclosure.
