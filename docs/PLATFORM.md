# NIGHTFALL Platform v0.2

## Campaign orchestration
A campaign is a versioned JSON manifest of offline trace cases and expected rule IDs. The runner executes cases deterministically and produces per-case results. Paths are constrained to the campaign directory. No target discovery, network execution, or destructive operation is performed.

## Adapter framework
Adapters implement `name`, `version`, and `convert(records)`. The explicit registry prevents arbitrary module loading. The canonical JSONL adapter is included; future integrations should map source logs without fabricating trust or authorization context.

## Policy engine
The reference policy engine evaluates explicit deny rules before allow rules and defaults to deny. A decision is bound to actor, action, target, and optional scope. It is a local reference implementation, not a replacement for enforcement at the actual tool gateway.

## Evidence integrity
Evidence bundles include the original sanitized trace, normalized findings, and a SHA-256 manifest. Verification detects post-creation changes. Hash manifests are not signatures: authenticity and signer identity require a future key-management and signing layer.

## Regression corpus and false-positive evaluation
Corpus cases specify expected rule IDs and may label individual rule outcomes. Evaluation reports precision, recall, false-positive rate, F1, and case pass rate. Metrics are only meaningful when labels are independently reviewed and benign lookalikes are represented.

## Safety boundary
v0.2 remains an offline research platform. Campaigns replay local synthetic or authorized traces; no live target execution is implemented.
