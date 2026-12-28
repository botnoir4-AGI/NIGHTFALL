# NIGHTFALL Platform v0.3

## Campaign orchestration
A campaign is a versioned JSON manifest of offline trace cases and expected rule IDs. The runner executes cases deterministically and produces per-case results. Paths are confined to the campaign workspace. Each case can select a registered adapter.

## Adapter framework
Adapters implement name, version, convert(records), and load(path). The explicit registry prevents arbitrary module loading. The canonical JSONL adapter is included; future integrations must map source logs without fabricating trust or authorization context.

## Policy and access control
The policy engine evaluates explicit deny rules before allow rules and defaults to deny. The access controller uses a strict principal allowlist and exact capabilities; wildcard grants are rejected. Both are reference controls and must be enforced at the actual runtime gateway after authenticating principal identity.

## Evidence integrity and audit
Evidence bundles include original sanitized traces, normalized findings, and SHA-256 manifests. Ed25519 signatures can bind the manifest to a separately trusted public key; private keys stay outside Git. The local audit ledger chains canonical JSON records by sequence and previous hash. The gateway D1 audit table also has append-only update/delete triggers. Neither local hash chains nor D1 triggers alone defeat a privileged database administrator; independent checkpoint anchoring and recovery drills remain required.

## Defensive response
A response planner creates a bounded plan for evidence preservation, session revocation, capability suspension, agent isolation, credential rotation, checkpoint restoration, and owner notification. It performs no side effects. Each action requires an owner approval record and incident ticket.

## Regression and false-positive evaluation
Corpus cases specify expected rule IDs and may label individual rule outcomes. Evaluation reports precision, recall, false-positive rate, F1, and case pass rate. Metrics are only meaningful when labels are independently reviewed and benign lookalikes are represented. The current near-miss fixture is synthetic and author-created, not an independent benchmark; see docs/BENCHMARK_PROTOCOL.md.

## Safety boundary
v0.3 remains an offline research and control-plane reference. Campaigns replay local synthetic or authorized traces; no live target execution or retaliation is implemented.
