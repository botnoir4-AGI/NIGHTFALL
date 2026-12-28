# NIGHTFALL
### Exclusive AI Agent Security & Red-Team Research Platform

NIGHTFALL is an evidence-first framework for authorized security research on AI agents and multi-agent systems. It analyzes recorded traces, orchestrates offline campaigns, evaluates policy decisions, builds tamper-evident evidence bundles, measures detector quality, enforces a local principal allowlist, maintains a hash-chained audit ledger, and produces human-approved defensive response plans.

**Current release:** v0.3.0 control-plane foundation. Campaigns are offline replays of synthetic or explicitly authorized traces. No live-target attack or retaliation capability is implemented.

## Platform capabilities

- **Detection:** unauthorized tool calls, untrusted instruction promotion, delegation privilege expansion, unreviewed memory persistence, sensitive-data egress.
- **Campaigns:** versioned manifests, deterministic multi-case execution, regression checks, path confinement.
- **Adapters:** explicit registry and canonical JSONL adapter; source provenance is preserved.
- **Policy:** deny precedence, scoped allow, default deny.
- **Evidence:** SHA-256 trace/report manifests and tamper verification.
- **Evaluation:** precision, recall, false-positive rate, F1, and campaign pass rate.
- **Exclusive-access reference model:** explicit allowlist for umbra-control-plane and owner-root; unknown principals fail closed. Bind these IDs to real authenticated workload identity before deployment.
- **Audit:** append-only JSONL hash chain with integrity verification.
- **Defensive response:** bounded containment/recovery plan requiring owner approval; planner is side-effect free.
- **Deterrence posture:** evidence-backed local assessment of default-deny policy, explicit rules, access allowlist, audit integrity, evidence integrity, and human approval gates. Assessment only; no runtime changes.

## Quick start

Requires Python 3.11+.

    python -m pip install -e ".[dev]"
    pytest
    ruff check .

## CLI

    nightfall hunt ./authorized-traces --out ./hunt-run-001 --max-files 500
    nightfall deterrence-assess --policy examples/policies/default-deny.json --access examples/access/umbra-owner-allowlist.json --audit ./audit.jsonl --evidence ./evidence-run --out ./deterrence-report.json
    nightfall validate examples/traces/agent_boundary_violation.jsonl
    nightfall analyze examples/traces/agent_boundary_violation.jsonl --format json
    nightfall campaign examples/campaigns/core-regression.json
    nightfall evaluate examples/campaigns/core-regression.json
    nightfall policy-check examples/policies/default-deny.json --actor research-agent --action tool.call --target document_reader --scope read:docs
    nightfall access-check examples/access/umbra-owner-allowlist.json --principal umbra-control-plane --capability campaign:run
    nightfall evidence create examples/traces/delegation_expansion.jsonl --out ./evidence-run
    nightfall evidence sign ./evidence-run --private-key C:\secure\nightfall-ed25519-private.pem
    nightfall evidence verify ./evidence-run --public-key ./trusted/nightfall-ed25519-public.pem
    nightfall audit append ./audit.jsonl --principal owner-root --action incident:triage --outcome approved --ticket INC-001
    nightfall audit verify ./audit.jsonl
    nightfall response-plan ./findings.json --severity high
    nightfall approval-check --action-id isolate_agent --approved-by owner-root --ticket INC-001

## Security model

See docs/CONTROL_PLANE.md, docs/RESPONSE_PLAYBOOK.md, docs/PLATFORM.md, docs/SIGNED_EVIDENCE.md, docs/BENCHMARK_PROTOCOL.md, docs/RECOVERY_DRILL.md, docs/THREAT_MODEL.md, docs/EVENT_SCHEMA.md, and docs/RESEARCH_PROTOCOL.md.

The example allowlist is configuration, not a deployed authentication system. A principal ID supplied as a CLI argument is not proof of identity. Production integration must authenticate workload identity, keep keys outside Git, enforce capabilities at the host gateway, and independently protect audit checkpoints.

## Deterrence doctrine

NIGHTFALL enables deterrence through early detection, least-privilege controls, containment, recovery, evidence preservation, and accountable disclosure. It does not retaliate, intrude into third-party systems, disrupt external services, or attribute an incident solely from model inference.

## Limitations

- The policy engine is a reference evaluator, not runtime enforcement at a production tool gateway.
- SHA-256 manifests and local hash chains detect edits but do not prove origin against an administrator who can rewrite all local state.
- Metrics depend on independently reviewed labels and benign lookalikes.
- Response actions are plans only; execution requires a separately secured local control adapter and explicit approval.
- No live target execution, network probing, credential collection, persistence, stealth, or destructive actions are implemented.

Only assess systems you own or are explicitly authorized to test. Sanitize traces; never store credentials or personal data.
