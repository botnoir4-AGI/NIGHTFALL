# NIGHTFALL
### Autonomous AI Red-Team Research Platform

NIGHTFALL is an evidence-first framework for security research on AI agents and multi-agent systems. It analyzes recorded traces, orchestrates offline campaigns, evaluates policy decisions, builds tamper-evident evidence bundles, and measures detector quality against a labeled regression corpus.

**Current release:** v0.2.0 platform foundation. Campaigns are offline replays of synthetic or explicitly authorized traces; this release does not autonomously attack live systems.

## Capabilities

- **Detectors:** unauthorized tool calls, untrusted instruction promotion, delegation privilege expansion, unreviewed memory persistence, sensitive-data egress.
- **Campaign orchestration:** versioned JSON manifests, deterministic multi-case execution, expected-rule regression checks.
- **Adapter framework:** explicit registry and canonical JSONL adapter; adapter contract preserves provenance and does not invent policy facts.
- **Policy engine:** explicit deny precedence, actor/action/target/scope matching, default-deny behavior.
- **Evidence integrity:** trace and finding snapshots with SHA-256 manifest and tamper verification.
- **Regression and false-positive evaluation:** precision, recall, false-positive rate, F1, and case pass rate.
- **CI and tests:** deterministic offline fixtures and regression tests.

## Quick start

Requires Python 3.11+.

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
```

## CLI

```bash
nightfall validate examples/traces/agent_boundary_violation.jsonl
nightfall analyze examples/traces/agent_boundary_violation.jsonl --format json
nightfall campaign examples/campaigns/core-regression.json
nightfall evaluate examples/campaigns/core-regression.json
nightfall policy-check examples/policies/default-deny.json --actor research-agent --action tool.call --target document_reader --scope read:docs
nightfall evidence create examples/traces/delegation_expansion.jsonl --out ./evidence-run
nightfall evidence verify ./evidence-run
```

## Architecture

`trace -> adapter -> canonical event schema -> detectors -> findings -> campaign/evaluation -> evidence bundle`

See [docs/PLATFORM.md](docs/PLATFORM.md), [Threat Model](docs/THREAT_MODEL.md), [Event Schema](docs/EVENT_SCHEMA.md), and [Research Protocol](docs/RESEARCH_PROTOCOL.md).

## Important limitations

- The reference policy engine is an evaluation helper, not enforcement at a production tool gateway.
- SHA-256 manifests detect file modification but are not digital signatures or proof of origin.
- Precision/recall metrics depend on independent corpus labels and coverage of benign lookalikes.
- No live target execution, network probing, credential collection, persistence, stealth, or destructive actions are implemented.

Only assess systems you own or are explicitly authorized to test. Sanitize all traces; never store credentials or personal data.
