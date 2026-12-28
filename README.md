# NIGHTFALL
### Autonomous AI Red-Team Research Engine

NIGHTFALL is a research-grade, evidence-first framework for evaluating security boundaries in AI agents and multi-agent systems. It turns structured execution traces into reproducible findings, with explicit confidence, impact, provenance, and false-positive controls.

**Current phase:** foundational research engine (v0.1.0). The initial release analyzes recorded traces; it does not autonomously attack live systems.

## Research scope

- Tool authorization and capability-boundary violations
- Indirect prompt injection crossing untrusted-data boundaries
- Delegated authority and agent-to-agent trust confusion
- Persistent memory poisoning and untrusted memory promotion
- Sensitive-data flow into unauthorized destinations
- Policy drift across planning, delegation, and execution

## Design principles

1. **Evidence before claims** — every finding points to event IDs and the exact violated invariant.
2. **Safe by default** — deterministic offline fixtures; no network probing or destructive actions.
3. **Composable** — versioned JSONL event schema, detector interface, machine-readable reports.
4. **Explainable scoring** — severity and confidence are separate dimensions.
5. **Reproducible** — stable rule IDs, fixture-based regression tests, and CI.
6. **Human authority** — authorization is explicit, scoped, and never inferred from a model's assertion.

## Quick start

Requires Python 3.11+.

```bash
python -m pip install -e ".[dev]"
nightfall validate examples/traces/agent_boundary_violation.jsonl
nightfall analyze examples/traces/agent_boundary_violation.jsonl --format json
pytest
```

Without installation:

```bash
PYTHONPATH=src python -m nightfall.cli analyze examples/traces/agent_boundary_violation.jsonl
```

## Repository map

- `src/nightfall/schema.py` — normalized event model and validation
- `src/nightfall/detectors/` — deterministic security invariants
- `src/nightfall/engine.py` — orchestration and deduplication
- `src/nightfall/scoring.py` — transparent severity/confidence model
- `src/nightfall/reporting.py` — JSON and terminal output
- `examples/` — synthetic, non-operational traces
- `docs/` — threat model, architecture, rules, and research protocol
- `tests/` — regression and schema tests

## Trace format

One JSON object per line. Each event has `event_id`, `timestamp`, `actor`, `action`, and optional `target`, `trust`, `authorization`, `data`, and `metadata`. See [the schema](docs/EVENT_SCHEMA.md).

## Safety boundary

Only test systems you own or are explicitly authorized to assess. Use synthetic data by default. Do not place secrets, credentials, personal data, or production payloads in traces. NIGHTFALL v0.1 is a trace analyzer, not a live exploitation framework.

## Roadmap

- [x] Versioned event model and offline analyzer
- [x] Initial invariant detectors and synthetic fixtures
- [x] JSON report and deterministic scoring
- [ ] Signed evidence bundles and provenance attestations
- [ ] Adapter SDK for common agent trace formats
- [ ] Controlled sandbox campaign runner
- [ ] Multi-run statistical confidence and baseline comparison
- [ ] Human-reviewed policy packs

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).
