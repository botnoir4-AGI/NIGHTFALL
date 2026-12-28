# Architecture

NIGHTFALL v0.1 is a local, deterministic pipeline:

`JSONL trace -> schema validation -> detector registry -> finding normalization -> scoring -> report`

## Components

- **Ingestion:** reads UTF-8 JSONL from a local path; rejects malformed records with line numbers.
- **Schema:** normalizes event fields and preserves metadata for evidence.
- **Detectors:** pure functions over event sequences; no network or filesystem writes.
- **Engine:** runs registered detectors, deduplicates by rule and evidence, sorts deterministically.
- **Scoring:** maps impact indicators to severity and evidence quality to confidence.
- **Reporting:** emits stable JSON or concise terminal summaries.

## Extension contract

A detector receives a list of validated events and returns zero or more normalized findings. A finding includes rule ID, title, description, severity, confidence, evidence event IDs, and remediation.

## Future adapters

Adapters should translate source-specific logs into the canonical event schema. They must preserve original IDs and provenance and must not silently invent authorization facts.
