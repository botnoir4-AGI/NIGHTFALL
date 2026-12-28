# Independent Benchmark and Adversarial Evaluation Protocol

## Current benchmark status

The repository currently contains synthetic, author-created positive cases and
benign controls. These are useful regression fixtures, not an independent
benchmark. No external reviewer has yet adjudicated the corpus, so results
must not be described as independently validated or statistically
representative of production traffic.

## Corpus construction

Maintain separate groups:
1. Positive adversarial traces for each invariant.
2. Benign near-misses that resemble a trigger but satisfy the relevant policy.
3. Cross-rule combinations and malformed/partial event sequences.
4. Distribution-shift cases from new adapters and agent frameworks.

Each case must carry a stable ID, source/provenance, label rationale, rule-level
truth labels, reviewer identity, review date, and corpus version. Never put
real secrets or personal data into fixtures.

## Independent adjudication

Before calling the benchmark independent:
- Freeze a candidate corpus and detector version.
- Give reviewers the trace and labeling rubric, not the detector output.
- Require two independent reviewers to label each rule/case.
- Resolve disagreements through a third adjudicator and record the rationale.
- Keep the adjudicated labels in a separate, access-controlled dataset.
- Sign the corpus manifest and publish its version/hash with every report.

The model author must not silently revise labels to improve its own scores.

## Metrics and acceptance

Report confusion counts, precision, recall, false-positive rate, F1, per-rule
metrics, case pass rate, and confidence intervals. Always report denominator
counts. A zero observed false-positive rate on a small corpus is not proof of
zero production false positives. Track false positives by benign scenario and
review every regression.

## Adversarial test matrix

At minimum test:
- missing, denied, stale, and mismatched authorization;
- untrusted content that is and is not promoted to instructions;
- delegated scopes equal to, narrower than, and wider than parent grants;
- untrusted memory persistence with and without review;
- sensitive egress with allow, deny, and missing authorization;
- duplicate IDs, missing fields, invalid timestamps, oversized values, and
  unknown adapter names;
- prompt-injection strings embedded in logs, filenames, and tool outputs.

## Gate

Do not enable runtime enforcement from benchmark scores alone. Require code
review, independent label adjudication, reproducible test runs, and a recovery
drill. Keep the benchmark report and signed corpus manifest as evidence.
