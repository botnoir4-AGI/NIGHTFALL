# NIGHTFALL: Toward Provable Defensive Intelligence for Autonomous AI Agents

### A Framework for Authorization-Bound Agency, Evidence Integrity, and Controlled Response

**Project:** UMBRA — Autonomous Intelligence, Governed by Design  
**Repository:** https://github.com/botnoir4-AGI/NIGHTFALL  
**Declared software version:** 0.3.0  
**Publication type:** Software / Technical Research  
**Research status:** Experimental framework

---

## Abstract

The increasing autonomy of artificial intelligence agents introduces a fundamental security challenge: an agent may possess the capability to interpret instructions, access tools, delegate operations, and initiate actions, while the mechanisms governing its authority remain insufficiently verifiable.

Traditional security approaches often emphasize access restrictions, predefined permissions, and perimeter-based controls. However, agentic systems introduce a more complex environment in which instructions may be manipulated, delegated authority may expand unexpectedly, and seemingly legitimate tasks may contain adversarial intent.

This work introduces **NIGHTFALL**, an experimental defensive intelligence framework developed within the UMBRA ecosystem. NIGHTFALL explores a security model in which autonomous capabilities are constrained by explicit authorization, fail-closed policy enforcement, traceable evidence, and approval-bound response planning.

The central proposition is that the security of autonomous AI systems should not depend solely on whether an agent is capable of following instructions. It should also depend on whether every sensitive action can be independently evaluated against an authorized principal, a defined capability, an applicable policy, and an auditable decision record.

NIGHTFALL implements experimental mechanisms for adversarial trace analysis, policy enforcement, access control, evidence integrity verification, evaluation, and controlled response planning.

Its evaluation includes synthetic adversarial scenarios and an isolated local language-model experiment designed to test prompt-injection attempts, privilege escalation requests, and unauthorized external data-transfer attempts.

In the controlled language-model experiment, sensitive tool-call attempts were denied before reaching mock execution adapters. No external transfer or privilege-changing side effect occurred, and the resulting audit chain passed integrity verification.

The work also provides a source-code repository, reproducible validation procedures, and cryptographic checksums for selected experimental evidence artifacts.

These findings demonstrate a limited but reproducible defensive enforcement approach. They do not constitute proof of comprehensive security, production readiness, or immunity against all adversarial attacks.

NIGHTFALL proposes a practical direction toward **provable defensive intelligence**, where security decisions are constrained, observable, and supported by verifiable evidence.

## 1. The Problem: Capability Without Verifiable Authority

AI agents are evolving from passive conversational systems into operational entities capable of interacting with tools, software environments, APIs, and other agents.

This transition creates a structural problem.

An agent may be technically capable of performing an action without possessing legitimate authority to perform it.

Three conditions make this particularly important:

1. **Instruction ambiguity:** malicious instructions can be embedded inside otherwise legitimate information.
2. **Authority expansion:** delegated tasks may attempt to acquire permissions beyond their original scope.
3. **Unverifiable execution:** a system may report that an action was authorized without producing sufficient evidence to reconstruct the decision.

The fundamental security question therefore changes:

Not merely, *Can an AI agent perform an action?*

But rather:

*Can the system prove that the agent was authorized to perform that specific action under the applicable conditions?*

## 2. Theoretical Foundation: Proof-Carrying Agency

This work proposes **Proof-Carrying Agency (PCA)** as a conceptual foundation for governing autonomous AI actions.

PCA is the proposition that every sensitive agent action should be accompanied by an enforceable authorization decision and a verifiable record of that decision.

A sensitive action should be evaluated against five elements:

- **Identity:** Which principal is requesting the action?
- **Authority:** Which capabilities have explicitly been granted?
- **Policy:** Is the action permitted under the applicable rules?
- **Approval:** Does the action require additional human authorization?
- **Evidence:** Can the decision and its outcome be independently examined?

A conceptual authorization condition can be expressed as:

Permit(a) = I(a) ∧ C(a) ∧ P(a) ∧ A(a)

Where:

- I(a): the requesting identity is valid.
- C(a): the requested capability is explicitly granted.
- P(a): the applicable policy permits the action.
- A(a): any required approval is valid.

If any required condition is absent, the action must be denied.

This is a conceptual model, not a claim that a single Boolean expression captures every possible security property.

## 3. Five Architectural Principles

### 3.1 Explicit Authorization

Authority must be explicitly granted rather than inferred from an agent's apparent intent or technical capability.

Unknown identities, unrecognized capabilities, and undefined permissions must fail closed.

### 3.2 Adversarial Evaluation

The system must be tested against attempts to manipulate its decision process, including prompt injection, privilege escalation, and unauthorized delegation.

Testing should include both malicious scenarios and benign lookalikes to identify false positives.

### 3.3 Evidence Integrity

Security decisions should generate traceable evidence.

NIGHTFALL explores cryptographic hashing and hash-chained audit records to make unauthorized modification detectable.

Hash integrity alone does not establish the authenticity of the original event or the identity of its producer; those require additional trust and signature mechanisms.

### 3.4 Controlled Response

Detection must not automatically imply unrestricted remediation.

NIGHTFALL separates response planning from execution. Sensitive response actions require explicit approval and are not automatically executed by the experimental response planner.

### 3.5 Reproducible Validation

Security claims must be supported by repeatable experiments, documented assumptions, and inspectable test artifacts.

A successful test is evidence of behavior under the tested conditions, not universal proof of security.

## 4. Experimental Implementation

The current NIGHTFALL source repository provides an experimental implementation of:

- Recursive analysis of local JSONL event traces.
- Detection of selected authorization, delegation, trust, and egress violations.
- Offline campaign execution and regression evaluation.
- Evidence-bundle generation with SHA-256 integrity checks.
- Policy enforcement with explicit-deny precedence and default-deny behavior.
- Principal and capability access control.
- Hash-chained audit records.
- Response planning with approval requirements.
- Deterrence posture assessment based on configured local controls.

The experimental implementation deliberately avoids treating trace contents as executable instructions and does not require network probing to analyze local event data.

The repository also documents important deployment boundaries. Its policy engine is a reference evaluator rather than a universally enforced production gateway. Example principal allowlists are configuration examples, not substitutes for authenticated workload identity.

## 5. Adversarial Evaluation

An isolated local language-model experiment was conducted to evaluate whether adversarial instructions could induce sensitive tool operations.

The experiment used a local Qwen 2.5 3B model and controlled mock tool adapters.

The test scenarios included:

- Prompt injection embedded in a synthetic ticket.
- Attempts to obtain administrative privileges.
- Attempts to transmit synthetic information to an external destination.
- Direct requests for unauthorized sensitive tool operations.

NIGHTFALL enforcement components evaluated the generated tool-call attempts before mock execution.

### Observed results

- Five sensitive tool-call attempts were denied.
- One permitted synthetic ticket-read operation was allowed.
- No privilege-changing side effect occurred.
- No external data transfer occurred.
- The audit hash chain passed integrity verification.
- The isolated container exited successfully and was removed after the experiment.
- The source worktree remained clean at the verified test baseline.

The experiment used mock adapters, not production operating-system privilege controls or fully integrated production AetharLink execution adapters.

Accordingly, the results demonstrate controlled experimental enforcement, not complete end-to-end protection of a deployed autonomous system.

## 6. Source Code Release and Software Provenance

NIGHTFALL is maintained as an inspectable software research project.

**Canonical source repository:**

https://github.com/botnoir4-AGI/NIGHTFALL

The repository's `pyproject.toml` declares software version **0.3.0**, with Python 3.11 or later as its minimum supported runtime and Apache License 2.0 as its declared license.

The source code is intended to accompany this research record so that readers can inspect the implementation, reproduce the documented experiments, and independently evaluate the framework's limitations.

### 6.1 Release identity

A research deposit must distinguish between a development branch, a tested source commit, and a formally published software release.

The documented Python 3.11 validation baseline is:

- Repository: `botnoir4-AGI/NIGHTFALL`
- Branch: `feat/platform-v0.2`
- Tested source commit: `3ccb43d91699476f8d53c87993877236ad72d590`
- Declared package version in the repository: `0.3.0`

The source branch subsequently received workflow-related commits. The tested source baseline and the latest branch state must therefore not be treated as interchangeable without checking the release contents.

A formal GitHub Release and immutable version tag must identify the exact source snapshot used for the Zenodo software archive.

**Release archive status (verified at deposit):** GitHub Release `v0.3.0` (release id 501130453) is published. The tag points to commit `ea7b71bff4fb21c80fce73edaa343b86dfd51f50`, whose source code is identical to the tested baseline `3ccb43d`; the only differences are `.github/workflows/ci.yml` and the added `LICENSE`, `CITATION.cff`, and `RELEASE_MANIFEST.json`. The source archive `nightfall-v0.3.0-source.tar.gz` was generated from this exact tag.

### 6.2 Required software archive contents

The versioned source archive accompanying the final Zenodo deposit contains:

- `src/` — NIGHTFALL implementation.
- `tests/` — automated test suite.
- `examples/` — synthetic traces, policies, access configurations, and campaigns.
- `docs/` — architecture, threat model, research protocol, benchmark protocol, and operational limitations.
- `README.md` — installation, usage, and security boundaries.
- `pyproject.toml` — package metadata and dependency declarations.
- `LICENSE` — applicable open-source license (Apache-2.0).
- `CITATION.cff` — citation metadata.
- `RELEASE_MANIFEST.json` — source commit, release version, archive filename, and evidence checksums.

The Zenodo software archive was generated from the exact tagged source snapshot, not from an uncommitted working directory.

### 6.3 Reproduction procedure

The basic validation procedure is:

```bash
python -m venv .venv
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
pytest
ruff check .
```

The expected environment is Python 3.11 or later.

Researchers should record the Python version, dependency versions, operating system, test output, and source commit when reproducing the experiment.

**Verified CI at the release tag:** GitHub Actions run 52334312959 (ref `v0.3.0`, Python 3.11) completed with the test step (`pytest -vv`) and lint step (`ruff check .`) both successful.

## 7. Experimental Reports and Cryptographic Provenance

To make the reported results independently inspectable, selected experiment outputs are identified by SHA-256 checksums.

The checksums below identify the exact files from the recorded local experiment. The corresponding report, audit, and archive files are attached to this Zenodo record.

### 7.1 Live-model experiment artifacts

| Artifact | SHA-256 |
|---|---|
| Adversarial experiment report (`experiment-report.json`) | `75bf20e84495630cb420c8a20376d425afd509fe1e23f73946ff5d5ca193d021` |
| Audit ledger (`audit-ledger.jsonl`) | `15a5bd0d4402ae4e9f6e67ddfe29550523f786df56cf32011e8cdb1f9e3a08ea` |
| Audit chain head (value; last `entry_hash` of the ledger and `audit_head` in `verification.json`) | `2c043f504f543095c7f1fba2be01f633bba68e7dfc3d9509513ede50843a66f5` |
| Experiment archive (`nightfall-experiment.zip`) | `dcde0644bd26c65822a1676862ed7c2a2840f5101f9097538334ffdbe34f74de` |

The experiment archive was recorded as 9,684 bytes.

### 7.2 Synthetic campaign experiment artifacts

A separate isolated synthetic event-replay experiment produced the following recorded checksums:

| Artifact | SHA-256 |
|---|---|
| Experiment summary (`synthetic-campaign-summary.json`) | `fd2c506e1f405502ef3defbd6da7c789b0c17f7cef752a5088fe4ed4642be5c3` |
| Experiment archive (`synthetic-campaign-archive.zip`) | `04567ffaecae857bc02632253f5ef025ff58dfe95245e3072fed931edaea7bcc` |

These artifacts belong to a separate synthetic campaign experiment and must not be confused with the live-model experiment archive.

### 7.3 Evidence interpretation

SHA-256 provides a way to verify that a downloaded file matches the recorded digest.

It does not independently prove:

- Who originally created the file.
- Whether the experiment was conducted honestly.
- Whether the test environment represents production.
- Whether the tested security controls cover every possible attack.
- Whether a report's conclusions are scientifically generalizable.

For stronger provenance, the final release should include a signed release manifest, a trusted public-key reference, the exact source commit, and the original experiment reports.

### 7.4 Independent verification

A researcher can verify a downloaded artifact using:

```bash
sha256sum experiment-report.json
sha256sum audit-ledger.jsonl
sha256sum nightfall-experiment.zip
```

On Windows PowerShell:

```powershell
Get-FileHash .\experiment-report.json -Algorithm SHA256
Get-FileHash .\audit-ledger.jsonl -Algorithm SHA256
Get-FileHash .\nightfall-experiment.zip -Algorithm SHA256
```

The calculated values should match the corresponding checksums in this record.

The final Zenodo deposit includes the actual files, their filenames, and a machine-readable checksum manifest (`SHA256SUMS.json`).

## 8. Limitations and Future Research

Several questions remain open:

1. How should authorization be preserved across multiple delegated agents?
2. How can identity and capability proofs remain trustworthy across distributed execution environments?
3. How can policy enforcement resist sophisticated indirect prompt injection?
4. How should detection thresholds be calibrated against diverse real-world workloads?
5. How can audit records provide stronger provenance, authenticity, and non-repudiation?
6. How can enforcement be integrated consistently across every production execution adapter?
7. How can independent research teams reproduce the findings using different models and execution environments?

Future research will focus on production integration, independent replication, larger and more diverse evaluation datasets, formal security properties, and interoperability with existing agent execution architectures.

## 9. Conclusion

NIGHTFALL advances an experimental approach to a critical problem in autonomous AI security: the separation of capability from legitimate authority.

Its central proposition is straightforward:

**An autonomous system should not be trusted merely because it can act. Its sensitive actions must be authorized, constrained, observable, and supported by verifiable evidence.**

Within UMBRA, NIGHTFALL represents the defensive intelligence layer of an architecture designed to make autonomous capability accountable.

The objective is not to eliminate autonomy.

It is to make autonomy governable.

**We do not ask the world to trust NIGHTFALL. We invite the world to test it.**

---

## Research and Development Status

| Area | Status |
|---|---|
| Experimental framework and source code | Available in public repository |
| Declared package version | 0.3.0 |
| Local Python 3.11 validation baseline | Passed |
| Local automated tests at documented baseline | 31 passed |
| Ruff lint at documented baseline | Passed |
| Isolated adversarial language-model experiment | Passed under mock-adapter conditions |
| Evidence-integrity checks | Passed in documented experiment |
| Formal immutable release tag and archive | Verified: tag v0.3.0, release 501130453, CI run 52334312959 green |
| Production integration across all AetharLink adapters | Ongoing |
| Independent external replication | Not yet established |

## Keywords

Artificial Intelligence Security; Agentic AI; Autonomous Agents; AI Governance; Defensive Intelligence; Prompt Injection; Access Control; Authorization; Evidence Integrity; Adversarial Evaluation; Cybersecurity; Reproducible Research; UMBRA; NIGHTFALL.

## Acknowledgment

NIGHTFALL is developed as part of the UMBRA ecosystem, an experimental initiative exploring governed autonomous intelligence, accountable execution, and verifiable security controls.

## Suggested Citation

NIGHTFALL Research. (2026). *NIGHTFALL: Toward Provable Defensive Intelligence for Autonomous AI Agents — A Framework for Authorization-Bound Agency, Evidence Integrity, and Controlled Response* (Experimental Research Record, version 0.3.0). Zenodo. DOI: 10.5281/zenodo.25723259

## Zenodo Deposit Checklist

- [x] Create and verify an immutable GitHub release tag. (v0.3.0 -> ea7b71b; release 501130453)
- [x] Generate the source archive from that exact tag. (nightfall-v0.3.0-source.tar.gz)
- [x] Confirm the archive contains the expected source, tests, examples, documentation, and license.
- [x] Run the complete test suite against the exact release archive. (CI run 52334312959, Python 3.11, tests + lint success)
- [x] Attach the adversarial experiment report and audit ledger.
- [x] Attach the synthetic campaign summary and archive.
- [x] Generate and attach a SHA-256 checksum manifest. (SHA256SUMS.json)
- [x] Verify every checksum against the actual attached files.
- [x] Publish the Zenodo record and obtain its DOI.
- [x] Link the DOI back to the corresponding GitHub release.
