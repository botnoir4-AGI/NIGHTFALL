# NIGHTFALL / UMBRA Recovery Drill

Status: runbook only. No physical NUC recovery drill has been executed from this
repository change.

## Objective

Prove that the owner can preserve evidence, isolate the affected workload,
restore a known-good UMBRA state, and validate the recovered system without
replaying uncertain commands or exposing credentials.

## Preconditions

- Owner-approved maintenance window and incident/ticket ID.
- Current verified backups of UMBRA workspace, configuration, local journal,
  and gateway D1 data using the existing approved backup process.
- Separate trusted public key for evidence verification.
- Staging or isolated recovery environment. Never test restore by overwriting
  the active NUC workspace.
- Confirm that no C2 Blackboard command is pending or has an ambiguous result.
  Do not overwrite or replay a pending command to make the drill proceed.

## Drill sequence

1. **Capture:** export sanitized gateway audit and execution metadata; create a
   NIGHTFALL evidence bundle; sign its manifest with the approved owner key.
2. **Verify:** verify every bundle file and the Ed25519 signature using the
   independently retained owner public key. Record the key fingerprint and
   bundle hash in the incident ticket.
3. **Contain:** use the existing owner-authorized gateway controls to revoke
   pending action approvals, disable the affected capability, and invoke
   nuc_agent_isolate for scheduler-level NUC quarantine. If a job is already
   running, stop the relevant UMBRA executor through the owner's local Windows
   administration session; gateway quarantine does not kill an active process.
4. **Restore staging:** restore workspace and journal copies into an isolated
   staging location. Do not restore tokens, private keys, or secrets from
   ordinary file backups; reprovision them from their approved secret stores.
5. **Validate:** verify file hashes and journal integrity; run only fixed,
   read-only health checks and the synthetic NIGHTFALL regression campaign.
   Confirm that no pending execution job or stale approval is being replayed.
6. **Reconcile:** compare pre-incident and recovered audit timelines, job IDs,
   capability state, and evidence hashes. Record missing events and uncertainty.
7. **Owner release:** restore production service only after owner review,
   credential rotation where indicated, and explicit confirmation that the
   recovered identity and capability policy are correct.

## Pass criteria

- Signed evidence verifies against the independent public key.
- No secret or private key is present in the evidence bundle or restored
  workspace.
- The restored staging state passes integrity checks and synthetic regression.
- No command is replayed solely because its completion result is uncertain.
- The owner can identify the exact isolation and release decisions from audit.

## Known gap

The gateway currently exposes approval revocation and rejects job claims when
the NUC node state is marked revoked, but it does not yet expose a dedicated
owner-only agent-isolation control that safely terminates an active local
process. A physical Windows recovery drill and an independently protected
audit checkpoint are still required before production readiness.
