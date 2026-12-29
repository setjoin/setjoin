---
name: verify-backup-cluster-agent
description: Check restore and backup ownership, destructive upgrade and rollback gates, agent memory isolation and federation replay when their guards, transactions or retry paths change.
---

# Backup, federation and agent verification

Last confirmed sync commit: `4bb53b4d7`

Use the pstack `/statechart` skill to review the graph and counterexamples.
The central verification inputs are `model/BackupClusterAgent.tla` and
`model/BackupClusterAgent.cfg`. Use `model/BackupClusterAgent.view.mjs` for
the English trace. Keep deadlock checking and every invariant enabled.

**Expected finding.** Two overlapping backup engines can both claim the
same run. Read [the candidate trace](model/FINDINGS.md) before interpreting
the result. A first failure can stop exploration of other scenarios.
Collect all violations centrally and check coverage before reporting a pass
for any property.

## Properties and consequences

| Invariant | What must hold | User harm if it fails |
| --- | --- | --- |
| `TypeOK` | Each worker position, response, timestamp, tenant and counter stays within its modeled domain. | A modeling mistake could hide a failed recovery or disclosure in a misleading verification report. |
| `NoDualWriterCutover` | Only one restore caller at a time may own the right to write the target. | Conflicting restores can leave users with files and settings from different snapshots. |
| `NoDualBackupPublisher` | Only one engine may publish a particular backup run at a time. | Competing publishers can leave the latest recovery point unreadable. |
| `NoUnprotectedUpgrade` | A destructive upgrade requires the registered recovery set and a time strictly before expiry. | An operator could lose the last usable recovery option during an upgrade. |
| `NoIrreversibleRollback` | Database startup requires the exact positive schema head and matching generation, including after a forward-only migration. | An older program could misinterpret or overwrite migrated data. |
| `NoCrossTenantAgentMemory` | Disclosure requires the local caller and local record, an active binding and a time before expiry. | An agent could reveal another tenant's content or retain access after the promised deadline. |
| `NoFederationReplayAccepted` | Deliveries must equal the contiguous peer sequence, and one sign-in ticket may succeed at most once across local and reported uses. | Retries could duplicate messages or grant another session. |

## Source map

Paths are relative to `server/crates/`. Each scenario starts independently.
A program position represents the interval between the cited operations.

- `backup/src/restore.rs:10-11,223-265` defines the lock key and
  `start_job`. The transaction takes the advisory lock, checks pending or
  running work, then rolls back or commits a running row. `restore_checked`
  writes at `backup/src/restore.rs:406-464`. `finish_job` ends the interval
  on completion or failure at `backup/src/restore.rs:267-292`.
- `backup/src/worker.rs:245-258,277-319,322-340` covers `Engine::run`,
  `drain_pending`, `serve` and `process`. Each engine initially requeues
  running work. `Engine::process_inner` claims pending work, publishes and
  marks completion at `backup/src/worker.rs:342-365,598-665`.
- `backup/src/restore_drill_guard.rs:37-51,115-143` covers
  `Operator::authorize`, `RegisteredPoint::check_registration` and
  `authorize_destructive_upgrade`. The model assumes the caller holds the upgrade lock for the
  recheck. `VerifiedSet::check_fresh` delegates to `check_fresh` and `window`
  at `backup/src/recovery.rs:561-563,114-132`.
- `boot/src/lib.rs:195-216` covers the ledger probe in `run_database`.
  `boot/src/startup_guard.rs:140-154,292-321` covers `verify_schema` and
  its exact-head test. The ahead error prevents booting the old binary
  against the advanced ledger.
- `domains/agent/src/agent_memory_tenant_fence_guard.rs:1-8,121-155,159-203`
  covers the serialization contract, `Caller::require_direct_user`,
  `Approval::verify` and `Bucket::{check_terminal,tighten_expiry,expire}`.
  `domains/agent/src/agent_memory_tenant_fence_guard.rs:278-363,374-405`
  covers `AgentMemoryTenantFenceGuard::{observe,observe_binding,write,read,access}`.
  The modeled disclosure is permission to use a matching row. The guard
  returns its exclusive expiry.
- `protocols/federation/src/receiver.rs:1-5,42-59,79-81,173-227,291-352,370-382`
  covers `Receiver::{handle,handle_chat,verdict,log_apply_verdict,ack,handle_gap,last_applied_seq}`.
  The model takes the documented atomic `federation_apply_chat` contract as
  an assumption. A duplicate gets an acknowledgement without delivery.
  A gap requests the next missing message.
- `protocols/federation/src/oidc_nonce_replay_guard.rs:1-10,85-92,162-177,291-316,373-424`
  covers `Client::ticket_index` and `OidcNonceReplayGuard::{issue,observe_spent,consume}`.
  A trusted report or local success spends the ticket under tenant serialization.

## Bounds and assumptions

- Two workers, one database, one initially empty restore slot and one
  pending backup run. Restore callers use the same lock key, see committed
  rows at the check, write only after successful claim and finish only
  their own job after writes stop. The backup scenario allows staggered
  engine startup. A failed claim has no further publication effects.
- One authorized upgrade operator, one verified recovery set and either
  matching or mismatched registration. Times 1 and 2 represent just before
  expiry and exactly at expiry. Separate boot snapshots use two complete
  ledger heads and binary versions, with a matching or mismatched marker.
  Zero means the check has yet to run.
- Two tenants, one live bucket for tenant 1 and one reviewed entry at
  second 1 with expiry at second 2. Vary the direct caller and candidate
  tenant independently while holding other identity fields, entry ID and
  text fixed. Policy and quota allow the row. Repeat reads in either time
  order and allow a matching revocation between calls. Each read is atomic
  with the guarded storage access.
- One peer, two message numbers, at most three arrivals including retries.
  One separately issued, valid sign-in ticket, optional prior use elsewhere
  and two local attempts. No clock expiry during ticket presentation.
- These are safety checks. They do not establish progress, cluster leader
  election, isolation from unrelated application writers, external process
  exclusion, actual migration execution or reversal, or handling of concurrent
  schema changes. They exclude durable memory deletion, runtime guard wiring,
  reducer internals, cryptographic verification and restart persistence.

## Review and maintenance

Read the shortest trace against the cited transaction boundaries. Distinguish
a lock held during a claim from a committed running row. Check the actual
actor, time and row at disclosure, and distinguish acknowledgement from
application. If real code permits the sequence, preserve the invariant and
record the trace and deployment assumptions in `model/FINDINGS.md`. If the
model invents a transition or loses an enforced guard, correct the transition
and cite the evidence. A type error, missing branch or incomplete search
leaves verification unresolved.

After source changes, refresh the references, state domains, actions,
configuration and labels together. Keep different worker positions, clock
floors, revocation states, prior spends and delivery counts distinguishable.
Check both restore handoff and refusal, both upgrade and boot outcomes,
local success, foreign and expired denials, a gap, a duplicate and ticket
reuse. Require a witness for every listed position and reply. Update the
sync marker only after confirming alignment.

Use separate scratch copies for central mutation checks. Keep the original
configuration intact and look for the indicated failure beyond the known
backup trace.

| Selector | Scratch change and expected witness |
| --- | --- |
| `TypeOK` | Set the initial memory clock to 0. The initial state falls below the earliest modeled observation. |
| `NoDualWriterCutover` | Drop the lock exclusion in `TakeRestoreLock`. Both checks can see the slot empty before either commits. |
| `NoDualBackupPublisher` | Drop the pending check in `ClaimBackup`. Both scans can precede both claims, even without requeueing a live run. |
| `NoUnprotectedUpgrade` | Admit time 2 in `CheckRecoveryPoint`. An expired registered set passes. |
| `NoIrreversibleRollback` | Remove the upper bound on the ledger in `ProbeLedger`. Program 1 passes on database 2 with a matching marker. |
| `NoCrossTenantAgentMemory` | Separately omit each tenant check or retain entries at equality in `ReadMemory`. A foreign user, foreign row or expired entry passes. |
| `NoFederationReplayAccepted` | Treat equality as new in `ReceiveChat`, then separately omit the local spend in `PresentTicket`. Message 1 delivers twice or two attempts grant two sessions. |
