---
name: verify-backup-cluster-agent
description: Check restore and backup ownership, destructive upgrade and rollback gates, agent memory isolation and federation replay when their guards, transactions or retry paths change.
---

# Backup, federation and agent verification

Last confirmed sync commit: `9c6074047`

Use the pstack `/statechart` skill to review the graph and counterexamples.
The central verification inputs are `model/BackupClusterAgent.tla` and
`model/BackupClusterAgent.cfg`. Use `model/BackupClusterAgent.view.mjs` for
the English trace. Keep deadlock checking and every invariant enabled.

The overlapping-startup finding was fixed. See [findings](model/FINDINGS.md)
for the lock assumptions and a separate full-restore error path outside the
model. The sync marker records source inspection. Require a complete central
run before reporting a pass.

## Properties and consequences

| Invariant | What must hold | User harm if it fails |
| --- | --- | --- |
| `TypeOK` | Each worker position, trust decision, response, timestamp, tenant and counter stays within its modeled domain. | A modeling mistake could hide a failed recovery or disclosure in a misleading verification report. |
| `NoDualWriterCutover` | At most one setup-control job owns the restore slot. | Conflicting restores can leave users with files and settings from different snapshots. |
| `NoDualBackupPublisher` | Only one engine may publish a particular backup run at a time. | Competing publishers can leave the latest recovery point unreadable. |
| `NoUntrustedManifestUse` | Use a v1 index only with the independent key. Only restore may opt into fully unsigned v0. Only a missing prior index permits incremental layout inference without an index. | A substituted inventory could redirect recovery or corrupt later backups. |
| `NoUnprotectedUpgrade` | A destructive upgrade requires the registered recovery set and a time strictly before expiry. | An operator could lose the last usable recovery option during an upgrade. |
| `NoIrreversibleRollback` | Database startup requires the exact positive schema head and matching generation, including after a forward-only migration. | An older program could misinterpret or overwrite migrated data. |
| `NoCrossTenantAgentMemory` | Disclosure requires the local caller and local record, an active binding and a time before expiry. | An agent could reveal another tenant's content or retain access after the promised deadline. |
| `NoFederationReplayAccepted` | Deliveries must equal the contiguous peer sequence, and one sign-in ticket may succeed at most once across local and reported uses. | Retries could duplicate messages or grant another session. |

## Source map

Paths are relative to `server/`. Each scenario starts independently.

- `crates/backup/src/restore.rs:10-11,292-334,336-363` defines the key,
  `start_job` and `finish_job`. The transaction lock spans the pending/running
  check and insert. A committed running row protects the subsequent writes
  until a terminal update commits. `crates/http-adapters/src/setup_control.rs:37-42,78-84`
  wires these calls. `crates/domains/platform/src/setup_control.rs:243-317`
  brackets config and blob work, including explicit-hash recovery.
- `crates/backup/src/worker.rs:140-179` loads the signer and selects
  `DB_DIRECT_DSN` for publisher exclusion. Invalid signing keys disable backups.
  `crates/backup/src/worker/publisher.rs:5,10-24,33-43,51-58,75-104` covers
  `DirectDsn::acquire`, `Publisher::run_locked` and `ensure_connected`.
  `crates/pg/src/capability.rs:4666-4702,4783-4823` implements the dedicated
  session lock, probe, disconnect signal and release.
  `crates/backup/src/worker.rs:245-288,290-348,349-374,375-398` covers
  `Engine::run`, `begin_publisher_write`, `drain_pending`, `serve`, `process`
  and `process_inner`. Acquire before the first drain. Requeue running work
  once per engine, scan pending IDs and commit a conditional claim.
  `crates/backup/src/worker.rs:609-662,666-699,722-753,975-1003` signs v1,
  probes before primary and replica metadata writes and gates terminal
  updates on running status. Shutdown releases the lock after replica cleanup.
- `crates/backup/src/restore.rs:80-149,151-194` covers
  `ManifestTrust::{from_env,verify}`, `verify_embedded`, `verify_with_trusted_key`,
  `download_manifest`, `download_previous_manifest`, `manifest_missing` and
  `parse_manifest`. Restore uses `BACKUP_TRUSTED_PUBLIC_KEY`. Signed v1
  requires complete metadata, a matching 32-byte pin, its key ID and a valid
  signature under that pin. Only `BACKUP_ALLOW_UNSIGNED_LEGACY=true` admits
  v0 with all three signing fields empty. `restore_config` binds size and
  digest before applying keys. `restore_from_manifest` calls `restore_with_trust`
  before inventory checks and `restore_checked` verifies before and after copy
  (`crates/backup/src/restore.rs:209-258,390-461,485-555`).
  `crates/backup/src/worker.rs:458-495,551-554` reads the previous index
  on a verified blob skip using the worker signer's public key. A recognized
  missing object permits fallback. Other errors stop publication.
- `bins/mailctl/src/backup.rs:211-245,264,296-306,346-349,368,398,423,483-493,551-575,589-645`
  covers `private_file`, `config`, `run`, `restore_config` and `restore`.
  `backup-db` seals each dump locator. A live full restore requests blobs
  via setup control, resets the empty target, then authenticates the dump
  before invoking `pg_restore`. `crates/backup/src/lib.rs:129-222` implements
  `seal_dump` and `verify_dump` with a separate HMAC key. Dry run requests
  preflight. Neither dump authentication nor the CLI database phase is
  modeled by `CheckManifest` or the restore slot.
- `bins/mailctl/src/backup/recovery.rs:496-536` passes independent HMAC and
  protected-key material and registered context through `verify_registered`
  to `verify_for_context` (`crates/backup/src/recovery.rs:566-584`).
  `crates/backup/src/restore_drill_guard.rs:37-52,114-143` covers
  `Operator::authorize`, `RegisteredPoint::check_registration` and
  `authorize_destructive_upgrade`. `VerifiedSet::check_fresh` delegates to
  `check_fresh` and `window` at `crates/backup/src/recovery.rs:114-132,561-563`.
- `crates/boot/src/lib.rs:138-145,210-231` covers the ledger probe in
  `run_database`. `crates/boot/src/startup_guard.rs:140-154,291-323` covers
  `verify_schema` and its test. An ahead ledger blocks the older program.
- `crates/domains/agent/src/agent_memory_tenant_fence_guard.rs:1-8,120-156,159-203`
  covers the serialization contract, `Caller::require_direct_user`,
  `Approval::verify` and `Bucket::{check_terminal,tighten_expiry,expire}`.
  `crates/domains/agent/src/agent_memory_tenant_fence_guard.rs:278-306,310-363,374-407`
  covers `AgentMemoryTenantFenceGuard::{observe,observe_binding,write,read,access}`.
  The modeled disclosure is permission to use a matching row. The guard
  returns its exclusive expiry.
- `crates/protocols/federation/src/receiver.rs:1-5,42-59,79-81,173-227,291-352,370-382`
  covers `Receiver::{handle,handle_chat,verdict,log_apply_verdict,ack,handle_gap,last_applied_seq}`.
  The model takes the documented atomic `federation_apply_chat` contract as
  an assumption. A duplicate gets an acknowledgement without delivery.
  A gap requests the next missing message.
- `crates/protocols/federation/src/oidc_nonce_replay_guard.rs:1-10,85-92,162-178,291-317,319-387,389-425`
  covers `Client::ticket_index` and `OidcNonceReplayGuard::{issue,observe_spent,consume}`.
  A trusted report or local success spends the ticket under tenant serialization.

## Bounds and assumptions

- Two workers, one database, one initially empty restore slot and one
  pending backup run. Restore callers use the same lock key, see committed
  rows at the check, write only after successful claim and finish only
  their own job after writes stop. Backup engines can start at different
  times. Observed lock loss cancels local work before takeover. A successful
  finish includes eventual shutdown. Stop the scenario at completion or
  loss of both engines. A failed claim has no publication effects.
- One manifest decision per trace. Vary the legacy switch for both consumers.
  `signedV1` means internally valid under the stated key. Vary the external
  key independently, including an absent or malformed restore pin. Other
  classes isolate incomplete metadata, wrong ID, invalid signature, unsigned
  v0, absence and read/parse failure. `use` admits an index to the next
  checks. `infer` proceeds without one. Explicit hash lists bypass this
  decision (`crates/backup/src/restore.rs:475-483`).
- One authorized upgrade operator holding the upgrade lock, one verified
  recovery set and either matching or mismatched registration. Times 1 and 2
  represent just before expiry and exactly at expiry. Separate boot snapshots
  use two complete ledger heads and binary versions, with a matching or
  mismatched marker. Zero means the check has yet to run.
- Two tenants, one live bucket for tenant 1 and one reviewed entry at
  second 1 with expiry at second 2. Vary the direct caller and candidate
  tenant independently while holding other identity fields, entry ID and
  text fixed. Policy and quota allow the row. Repeat reads in either time
  order and allow a matching revocation between calls. Each read is atomic
  with the guarded storage access.
- One peer, valid deliverable chat only, two message numbers and at most
  three arrivals including retries.
  One separately issued, valid sign-in ticket, optional prior use elsewhere
  and two local attempts. No clock expiry during ticket presentation.
- These are safety checks. They do not establish progress, cluster leader
  election, isolation from unrelated application writers, external process
  exclusion, actual migration execution or reversal, or handling of concurrent
  schema changes. They exclude durable memory deletion, runtime guard wiring,
  reducer internals, cryptographic verification and restart persistence.

The eight initial states keep scenarios independent. With `Expiry = 2`,
the manifest lane adds 35 states by construction (one initial, 18 restore,
16 incremental). `Done` loops only at terminal observations. Memory always
permits another read.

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
configuration and labels together. Keep worker positions, lock holder, trust inputs,
clock floors, revocation states, prior spends and delivery counts distinguishable.
Check restore handoff and refusal, lock loss and reclaim, each manifest
decision for its permitted consumer, both upgrade and boot outcomes,
local success, foreign and expired denials, a gap, a duplicate and ticket
reuse. Require a witness for every listed position and reply. Update the
sync marker only after confirming alignment.

## Scratch mutations

Remove one guard at a time in a scratch copy. Keep the configuration intact.
Require the named invariant to fail with the indicated witness. A deadlock
or unrelated failure alone does not count.

| Selector | Scratch change and expected witness |
| --- | --- |
| `TypeOK` | Remove `attempts < 3` in `ReceiveChat`. A fourth arrival exceeds the counter bound. |
| `NoDualWriterCutover` | Remove `~Held` in `TakeRestoreLock`. Both workers observe an empty slot before either commits, then both commit. |
| `NoDualBackupPublisher` | Remove `backupLock = 0` in `AcquireBackupLock`. Replay `AcquireBackupLock`, `StartEngine`, `FindPendingRun`, `ClaimBackup` for A then B without loss. B requeues A's live run. Other schedules can strand a displaced worker. |
| `NoUntrustedManifestUse` | Remove `pin' = "matches"` from the signed branch in `CheckManifest`. A different signer passes. Separately remove `allowLegacy'` to admit unsigned v0 by default, or remove `manifestKind' = "missing"` to infer on a read error. |
| `NoUnprotectedUpgrade` | Remove `pointTime' < 2` in `CheckRecoveryPoint`. A registered set passes at expiry. |
| `NoIrreversibleRollback` | Remove `head' <= binary'` in `ProbeLedger`. Program 1 passes on database 2 with a matching marker. |
| `NoCrossTenantAgentMemory` | Remove `caller' = 1` or `rowTenant' = 1` from `eligible` in `ReadMemory`. A foreign caller or row passes at time 1. |
| `NoFederationReplayAccepted` | Remove the duplicate branch (`seq' <= cursor`) in `ReceiveChat`. Two arrivals of 1 deliver twice. Separately remove the `spent` check by always incrementing `sessions` in `PresentTicket`. An imported spend then allows another sign-in. |
