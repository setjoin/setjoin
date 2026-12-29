---
name: verify-auth-session-revocation
description: Verify Setjoin account revocation, refresh rotation and live session eviction. Run when changing denylist compaction, refresh replay handling, protocol registration or media admission and eviction.
---

# Verify auth session revocation

Last confirmed sync commit: `4bb53b4d7`

Use the pstack `/statechart` skill with `model/AuthSessionRevocation.tla`,
`model/AuthSessionRevocation.cfg` and `model/AuthSessionRevocation.view.mjs`.
The staged source references were read at `c14fa3552226c11af28ec7e4c3f9b3d6994879e9`.
[Findings](model/FINDINGS.md) describes two expected failures from source inspection.
No verification result is implied by the sync marker.

## Properties and user harm

| Invariant | Required behavior | User harm if broken |
| --- | --- | --- |
| `TypeOK` | Each observation stays within its finite domain, including the two issue ranks and the three grace samples. | An invalid model state could conceal continued access after a user signs out. |
| `NoRevokedTokenAccepted` | A covered credential fails the access check. Revoked anchors issue no further pairs. Once the registry applies a cutoff it closes matching connections, including late registrations. Media admission stays blocked until final eviction succeeds. | A disconnected user could retain mailbox access or return to a private meeting. |
| `NoInvertedDenylistSuppression` | Both mirrors preserve each announcement's coverage for its entire remaining lifetime. A replacement must cover at least the same issue times for at least as long. | A revoked session could become usable again after a reload or the shorter expiry. |
| `NoRefreshReplayAccepted` | At most one request obtains a fresh pair from the same presented refresh token, including during grace. | A second holder could renew access after the legitimate holder rotates. |

## Source map

Paths are repository relative. Short citations in the model use the file names below.

### Revocation and access checks

- `server/crates/domains/conditional-access/src/console.rs:264-281` (`revoke_sessions`), `server/crates/domains/conditional-access/src/cmd.rs:21-41` (`run_audited`) and `server/crates/domains/conditional-access/src/sql.rs:644-649` (`REVOKE_USER_SESSIONS`) select the audited admin command.
- `server/crates/authz/src/principals.rs:2654-2686` (`TxFactory::run_admin_audited_reducer_contract`) opens the transaction before executing the reducer. `sql/reducers/rust_ca_admin_ops.sql:224-239` (`rust_ca_revoke_user_sessions`) selects account scope.
- `sql/reducers/identity_auth_local_mint_fence.sql:6-23` (`identity_auth_person_fence`) serializes writers by person. `sql/reducers/revoke_user_sessions.sql:27-29,41-62,83-86,132-151` (`revoke_user_sessions`) sets expiry, revokes anchors, replaces the account row and announces it. `sql/dbschema/V001__baseline.sql:16989-16999` defines the cutoff default.
- `server/crates/authz/src/session_denylist.rs:46-66,107-114,166-206,209-262,400-410,430-493` covers `DenylistState`, `SessionDenylist::{is_revoked,refresh_once,apply_notification}`, `protocol_row`, `prune_protocol_rows`, `dominates`, `insert_revocation`, `matches_session` and `compact_rows`. Lines 562-618 exercise both notification orders and exact expiry.
- `server/crates/pg/src/capability.rs:4518-4543` (`AdminWorkerPool::active_session_revocations`) loads active rows. `server/crates/authz/src/policy_gate.rs:2768-2817` (`PolicyGate::check_revocation_and_cae`) checks the local list and durable store.

### First-party refresh

- `server/bins/auth/src/lib.rs:1486-1534,1550-1614` (`AuthServer::refresh_admitted`) verifies the request, reads a proposal, signs, retries on change and returns a pair only after a committed mint.
- `server/crates/domains/identity/src/session.rs:11-53,111-172` (`Session::{verify,refresh}`) binds the verified input, expected context and replacement. `server/crates/domains/identity/src/sql.rs:2048-2055` selects `SESSION_L149`.
- `sql/reducers/rust_identity_refresh.sql:16-17,30-57,66-73` (`rust_identity_refresh`) takes the person and row locks on each call, resolves the tip, denies late reuse and rechecks before rotation. `sql/tests/rust_identity_refresh.pg:12-23` records existing retry and grace expectations.

### Stateful eviction

- `server/crates/threat/src/registry.rs:63-115,117-160,190-198` (`ProtocolSessionRegistry::{lock,prune,register,apply}` and `ProtocolSessionSink::apply`) orders a password connection against the account notice.
- `sql/reducers/identity_transition_execute.sql:125-128,321-329,362-409` (`identity_transition_execute`) revokes the account and records a media target. `sql/reducers/identity_media_mint_fence.sql:29-50` (`identity_media_mint_fence`) and `sql/reducers/identity_transition_admission_allowed.sql:21-38` (`identity_transition_admission_allowed`) fence fresh grants.
- `server/crates/worker-adapters/src/admin_job_workers.rs:883-912,962-995,1022-1105` covers `Rooms::{remove,evict_through}` and `IdentityTransitions::{drain,claim,process,complete,fail}`.
- The worker calls `identity_transition_effect_claim` in `sql/reducers/identity_transition_effect_claim.sql:20-63`, `identity_transition_effect_complete` in `sql/reducers/identity_transition_effect_complete.sql:23-62` and `identity_transition_effect_fail` in `sql/reducers/identity_transition_effect_fail.sql:58-78`.

## Bounds and assumptions

The initial states select three independent cases. Each uses one enabled account.
The model checks safety at observable boundaries. It makes no delivery deadline guarantee.

- **Mirrors.** Two concurrent account revocations can acquire the person lock in either order. Rank 1 is the earlier `not_before_nanos`, rank 2 the later. The two `expires_at` ranks can follow or invert this order. Each commit and its successful notification are observed together. One optional successful reload follows both notifications with unchanged generation. The clock samples before either expiry and exactly at the shorter one. The final probe checks one issue rank against a loaded mirror and a successful durable read. The expiry sample tests list coverage independently of the credential's own lifetime.
- **Rotation.** Two otherwise eligible requests present one unexpired parent in one family. They contend independently at proposal and write. The successful response count determines the current tip. A stale proposal can retry once because only one peer can advance the tip before this request finishes. The 30-second sample represents the entire inclusive grace interval. The next second represents late reuse. An administrator may revoke between calls.
- **Eviction.** One forward identity transition, one attached protocol registry, one connection authenticated at the cutoff and one unexpired media target. Registration may precede or follow dispatch and application. One worker holds a valid claim. Early successful polls collapse to one. Final success means the worker observes the deadline reached after a successful removal attempt. A failed effect remains fenced. Ordinary account revocation alone does not enqueue this transition's media work.

### What is not covered

No cross-case interleavings, cross-user isolation, narrow token or family scopes,
lost notifications, racing snapshot generations, unloaded mirrors, clock skew,
signature validation, risk failures, other grant types, worker lease loss, operator
disposal, rollback or eventual delivery. A close signal and a successful media
response do not prove physical disconnection. The access check models one
revocation decision, not every gate on an HTTP request.

## Reading results and updating the model

1. Check `Init` and `Next` with all four configured invariants. Record the revision, state counts, shortest traces and coverage. A first violation can stop exploration. Ask central verification for separate diagnostic runs of each property with `TypeOK` and a complete reachability review. Keep the committed configuration intact.
2. Look for both cutoff orders, a dominated pair and an incomparable pair, both access decisions, changed proposals, early and late reuse, registration on either side of delivery, and early, failed and final media attempts. Check every enumerated value before claiming coverage.
3. Replay each failing step against the cited code. A trace forbidden by a real lock, timestamp or predicate indicates a modeling error. Correct the abstraction and cite the constraint. If the trace is feasible, preserve the invariant, record the sequence and expected harm in `model/FINDINGS.md` and request a product regression test. Distinguish intentional policy conflicts from implementation mistakes.
4. When a boundary changes, update the source map, actions, bounds, configuration and English view together. Keep distinct states for different future decisions. Repeat the scratch checks below and the full run. Advance the sync marker only after reconciling code and results.

### Scratch mutations for central verification

Change one guard at a time in a disposable copy. Require a trace through the changed step. An existing failure elsewhere is insufficient evidence.

| Selector | Mutation and expected witness |
| --- | --- |
| `TypeOK` | Set the delivered registry stage to 3 in `ApplyToProtocol`. The two-stage delivery bound fails. |
| `NoRevokedTokenAccepted` | Change the inclusive issue comparison in `CheckAccess` to strict. An equal-cutoff probe passes after one notice. Also try skipping the close in `ApplyToProtocol` or allowing `Complete` after only early success. |
| `NoInvertedDenylistSuppression` | Drop the expiry comparison from `Dominates`. Two inverted announcements lose the longer protection before any reload. |
| `NoRefreshReplayAccepted` | Make `LateReuse` start one second later. Require the second grant at 31 seconds, separately from the existing within-grace failure. |
