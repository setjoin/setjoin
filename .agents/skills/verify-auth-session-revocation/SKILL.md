---
name: verify-auth-session-revocation
description: Verify Setjoin account revocation, refresh rotation and live session eviction. Run when changing denylist compaction, refresh replay handling, protocol registration or media admission and eviction.
---

# Verify auth session revocation

Last confirmed sync commit: `9c6074047`

Use the pstack `/statechart` skill with `model/AuthSessionRevocation.tla`,
`model/AuthSessionRevocation.cfg` and `model/AuthSessionRevocation.view.mjs`.
The marker records a source review. [Findings](model/FINDINGS.md) tracks
one expected strict replay failure and the limits of the reload fix.
No model run is implied.

## Properties and user harm

| Invariant | Required behavior | User harm if broken |
| --- | --- | --- |
| `TypeOK` | Each observation stays within its finite domain, including the admission samples, two issue ranks and the three grace samples. | An invalid model state could conceal continued access after a user signs out. |
| `NoRevokedTokenAccepted` | A covered credential fails the access check. Auth handlers require the exact candidate cleared for this request and any required binding proof. Revoked anchors issue no further pairs. Once the registry applies a cutoff it closes matching connections, including late registrations. Media admission stays blocked until final eviction succeeds. | A disconnected user could retain mailbox access or return to a private meeting. |
| `NoInvertedDenylistSuppression` | Both gateway indexes preserve each announcement's coverage for its entire remaining lifetime. A replacement must cover at least the same issue times for at least as long. | A revoked session could become usable again after a reload or the shorter expiry. |
| `NoRefreshReplayAccepted` | At most one request obtains a fresh pair from the same presented refresh token, including during grace. | A second holder could renew access after the legitimate holder rotates. |

## Source map

Paths are repository relative. Short citations in the model use the file names below.

### Revocation and access checks

- `server/crates/domains/conditional-access/src/console.rs:264-281` (`revoke_sessions`), `server/crates/domains/conditional-access/src/cmd.rs:21-41` (`run_audited`) and `server/crates/domains/conditional-access/src/sql.rs:644-649` (`REVOKE_USER_SESSIONS`) select the audited admin command.
- `server/crates/authz/src/principals.rs:2654-2686` (`TxFactory::run_admin_audited_reducer_contract`) opens the transaction before executing the reducer. `sql/reducers/rust_ca_admin_ops.sql:224-239` (`rust_ca_revoke_user_sessions`) selects account scope.
- `sql/reducers/identity_auth_local_mint_fence.sql:6-23` (`identity_auth_person_fence`) serializes writers by person. `sql/reducers/revoke_user_sessions.sql:18-35,41-54,66-87,108-111,157-179` routes authorized calls through `revoke_user_sessions` to `revoke_user_sessions_internal`. The body derives expiry from statement time, revokes anchors, replaces the account row, audits and announces it. `sql/dbschema/V001__baseline.sql:16989-16999` defaults `not_before` to transaction time.
- `server/crates/authz/src/session_denylist.rs:76-97,147-154,206-232,235-288` covers `DenylistState::merge_snapshot` and `SessionDenylist::{is_revoked,refresh_once,apply_notification}`. Both indexes retain live local coverage on reload. Lines 423-434 and 453-516 define `protocol_row`, `prune_protocol_rows`, `dominates`, `insert_revocation`, `matches_session` and `compact_rows`. Lines 645-735 exercise quiet reload, delivery order and exact expiry.
- `server/crates/pg/src/capability.rs:4518-4543` (`AdminWorkerPool::active_session_revocations`) loads active rows. `server/crates/authz/src/policy_gate.rs:2766-2816` (`PolicyGate::check_revocation_and_cae`) requires a loaded mirror, no local match and a successful scoped negative.

### Auth server request admission

- `server/bins/auth/src/lib.rs:584-586,964-969,1339-1360,1724-1798` loads `Revocations`, calls `prepare_access` in `AuthServer::handle` before dispatch and uses `presented_access_token` and `verify_presented_access` in `session_route`.
- `server/bins/auth/src/dpop.rs:7-14,105-157,168-222` clears `LiveAccess`, skips public and separately authenticated paths including refresh, and records only verified access candidates that pass `Revocations::allows`. The possession fallback cookie gets its own check. `verify_presented_access` rechecks signature and type, requires `LiveAccess::permits` for this token and then checks any DPoP binding.
- `server/bins/auth/src/revocations.rs:13-27,38-65,67-118` defines `REVOKED`, `Revocations::{load,allows}` and `durable_allows`. Require a loaded snapshot, integer `uid` and `iat`, and `ActorId::new(uid)` with `uid > 0` (`server/crates/contracts/src/ids.rs:10-24`). A snapshot match denies immediately. A miss requires exactly one decodable false result from the scoped read within the timeout. Lines 134-179 cover unavailable storage and explicit negatives.
- `server/crates/threat/src/denylist.rs:1-25` (`AuthDenylist::{refresh,contains}`) replaces this independent snapshot from `WorkerPool::active_session_revocations` (`server/crates/pg/src/capability.rs:4746-4781`). `Revocations::load` starts a task that polls every 30 seconds and retains the previous snapshot on error.

### First-party refresh

- `server/bins/auth/src/lib.rs:1567-1709` (`AuthServer::{refresh,refresh_admitted}`) verifies the refresh input, reads a proposal, signs, retries on change and returns a pair only after a committed mint.
- `server/crates/domains/identity/src/session.rs:11-53,111-172` (`Session::{verify,refresh}`) binds the verified input, positive actor, expected context and replacement. `server/crates/domains/identity/src/sql.rs:2081-2098` defines `SESSION_L149`.
- `sql/reducers/rust_identity_refresh.sql:16-17,30-57,66-73` (`rust_identity_refresh`) takes the person and row locks on each call, resolves the tip, denies late reuse and rechecks before rotation. `sql/tests/rust_identity_refresh.pg:9-23` records existing retry and grace expectations.

### Stateful eviction

- `server/crates/threat/src/registry.rs:63-115,117-160,190-198` (`ProtocolSessionRegistry::{lock,prune,register,apply}` and `ProtocolSessionSink::apply`) orders a password connection against the account notice.
- `sql/reducers/identity_transition_execute.sql:125-128,321-329,362-409` (`identity_transition_execute`) revokes the account and records a media target. `sql/reducers/identity_media_mint_fence.sql:29-50` (`identity_media_mint_fence`) and `sql/reducers/identity_transition_admission_allowed.sql:21-38` (`identity_transition_admission_allowed`) fence fresh grants.
- `server/crates/worker-adapters/src/admin_job_workers.rs:883-912,962-1020,1022-1106` covers `Rooms::{remove,evict_through}` and `IdentityTransitions::{drain,claim,process,complete,fail}`.
- The worker calls `identity_transition_effect_claim` in `sql/reducers/identity_transition_effect_claim.sql:20-63`, `identity_transition_effect_complete` in `sql/reducers/identity_transition_effect_complete.sql:24-62` and `identity_transition_effect_fail` in `sql/reducers/identity_transition_effect_fail.sql:58-79`.

## Bounds and assumptions

The four scenarios run independently. Inactive variables stay at their initial values.
Each check observes a decision boundary without imposing a delivery deadline.

- **Auth.** One signed access candidate, eleven samples and two steps. `PrepareAccess` records or excludes the candidate. `VerifyAccess` requires the same listed token and a successful proof if bound. `clean` is the positive control. Each remaining sample isolates one failed condition, including absent, zero and negative IDs, a different unlisted token and an invalid proof. `unavailable` covers timeout, query failure, wrong row count and decoding failure. These samples add 33 states by construction, three per input.
- **Mirrors.** Two concurrent account revocations can acquire the person lock in either order. Rank 1 is the earlier `not_before_nanos`, rank 2 the later. The two `expires_at` ranks can follow or invert this order. Each commit and its successful notification are observed together. One optional successful reload follows both notifications without a concurrent notification. The clock samples before either expiry and exactly at the shorter one. The final probe checks one issue rank against a loaded mirror and a successful durable read. The expiry sample tests list coverage independently of the credential's own lifetime.
- **Rotation.** Two otherwise eligible requests present one unexpired parent in one family. They contend independently at proposal and write. The successful response count determines the current tip. A stale proposal can retry once because only one peer can advance the tip before this request finishes. The 30-second sample represents the entire inclusive grace interval. The next second represents late reuse. An administrator may revoke between calls.
- **Eviction.** One forward identity transition, one attached protocol registry, one connection authenticated at the cutoff and one unexpired media target. Registration may precede or follow dispatch and application. One worker holds a valid claim. Early successful polls collapse to one. Final success means the worker observes the deadline reached after a successful removal attempt. A failed effect remains fenced. Ordinary account revocation alone does not enqueue this transition's media work.

### What is not covered

No cross-case interleavings, cross-user isolation, narrow token or family scopes,
lost notifications, concurrent reloads, unloaded gateway mirrors, clock skew,
signature validation, risk failures, other grant types, worker lease loss, operator
disposal, rollback or eventual delivery. A close signal and a successful media
response do not prove physical disconnection. The model assumes verified
access or refresh tokens. It omits changes between request preparation and
handler use and treats DPoP as a pass/fail input.

## Reading results and updating the model

1. Check `Init` and `Next` with all four configured invariants. Record the revision, state counts, shortest traces and coverage. A first violation can stop exploration. Ask central verification for separate diagnostic runs of each property with `TypeOK` and a complete reachability review. Keep the committed configuration intact.
2. Require all eleven auth samples, with only `clean` admitted. Look for both cutoff orders, a dominated pair and an incomparable pair, both access decisions, changed proposals, early and late reuse, registration on either side of delivery, and early, failed and final media attempts. Check every enumerated value before claiming coverage.
3. Replay each failing step against the cited code. A trace forbidden by a real lock, timestamp or predicate indicates a modeling error. Correct the abstraction and cite the constraint. If the trace is feasible, preserve the invariant, record the sequence and expected harm in `model/FINDINGS.md` and request a product regression test. Distinguish intentional policy conflicts from implementation mistakes.
4. When a boundary changes, update the source map, actions, bounds, configuration and English view together. Keep distinct states for different future decisions. Repeat the scratch checks below and the full run. Advance the sync marker only after reviewing every cited source and invariant. Record run evidence separately.

### Scratch mutations for central verification

Remove one guard at a time in a disposable copy. Require the named witness.
Use a separate diagnostic run for each selector. For the late replay mutation,
restrict the scratch trace to the indicated order so the ordinary grace failure
cannot end the run first. Retain `Done` in `Next` for terminal self-loops and
keep deadlock checking enabled.

| Selector | Guard removal and expected witness |
| --- | --- |
| `TypeOK` | Check only `TypeOK`. Remove `~(Finished(first) /\ Finished(second))` from `RevokeFamilyAnchors`. After two grants during grace, revocation records `prior = 2` outside `0..1`. |
| `NoRevokedTokenAccepted` | Remove `CandidateUid > 0` from `Allows`. `PrepareAccess` lists the zero or negative candidate. Separately remove `sample # "unavailable"` to list a candidate without a reliable read, or remove `sample # "different"` from `VerifyAccess` to admit an unlisted token. |
| `NoRevokedTokenAccepted` | Remove `removal = "final"` from `Complete`. `CommitTransition → Claim → Complete` lifts the fence before any removal. |
| `NoInvertedDenylistSuppression` | Remove `Expiry(a) >= Expiry(b)` from `Dominates`. With `inverted = TRUE`, publish rank 1 then rank 2. Rank 1 loses protection at time 1 even before a reload. |
| `NoRefreshReplayAccepted` | Remove `\/ LateReuse` from the refusal condition in `Result`. Require `FirstCall → FirstCall → SecondCall → EndGrace → SecondCall`. The second write now grants at 31 seconds. |
