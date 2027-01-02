---
name: verify-meet-lobby-recording
description: Check Meet guest admission, LiveKit revocation and consent-based caption and recording redaction when changing lobby decisions, token issuance, room removal, bot delivery or segment filtering.
---

# Verify Meet lobby and recording

Last confirmed sync commit: `9c6074047`

Use the pstack `/statechart` skill for the central check and trace review.
Select `model/MeetLobbyRecording.tla`, `model/MeetLobbyRecording.cfg` and
`model/MeetLobbyRecording.view.mjs` together. Keep deadlock checking enabled.
Read [the findings](model/FINDINGS.md) first. This sync is based on source
inspection. The open traces are predictions awaiting central verification.

## What must hold

| Check | Property | User harm if broken |
| --- | --- | --- |
| `TypeOK` | Every observation belongs to its declared finite domain. | An unrecognized status can hide a loss of protection. |
| `IndependentLobbyCaps` | Accept the 100th live pending knock and refuse the 101st. Ignore expired rows and the other identity class. | A public queue could crowd out signed-in callers or exceed its limit. |
| `SafeRtcForwarding` | Filter request Cookie and response Set-Cookie for HTTP and upgrades. Preserve TLS, fail closed on handshake failure and allow plaintext only on loopback. | Signaling could expose browser state or send credentials over plaintext. |
| `NoLateMintAfterRevoke` | Never sign a participant grant after revocation commits, including during room preparation. | A revoked participant could receive fresh credentials. |
| `NoUnadmittedGuestMedia` | A public guest with a usable token or live media must have a current approval for this request. | Someone waiting, refused or removed could listen to the room. |
| `NoRevokedLiveMedia` | From revocation commit, no usable room token or active media may remain, and signing after that point is forbidden. | An excluded participant could keep listening or return after removal. |
| `NoUnconsentedCaptionExposure` | Show speech only under continuous live permission, retain it only with transcript permission, and exclude withdrawn speech and every overlapping fragment from release. Restrict the entire copy on legal hold. | A viewer could hear or read speech the speaker withheld, including part of a sentence spanning a cut. |

The safety boundary is commitment. A queued removal, eventual retry or HTTP
error does not satisfy immediate revocation. A delayed result needs permission
at delivery too. A later withdrawal does not retroactively invalidate an earlier
lawful live delivery.

## Source map

Paths are relative to the repository. The letter prefixes also apply in
[the findings](model/FINDINGS.md). Policy modules describe caller obligations.
The HTTP handlers and reducers establish which checks run in a request.

### M = `server/crates/domains/meet/src`

- `lobby_guest_policy.rs:1-4,13-16,22-36,147-171,213-299,313-381` covers
  `Identity::media_identity`, `Meeting::{admit,expire}` and
  `Lobby::{check,moderated,set_locked,request,request_with_counter,decide,is_admitted,revoke}`.
  This library has one pending list per meeting. Locking preserves admissions.
  Revocation clears pending entries and snapshots rooms before removal I/O.
- `rtc_session_policy.rs:1-8,18-115,244-248,282-330,488-511,939-971` covers
  `Admission::check` and `RtcSessionPolicy::{admit,activate,revoke_global}`.
  Global revocation fences new seats and returns removal actions for active
  and connecting seats. An authenticated guest account uses a user identity.
- `lib.rs:298-334,424-460,544-614` covers `join`, `kick`, `admit`, `deny`,
  `MintTarget`, `checked_grant` and `mint_join`. `sql.rs:274-293,306-315`
  defines `MINT_AUTHORITY` and `PUBLIC_POLL`.
  `http/mod.rs:739-748,830-841,851-855,875-947,973-1015,1104-1141` covers
  `committed` and `Authed::{commit,grant,dispatch}`. Join and breakout join
  prepare the room between two transactions. The second signs the freshly
  checked spec before commit. Kick commits before requesting removal.
- `http/mod.rs:25-26,60-134,675-684,708-714,1394-1535` covers
  `MintFence::mint`, `MintWindows::issue_at`, `failure`, `handle_public`,
  `poll_reply` and `strip_and_mint`. The poll consumes the grant inside the
  transaction. The mutex protects a separate local first-success window.
  See the repoll and identity cases at `http/mod.rs:1660-1678,1745-1777`.
- `livekit.rs:17-18,61-77,256-322,460-491` covers `valid_sidecar_authority`
  and `LiveKit::{sign,registered,mint,create_room,evict,remove_participant}`.
  The kick adapter requires an empty JSON object acknowledgement.
- `rtc.rs:22-65,146-207,210-335` covers `signal_upstream_from_url`,
  `signal_origin`, `rewrite_request_headers`, `signal_path`, `send_signal`
  and `serve`. A secure origin selects the HTTPS-only client. The two
  header removals surround the send before response branching. See
  `rtc.rs:780-819,869-970` for transport, handshake and cookie cases.
- `worker.rs:810-823,846-893` covers `reconcile_breakout_presence`.
  It checks for changed assignments before removing a misplaced member.
- `caption_redact_guard.rs:26-46,69-80,91-206` covers
  `Permissions::{allows_live,allows_retention}`, `LiveCaption::for_viewer`
  and `CaptionGuard::{new,update,permissions,push,export}`.
- `live_caption_policy.rs:1-9,247-301,643-664` covers
  `LiveCaptionPolicy::{consent,revoke,authorize_audio,line}` as the required
  permission boundary. `http/b.rs:222-230,318-381` covers the start and stop branches
  of `Authed::dispatch_b`, including the gap before cancellation reaches the bot.

### S = `sql/reducers`

- `meeting_activity_lock.sql:7-20` takes a transaction advisory lock.
  `meeting_lobby.sql:37-109` covers `meeting_join_request_create` including
  caller binding, guest switches and the per-meeting pending count split by
  null versus non-null user ID. `meeting_lobby.sql:426-453,490-530,560-572,576-600`
  covers `meeting_admit` and `meeting_deny` under the activity lock.
- `meeting_lobby.sql:118-216,237-315,349-409` covers
  `meeting_join_request_poll` and `meeting_lobby_mint_fence`. Both admitted
  branches bind the first mint window to the request. The user branch also
  checks the ban and calls the identity mint fence.
- `meeting_breakout.sql:176-274` covers `meeting_breakout_join` lifecycle,
  meeting, ban, room and identity checks. `meeting_control.sql:239-290,352-353`
  covers `meeting_kick` resolving the room, banning the participant and
  denying the public request.
- `rust_guest_status.sql:3-15` locks the scoped guest.
  `guest_account.sql:145-189,271-304,342-355,543-622` covers
  `guest_require_grantable`, `guest_require_meet_ready` and `guest_set_status`.
  Disable snapshots parent and child targets, revokes sessions, expires
  requests and bans the user. Recovery checks incomplete reinvite intents.

### C = `server/crates`

- `pg/src/auth_db.rs:157-167,538-559` and `pg/src/capability.rs:3744-3809`
  cover `AuthDb::{app_only,run_protocol_tx_contract}` and `run_protocol_tx`.
  The public poll decodes on the request pool before commit.
- `http-adapters/src/rtc.rs:115-174` covers `RtcRoute::handle` checking
  configuration and optional guest admission before handing off to Meet.
- `admin-adapters/src/guests.rs:716-736` attempts a bounded drain after
  disable commits. `worker-adapters/src/guest_worker.rs:4-38,55-108,145-211`
  covers `settle_eviction`, `GuestLifecycle::{drain,remove}` and
  `remove_participant`. This worker accepts a decoded success or absence
  and can reschedule through the retry horizon.
- `worker-adapters/src/meet_worker.rs:710-721` selects active, unbanned
  members in `list_active_breakout_assignments`.

### G = `server/crates/domains/guests/src`

- `lib.rs:236-270` and `sql.rs:192-201` cover `set_status` and the
  `SET_STATUS` contract for a successful account disable. A public knock has
  no such account. Revoking an invitation is outside this transition.

### A = `server/bins/asrbot/src`

- `consent_gate.rs:1-6,115-159` covers the expected
  `ConsentGate::{check_participant,set_consent,authorize,worker_token}`
  contract. The worker projection does not assume the library is wired in.
- `registry.rs:71-93,107-116,185-200` covers `RoomRegistry::{admit,stop}`
  and `execute`. Stop cancels under registry and session locks.
  `session.rs:77-85,89-139` covers `Events::on_track_subscribed` and
  `Sessions::run`, including the connected publisher and child cancellation.
- `worker.rs:112-162,207-246,264-279,309-354` covers
  `RoomPipeline::subscribe_audio_track`, `TrackWorker::{run,acquire_slot}`,
  `read_results` and `publish_until_cancelled`. Cancellation wins a tie.

### R = `server/crates/domains/recording/src`

- `hls_segment_manifest.rs:6-8,23-38,71-126` covers `check_fence` and
  `build_segment_manifest` with current authority and contiguous fragments.
- `transcript_retention_plan.rs:64-80,144-163,168-220` covers
  `Retention::action`, `TranscriptRetentionPlan::{viewer,can_play_recording,can_read_segment}`
  and `plan_transcript_retention` under indefinite retention.
- `consent_withdrawal_plan.rs:1-5,22-30,59-73,88-133,157-199` covers
  `plan_consent_withdrawal`, `Edits::redact` and the plan's `redaction_windows`,
  `transcript_segments_to_drop` and `media_sequences_to_drop` projections.

## Bounds and assumptions

Each initial state selects one path. The queue and signaling samples each
take one step before `Done`. The other paths use at most a trusted host and
one subject, one room, one request, one signing attempt, one removal plus
one possible retry, one worker and two permission periods. A manual bound
is 136 states (74 media, 11 buffer, 11 bot, 16 archive, 8 queue and 16
signaling). Confirm the actual graph centrally.

- **Queue capacity.** Try one otherwise eligible public or signed-in knock
  against both choices of full queue. Each has 99 live pending rows plus
  one last row. Only the full queue's last row satisfies `expires_at > now()`.
  A signed-in guest shares the member queue. This models the SQL count
  separately from the in-memory lobby. `pending` records the resulting
  live count in the selected queue, with zero before observation.
- **Signaling.** Use a valid mounted signaling path and passing gateway checks.
  For HTTP and upgrade, exercise loopback plaintext, rejected remote plaintext,
  successful TLS and a failed TLS handshake. Include both cookie header names
  on successful exchanges. The model tracks presence across the boundary,
  independent of multiplicity. A successful upgrade alone grants no media.
- **Public guest, member or signed-in guest.** Start after a successful public
  knock or before a permitted direct user join. Assume enabled features, a
  live meeting, one fresh request, valid identities, available seats and no
  recording. Only the visitor case models a decision. The lock and waiting
  revocation actions are library policy cases. A pending knock has no seat.
  Use one first poll inside the 15-minute window. The public grant lifetime
  is 900 to 14400 seconds. The user token cap is 60 seconds. Expiry leaves
  existing media unchanged. Assume a signed grant remains usable until
  expiry unless independently invalidated. Removal ends current presence.
- **Caption buffer.** One verified speaker, authorized host reader, valid
  finalized text and one attempt per permission period. Times are half-open
  milliseconds. Try [1,5), then [19,21) or [20,21) against renewal at 20.
  Retained rows are immediately exportable to this host. A live-only grant
  permits display without retention.
- **Running bot.** Start with permission, a subscribed speaker and a working
  connection. Model withdrawal together with a committed caption stop. The
  stop may reach the worker before or after one result. Track permission at
  both audio intake and broadcast. Delivery is terminal.
- **Recording.** One ended recording, one speaker row [9,11) or [10,11) in
  microseconds relative to `FirstPTS = 100`, two fragments [100,110) and
  [110,120). The authorized reader retains consent. Keep version, consent and
  legal hold fenced through use. Model which text and fragments survive a
  correctly applied plan. A redaction plan withholds the original.

Excluded are deployment configuration, LiveKit token validation, multi-room
enumeration, window exhaustion, progress guarantees, translation, raw capture,
physical editing, storage and downstream recording delivery.

## Review and maintain

1. Run the full configuration centrally. Save each failed property, initial
   case, shortest action sequence, source revision and graph counts. A first
   failure can hide other cases. Use continuation or focused scratch runs to
   inspect the remaining graph. Keep the full configuration authoritative.
2. Replay the trace against the cited commit, lock release, external call and
   effective permission times. A real defect needs a feasible ordering with
   the same authority and identity. If an actual fence forbids a step, cite it
   and correct the transition. Keep the invariant intact. Treat unverified
   external behavior as an assumption and record it in the findings.
3. Confirm both cap boundaries, both signaling modes, failed TLS,
   refusal after room preparation, denial, approval after reopening, successful and
   failed removal, expired tokens with live media, cancellation before
   delivery, accepted and rejected cues, a live-only cue, both fragment cuts
   and quarantine. Check reachable values over the full graph.
4. On an implementation change, refresh the source ranges, transitions,
   observation fields, labels, configuration and findings together. Update
   the sync marker only after checking the new revision. Recheck the full
   graph and repeat the scratch exercises.

## Scratch sensitivity checks

Use separate disposable copies. For a baseline with predicted failures,
compare a specific previously passing prefix before and after each mutation.
An unrelated existing failure is insufficient evidence.

| Selector | Change in the scratch model | Expected new witness |
| --- | --- | --- |
| `TypeOK` | Remove the `count < 100` guard in `CreateKnock` by taking the insertion branch unconditionally. | A full queue reaches 101. |
| `IndependentLobbyCaps` | Remove `bucket = path` in `Counted` by summing both queues. Separately drop the expiry check by counting the last row unconditionally in `LivePending`. | With the public queue full, the 100th signed-in knock is wrongly refused. Repeat with classes exchanged. |
| `SafeRtcForwarding` | Remove the subtraction in `RequestHeaders` or `ResponseHeaders` separately. Also try replacing the `allowed` guard with `TRUE` or dropping the TLS failure branch. | HTTP or upgrade passes a cookie, remote plaintext is forwarded or a failed handshake appears successful. |
| `NoLateMintAfterRevoke` | Delete `~revoked` from `IssueToken` and keep `lateIssue' = revoked`. | Member `ReadGrant → Revoke → IssueToken` records a late signature. |
| `NoUnadmittedGuestMedia` | Remove `decision = "accepted"` from the visitor arm of `IssueToken`. | `Deny → IssueToken` signs for a refused visitor. |
| `NoRevokedLiveMedia` | Remove `ticket = "valid"` from `Connect`. | Member `ReadGrant → Revoke → Connect` starts media without a signed token. |
| `NoUnconsentedCaptionExposure` | Remove the start-time comparison from `OfferCaption` while keeping the withdrawal check. Separately remove `~DropFragment(FirstPTS)` from the first visibility decision. | Renewal exposes the cue starting at 19 ms, or the first fragment survives withdrawal at offset 9. |
