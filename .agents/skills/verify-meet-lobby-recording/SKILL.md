---
name: verify-meet-lobby-recording
description: Check Meet guest admission, LiveKit revocation and consent-based caption and recording redaction when changing lobby decisions, token issuance, room removal, bot delivery or segment filtering.
---

# Verify Meet lobby and recording

Last confirmed sync commit: `251023b16`

Use the pstack `/statechart` skill for the central model check and trace review.
Select `model/MeetLobbyRecording.tla`, `model/MeetLobbyRecording.cfg` and
`model/MeetLobbyRecording.view.mjs` together. Keep deadlock checking enabled.
Read [the suspected failures](model/FINDINGS.md) before interpreting a run.
These are source-derived predictions. No successful check is claimed here.

## What must hold

| Check | Property | User harm if broken |
| --- | --- | --- |
| `TypeOK` | Every observation belongs to its declared finite domain. | An unrecognized status can conceal a path that lets someone hear private speech. |
| `NoUnadmittedGuestMedia` | A public guest with a usable token or live media must have a current approval for this request. | Someone waiting, refused or removed could listen to the room. |
| `NoRevokedLiveMedia` | From revocation commit, no usable room token or active media may remain, and signing after that point is forbidden. | An excluded participant could keep listening or return after removal. |
| `NoUnconsentedCaptionExposure` | Show speech only under continuous live permission, retain it only with transcript permission, and exclude withdrawn speech and every overlapping fragment from release. Restrict the entire copy on legal hold. | A viewer could hear or read speech the speaker withheld, including part of a sentence spanning a cut. |

The safety boundary is commitment. A queued removal, eventual retry or HTTP
error does not satisfy immediate revocation. A delayed result needs permission
at delivery too. A later withdrawal does not retroactively invalidate an earlier
lawful live delivery.

## Source map

Expand M, G, R and A in the findings using these repository roots.
Ranges include the guards and effects represented, with fixed inputs below.

### M = `server/crates/domains/meet/src`

- `lobby_guest_policy.rs:25-36,147-169,213-235,238-299,313-381` covers
  `Identity::media_identity`, `Meeting::admit`, `Meeting::expire` and
  `Lobby::{check,moderated,set_locked,request,request_with_counter,decide,is_admitted,revoke}`.
  The lobby lock protects the fence and room snapshot. Removal runs outside it.
- `rtc_session_policy.rs:6-8,24-114,282-330,488-511` covers `Admission::check`
  and `RtcSessionPolicy::{admit,activate,revoke_global}`. The projection
  distinguishes a public guest from a user, including a guest account.
- `lib.rs:298-334,424-460` covers `join`, `kick`, `admit` and `deny`.
  `http/mod.rs:739-747,828-839,849-859,879-939,989-1008` covers `committed`
  and `Authed::{commit,grant,mint,dispatch}`. The authenticated join transaction
  returns before room preparation and signing.
- `http/mod.rs:25-26,60-85,92-131,1376-1477` covers `handle_public`,
  `strip_and_mint`, `MintFence::mint` and `MintWindows::issue_at`.
  The mutex serializes the first successful mint and its time window.
- `livekit.rs:17-18,228-294,448-460` covers
  `LiveKit::{sign,registered,mint,evict,remove_participant}`.
  `rtc.rs:188-225,243-267` covers `serve` forwarding the upgrade.
- `caption_redact_guard.rs:26-46,69-80,91-206` covers
  `Permissions::{allows_live,allows_retention}`, `LiveCaption::for_viewer`
  and `CaptionGuard::{new,update,permissions,push,export}`.
- `live_caption_policy.rs:1-9,247-301` covers
  `LiveCaptionPolicy::{consent,revoke,authorize_audio,line}` as the required
  permission boundary. `http/b.rs:318-381` covers the start and stop branches
  of `Authed::dispatch_b`, including the gap before cancellation reaches the bot.

### G = `server/crates/domains/guests/src`

- `lib.rs:236-268` and `sql.rs:192-199` cover `set_status` and the
  `SET_STATUS` contract for a successful account disable. A public knock has
  no such account. Revoking an invitation is outside this transition.

### A = `server/bins/asrbot/src`

- `consent_gate.rs:1-6,115-159` covers the expected
  `ConsentGate::{check_participant,set_consent,authorize,worker_token}`
  contract. The worker projection does not assume the library is wired in.
- `registry.rs:71-93,107-116,191-200` covers `RoomRegistry::{admit,stop}`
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

Each initial state selects one of six independent cases. This avoids a product
of unrelated meetings. At most two people participate in a case, a trusted host
and one subject. One room, one request, one signing attempt, one removal plus
one possible retry, one bot worker and at most two permission periods suffice.
The target is under 15 seconds for the full graph. Timing awaits central verification.

- **Public guest, member or signed-in guest.** Start after a successful knock
  or before a direct join. Use valid identities, enabled features, one fresh
  request, available capacity, live authority and no recording in progress.
  Only the public request needs the moderator decision. A lock blocks approval
  while refusal remains possible. A saved positive reply can outlive authority.
  The first public mint fits the 15-minute window. Expiry abstracts a positive
  lifetime, capped at 60 seconds for users. Assume a valid signed room grant
  remains usable until expiry absent an independent LiveKit fence. A removal
  acknowledgement ends current presence. Failure may leave it unchanged.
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

Excluded are reducer internals, actual service configuration, token validation
inside LiveKit, multi-room enumeration, window exhaustion, retries beyond the
bound, progress guarantees, translation, raw capture, physical editing, storage
and downstream delivery of a recording. Library policies and HTTP paths are
separate evidence. The model cannot establish production wiring or deployment.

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
3. Confirm witnesses for denial, approval after reopening, successful and
   failed removal, expired tokens with live media, cancellation before
   delivery, accepted and rejected cues, a live-only cue, both fragment cuts
   and quarantine. Check every declared value over the full graph.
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
| `TypeOK` | Make `Deny` write an undeclared decision. | The first refusal leaves the domain. |
| `NoUnadmittedGuestMedia` | Allow a refused decision in `ReadGrant`. | Refuse, read and sign without approval. |
| `NoRevokedLiveMedia` | Remove the revocation check from `ReadGrant`. | Approve a public knock, revoke before any poll, then read a fresh grant and sign. |
| `NoUnconsentedCaptionExposure` | Lower the renewal threshold in `OfferCaption` to 19, or skip the first intersecting fragment in `PlanOutput`. | The straddling cue is shown, or the first fragment survives withdrawal at offset 9. |
