# Meet lobby and recording findings

These are suspected violations of the ticket's immediate safety properties,
derived from source inspection. They are neither TLC results nor observations
of a deployed service. Source prefixes follow [the skill](../SKILL.md).

## A grant can be signed after revocation

A member's join commits and returns a grant. Room preparation waits on
LiveKit. During that wait the moderator kicks the member and the kick commits.
Room preparation then succeeds. The original request signs its saved grant
after the kick, even if removal already succeeded.

- M/lib.rs:298-334 and M/http/mod.rs:898-939 separate the two commits from
  the external calls. M/livekit.rs:240-293 computes expiry at mint time from
  the saved specification. The user lifetime cap limits the duration.
- For a public guest, approve a knock and let a valid poll return. Revoke
  before signing resumes. M/http/mod.rs:1430-1477 checks the poll snapshot.
  The mutex at M/http/mod.rs:77-85,93-131 protects local mint windows.
  M/lobby_guest_policy.rs:349-379 fences future admissions separately.
- A signed-in guest can instead lose account access through G/lib.rs:236-268
  and G/sql.rs:192-199. This case assumes disable commits after the join
  transaction releases its authority checks.

The suspected cause is the gap between the last authoritative grant and
signing. Check whether any enclosing authority lock actually spans signing
or prevents a kick against a connecting seat. If it does, cite its lifetime
and revise that ordering. A late signature alone violates
`NoRevokedLiveMedia`. A public guest with that token also violates
`NoUnadmittedGuestMedia`.

## Committed removal and remote disconnection are separate

A participant joins and media starts. Let the token expire while the
connection stays up. Commit a kick. At that instant the participant is
still listening. The removal request can then fail, leaving media active.
This trace needs neither a new signature nor reuse of the old token.

M/rtc_session_policy.rs:6-8,488-511 distinguishes dropping a seat from
dispatching removal. M/lobby_guest_policy.rs:349-379 snapshots rooms before
awaiting the calls. M/http/mod.rs:934-939 commits before calling
M/livekit.rs:448-460 and returns an error on failure. Even a successful
retry cannot erase the intervening exposure under `NoRevokedLiveMedia`.

A separate, conditional trace uses an unexpired token after removal.
M/rtc.rs:212-225,243-267 forwards signaling. The model assumes the room
accepts a still-valid grant. Confirm the deployed service's invalidation
behavior before classifying that trace. The first trace is independent of it.

## Speech can reach the room before a stop reaches the bot

A speaker withdraws permission while captions are running. Assume Meet
commits a caption stop at that same point. Delay the stop call. The speaker
continues talking. A nonempty recognition result arrives and the connected
bot broadcasts it before receiving cancellation. Even a result queued before
withdrawal must be discarded once permission ends.

M/live_caption_policy.rs:247-301,643-664 and A/consent_gate.rs:126-159
require fresh permission. M/http/b.rs:364-381 commits before contacting the
bot. A/registry.rs:109-115 cancels when stop arrives. A/session.rs:89-139
passes session cancellation to the media pipeline. A/worker.rs:207-246,
264-279,309-354 checks cancellation and result quality, then sends through
A/session.rs:97-116. No per-result permission check is apparent there.

This would violate `NoUnconsentedCaptionExposure` if the room continues
supplying audio and accepting broadcasts across that interval. Verify the
actual withdrawal signal and any independent delivery fence. The model
does not infer that every withdrawal invokes the stop handler. This finding
concerns live delivery. It does not establish a flaw in the in-memory filter
or recording edit planner.

## W130 Remediation (`251023b16`)

- `fvh2-p3-meet-late-mint` closes the late-mint race (`A grant can be signed after revocation`):
  - Authed `Join` / `BreakoutJoin` run `livekit.create_room` outside the DB tx, then re-acquire the authority lock (`meeting_breakout_join` + `MINT_AUTHORITY`), re-check `users.enabled`, `identity_transition_admission_allowed`, guest readiness, and exact `spec.room` binding (allowing `BreakoutJoin` when `banned_at IS NULL` even if `left_at IS NOT NULL`), and sign `livekit.mint` in memory before commit.
  - Public lobby poll holds the authority lock in one `AuthDb::app_only` transaction across in-memory `livekit.mint`, maps `BZ219` to HTTP `403`, and keeps HTTP `200 {"state":"expired"|"denied"}` on revoked repolls.
- Model synced (`ReadGrant` narrowed to authed paths, `IssueToken` guarded on `~revoked`, `RefuseLateMint` added). Scratch mutation removing `~revoked` caught **`RC=12`** (`NoLateMintAfterRevoke`, 64 generated / 54 distinct states).
- Open separate findings remain unweakened in `MeetLobbyRecording.cfg` (`NoRevokedLiveMedia` / `NoUnadmittedGuestMedia` async `RemoveParticipant` window and `asrbot` caption-stop lag).
- Live OpenJDK 21 TLC (`LateMintOnly.cfg`: `TypeOK`, `NoLateMintAfterRevoke`): **`RC=0`**, 197 generated / 112 distinct states, 0 errors.
