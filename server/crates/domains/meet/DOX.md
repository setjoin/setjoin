# Meet and RTC (F13, #285–#288)

`setjoin-meet` owns HTTP in `src/http/`, the SFU signal proxy in `src/rtc.rs`,
LiveKit and Egress in `src/livekit.rs` and reconciliation in `src/worker.rs`.
The gateway injects the verified member and its `TxFactory`. Public lobby
and webhook routes have a narrow `PublicMeetExecutor`. External services
hold no authoritative state. Tests use loopback peers and disposable PostgreSQL.

## Webinar admission and recap access (Stage B, #1198 and #1194)

The [guard](src/webinar_recap_guard.rs) compares verified token claims with
current tenant membership, principal, assigned role, meeting, owner and
generation. Resolve revocation on every use. Deny on missing authority.
Admission checks the requested role and its remaining seats. The owner alone
can occupy the organizer seat outside the attendee and presenter pools.
Serialize this check with the actual join and retain the
[Stage A checks](src/webinar_policy.rs) for registration, lobby, recording
notice and duplicates.

For each recap source or search hit, load current source metadata and grants
independently of the index. Require the exact operation and source token,
the corresponding recap or search grant and [view access](src/artifact_authz.rs)
to that recording or transcript. Recheck before exposing text, snippets or
counts. The guard reserves no seats and enables no routes or features.

## Controlled registration and recap scope (#1198 and #1194)

The [scope guard](src/webinar_recap_scope_guard.rs) binds each verified fact
to the same mailbox and company within the meeting tenant. Registration
requires an open window and a live grant for that member. Approval and
admission remain separate. Recap retrieval reuses the Stage B check per
source. Recheck against current authority at use, serialized with revocation.

## External telephony, E911 and meeting rooms (#1044)

[Stage 0](src/telephony_boundary.rs) reports every capability as `Unavailable`.
Only a synthetic probe bound to the verified actor, tenant, meeting, operation,
provider, site and device with matching operator approval can reach the lookup.
Lookup failure advises using the existing system. No endpoint, dialing, call
state or device control is enabled. Numbers, E911 addresses and routing remain
with the external systems.

The [Stage B guard](src/room_telephony_guard.rs) (#1044, #1168) keeps room
and telephony capabilities independently off by default. Emergency services
remain unavailable. Serialize joins, controls and revocations per tenant and
meeting. Check current grants for every operation. For apps and bots, claim
single-use human approval for the exact operation and payload before dispatch.
Both capabilities share a participant limit. Confirm departures against the
original admission. Revocation blocks use immediately and calls teardown for
each affected session before returning. Retry unconfirmed disconnections,
which still count toward the limit. This guard enables no routes or providers.

## Route groups

- `golden-routes` (#285): `GET|POST /meet`, `GET /meet/{id}`, `GET /meet/by-slug/{slug}`,
  `POST /meet/{id}/lock|settings|role` (7).
- `sub-router-a` (#286): `join`, `kick`, `end`; lobby `knock`, `requests/{reqId}`,
  public `join-request` POST/GET; the four `breakouts` routes; `POST /meet/webhook` (12).
- `sub-router-b` (#287): recording and captions (POST/DELETE each), the eleven
  presentation routes (start/source/page/presenter/ready/degrade/recover/revoke/end,
  checkpoint GET, create) and annotation GET/POST (17).
- `sub-router-c` (#288): local-capture, semantic package/replay, `GET /admin/meet/recordings`,
  the four asrbot-listener routes (owned by `asrbotd`, #356), and the `/meet`,
  `/meet/`, `/rtc`, `/rtc/` catch-alls (15). The gateway owns the catch-alls
  and the Meet crate handles RTC upgrades.

The `/rtc` SFU signal proxy stays at its registration path. Other gateway
Meet routes mount under `/api`.

## Golden routes (#285)

Check shared authorization, `feature.meet` (404 when off), application
entitlement (with a separate `app_blocked` audit) and LiveKit configuration
(503 if unavailable) before dispatch. The verified user is the
only identity; `p_user_id` and the transaction-local user GUC come from it, never from
the body, path or query. Reads use READ ONLY scoped transactions; the four mutators
call the existing `meeting_*` reducers through scoped user writes
(`$1` mailbox, `$2` actor, `$3` operation). An unacknowledged COMMIT
returns 503 without an operation ID.

The [HTTP decoder](src/http/mod.rs) reads a single bounded JSON document.
Fields use exact names. Invalid JSON returns 400. A body over the 1 MiB
limit returns 413.

## Verification

Run `cargo test -p setjoind --test suite_meet` against a disposable
database. The [test groups](../../../bins/setjoind/tests/suite_meet.rs)
exercise mounted routes with loopback peers. Check full HTTP responses,
business rows and independent audit and notification expectations.
`meet_recorded` covers meeting discovery, creation and controls, including
`meet:` and `chat:` notifications and connection loss before and after
the lock COMMIT. [meet_dispatch](../../../bins/setjoind/tests/meet_dispatch.rs)
is a separate executable test target for those routes, invalid listener
settings, unconfigured LiveKit and entitlement refusal.

## Sub-router-a (#286)

The twelve `sub-router-a` routes default ON. The LiveKit adapter in
`src/livekit.rs` handles HS256 join tokens (the sole grant
builder; `u:` identities capped at 60 s, `canUpdateOwnMetadata` pinned false),
JSON twirp calls to RoomService/Egress (`CreateRoom`, `RemoveParticipant`,
`DeleteRoom`, `StopEgress`) and webhook verification. A peripheral call only
follows a committed reducer result and its failure is reported (502), never
rolled back. Authenticated routes keep the gate order above; `join`, `kick`,
`end`, `knock`, `requests/{reqId}` and the four `breakouts` routes call the
existing reducers through scoped user writes. `join` runs `meeting_join`
then `meeting_get` as two statements in one `run_user_effect_write`
transaction. A STABLE `meeting_get` would not see the join in the same
statement. `end` and `knock` read their
follow-up rows in separate scoped reads.

Unauthenticated: the guest lobby (`public/meet/{slug}/join-request` POST/GET) and
`POST /meet/webhook` have no caller identity; the SECURITY DEFINER reducers
self-scope by slug/secret and run as one autocommit statement (`exec.read`, no
receipt, no mailbox). Lobby gates: `feature.meet`, then `meet.guest_access` (create
only); no LiveKit gate. Poll strips `grant`, mints inside a per-process 15 minute
window after the reducer fence. The webhook has a 1 MiB cap (413).
A bad, absent or expired token or digest returns 401. Malformed
JSON or protojson including duplicate fields returns 400 (#176).
Unknown events and non-UUID rooms return 200. `DeleteRoom` signs with
room-scoped `roomAdmin` (#176). Egress info is projected to the fields
the reducer reads (status, error,
file size/duration), omitting protojson defaults.

`meet_a_recorded` checks SFU and Egress requests and connection loss at
kick COMMIT. `meet_a_dispatch` tests the executable. Webhook validation
covers fields consumed by the service. A signed event with a malformed
unused sibling field can still return 200.

## Sub-router-b (#287)

The seventeen `sub-router-b` routes default ON: recording and captions start/stop,
the eleven presentation routes (prepare to revoke plus the checkpoint read) and annotation commit/read.
`src/http/b.rs` invokes the existing reducers. Flag gates run before the path parses: recording
`feature.meet_recording` + `feature.drive`, captions `feature.meet_captions`, new-intent
presentation verbs and annotation commit `feature.meet_document_presentation` +
`feature.drive` (all default OFF, a miss is a plain 404). Drain routes (recording
stop, captions stop, presentation end/revoke, checkpoint and annotation reads) are never
flag-gated. A missing egress runtime or ASR URL is the 503 problem (`DELETE captions`
answers 204 instead, after clearing the flag).

Each write is one reducer call. Egress and ASR start or stop only
after the corresponding commit.
Recording start is reducer, room lookup, Egress `StartRoomCompositeEgress`, then
`meeting_recording_bind_egress`. A successful start needs a complete HTTP 200
response with a single nonempty, trimmed `egressId` and a usable start state.
A missing ID, partial response or malformed reply returns 502. The failed
bind commits the failure and clears the banner. A busy service still returns
503. Caption start compensates a failed call by clearing the flag. The staging key
`meet-egress/<id>-<room>.mp4` and the S3 sink (`S3_*`, preserving any existing `http://` or
`https://` scheme on `S3_ENDPOINT` without double-prepending, #178) are server-composed.
`pagePresentation` validates `pageIndex` against `0..500` up front so huge values answer
`422` (`BZ276`) instead of hitting SQL int4 overflow `500` (#178). Presentation responses are the committed fact plus the
versioned `t:"presentation"` frame when it passes size (14000 bytes),
page range and annotation reference checks. The checkpoint read uses
a per-process 5/s burst-2 budget (429 with a 1–30 s `Retry-After`).

`meet_b_recorded` checks LiveKit, Egress and ASR requests and interrupted
commits for recording and caption start and stop and for prepare.
`meet_b_dispatch` tests the executable. Hosts and cohosts bypass the
generation fence for degrade, recover, end and presenter. Non-participants
receive 404 and ordinary members 403.

## Sub-router-c (#288)

Seven of the fifteen `sub-router-c` entries default ON: the four local-capture POSTs
(`local/lease`, `{rid}/heartbeat|stop|register`), the semantic `package` and `replay`
reads and `GET /admin/meet/recordings`. The four asrbot-listener routes belong to the separate
asrbot binary. The gateway owns catchalls and the Meet crate owns RTC.

`src/http/c.rs` implements this slice. Local capture: all four are new intent
behind `feature.meet_local_recording` (OFF is a plain 404 before the path parses); the
two reads are never flag-gated. Lease, heartbeat and stop call one
`meeting_local_capture_lease_*` reducer each. Register validates the descriptor
before calling the reducer. Check the media segment, recomputed coverage
and canonical JSON SHA-256 seal (keys sorted, number literals verbatim,
`integrityDigest` cleared to null). Pass the original bytes to the reducer.
Descriptor refusals are the 403
`local-package-not-admitted` problem. Oversize bodies return 413. No peripheral is called.

Registry: it sits behind adminLimit and `drive.view` only (no `feature.meet`, entitlement
or LiveKit gate). A denial writes the `console.denied` audit row and answers the bare 403;
the authenticated admin read uses `TxFactory` with a `drive.view` proof and the host’s
dedicated worker credential. It reads at most 200 rows newest first across tenants, and `meet_recordings_list` is audited best effort after the read (a
failed audit never changes the 200). Timestamps use UTC `Z`.

`meet_c_recorded` checks lease, heartbeat, stop and descriptor registration
across COMMIT faults, plus registry reads and audit. `meet_c_dispatch`
tests the executable. Row security hides a plain member’s lease (404).
Heartbeat, stop and package calls for unknown or foreign leases or
recordings return 409 (BZ282/BZ278). The legacy 22P02 bytea-cast failure on `"` or `\` in
chat/meeting titles was fixed in `V300__audit_row_hash_utf8.sql` (`#181`).

## Mailbox-less guest admission (#188)

The HTTP adapter accepts live guest user proof after the shared program/route belt.
Its database scope carries the verified user without inventing a mailbox; reducer
membership and guest profile flags still decide reads/writes. Member scope is
unchanged. Guest tests check listing and refusal to create a meeting
through the executable.

The adapter returns a typed Forbidden problem on an entitlement refusal
and calls `audit_app_blocked`. Full audit policy writes one row per refusal.
Lean policy suppresses routine rows. Tests include repeated requests.
An entitlement read failure denies, and audit failure remains best effort.

## Security fix (#378, owner-approved 2026-11-05)
`meeting_get` and `meeting_get_by_slug` return `roomName` and `ownerUserId`
only to the owner, a participant, a bound-channel member or a knocker.
Return `slug` only to a related caller or when resolving that slug.
Unrelated organization members can still see pre-join facts and join by
ID. Check `suite_meet` cases `meet_recorded::get_foreign` and
`meet_recorded::by_slug_foreign`.

## Security fix (#531 F1, owner-approved 2026-11-06)
`meeting_get_projection` applies the same relationship check to
`chatChannelId` and `calendarEventId`. `chatChannelMember` is unchanged.
Sequential meeting IDs remain enumerable under the gateway rate limit.
Check `suite_misc` case
`secfix8::meeting_projection_hides_channel_and_event_ids_from_unrelated_callers`.

## Wave 1.8 capability and SQL-contract cutover (#546c)
- All 54 SQL statements live as static `SqlContract` constants in `src/sql.rs` and are exported via `setjoin_meet::SQL_CONTRACTS` (zero raw SQL literals or `format!` SQL outside `src/sql.rs`).
- Authenticated reads and mutators accept `factory: &TxFactory` + `user: &UserPrincipal` (`run_user_read_contract`, `run_user_write_contract_pipelined`, `run_user_effect_write`); public feature-flag lookups use `run_public_read_contract` (`SqlScope::AuthPreScope`); the cross-tenant admin recordings registry (`GET /admin/meet/recordings`) uses `AdminPermissionProof` (`drive.view`) via `run_admin_read_contract` (`SqlScope::AdminRead`).
- Unauthenticated `SECURITY DEFINER` lobby/webhook reducers (`PUBLIC_CREATE`, `PUBLIC_POLL`, `PARTICIPANT_EVENT`, `RECORDING_EVENT`) are cataloged in `src/sql.rs` (`SqlScope::WorkerBypass`) and executed from gateway `src/meet.rs` with `setjoin_meet::decode_text0`.

## Supervised reconciliation and RTC (#683)

Explicit `RUST_WORKERS_ON=meet-reconcile` enables the 60-second reconciliation
loop. The host resolves S3 at startup and `WorkerSupervisor` supplies the
verified worker credential and shutdown signal. `MeetWorkerStore` exposes
typed queries and transitions. `MeetObjectStore` exposes only recording
operations. Neither interface grants a general database handle.

The [LiveKit adapter](src/livekit.rs) caps decoded Twirp and ASR status
responses at 4 MiB. HTTP 206, Content-Range, truncated JSON, duplicate keys,
ambiguous identifiers, bad entries and incomplete lists invalidate the
snapshot. A LiveKit ProtoJSON `{}` represents an empty repeated field.
ASR must send an explicit `rooms` array. Missing ASR configuration or a
failed status lookup leaves captions and sidecar sessions alone.

Observe stale meetings before ListRooms and caption generations before
ASR Status. A complete empty snapshot permits a [conditional worker
transaction](../../../../sql/DOX.md#meet-reconciliation). A newer
admission, live local capture lease or restarted caption session survives.
Breakout absence needs two complete observations of the same participant
version. A lookup failure preserves the first observation for retry.
Discard process-local observations on restart.

Recording, staging and semantic cleanup continue when meeting creation is
disabled. Lookup failure leaves a vanished egress pending. Only confirmed
absence permits a missing-object failure. Ingest verifies exact ranges up
to 4 MiB before promotion. A short or oversized read retains staging for
retry. Failed eviction of an ended room is retried while the room is live.

The host applies its guest gate before the SFU proxy. The domain retains
request path handling, forwarding headers, transport gzip and bidirectional
upgrades. Either end closing terminates the tunnel.

Run `cargo test --locked -p setjoin-meet` for injected reconciliation, signed
webhooks and adapter tests. The gateway checks `suite_meet`, the four Meet
dispatch binaries, `suite_serial_rtc` and `suite_misc` worker cases on
disposable PG17 databases. The [reconciliation tests](../../../bins/setjoind/tests/meet_worker_recorded.rs)
use the worker login and local LiveKit, ASR and S3 peers. They check signed
room grants, per-user notifications, precise state transitions, actual object
bytes and the resulting Drive version and chunk manifest.
The [race cases](../../../bins/setjoind/tests/meet_worker/races.rs) check
actual lock waits, a rolled-back join, competing lobby decisions, lease
renewal, a caption restart and a delayed room-start event. The mounted
`meet_b_recorded::rec_start` cases check the failed bind, HTTP response,
peer call and notifications together.
