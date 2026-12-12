# Meet and RTC (F13, #285–#288)

`setjoin-meet` owns HTTP in `src/http/`, the SFU signal proxy in `src/rtc.rs`,
LiveKit and Egress in `src/livekit.rs` and reconciliation in `src/worker.rs`.
The gateway injects the verified member and its `TxFactory`. Public lobby
and webhook routes have a narrow `PublicMeetExecutor`. External services
hold no authoritative state. Tests use loopback fakes and the frozen Go corpus.

## Disjoint inventory slices (all 51 F13 registrations)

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

`inventory_guard::meet_slice_ownership_is_exhaustive_and_disjoint` pins 7/12/17/15
and the exact golden keys. The `/rtc` SFU signal proxy stays at its registration
path; every other gateway-listener F13 entry mounts at `/api`.

## Golden routes (#285)

Gate order matches Go: shared authz (native terminal errors, #188), `feature.meet` (OFF is 404
without Content-Language), `check_user_app_entitlement` (native denial plus Go's independent app_blocked
audit), then LiveKit configured (`LIVEKIT_API_KEY`, `_SECRET`, `_URL`;
else the 503 service-unavailable problem), then the handler. The verified user is the
only identity; `p_user_id` and the transaction-local user GUC come from it, never from
the body, path or query. Reads use READ ONLY scoped transactions; the four mutators
call the existing `meeting_*` reducers through `run_receipted_command` with family
`F13` (`$1` mailbox, `$2` actor, `$3` operation). An unacknowledged COMMIT returns 503
plus `X-Operation-ID`. No reducer is added or changed.

Body decoding mirrors `httputil.DecodeJSON`: one JSON value, 1 MiB cap, every failure
including the cap is 400 `invalid JSON` (case-insensitive keys, last duplicate wins,
null leaves a zero value, timestamps strict RFC 3339).

Tests: `cargo test -p setjoind --test suite_meet` (HTTP, committed rows, audits and
notifications against Go recordings in `tests/conformance/meet`), `--test meet_dispatch`
(executable mount, global and inventory kill switches).

## Qualification (#285)

The seven routes default ON/local-rust. `meet_recorded` replays 43 frozen-Go cases
(HTTP, committed rows, chat and core audits with independent chain verification,
`meet:`/`chat:` notifications) plus per-route changed-status mutants, planted SQL
mutants (no audit on create; no notify, double `change_seq` bump and no tenant filter
on lock) and both COMMIT-loss cuts. `meet_dispatch` runs the real executable
against native routes and invalid listener settings, unconfigured LiveKit
and entitlement denial (#188). Public verification keys are shared
with identity (#112/#114); guest admission uses the shared program/route belt
and mailbox-less user proof (#188).

Recording: set `GOFREE_RECORD_GO_BINARY` and `GOFREE_GO_SOURCE`; the Go oracle gets
`LIVEKIT_*` through `go_oracle::start_named_with_env`. Cases and branch map:
[CASES](../../../tests/conformance/meet/CASES.md), [COVERAGE](../../../tests/conformance/meet/COVERAGE.md).
No accepted divergences.

## Sub-router-a (#286)

The twelve `sub-router-a` routes default ON. The LiveKit adapter in
`src/livekit.rs` handles HS256 join tokens (the sole grant
builder; `u:` identities capped at 60 s, `canUpdateOwnMetadata` pinned false),
JSON twirp calls to RoomService/Egress (`CreateRoom`, `RemoveParticipant`,
`DeleteRoom`, `StopEgress`) and webhook verification. A peripheral call only
follows a committed reducer result and its failure is reported (502), never
rolled back. Authenticated routes keep the gate order above; `join`, `kick`,
`end`, `knock`, `requests/{reqId}` and the four `breakouts` routes call the
existing reducers through `run_receipted_command` (family `F13`); `join` runs
`meeting_join` then `meeting_get` as two statements of one receipted transaction
(`run_receipted_effect`: `meeting_get` is STABLE and would not see the join in one
statement), `end` and `knock` read their
follow-up rows in separate scoped reads exactly as Go does.

Unauthenticated: the guest lobby (`public/meet/{slug}/join-request` POST/GET) and
`POST /meet/webhook` have no caller identity; the SECURITY DEFINER reducers
self-scope by slug/secret and run as one autocommit statement (`exec.read`, no
receipt, no mailbox). Lobby gates: `feature.meet`, then `meet.guest_access` (create
only); no LiveKit gate. Poll strips `grant`, mints inside a per-process 15 minute
window (second layer; the reducer fence is the first) and sorts keys as Go's map
encoder does. Webhook: 1 MiB cap (413), bad/absent/expired token or digest (401), malformed
JSON/protojson body including duplicate fields (400, #176), unknown events and non-UUID rooms
(200). `DeleteRoom` signs with room-scoped `roomAdmin` instead of `roomCreate` (#176). Egress info is projected to the fields the reducer reads (status, error,
file size/duration), omitting protojson defaults.

Tests: `--test suite_meet`, module `meet_a_recorded` (frozen-Go goldens with fake LiveKit/Egress: every
SFU call is part of the observation; changed-status, silent-SFU and no-tenant-filter
mutants; COMMIT-loss for kick), `--test meet_a_dispatch` (executable, both kill
switches). Accepted gap, not golden-observable: protojson validates every field of
`WebhookEvent`; Rust validates only the consumed ones (a signed body with a
malformed sibling field is 200, Go answers 401).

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

Every write is one receipted reducer call (`run_receipted_command`, family `F13`); a
peripheral (Egress start/stop, ASR start/stop) only follows the committed fact.
Recording start is reducer, room lookup, Egress `StartRoomCompositeEgress`, then
`meeting_recording_bind_egress` (a failed or busy start binds `p_ok=false`, so the banner
rolls back); captions start rolls the flag back the same way. The staging key
`meet-egress/<id>-<room>.mp4` and the S3 sink (`S3_*`, preserving any existing `http://` or
`https://` scheme on `S3_ENDPOINT` without double-prepending, #178) are server-composed.
`pagePresentation` validates `pageIndex` against `0..500` up front so huge values answer
`422` (`BZ276`) instead of hitting SQL int4 overflow `500` (#178). Presentation responses are the committed fact plus the
versioned `t:"presentation"` frame, omitted when Go's encoder would refuse it (14000
bytes, page range, annotation reference shape). The checkpoint read keeps Go's
per-process 5/s burst-2 budget (429 with a 1-30 s `Retry-After`).

Tests: `--test suite_meet`, module `meet_b_recorded` (frozen-Go goldens with fake LiveKit/Egress and a fake
ASR bot; changed-status, silent-peripheral and no-tenant-filter mutants; COMMIT-loss for
the four start/stop reducers and prepare), `--test meet_b_dispatch` (executable, both
kill switches). Recorded Go facts: host/cohost bypass the generation fence on degrade,
recover, end and presenter; a non-participant sees `404` (anti-oracle), a plain member
`403`. Post-parity fixes (#176/#178) are SHA-256-pinned in `tests/conformance/meet/divergences.json`.

## Sub-router-c (#288)

Seven of the fifteen `sub-router-c` entries default ON: the four local-capture POSTs
(`local/lease`, `{rid}/heartbeat|stop|register`), the semantic `package` and `replay`
reads and `GET /admin/meet/recordings`. The four asrbot-listener routes belong to the separate
asrbot binary. The gateway owns catchalls and the Meet crate owns RTC.

`src/http/c.rs` implements this slice. Local capture: all four are new intent
behind `feature.meet_local_recording` (OFF is a plain 404 before the path parses); the
two reads are never flag-gated. Lease, heartbeat and stop are one receipted reducer call
each (`meeting_local_capture_lease_*`, family `F13`); register validates the descriptor
exactly as Go does before the reducer (typed decode with folded keys and merged nested
objects, `MediaSegment.Validate` messages, recomputed coverage, then the canonical-JSON
sha256 seal: keys sorted, number literals verbatim, `integrityDigest` cleared to null)
and hands the reducer the received bytes. Descriptor refusals are the 403
`local-package-not-admitted` problem; a >1 MiB body is Go's 413. No peripheral is called.

Registry: it sits behind adminLimit and `drive.view` only (no `feature.meet`, entitlement
or LiveKit gate). A denial writes the `console.denied` audit row and answers the bare 403;
the authenticated admin read uses `TxFactory` with a `drive.view` proof and the host’s
dedicated worker credential. It reads at most 200 rows newest first across tenants, and `meet_recordings_list` is audited best effort after the read (a
failed audit never changes the 200). Timestamps are UTC `Z` (frozen Go formats in its
process zone; every deployment runs UTC). Query pairs follow `url.Values.Get`.

Tests: `--test suite_meet`, module `meet_c_recorded` (frozen-Go goldens, changed-status mutants for all seven
routes, no-tenant-filter shadow-schema mutants for the six user routes, a no-audit mutant
for the registry, COMMIT-loss for the four reducers), `--test meet_c_dispatch`
(executable, both kill switches). Go quirks mirrored: a plain member's lease is 404 (row
security), and heartbeat/stop/package for an unknown or foreign lease or recording are 409
(class conflict on BZ282/BZ278). The legacy 22P02 bytea-cast failure on `"` or `\` in
chat/meeting titles was fixed in `V300__audit_row_hash_utf8.sql` (`#181`).

## Mailbox-less guest admission (#188)

The HTTP adapter accepts live guest user proof after the shared program/route belt.
Its database scope carries the verified user without inventing a mailbox; reducer
membership and guest profile flags still decide reads/writes. Member scope is
unchanged. The shared guest-domain corpus records list success and guest-create
refusal through the executable with Go absent.

Meet entitlement-denial parity (#188): the adapter returns Go's typed Forbidden
problem and calls the existing one-statement `audit_app_blocked` helper. Full
audit policy writes one row per refusal; lean suppresses routine rows, as Go does.
The twelve-case shared corpus includes list/create/get and repeated requests.
An entitlement read failure denies, and audit failure remains best effort.

## Security fix (#378, owner-approved 2026-11-05)
`meeting_get`/`meeting_get_by_slug` (`reducers/meeting_read.sql`) return `roomName` and `ownerUserId` only to a caller related to the meeting (owner, participant, bound-channel member or knocker; `meeting_guest_read_allowed`), and `slug` only when related or resolved by that slug. Join stays org-open by id (ratified); an unrelated caller still gets the pre-join facts. Goldens `get-foreign` and `by_slug-foreign` re-baselined; mutant `sql:meeting-read-org-wide`.

## Security fix (#531 F1, owner-approved 2026-11-06)
`meeting_get_projection` also returns `chatChannelId` and `calendarEventId` only to a related caller (same rule as `roomName`/`ownerUserId`); `chatChannelMember` is unchanged. Meeting ids are sequential, so join-by-id stays enumerable: accepted risk, bounded by the gateway rate limit. Test `bins/setjoind/tests/secfix8.rs`, mutant `sql:meet-ids-unrelated`.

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
