# Rust source workspace — canonical server reference & qualification log

The [setjoind host](bins/setjoind/DOX.md) runs HTTP, auth, protocol listeners and supervised workers. PL/pgSQL reducers remain the business authority. [ARCH-031](../docs/adr/ARCH-031-go-is-deleted.md) records Go deletion and [ARCH-037](../docs/adr/ARCH-037-setjoind-modular-monolith-topology.md) describes the runtime topology.

Use the [workspace guide](AGENTS.md) and [ownership index](#workspace-layout-and-crate-ownership)
for current contracts. The [historical qualification](#historical-qualification)
section records the workspace at each ticket's adoption point.

## Rate limits and threat

The front door shares per-IP, epoch-aligned budgets across local and delegated
requests. `BOOKING_WRITE_RATE_LIMIT` defaults to 5 per 15 minutes,
`ADMIN_RATE_LIMIT` to 60 per minute and `AUTH_RATE_LIMIT` to 20 per 15 minutes.
[Edge registrations](crates/edge-contract/DOX.md) declare the middleware,
including explicit routes without a limiter that shadow limited subtrees.
The literal `/api/` mount preserves escaped segment boundaries. Root pin checks
use decoded paths so `/s%65tup/status` shares the `/setup/status` bucket.
Unpinned bare paths reach an API redirect or the SPA.
Additional buckets cover booking read (60/min), guest meeting read
(120/min) and write (20/15 min per IP plus decoded meeting slug), setup
(60/min), telemetry (30/min), and link protection
(60/min). Their `*_RATE_LIMIT` environment overrides retain the same names.
When `SCIM_ENABLED` is true, SCIM registrations use the separate
`SCIM_RATE_LIMIT` bucket (120/min by default). Disabled SCIM requests reach
the root mux. The gateway starts its buckets cold and does not write
`rate_limit_counters`.

Global CSRF checks precede the core budget. Guest containment runs before the
route budget, followed by required session checks. A spent bucket returns 429.
See [terminal admission](bins/setjoind/DOX.md#terminal-shared-admission-406).
The auth authority owns login threat checks. In `setjoind` target `suite_misc`,
[proxy::qualified_auth_process_owns_threat_admission](bins/setjoind/tests/proxy.rs)
checks delegated feed-block, IP-block and allow outcomes.

## Database verification prerequisites

Use the [isolated PostgreSQL 17 setup](../docs/guides/TASK_EXECUTION_AND_CLEANUP.md)
with `REQUIRE_DB=1`. On the disposable fixture, use `TEST_DB_DSN` or
`DB_DSN` for fixture ownership and observation, `DB_APP_DSN` for
`setjoin_app`, `DB_DIRECT_DSN` for LISTEN and `DB_WORKER_DSN` for the
separate `setjoin_worker` role. Keep every connection on the same
fixture database. A skip marker fails the lane even if libtest says `ok`.
These test variables do not change the [runtime credentials](AGENTS.md).

## Historical qualification

Coordinator selected this three-member source workspace: contracts, db and domains/recording. Resolver2/edition2021; workspace production compiler target1.97.1. Exact selected workspace and recording adapter were qualified offline with rustc1.97.1 (8bab26f4f).18 adapter tests passed. Existing retained contracts/db manifests and sources remain byte-identical; their workspace.package inheritance is preserved. This is a new bounded engineering allocation, not the recovered original first-start allocation or completion of the broader foundation package list.

The recording package uses retained typed PublishRecording/ReferenceState contracts and a recording-specific transaction wrapper. It does not call the mail lifecycle's hard-pinned accepted_contract. Trusted store/transaction/verifier/observer implementations remain injected. There is no gateway, startup wiring, real DB driver, capture, network, content deletion or authority-transfer integration in this workspace. See crates/domains/recording/DOX.md for exact methods and production gates.

Historical exclusion note (retired in `#757`, `ARCH-041` Wave 1): the separate `tools/schema-simulation` workspace was deleted in `#757` so the server workspace builds under one uniform Rust `1.97.1` toolchain policy.

Ownership: coordinator owns root/workspace plus retained contracts/db source adoption; meeting owner01a1452f-fafb-772c-977b-b0dcdc28002a owns the recording source. No shared concurrent writes. Retained inputs,18 named outcomes, compiler, staged source hashes and cleanup bind to task-4/RP11-S02-RECORDING-ADAPTER-EVIDENCE-03/SOURCE-BINDINGS.json SHA b1751dd0668e47b8704a4d314b978b9fbe989d7487ca040187b697b59a525ec1. Coordinator integration manifest/rollback evidence is task-2/setjoin-coordination/RUST-WORKSPACE-BINDING-01/integration-01.

Real driver/schema/roles/current entitlement, trusted content/observer implementations, membership/ACL/holds/retention/GC, media stop/cancellation, C01-C03/SYS-05 and runtime adoption remain unqualified. Offline trusted-fixture tests establish this source contract only. No whole RP11-S02 or RP04/RP05 completion follows.

Addendum (#213, 2026-10-29; updated `#758`): the workspace gained a fourth member, `crates/pg` (`setjoin-pg`), the scoped PostgreSQL executor over `tokio-postgres` 0.7.18 + `SetjoinPool` (`deadpool`; `deadpool-postgres` retired in `#758`). It is the only real DB driver in the workspace and is not wired into any gateway, startup path or deployment; the recording statement above about "no real DB driver" covers the recording package only. Contract: `crates/pg/src/lib.rs`.

Ticket #212 (spec #209) adds a fifth member, tests/conformance (setjoin-conformance): the mark-read parity oracle against the current reducer, run against PostgreSQL 17 with the scripts/load-test-schema.sh schema. It links tokio-postgres for test fixtures and observation only (same versions as setjoin-pg); the oracle deliberately does not depend on setjoin-pg, so it stays independent of the Rust command it will judge.

Ticket #214 (spec #209) adds a sixth member, crates/domains/jmap (setjoin-jmap): the Rust `SetMessageSeen` command (`set_message_seen`) on setjoin-pg — one scoped transaction with the reducer's `$seen` effects plus the Go call site's `email_set` actor audit row, committed atomically; a no-op read writes only the audit row (owner decision 2026-10-29, #219). Since #224 (owner direction 2026-10-29) the transaction body is one `jmap_email_set_update` call plus the audit row, replacing the hand-written per-statement SQL whose unnamed statements on the `received_at`-partitioned tables were re-planned every call. It adds no runtime dependency of its own (the driver comes through setjoin-pg); its DB tests dev-depend on setjoin-conformance for the gate and fixtures. The conformance crate links setjoin-jmap/setjoin-pg in `tests/` only. Not wired into any gateway or flag; the reducer stays the writer. Contract: `crates/domains/jmap/src/set_seen.rs`.

The first Rust front door in #220 proxied requests to Go. [ARCH-027](../docs/adr/ARCH-027-rust-front-door-gateway.md) records the original handoff. The `setjoin-gateway` package and library were retired in #685. `bins/setjoind/src/router.rs` owns dispatch and `bins/setjoind/src/runtime/routes.rs` composes the registered adapters.

Historical pilot provenance (#215/#216; superseded by JMAP1 #315): the
following paragraphs describe the original flags. Current native command
admission ignores both flags; #405 also supersedes the historical security-toggle
forwarding with [native runtime gates](bins/setjoind/runtime-access.DOX.md).
Configured SM2 (`smx`/`hybrid`) and Drive-native (`mailserver-drive-native-1`, Drive surface + `scp == "drive"`) verification is shared authz authority (`#331`, `#758`); `HS256` user session JWTs (`authserver-hmac-1`) are retired.

Ticket #215 (spec #209) adds the gateway's first route, `mark_read` (`MarkReadRoute`; renamed `crates/domains/jmap/src/http/`, `JmapRoute`, in the RP07 review-fix pass): webmail mark-read served by `setjoin_jmap::set_message_seen` behind the default-OFF toggle `feature.rust_mark_read` (shared/toggle registry, projection V274; read only by the gateway, per request, with the unmirrored security toggles). It serves a `POST /jmap` only when the body is exactly one `Email/set` `{"keywords":{"$seen":b}}` update and every Go precondition it mirrors holds; otherwise the unmodified request is forwarded and Go authenticates and answers as today, so a request Go would reject is rejected by Go. Mirrored: the Go CSRF check, ES256 verification against `AUTHSERVER_JWKS_URL` with the Go JWKS cache rules (5 min TTL, 30 s refresh floor, serve-stale, fail closed) and claim rules (iss/aud/exp/nbf, `typ` access, no `scp`), the `CORE_RATE_LIMIT` budget (per process), the guest belt, the session denylist predicate, the primary-mailbox `accountId` rule and `mailbox_lifecycle_access_allowed`, the pre-dispatch `sessionState`, and the Go response bytes and headers. Not mirrored (route defers while ON): `feature.cae_runtime`, `feature.device_trust_enforcement`, `feature.conditional_access`/`feature.device_lockdown`. Configured SM2/Drive-native verification runs natively (`#331`/`#333`/`#406`/`#758`), while `HS256` user session JWTs are rejected; the terminal admission/profile corpora are in `bins/setjoind/tests/authz_defer_recorded.rs`. `setjoin-pg` gains `ScopedExecutor::read` (one admitted autocommit `SELECT`, for those pre-command reads); `SeenEffect` variants now carry the mailbox email state so the reply can report `oldState`/`newState`. Contract: `crates/domains/jmap/src/http/mod.rs`.

Ticket #216 (spec #209) adds the second command on the same `POST /jmap` route: the webmail inbox list, `Email/query` served by `setjoin_jmap::query_email_list` behind its own default-OFF toggle `feature.rust_inbox_list` (shared/toggle registry, projection V275; read only by the gateway). Owned request shape (`crates/domains/jmap/src/http/list.rs`): one `Email/query` with `accountId`, `filter` = `inMailbox` plus optional `focus` and `hasKeyword` `$seen`/`$unseen`, optional `receivedAt` sort, `position` (0..=i32::MAX) and `limit` (clamped as Go clamps it); anything else (search filters, other sorts, `anchor`, back-referenced `Email/get`, several calls) is forwarded. The two shapes never overlap; each checks its own flag, then the same mirrored precondition chain runs. The read is one static parameterised SELECT in a `READ ONLY` transaction scoped to the verified mailbox (`setjoin-pg` gains `ScopedExecutor::read_scoped`), so it cannot mark anything read, bump state, journal, audit or notify; any read failure forwards to Go. The reply is Go's bytes: the reducer JSONB compacted in PostgreSQL key order. `Email/get` (the rows' keywords) is not ported: in Go it writes an `email_get` audit row and decrypts S/MIME on read. Parity: `tests/conformance` `email_list` (13 cases, reducer and Rust; #223 added the total order `received_at` then `id`, same direction, on both sides) and gateway DB cases comparing the route's bytes with the reducer-through-Go-encoding bytes. Contract: `crates/domains/jmap/src/email_list.rs`.

Ticket #217 (spec #209) adds `tools/bench-mark-read` (`bench-mark-read`), a separate std-only package with its own `Cargo.lock`, excluded from the workspace and run by `scripts/guards/check-server-rust.sh` as a fourth root. It is the Rust-vs-Go mark-read comparison harness: a keep-alive HTTP/1.1 load driver over a frozen request sequence (each message flipped on every visit, workers own disjoint messages), nearest-rank latency percentiles, `/proc` CPU and RSS sampling of the serving processes, an interruption timeline, and a Go/Rust reply normaliser for parity; `fixture.sql` delivers the 64-message frozen fixture through `deliver()`. Evidence tooling only, never runtime authority, never linked into the gateway. Method and results: `retired-docs:verification/2026-10-29-rp07-rust-vs-go-mark-read.md`.

Ticket #252 renames the pilot `mail` crate to the JMAP family, and gates the workspace on resolved family isolation and cargo-deny licence/source policy. `license-exception-reasons.toml` records a reason for each exception. See [AGENTS.md](AGENTS.md#local-contracts) for the write rule and guard commands.

Ticket #256 extracts the pilot's ES256/JWKS and request-precondition chain into the shared `crates/authz` foundation. Its sealed context exposes verified user and signed claims plus the primary mailbox resolved from that user. `AuthContext::roles()` returns current active governed role-group IDs (not JWT role names), read per request for signed admin tokens with the same expiry and `admin_assignment_active` predicate as Go's `shared/permissions.ResolveAuthority`. A revoked, expired or dormant JIT assignment contributes no role; a failed or timed-out read defers to Go. Signed permissions/scope remain claims, and per-target domain/OU/set reach still needs the family's SQL guards. As CONTEXT.md defines, the mailbox is the mailstore isolation unit; domains are not tenants. Both pilot commands use the chain and preserve deferral to Go. The gateway's `go-auth-responses.json` records full frozen `mailserverd` responses through the Rust front door for expired, wrong-audience, guest and denylisted tokens; the database-backed replay checks status, headers (excluding date and hop-by-hop fields), body and unchanged mailbox, audit and notification effects. See [AGENTS.md](AGENTS.md) for its exact contract and verification.

The gateway's `go-unsupported-tokens.json` contains test-only HS256 and SM2 access tokens minted and verified with frozen `shared/cryptokey` and `shared/jwtutil`; its public key and synthetic HMAC secret permit independent verification. It expires in 2100. The original tests proved whole-request forwarding for these algorithm variants and
unmirrored toggles. Current `jmap_db` retains the unconfigured-key forwarding cases;
#405 gate-ON cases now prove native outcomes with zero proxies.

## Benchmark details

[bench-mark-read](tools/bench-mark-read/) is a standalone package with its
own lockfile outside the Rust workspace. Its std-only HTTP/1.1 driver uses
keep-alive, a fixed request sequence and [fixture](tools/bench-mark-read/fixture.sql).
It reads process CPU and RSS from `/proc`. The Rust guard tests this package
separately. Historical comparison results are recorded under
`retired-docs:verification/2026-10-29-rp07-rust-vs-go-mark-read.md`.

## Shared format vectors

Use the [live inputs](tests/conformance/DOX.md#live-inputs) for signed and
encoded protocol data. Each family checks its own decoded values and errors.

## Verification detail

- Shared authz HTTP tests in `bins/setjoind/tests/jmap_db.rs` cover verified
  identity versus spoofed fields, same-token role revocation, assignment expiry,
  JIT activation/expiry, and the signed non-admin resolution gate.

- [Database bounds](crates/pg/tests/bounds.rs) and [stalled reads](bins/setjoind/tests/stalled_db.rs)
  exercise timeouts and connection disposal. The [query result contract](crates/pg/DOX.md#complete-query-results-760)
  rejects successful prefixes after late row errors or refused commits.
- [JMAP cases](tests/conformance/jmap/README.md) use fresh principals and
  fixtures. Verify request and method errors, exact mailbox effects, audits,
  notifications and operation receipts, including repeated mark-read.
- The [host](bins/setjoind/DOX.md) serves compiled HTTP registrations.
  An unavailable remote identity authority yields 503 on delegated requests.
  The root mux handles unclaimed routes.
- The Rust guard rejects ignored cases, failed tests and required database
  skips. Run its [self-test](#rust-guard-self-test) after changing the guard.

Ticket #257 shares one-statement scoped execution and receipt lookup in `setjoin-pg`; JMAP mark-read uses both. Family statements or reducers supply their own atomic audit and notification effects, and lookups constrain their receipts to current authority. A transaction advisory lock tied to mailbox, actor and operation is acquired with the scope GUC; a lookup waits for it and uses a fresh READ COMMITTED snapshot, so an unresolved transaction cannot appear absent. A lookup failure remains unknown. Callers must generate unique operation IDs and must not blindly replay an unknown command.

- The workspace and `tools/bench-mark-read/` share `rust-version = "1.97.1"` (`#757` unified the toolchain policy). The CI toolchain image
  (`.github/ci/linux-toolchain.Dockerfile`) asserts `RUST_MIN_VERSION=1.97.1` and
  `bash scripts/ci/verify-server-rust-image.sh` runs `check-server-rust.sh` (+ `--self-test`) inside it — executed on amd64 (PASS, 2026-10-29);
  **arm64 NOT_RUN**.

## Native contract checks

The Rust workspace exercises real listeners and reducers against disposable
databases. Test driver names based on historical ticket identifiers may still
appear in JUnit output. Expected status, headers, payloads, persisted rows
and external effects come from the test scenario and the independent seed.
Run [changed coverage](../scripts/ci/report-rust-changed-coverage.py) over
the instrumented shard output. The [fixture guide](tests/conformance/DOX.md)
describes the checks required when adding or changing a route.

## Gateway test coverage

On SIGINT/SIGTERM the gateway closes its listener and allows active HTTP
responses to finish for up to 30 seconds. Idle keep-alive connections are
closed during the drain; streaming responses still running at the deadline
are cut off. Upgraded connections are detached and are not preserved across
process exit. `tests/startup.rs` checks an in-flight response through the
executable and verifies connections queued on an activated listener across a
restart.

- [Proxy tests](bins/setjoind/tests/proxy.rs) exercise forwarded headers,
  identity spoofing, streaming bodies, SSE, WebSockets and unavailable
  peers through a local listener. [JMAP database tests](bins/setjoind/tests/jmap_db.rs)
  cover native command dispatch, mailbox scope, admission, revocation,
  paging and filters. The two retired pilot flags have no effect.
- Keep isolation around shared fixtures. [Approvals](bins/setjoind/tests/approvals.rs),
  [Chat](bins/setjoind/tests/suite_chat.rs) and [Guests](bins/setjoind/tests/guests.rs)
  observe global audit windows, settings or notification channels.
  [Backup tests](bins/mailctl/tests/backup.rs) share a host-wide lock.
- [HTTP lifecycle tests](bins/setjoind/tests/http_lifecycle.rs) verify that
  shutdown closes the listener, lets active responses finish and limits
  the drain to 30 seconds. [First-request tests](bins/setjoind/tests/tls_front/handoff.rs)
  check the shared 500 ms allowance for accepted sockets across TLS, HTTP/1
  and HTTP/2. Packaging owns socket activation.

## Session GUC requirements

- Scoped transactions support configured encryption and protected audit
  keys through the [named foundation allowlist](crates/pg/DOX.md#protected-audit-gucs).
  Values are trusted deployment configuration bound to the verified transaction
  context, never request claims; SET/set_config in command SQL remains refused.

## Manual evidence and image qualification

Two-client convergence, browser journeys, mark-read load tests and recovery
rehearsals each need their own environment and evidence. See the
[verification commands](../docs/guides/VERIFICATION_COMMANDS.md).

## Runtime dependency constraints

- New dependencies land with a committed `Cargo.lock`; every guard run uses
  `--locked`. Do not commit `target/`. Keep `contracts` and `db` driver-free.
  Use the [PostgreSQL foundation](crates/pg/DOX.md) and the
  [family dependency guards](#family-dependency-guards).

## Worker verification

With the database runtime configured, the host refreshes its local session
denylist and protocol-session registry. A later snapshot without a revoked
session cannot reactivate it. Old notifications without expiry use the
31-day fallback. Check active and expired revocations and unchanged database
rows in [workers::session_refresh_closes_only_active_revocations](bins/setjoind/tests/workers.rs)
in `suite_misc`.

The process-local certificate monitor runs at startup and every 24 hours.
Use the [certificate tests](bins/setjoind/tests/cert_monitor.rs) for expiry
thresholds, the earliest chain certificate and cancellation of an in-flight
health insert. [TLS listener tests](bins/setjoind/tests/tls_front.rs) in
`suite_serial_tls` check the chain actually served after the
[HTTPS swap](bins/setjoind/DOX.md#https-runtime-413). If cancellation
or connection draining fails, a sent write may have an unknown outcome.

The Go TLS session-ticket DB rotation worker (`tls-ticket-keys`) and Go session-ticket
wire-interchange bridge (`crates/tls/src/{state,tickets}.rs`, `crates/tls/tests/go_interchange.rs`,
`the former ticket_keys.rs`) were retired in Release N+1 (`#560`). TLS session
resumption is now handled natively in-process by `rustls`'s standard `Ticketer` inside
`setjoin-tls`; a legacy `RUST_WORKERS_ON=tls-ticket-keys` entry is tolerated with a
deprecation log until stripped by `upgrade.sh refresh-gateway-env`.

### Cron handover: per-task locks

Worker-bearing gateways register selected cron tasks with the supervisor's
`ScheduleRunner`. Replicas claim due rows in `worker_schedules` with
`FOR UPDATE SKIP LOCKED`. Fencing tokens protect renewal and completion.
The runner respects per-task advisory locks for rolling handover, renews
active leases, and stops accepting jobs on shutdown. An expired lease allows
another node to recover a job after process loss. Tasks declaring safe release
can hand off earlier during graceful drain. The old `SETJOIN_SCHEDULE_LEASES`
switch has no effect. See the gateway's `cron_handover` and `worker_supervisor`
tests for competing claimants, restart and bounded shutdown.

### Cron catalog (#407)

The [cron catalog](crates/worker-adapters/src/cron_catalog.rs) binds each
statement to its credential. [Task specifications](crates/worker-adapters/src/workers.rs)
define schedules and timeouts. Only `create-monthly-partitions` requires the
schema owner. `refresh-antiphish-contact-graph` uses the worker credential.
Keep owner credentials out of request and worker units.

Receipt pruning uses `prune_rust_operation_receipts(5000)` with a maximum
of 20 batches, a 20-second soft budget and a per-batch statement timeout
of at most 10 seconds. Check scheduling, permissions and contention in
[cron_catalog](bins/setjoind/tests/cron_catalog.rs) in `suite_misc`.
The standalone [cron_catalog_recorded target](bins/setjoind/tests/cron_catalog_recorded.rs)
exercises a deferred poll and a due callback against PostgreSQL. It verifies
the committed domain rows, audit and notifications for the seeded case.

## Conformance and JMAP DB tests

Use the [database roles](#database-verification-prerequisites) above.
The [set_seen_db tests](bins/setjoind/tests/set_seen_db.rs) in `setjoind`
target `suite_misc` check audit effects, rollback on audit failure and
foreign-mailbox refusal. Isolate the trigger on the partitioned audit table.

## Conformance harness contract

For PostgreSQL-backed integrations, see [live response and state assertions](tests/conformance/DOX.md#live-response-and-state-assertions-760).

The `setjoin-conformance` test library provides `db_gate`, `fixture`, `harness`,
`ports`, `dns_fake` and `ldap_fake`. It runs the same independent command checks
against the reducer and the Rust implementation. `SetSeen` covers changes
to `$seen`, including a negative control. `ListEmails` checks the inbox-list
shape of `jmap_email_query` against literal expected pages. The Rust JMAP
command links only into the integration tests. Run `cargo test --locked
-p setjoin-conformance` from this workspace with the database roles above.
See the [JMAP suites](tests/conformance/jmap/README.md) for the HTTP hosts.

Use unnamed typed or simple statements. Commit disposable fixtures and remove
them per case. Suspend triggers only for exact append-only audit row cleanup
inside its transaction. The fixture crate never ships in the gateway.

## Retired pilot and schema-simulation workspaces (#757)

`pilot/` (`setjoin-pilot`) and `tools/schema-simulation/` were retired and deleted in `#757` (`ARCH-041` Wave 1). Only `fuzz/` and `tools/bench-mark-read/` remain outside the main workspace.

## Socket activation

`setjoind` accepts systemd `Accept=no` TCP descriptors beginning at fd 3
when `LISTEN_PID` matches. The host validates all inherited descriptors, marks
them close-on-exec and clears the activation environment. Systemd retains the
listeners across restarts. New connections queue while the old host drains
accepted HTTP requests within its shutdown deadline. The replacement accepts
the queued connections after startup. Existing mail and federation sessions
end with their listeners.

`LISTEN_FDNAMES` identifies up to nine sockets. HTTP uses `http` and `https`,
the dedicated identity listener uses `auth`, and protocols use `imap`, `imaps`,
`smtp`, `smtps`, `submission` and `federation`. The packaged service pins its
eight possible listeners by name and address. Only standalone launches outside
the package catalog accept a single anonymous HTTP socket or a separate auth
descriptor. A mismatched subsystem, retired name or malformed descriptor fails
before readiness. See [host activation](bins/setjoind/DOX.md#contract).

`suite_misc` runs `socket_activation`, `host_launch`, `in_process_boot` and
`cli_and_guards` on parent-owned descriptors. The deployment rehearsal checks
the actual `setjoind.service` and named sockets. See the [installer contract](../deploy/DOX.md).

## Parallel full lane (#550)

`.github/workflows/server-rust-lane.yml` runs the lane on GitHub-hosted runners (no self-hosted
label) on the merge queue's `merge_group` commit (one run per queue entry) and `workflow_dispatch`: always the
full lane including native LLVM coverage, except a queue entry that left the queue while waiting (`mode=gone`, see below).
Merge-queue batching (`queue` job, `scripts/ci/lane-job-gate.py queue-role`; default OFF, enabled by repo variable
`LANE_QUEUE_BATCHING=1` on a ruleset with `grouping_strategy` HEADGREEN): the batch head runs the full lane on its commit,
which contains every earlier entry; an entry with a later queued entry (a queue branch whose commit descends from its
own, found by `git for-each-ref --contains` over a `--depth 6 --filter=tree:0` fetch) waits and runs no lane, polling `ls-remote`
every 60 s after a 120 s settle. A waiter's run stays in progress and its `aggregate` pending. When its branch is gone
it ends `mode=gone`: no job runs, `aggregate` is red with "nothing ran; not a test pass" (cosmetic, the commit is no
longer queued). Exceptions that run the full lane: a late arrival (queued after the head had already decided) runs its own
lane, and a waiter that reaches the CAP (5400 s) runs it too; errors keep the waiter waiting until then. The clock is read
after every git call, and the deadline is checked before EACH git subprocess of the ancestry check, so no subprocess
starts at or after CAP and a waiter returns by CAP + 255 s of worst-case I/O (ls-remote 60 s, init 15 s, cat-file 15 s,
fetch 60 s, for-each-ref 30 s, and up to five run lookups of 15 s each, `QUEUE_POLL_WORST_IO_S`). The fetch depth is `--depth 6`, which is QUEUE_FETCH_DEPTH: the ruleset's
`max_entries_to_build` 5 plus one, so a later entry is at most 5 commits above ours. Shallow history can only HIDE a
descendant, and a hidden one means `head`, which runs our own full lane: a miss is safe. A reported descendant is always
real, because a ref is listed only when our commit is an ancestor of its tip in the fetched graph. A failed command, a
missing own commit (`cat-file -e`) or a passed deadline returns unknown (None), never an empty set. Worst case per entry is SETTLE + CAP + the lane; the queue job
times out at 110 min (6600 s), above CAP + 255 s + 300 s of checkout and setup (5955 s), and `scripts/ci/test-lane-job-gate.py` asserts that. The 255 s is ENFORCED, not assumed: every git call and every API lookup is a child process run by `subprocess.run` with a timeout (`QUEUE_*_TIMEOUT_S`), and the child is killed at that timeout. A per-socket timeout would not do: `urlopen(timeout=)` bounds each blocking socket operation, not the whole response, so a trickling body could outlive the job. A `check_response_timeout`
overrun (360 min) ejects a PR, which fails closed and never merges it. Tests: `python3 scripts/ci/test-lane-job-gate.py`
(git, clock, sleep and the Actions API injected; no network).

Commits on main before a batch's last commit are not tested individually;
the tip is, and the nightly full lane is the backstop. Known: a `gone` run and a rebuilt entry leave red marks on discarded commits.

Why the failed-later check exists (GitHub HEADGREEN behaviour, live pilot 2026-11-17): the queue held #441, #446 and #447.
#447's lane run concluded `failure` at 10:09, but under HEADGREEN GitHub did NOT remove #447 or delete its
`gh-readonly-queue` branch while the earlier entries' checks were pending. #441 and #446 kept seeing #447 as a later
descendant and waited until the CAP (90 min); dequeuing #447 by hand freed them at once. So a later ref whose
server-rust lane run for its merge_group commit is COMPLETED with a conclusion other than `success` no longer counts as
later. `failed_later_from_api` runs one `curl` child per later head sha (`--fail --max-time 12`, under `subprocess.run` with a 15 s hard timeout; headers, token included, on stdin via `-H @-`, never in argv), `GET /repos/{REPO}/actions/workflows/server-rust-lane.yml/runs?event=merge_group&head_sha={sha}&per_page=5`,
and the newest run (max id) decides; the function returns the failed shas with their conclusions. A run that is queued, in
progress or missing keeps the ref later, and `success` does too (GitHub then merges us with it). It is asked on every poll
that has later refs (run states change while the sha set stays the same); the descendant sha-set cache is unchanged. Any
non-zero exit, timeout, JSON or shape error, or a CAP reached before a request, returns unknown, which keeps every later
ref, so the entry waits until CAP and runs its own full lane: fail-safe. Each poll logs one line (`excluded_failed=[ref sha=... conclusion=...]`);
the token is never logged.
Permission: only the `queue` job gets `permissions: { contents: read, actions: read }` at job level (the workflow-level
permissions are unchanged; no other job gains one). `GH_TOKEN: ${{ github.token }}` is passed to the queue step, and it is
used only when `LANE_QUEUE_BATCHING=1` on a `merge_group` event; otherwise the head-at-once path makes no network call.
`scripts/guards/check-test-gate-wiring.sh` pins `actions: read` and the token env in the queue job.
Rollout and rollback (coordinator, not this PR): the ruleset (`rulesets/27288657`, merge_queue `grouping_strategy` and
`max_entries_to_build` 5) and `vars.LANE_QUEUE_BATCHING` change together, back up the ruleset first. Rollback: delete the
variable (`gh variable delete LANE_QUEUE_BATCHING -R setjoin/setjoin`), restore the saved ruleset (`gh api -X PUT
repos/setjoin/setjoin/rulesets/27288657 --input restore.json`), confirm `ALLGREEN`, build 1, merge 5, min 1, wait 10,
timeout 360 on that ruleset, then cancel the in-progress merge_group runs whose `queue` job is still waiting
(`gh run list -w server-rust-lane.yml -e merge_group -s in_progress`, then `gh run cancel <id>`) before requeueing.
A push to `main` runs CACHE REFRESH ONLY
(`plan` output `mode=cache`: `build` saves the instrumented cargo cache; no test,
coverage or guard job; step summary "cache refresh only, no tests"; not a test pass, the queue already tested it).
A nightly `schedule` (`30 2 * * *`, main) runs the full lane plus coverage as the backstop (`mode=full`) and skips
cleanly (`mode=skip`) when main has no commit in the last 26 hours. The rules live in `scripts/ci/lane-job-gate.py` (tests: `python3 scripts/ci/test-lane-job-gate.py`, run by `aggregate` and `pre-ci.sh`). `aggregate` accepts `cache` only on push and
`full`/`skip` only on schedule, and is red on `merge_group`/`workflow_dispatch` unless `mode=full`. Pull
requests run only `pr-precheck.yml` (gate job `aggregate` over `light`: `scripts/ci/quick-check.sh`, changed-package
clippy/`--lib` tests and cheap guards, and `integration`: the `tests/*.rs` targets `scripts/ci/precheck-integration.py`
selects, run by `server-rust-parallel-lane.sh` with `SERVER_RUST_STAGES=workspace` and `SERVER_RUST_NEXTEST_SELECT`,
30-minute cap, see [CI runners](../.github/CI-RUNNERS.md)). The required
`aggregate` job covers both workflows. The concurrency group falls back to
`github.ref` for each queue entry.

Manual dispatch accepts `shards` (1–12, default 8), `jobs` (default 4)
and `filter`. A nonempty nextest filter requests one diagnostic job.
Only a full dispatch can supply a passing full-lane result.

Hosted workspace tests use [pinned live DAV clients](tests/conformance/DOX.md#live-dav-clients).
Install them inside the lane container before requesting either DAV session.
The hosted runner discards the Python environment with the test job.

1. The build creates an instrumented `cargo nextest archive` and an unfiltered
   test list. [Shard planning](../scripts/ci/lane-shard-plan.py) assigns
   each binary and test selector to one shard. CI checks the
   [suite declarations](tests/conformance/DOX.md#suite-declarations-and-child-processes)
   against the compiled groups. The same guide covers child-process profiles.
2. `roots` uses `SERVER_RUST_STAGES=static,roots` for static checks, dependency
   policy, doctests, `bench-mark-read` and the [archive smoke test](../scripts/ci/test-lane-nextest.py).
   Separate jobs run pgTAP and the structural guards.
3. Each shard runs `SERVER_RUST_STAGES=workspace` with the shared archive
   and its generated nextest filter. The planner writes `shard-cargo.txt` next
   to that filter. Only the shard assigned the [schema catalog probe](crates/schema/DOX.md)
   fetches locked Cargo sources for the probe's nested offline builds.
   Keep the checkout and target paths
   consistent across jobs for compiled binary and manifest paths. The
   wrappers isolate databases and gather per-test LLVM profiles. Each shard
   exports JUnit, run identity, completion status and native coverage.
4. [Aggregation](../scripts/ci/merge-lane-shards.py) requires the planned
   tests exactly once in their assigned shards with matching run identity,
   successful libtest and JUnit results and profile evidence. Missing tests,
   unexpected skips, retries and failed jobs fail the gate. The
   [changed-line report](../scripts/ci/report-rust-changed-coverage.py)
   combines shard exports. Merge groups enforce 90% on standard paths and
   95% on critical paths. The `lane-results-<sha>` artifact lasts 30 days.

See [native Rust evidence](../.github/CI-RUNNERS.md#native-rust-evidence)
for the hosted contract and [verification commands](../docs/guides/VERIFICATION_COMMANDS.md)
for local checks.

Images: `.github/workflows/ci-images.yml` (only workflow with `packages: write`, job-scoped; runs on
same-repo pull requests, pushes to `main` and dispatch for `.github/ci/**` changes, never on fork pull
requests; `images.lock` is excluded from its path filter to avoid a digest loop; the lane's `plan`
job fails fast while `images.lock` has `PLACEHOLDER`) builds the lane images, the protocol interop client images
(`scripts/build-interop-images.sh`: `setjoin-interop-imap`, `-smtp`, `-ldap`; tests never build images) and mirrors tag-referenced third-party images to
`ghcr.io/setjoin`, printing `.github/ci/images.lock`; `.github/actions/lane-setup` pulls exactly
those digests (and refuses `PLACEHOLDER` lines). The GHCR packages must be public. Fork pull
requests get a read-only token and no secrets (the lane needs none); caches are saved only from
`main`. Locally: `bash scripts/ci/pre-ci.sh` checks the workflow `run:` blocks.

- **Database isolation.** Each nextest process needs an isolated fixture.
  Shared audit windows, triggers, configuration and seed state can otherwise
  affect unrelated cases. `scripts/nextest-db-wrapper.sh` (experimental
  `wrapper-scripts`) re-points every inherited DSN env var (`TEST_DB_DSN`, `DB_DSN`, `DB_DIRECT_DSN`,
  `DB_APP_DSN`, `DB_WORKER_DSN`, ...) from the base database to an isolated database for each test.
  The [lane profile](.config/nextest.toml) routes integration tests through
  `lane-db`. Register database-backed unit tests by exact binary ID and full
  test name in both `lane-db` and the complementary `lane-cov` filter.
  The [archive smoke test](../scripts/ci/test-lane-nextest.py) pairs database
  cases with in-memory controls from the same modules. Examples include
  [notification listeners](tests/conformance/DOX.md#notification-boundaries),
  [identity results](crates/domains/identity/DOX.md#database-result-decoding)
  and [SMTP routing and submission](crates/protocols/smtp/DOX.md#verification).
  In-memory controls run with the base database closed and without a private
  database.
  In parallel non-quick runs (`LANE_DB_POOL=1`, default), `scripts/ci/server-rust-parallel-lane.sh`
  pre-creates `LANE_JOBS` reusable slot databases (`<prefix>slot_0..N-1`) from the template and
  generates a self-contained SQL reset script (`scripts/ci/lane-db-pool-meta.py`, `$LANE_DB_POOL_META`)
  from `slot_0`. Each nextest invocation acquires an exclusive slot lockdir (`slot_<i>.busy`), runs
  against `<prefix>slot_<i>`, and before releasing the lock runs the single-round-trip reset script
  (terminates lingering backends, verifies a strict catalog + ACL + `pg_db_role_setting` + matview +
  prepared-xact + large-object fingerprint, truncates/clears dirty initially-empty tables and
  throwaway `public.domains` rows, verifies exact row counts and sort-free `(bit_xor, sum)` content
  checksums of every seed table, and restores any shifted sequences). Any non-zero exit, catalog/seed
  drift, or reset error triggers a fail-safe `DROP DATABASE ... WITH (FORCE)` + `CREATE DATABASE ... TEMPLATE` re-clone
  before releasing the slot lock; if all slots are busy or `LANE_DB_POOL=0`, the wrapper falls back
  transparently to a fresh per-test clone (`<prefix><24 hex>`). The template is loaded once by
  `scripts/load-test-schema.sh` (`ALLOW_CONNECTIONS false`); roles are cluster-wide and provisioned
  once with it. The lane sweeps leaked `<prefix><24 hex>` clones and `<prefix>slot_<N>` slots at
  startup and exit; it never touches other databases.
- **Serial groups.** [Host resource analysis](../scripts/ci/server-rust-lane-groups.py)
  groups binaries that share fixed ports, files, Docker names or other host
  resources. Each connected component runs with `max-threads = 1`.
  `--list` shows the groups. Keep the isolation when adding tests.
- **Sequence ranges.** The template starts each sequence at
  `LANE_SEQUENCE_FLOOR` (default 100000) plus a distinct offset.
- **Root container.** `scripts/ci/lane-container.sh` runs each lane step as root in the pinned
  `setjoin-server-rust-lane` image on the host network with the Docker socket, as on the dev host:
  tests bind `:53`/`:80`/`:636`, assert root ownership and start sibling containers. Workspace,
  `$HOME` and `/tmp` are mounted at identical paths; ownership returns to the runner user on exit.
- **Postgres.** `lane-setup` starts the baked `setjoin-lane-pg:17` (pgtap) on a job-owned data
  directory under `$RUNNER_TEMP` with `fsync=off`, `synchronous_commit=off`, `full_page_writes=off`,
  loopback publish and a per-job SCRAM secret (CI only, masked). Tools are pinned by
  `scripts/server-rust-lane-tools.sh` (nextest, cargo-deny, pebble) inside the lane image.

## Go-deletion rehearsal (#141)

The final rehearsal passed with `PENDING = 0`,
`REHEARSAL-FORWARD-SITES = 0`, `MATRIX_HOPS = 0/0` and
`GO_PEER_REFERENCES = 0`. [ARCH-031](../docs/adr/ARCH-031-go-is-deleted.md)
records the deletion of Go and its recording workflow in #142.
[ARCH-041](../docs/adr/ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md)
retired the remaining response comparisons and mutation drivers in #760.
The historical rehearsal and recording procedures remain in Git history.
Use the [native checks](#native-contract-checks) for current verification.

## Rust guard self-test

- `bash scripts/guards/check-server-rust.sh --self-test` — proves the guard fires on a
  throwaway crate. Both run automatically from `scripts/run-guards.sh`.

## Family dependency guards

- Family crates must not depend on another family crate. `python3 scripts/guards/check-rust-family-isolation.py` inspects Cargo's resolved graph, including direct dev/build dependencies, transitive dependencies and local overrides; non-workspace paths are forbidden. Dev-only dependencies of intermediate crates are excluded, as Cargo does not build them for dependants. `cargo deny --locked check` enforces `deny.toml` (licences, sources, bans and RustSec advisories, #388; an advisory `ignore` needs `{ id, reason }`, enforced by the exception guard); MPL-2.0 dependencies must remain unmodified. Record each licence exception's exact crate spec and reason in `license-exception-reasons.toml`; `scripts/guards/check-rust-license-exceptions.py` enforces it. The guards and fixtures run in `scripts/guards/check-server-rust.sh` (Python 3.11+, cargo-deny 0.19.0).

Conformance fixture teardown releases audit/message-partition locks before
atomic mailbox/user/domain deletion, retaining FK cascades and the deferred
primary-mailbox invariant. The pg DB fixture additionally checks UID-ledger
integrity so the standalone CLI's dump/restore does not inherit orphan rows.

## Drive sub-router B (#275)

The [Drive contract](crates/domains/drive/DOX.md#sub-router-b-275) covers the
`/api/drive` mount. `drive_b_dispatch` exercises 28 registrations and the
separate native-token route using the identity signer. `suite_drive` checks
complete request objects, per-ref checkouts, audit, quota and notifications
through the running HTTP adapter and the constrained application role.

The content stream preserves committed status and Content-Length when a
storage read fails. `drive_b_stream_failure` exercises a truncated TCP response.

## Guests F11 (#272)

The [guest domain](crates/domains/guests/DOX.md) owns administration,
submission and lifecycle work. The host composes guest approvals without
linking the domain crates to one another. [Invitation acceptance](tests/conformance/identity-guest-invite/README.md)
runs through Auth and the public gateway. Verify committed rows, rollback,
postcommit mail, notifications and LiveKit calls across both principals.

## Drive sharing and drive-watch (#276)

F14 sharing-watch routes are native. Select the shared notification worker
with `RUST_WORKERS_ON=drive-watch`. See [Drive](crates/domains/drive/DOX.md).

[F10 share link audience](crates/domains/drive/DOX.md#share-link-audience-f10-stage-a-1001)
checks access, owner resends and revocation in memory.
[Webmail Drive operations and sharing](crates/domains/drive/DOX.md#webmail-drive-operations-and-sharing-w13-stage-a-903)
checks selection changes, action reviews and receipts in memory for #903.

## JMAP second command (#216)

The [JMAP domain](crates/domains/jmap/DOX.md) handles `Email/query` and
`Email/set` through the same verified admission chain. The inbox query
checks filters, sorting, position and limit. Return read failures through
the protocol. The retired pilot flags have no effect on routing.

## Problem bodies (#364, #394)

[HTTP wire](crates/http-wire/DOX.md) builds RFC 9457 errors from the
[Edge](crates/edge-contract/DOX.md) `ProblemDetails` type. Use `status_problem`
for a status and public detail, `instance_problem` for a request path, or
`render_problem` for typed errors and extensions. Keep authentication challenges,
method lists, retry advice and operation IDs. Keep JMAP, OAuth and DAV protocol
responses in their own formats. Test the status, headers, decoded fields and
HEAD body suppression. Never expose database diagnostics or credentials.

## Admin identity job workers (#412)

`bulk-role-jobs`, `email-address-policy-jobs`, `identity-operations` and
`identity-transitions` (`crates/worker-adapters/src/admin_job_workers.rs`) are explicitly named
shared-effect workers. `RUST_WORKERS_ON=<name>` selects each independently.
`tests/admin_job_workers_startup.rs` covers activation and refusal.
These jobs run on `DB_WORKER_DSN` with protected audit settings. Keep a
cancelled bulk role job queued on SQLSTATE `57014`. LiveKit eviction requires
the configured API key, secret and service URL. The standalone
[admin_job_workers_recorded target](bins/setjoind/tests/admin_job_workers_recorded.rs)
runs real workers over a seeded database. It checks queue recovery,
committed rows, audits, notifications, diagnostic ZIP entries and LiveKit
calls, including the wait for the eviction horizon. Address policy checks cover
all five primary mailboxes, including the SCIM user. The fixture removes the
former address aliases before restoring the originals and verifies one active
primary claim per mailbox after each reset.

WebAuthn's verification-only RSA advisory scope (#335): [reviewed call surface](crates/domains/identity/WEBAUTHN.md#verification-only-rsa-dependency).

---

## Relocated core server & protocol contracts (from `mailserver/DOX.md`)

<!-- Preserved verbatim from mailserver/DOX.md during #577 top-level layout promotion. -->
<!-- Deployment/installer/native-socket contracts moved to deploy/DOX.md. -->

### Gated domain rails

ARCH-042 §2 retires client-assisted raw MIME re-ingestion. Unsynchronized
rollback of a hypervisor database VM snapshot is unsupported. Use
`mailctl backup` and `mailctl restore` with [setjoin-backup](crates/backup/DOX.md)
or PostgreSQL WAL/PITR coordinated with blobs, configuration and keys.
Rehearse restores in isolation. A created recovery point, a proven restore
and an operator-attested platform snapshot are distinct evidence.

Drive node ACL and access governance is the V184–V193 gated rail. PL/pgSQL owns
closure, exact capabilities, grants/breaks, directory-group generations, epoch
fences, approvals, leases, invalidations, audit and rollback refusal.
The Rust adapter translates requests. Native and Webmail caches consume the opaque invalidation
stream and quarantine revoked bytes. `feature.drive_node_acl_reads`,
`feature.drive_node_acl_writes`, `feature.drive_access_governance`, and
`feature.drive_emergency_access` are all seeded OFF. Integration and operator
contracts live in `docs/guides/DRIVE_ACL_INTEGRATION.md` and
`docs/guides/DRIVE_ACL_OPERATIONS.md`.
Grant and access-request creation require one canonical UUID
`Idempotency-Key` header exactly matching the body; cross-actor reuse is a typed
conflict. Revoke remains authorization-first, then returns a no-write replay only
to the same still-authorized revoker. Inheritance conflicts refresh access and
re-preview impact rather than bypassing the epoch fence.

Mail platform modernization V195–V208 is an OFF-gated rail. `internal/migration`
and IMAP translate immutable-source/checkpoint and membership-UID contracts.
IMAP pre-auth IDLE is refused (`NO [AUTHENTICATIONREQUIRED]`) before any
deadline-clearing path (med-shard3-012 SHIP): unauthenticated sockets stay under
the ordinary slowloris read deadline and cannot pin `tlsutil.LimitListener`
accept slots; authenticated long-lived IDLE accommodation is unchanged.
IMAP checkpoint writers emit canonical `uid`; readers accept the pre-V209
`lastUID` spelling, reject conflicting mixed payloads, and the checkpoint reducer
atomically projects committed UIDs into legacy `resume_cursor.uids`;
every resumable connector now implements the mandatory `SourceSession` seam:
the adapter owns source identity plus provider-native closed page/candidate
serialization, while the orchestrator applies and commits exactly one bounded
page before acknowledging the next read. IMAP uses UID ranges/UIDVALIDITY and [initial read and flagged state](crates/domains/mailboxes/RUNNER_EXCHANGE.md). EWS
durable scopes use stable folder IDs while the reducer atomically dual-projects
legacy display-name delta keys, and M365 retains per-category Graph links;
cancellation interrupts source reads and bounded-joins the producer, while
cross-page replay is reducer-operation-ID authority rather than Go heap state;
`internal/mailboxlifecycle` drains retained-mailbox effects and purge work;
`internal/mailwork` scans SLA state and drains local/signed-webhook plus exact
Task/Chat/Drive action effects;
JMAP exposes reducer-owned work, comments, calm preferences, cohort-safe metrics,
stable shared-draft sessions, collaborator catalogs, and full-access business-
calendar administration. `internal/mailwork` also dispatches authorization-first
daily resets and records real first responses. Admin and protocol gateways must not recreate
lifecycle, purge, source-rebind, notification, analytics, or draft-lease decisions.
See `retired-docs:verification/2026-08-10-mail-platform-modernization.md`.

## 3. Local Contracts

### Startup order (mandatory)

> **Post-Go note (`#142` / `ARCH-031`):** Go `cmd/mailserverd/main.go` was deleted. The canonical Rust boot sequence is owned by `server/crates/boot/DOX.md` and `server/bins/setjoind/DOX.md` (binary `setjoind`). The numbered invariant list below is preserved as the behavioral startup contract.

1. `config.Load()` + encryption key validation
2. Network mode detection (China/Global/Airgap)
3. GeoIP DB download (fail-open)
4. Config atomic pointer + SIGHUP hot-reload goroutine
5. The PgBouncer request pool (`DB_DSN`) verifies the owner-stamped schema generation and exact ordered ledger before binding. The expected version comes from the [embedded catalog](crates/schema/DOX.md). Behind, ahead and invalid ledgers refuse startup.
5a. The [boot preflight](crates/boot/DOX.md#wave-19-release-n1-fail-closed-posture-547) requires a separate `DB_WORKER_DSN` for cross-tenant work. Partition DDL uses the optional `DB_OWNER_DSN` and is skipped on runtime units without that credential. Never `SET ROLE` on a shared pool.
6. Direct connection (`DB_DIRECT_DSN`) — LISTEN/NOTIFY only
7. MinIO/SeaweedFS client init
8. Monthly partition creation (`startup.EnsureMonthlyPartitions`, on the owner pool — new partitions are owner-owned; a thin `SELECT create_monthly_partitions(1)` — the catalog-derived reducer is the ONE owner of the month-partitioned table set, shared with the cron 25th task)
9. Stale multipart abort (`startup.AbortStaleMultiparts`)
10. WORM immutability startup check (`startup.InitWORM`)
11. Secret bootstrap (`startup.BootstrapSecrets`)
12. Feature toggle system (`toggle.New`) — must precede protocol servers
13. LISTEN/NOTIFY dispatcher + `toggle.BindNotifications` config_changed lifecycle. After every direct
    connection reconnect it first restores every LISTEN subscription, then
    reloads every registered authoritative cache before resuming notification
    service; PostgreSQL does not replay notifications missed during an outage.
    Any refresher failure closes the new connection and retries with backoff.
    Feature toggles enter their per-key conservative failure posture, and the
    authentication chain retains only signed bearer verification until a
    complete auth-method snapshot succeeds. Its process-lifetime
    `config_changed` handler is durable: an initial LISTEN failure retains the
    handler for reconnect replay, while request-scoped subscriptions keep the
    ordinary remove-on-failure contract. The shared binder performs the
    readiness-critical post-LISTEN reload and unregisters its notify/reconnect
    callbacks on cancellation. The gateway observer exposes two independent
    capacity-one signals and fixed context-bound goroutines for identity and
    legacy AD reconciliation: bursts coalesce per effect class while a slow AD
    reload cannot block normalized identity replacement. It does not consume or
    replace other `config_changed` subscribers.
14. Threat interceptor (`threat.New`)
15. Spam trainer goroutine
16. Auth chain (`auth.NewChain`) + threat wiring
17. Handlers constructed. Immediately after the AD/LDAP handlers and
    connector-secret validation, the normalized identity-source runtime
    reconciles active AD/LDAP workers only when `feature.identity_model_v2` is
    ON; remaining handlers follow. `config_changed` gives immediate generation
    replacement and a 30-second catalog poll reads the master toggle and source
    rows in one statement, closing lost-NOTIFY/cache windows and stopping every
    worker when the database master gate is OFF.
    Replacement cancels and joins the old generation; shutdown joins every
    worker.
18. Routes registered on `http.NewServeMux` — app JSON is registered with root-relative literals and served canonically under **`/api`** (the SPA block mounts the API mux via StripPrefix; pinned root surfaces per `scripts/api-pinned-prefixes.txt`; old-path non-GETs 308 to `/api/…` for one release)
19. HTTP/2 server (TLS via autocert or static cert; h2c in dev mode)
   In redirect mode, port 80 always targets the configured `HOSTNAME`; request-owned `Host` is never reflected into `Location`.
20. Protocol servers: SMTP inbound (`:25`), SMTP submission (`:587`), IMAP (`:143`/`:993`), LDAP GAL (`:389`/`:636`) — each gated by feature toggle
21. On SIGTERM, disable HTTP keep-alives and signal the overseer worker with
    SIGUSR2 before `http.Server.Shutdown`. Overseer releases inherited
    listeners only on its restart signal; omitting this step deadlocks
    listener teardown until `TimeoutStopSec`. A normal systemd restart must log
    `gateway stopped cleanly`; the outer 35-second bound is defense in depth,
    not the expected path.

`RUST_WORKERS_ON` lists named workers enabled by the host. Worker startup
validates credentials, selection and required settings before readiness. Local
configuration caches and mandatory shutdown follow their owning subsystem.
See [worker ownership](bins/setjoind/DOX.md#http-and-worker-contracts).

Cron's scheduler is `cron`; each task is independently switchable as
`cron:<AllTasks Name>` (for example `cron:scan-due-reminders`). `user-risk` is a
separate loop. The supervisor settles selected workers before the host exits.
[Worker supervision](../scripts/guards/check-worker-supervisor.sh) guards against new unsupervised worker database constructors.

`pushjobs.NewWorker` is constructed once and then configured with the worker
pool, MinIO bucket, `noreply@<cfg.Hostname>`, `SetJoin`, and
`https://<cfg.Hostname>`. Its third Guest G1 leg drains
`guest_notification_intents` and reaps sent/stale rows unconditionally; the
guest feature toggle gates enqueue only, never residue drain. Each guest batch
uses a transaction-scoped advisory lock; the bounded mail phase keeps its
`outbound_queue` insert and intent stamp in that same transaction, preserving
atomicity through transaction-mode PgBouncer.

Guest G1 member invitations add `POST /api/me/guest-invites` to the authenticated
user surface. The handler requires both `feature.guest_accounts` and
`approval.guest_invite`, creates a `guest.invite` approval on the worker pool,
and performs the RLS-scoped visibility lookup before any worker-side decision.
On approval, decision + guest provisioning + SHA-256-only invite creation commit
in one worker transaction; the raw 256-bit token is emailed only after commit.

Guest G2a adds the admin management API behind an outer
`feature.guest_accounts` 404 gate, before audited `guests.view`/`guests.manage`
permission middleware. It exposes guest list/detail/lifecycle/profile assignment
and guest-profile CRUD, while `POST /api/admin/guests` creates new guests and
accepts an optional profile. Lifecycle writes
still route through the database-owned `guest_set_status` authority, which
independently requires persisted `guests.manage` before target lookup and keeps
host-domain reach in both the locked read and final mutation.

Guest G2b routes Chat, Drive, and Meet through a user-id entitlement checker
after each feature toggle's 404 gate. Mailbox-less guests therefore share the
same authoritative reducer as members; missing guest rows deny, missing member
rows preserve default allow, and capability lookup errors hide every app.

Guest G2c applies the assigned profile at every Chat grant choke. Memberships
snapshot explicit posting policy plus an immutable join-time history floor;
live profile edits update posting only. BZ220 rejects a read-only guest before
any send-side effect, while every member-facing reader applies the floor and
wall-clock join belt. The web console and constrained Chat shell consume only
server-derived entitlement and External/Removed/container fields.

Guest G2d is the release gate. Real independent sessions prove member-add and
disable serialize to either grant-then-delete or disable-then-BZ219, always
with zero membership after disable. The gate is composite: the admin lifecycle
tracer proves the full profile/entitlement/grant/post/lifecycle/re-invite arc,
and an independent Chat integration tracer observes a real `event: chat` SSE
frame. Because guests have no primary mailbox, EventSource
omits only their JMAP state subscriptions and initial StateChange; their
self-scoped revocation and app push channels remain live. The feature toggle
remains seeded OFF after this gate and is enabled only by deployment choice.

Guest G4 splits Drive preview from original-byte authority without exposing a
standalone Drive app. Chat-derived guests are viewers, meeting attendance keeps
its historical role, and only the exact office-PDF preview route is added to
the guest allowlist. Raw content calls the reducer-owned download gate before
version lookup; `allow_download=false` is constant-shaped BZ215. Preview and
raw reads both inherit live Chat attachment/history-floor revocation. Native
Drive-token minting remains denied. Guest viewers cannot upload attachments:
the chunk handler checks the reducer-owned editor requirement before storage,
and the Chat conversations capability hides composer upload/voice controls.

Guest G5 completes lifecycle ownership. `guest_set_status` is still the single
writer for admin disable/enable/extend and system due-expiry; disable/expiry
atomically align `guest_accounts` with `users.enabled`, revoke all sessions,
and snapshot the guest identity against every parent and breakout room belonging
to each ongoing meeting in which it participated. Meet token mint paths take
the guest lifecycle share lock, so no grant can race past that snapshot. The unconditional
`guestlifecycle.Worker` runs an hourly expiry sweep and a 5s durable SFU drain,
retrying even successful/absent removals through the stale-token horizon.
Guest status handlers and reducers acquire the V172 authority fence before any
guest/user row lock; `provision_account` takes the same fence before identity
resolution, so status changes, expiry, and guest reprovision serialize in the
universal advisory-to-row order rather than forming an ABBA deadlock.
Admin guest detail flags sponsor review and offers a same-scope explicit
sponsor/Chat-owner/Drive-owner transfer; attribution and compliance history are
never rewritten. Conditional Access also accepts targetless `guests` scope.

Guest credential recovery adds the explicit
`POST /api/admin/guests/{id}/reinvite` transition. In one worker transaction it
keeps the same identity, freezes sign-in at invited/disabled, revokes sessions,
records `action='reinvite'` SFU eviction intents, and replaces the pending
invite digest. Expired guests require a supplied future expiry; SSO-linked
guest rows fail closed rather than receiving a local-password fallback. The
post-commit fast drain runs before mail queueing, and all authenticated guest
Meet token paths remain fenced until the durable recovery intents complete.

Guest acceptance is limited to the exact unauthenticated `GET`/`POST
`/auth/guest-invite/accept` pair, the exact GET-only
`/auth/password-policy` bootstrap, and the bare-root, GET-only SPA prefix
`/guest-invite/`. The gateway registers all three authserver routes explicitly
so they cannot fall through to the SPA's HTTP-200 HTML response. The authserver
applies its enumeration guard and performs the
invite tombstone, guest activation, and user credential enablement atomically;
all other guest routes remain subject to `guestgate`. A 16-leg integration
tracer is the G1 hard gate across direct/member invites, disclosure, acceptance,
digest authorization, replay, revoke, and toggle-off behavior.

Violating this order causes startup failures (pool not ready, toggles not loaded before protocol init, etc.).

### Key files

| File | Role |
|---|---|
| `sql/reducers/README.md` | Full reducer contract index |
| `sql/dbschema/` | Canonical schema migration files (`V001`–latest; embedded by `server/crates/schema/`) |
| `server/crates/domains/static/assets/openapi.full.yaml` | Static legacy OpenAPI full spec + `api/` ReDoc assets embedded by `server/crates/domains/static/` |
| `webmail/` | SvelteKit SPA and Playwright E2E suite |
| `deploy/` | Systemd unit templates (`setjoind.service` running `setjoind`), `scripts/install.sh`, `scripts/upgrade.sh`, `scripts/setjoin-lifecycle.sh`, monitoring |

### Feature toggle gates

Protocol servers are gated by `feature_toggles` (loaded from DB at startup, updated live via `config_changed` NOTIFY):
The direct listener performs a full atomic reload after reconnect; consumers
that also hold long-lived authority must retain their own bounded database
reconciliation backstop.

| Toggle key | Controls |
|---|---|
| `feature.caldav` | CalDAV bridge (`/caldav/`) |
| `feature.carddav` | CardDAV bridge (`/carddav/`) |
| `feature.smtp_inbound` | SMTP MTA on `:25` |
| `feature.smtp_submission` | SMTP MSA on `:587` |
| `feature.imap` | IMAP4 on `:143` / `:993` |
| `feature.ldap_gal` | Read-only LDAP GAL on `:389` / `:636` |
| `feature.gal_carddav` | Read-only GAL CardDAV collection at `/carddav/gal/` (default ON) |
| `feature.dmarc_reporting` | Aggregate DMARC report receiver |
| `feature.tls_rpt` | TLS-RPT (RFC 8460) report receiver |
| `feature.assist` | AI compose assist + admin ops copilot (default off; provider not yet implemented) |
| `feature.offline_mail` | Native-shell offline mail cache (default OFF; seeded by `V029__offline_mail_toggle.sql`; gated by bridge presence + `caps.offline.allowed` before activating UI) |
| `device_telemetry` | Privacy-first device telemetry endpoint |

### Auth priority chain (gateway layer)

The [Edge catalog](crates/edge-contract/DOX.md) assigns public auth routes.
The host dispatches to the in-process or remote Rust authority. Unknown
OAuth and authorization paths cannot expose internal auth endpoints.
DAV and Drive also support their own Basic and Negotiate admission.

First-party sessions use ES256, opt-in ES384 or the configured SM2 profile.
HS256 user sessions are rejected. The separate Drive-native HMAC profile
requires its dedicated key ID, Drive scope and explicit admission. See
[key custody](crates/authz/DOX.md#first-party-key-custody-sm2-and-drive-native-jwts-331-758).

### Database security (enforced)

Follow [R1–R4](../docs/standards/DATABASE_SECURITY.md). Use the verified
identity for reads and inserts. Repeat ownership in each update and
delete. Scope every reducer statement by the appropriate account slot,
using `mailbox_id` for mailbox data (ARCH-003). Apply the required
PostgreSQL policies and test isolation under `setjoin_app`. See the
[ownership and RLS checks](../docs/standards/DATABASE_SECURITY.md#audit-commands).

### Account-scope currency (ARCH-003)

The account-slot argument every reducer receives is ALWAYS a **mailbox id** (the caller's PRIMARY mailbox), never a `users.id` — `users.id` and `mailboxes.id` are independent BIGSERIAL sequences and `mailboxes.user_id` is nullable, so confusing them matches the wrong row (or zero rows) and fails silently. In the canonical Rust server (`server/`), primary-mailbox resolution is centralized in `setjoin-authz` and `server/crates/domains/jmap/src/http/account.rs` (superseding the deleted Go `shared/identity` package).

- `identity.ResolvePrimaryMailbox(ctx, q, userID)` — the canonical primary-mailbox lookup (gateway-wide; ~46 former inline copies routed here). Returns `identity.ErrNoPrimaryMailbox` (wrapping `pgx.ErrNoRows`) when there is no primary.
- `identity.ValidateAccountID(ctx, q, reqMailboxID, userID)` — true iff `reqMailboxID` is the user's primary mailbox. JMAP `parseAccountID` (`internal/jmap/handler.go`) is the thin gateway wrapper around this: it returns the resolved `int64` + the JMAP `accountNotFound` error, and preserves the nil-pool unit-test fallback (compares against `userID`, no DB call). The `*pgxpool.Pool` satisfies `identity.Querier`.
- NOT routed (behavior-preserving, out of scope): in-statement `mailbox_id IN (SELECT … WHERE user_id=$N)` ownership subqueries (R3 — splitting would open a TOCTOU window), multi-column mailbox selects, the address-by-email lookup (`WHERE email=$1`), and the CalDAV primary-or-any `UNION ALL` fallback. The address-union predicate (`resolve_identity`) is Concern B and stays as the two guarded twins.
- The ADR-003 guard (`scripts/guards/check-account-scope.sh`, wired into `scripts/test.sh`) keeps the currency rule un-writable in reducers.

---

## 4. Features / Capabilities

### 4.1 Protocol layer

**SMTP — inbound MTA (`:25`, `internal/smtp/inbound.go`)**
- Receive inbound SMTP with STARTTLS (RFC 5321 + RFC 3207)
- Implicit TLS on `:465` when `smtp.inbound_tls_addr` set
- Per-IP and per-user connection limits (`smtp.inbound_max_conns`, `smtp.per_user_max_conns`)
- Large-message spool-to-disk before pipeline processing
- Greylisting
- RBL/DNSBL checking
- SPF verification (`spf.go`)
- DKIM verification + ARC chain (`arc.go`)
- DMARC enforcement + aggregate report receiver (`dmarc_report.go`)
- Anti-spam scoring: per-user FTRL ML model (`antispam.go`, `spam/` package), plus the `shared/spam` deterministic-detector suite (arch review #A5) wired ADDITIVELY via `ml_detectors.go`'s `applyMLDetectorSignal` — sender-mismatch, forged-recipients, mixed-charset, fake-HTML — behind `feature.spam_ml_detectors` (DEFAULT OFF, V137); off, scoring is byte-for-byte unchanged. The rest of `shared/spam` (OSB tokenizer / multi-class FTRL / composite YAML rules / phishing-template hash / image hash / spamtrap) stays unwired — each needs infra (attachment-byte extraction, a template/hash feed, a trained model store, a rule config file) not yet built. See `internal/AGENTS.md` "Spam scoring" + `docs/design/mail/archive/spam-enhancement.md`.
- ClamAV antivirus (`clamav.go`)
- Milter protocol integration — external filter appliance (SpamAssassin, etc.)
- Attachment behavioral sandbox via CAPE (`sandbox.go`)
- Anti-phishing: display-name spoofing, lookalike domains, contact-trust checks (`antiphish*.go`)
- DLP policy enforcement inline on inbound (`pipeline_deliver_store.go`)
- Link protection — URL rewriting to `/link-protect` click handler (`link_protect.go`)
- Journal-on-delivery (BCC archive) via `journal_if_policy_matches` reducer
- Retention tagging at delivery via `tag_retention` reducer
- Vacation auto-reply + distribution group expansion in `deliver` reducer

**SMTP — submission MSA (`:587`, `internal/smtp/submission.go`)**
- AUTH PLAIN / LOGIN over STARTTLS (RFC 6409)
- Per-user send quota enforcement in `send` reducer
- DLP check, send-as delegation, auto-BCC, signature injection (all in `send` reducer)
- App-password authentication for mail clients (no TOTP bypass)
- DANE/MTA-STS outbound policy enforcement (`dane.go`, `mtasts.go`, `tls_policy.go`)
- DSN generation for bounces (async, in the `scheduled_action_dsn` reducer — the `dsn` scheduled-action handler; the synchronous Go `dsn.go` was retired in WAVE 9)
- TLS-RPT aggregate report submission (`tlsrpt.go`)
- Outbound DKIM signing (`pipeline_modify_dkim.go`)
- Spool-to-disk for large messages before queuing

**IMAP4rev2 (`:143`/`:993`, `internal/imap/`)**
- Full IMAP4rev2 (RFC 9051): LOGIN, SELECT, FETCH, STORE, SEARCH, APPEND, EXPUNGE, IDLE, UID commands
- STARTTLS on `:143`; implicit TLS on `:993` (default when the shared TLS certificate is configured). Pre-TLS capability includes `STARTTLS LOGINDISABLED`; both `LOGIN` and `AUTHENTICATE` fail with `PRIVACYREQUIRED` until the upgrade succeeds. Configuration validation rejects a non-loopback `IMAP_ADDR` unless both `TLS_CERT` and `TLS_KEY` are set; only an explicitly loopback-bound development listener may run without transport TLS.
- Per-user and total connection limits (`imap_limits.go`)
- Tag-based folder model: IMAP folders map to tags; `imap_uid_next` tracked per tag
- App-password authentication

**JMAP (RFC 8620/8621)**
- Full JMAP Core session (`/.well-known/jmap`, `/jmap`)
- HTTP and WebSocket use the [same executor](crates/domains/jmap/DOX.md#http-push-and-synchronization-685).
  Validate the full request, nonempty `using`, explicit `methodCalls`, 32-call
  limit and 2 MB per call. Keep ordered result references and method errors.
  Request problems use the registered JMAP URN.
- Email/get, Email/query, Email/changes, Email/set (create/update/destroy), Email/queryChanges
- Thread/get, Thread/changes, SearchSnippet/get (plain GIN + `ts_headline`, not ParadeDB/BM25 — see `sql/AGENTS.md` "Full-text search")
- Mailbox/get, Mailbox/query, Mailbox/changes, Mailbox/set, Mailbox/queryChanges
- EmailSubmission/set (send), EmailSubmission/get, EmailSubmission/query (scheduled send listing)
- Identity/get (from aliases + delegation), Identity/set
- QuickStep/get, QuickStep/set (create/update/destroy), QuickStep/apply (A2) — user-defined one-click triage macros (`internal/jmap/quicksteps.go` → `quick_step_*` reducers); mailbox id resolved from auth (R2), action allowlist + ownership enforced in the reducer
- CalendarEvent/get, /query, /changes, /set (set carries `valarm` reminder alerts), /import (bulk `.ics` file import → `calendar_import_ics` reducer, calendar-ownership checked; parser reuses `migration.SplitAndParseICS`, never the raw-INSERT path)
- [CalendarEvent/queryAvailability](crates/domains/jmap/DOX.md#personal-calendar-availability) checks an ordered roster of directory users for the organizer’s primary account. Only fully known, conflict-free windows can yield suggestions.
- Calendar/get, /changes, /set
- **A3 calendar parity** (`internal/jmap/calendar_a3.go`): Calendar/getShared, CalendarEvent/getShared (open another user's calendar; viewer = authenticated `user.UserID`, never a body field; `freebusy` grants redact title/location/description), Calendar/shareGet, Calendar/shareSet (calendar_acls grant/revoke; owner/admin-gated; levels freebusy/read/write/admin via V084), Calendar/delegateList, CalendarEvent/setOccurrence (this/following/series recurring edit), CalendarEvent/resourceList (bookable rooms), CalendarEvent/sendUpdate (SEQUENCE bump + iTIP REQUEST re-issue). CalendarEvent/rsvp gained `onBehalfOf` (delegate respond). CalendarEvent/set create books `role='resource'` attendees via `calendar_book_resource`.
- **Self-service booking pages** (feature #6; `feature.booking_pages`, DEFAULT OFF; V113 `booking_pages`/`booking_requests`; `sql/reducers/booking_pages.sql`; BZ134-BZ137). An owner publishes `/book/<slug>`; a booker picks a slot computed from the owner's REAL free/busy through the existing `calendar_busy_intervals` seam (busy-only, never event detail), submits (mandatory double opt-in — no calendar event exists until the emailed verify link is clicked), and the confirm step creates the event via `jmap_calendar_event_set_create` + sends an iTIP invite via `jmap.EnqueueInvite` (the same egress `CalendarEvent/set create` uses). This is setjoin's **first deliberate unauthenticated public app surface** — see §4.6 and `docs/adr/DES-007-public-booking-surface.md` for the full security posture (enumeration parity, rate limits, honeypot, hashed single-use tokens, the BYPASSRLS worker-pool carve-out). Owner CRUD: `GET/PUT/DELETE /api/booking/pages` (authed, `internal/booking.Handler`). Webmail: `/settings/booking` (owner config) + `/book/[slug]` + `/book/confirm` (public, standalone — no app shell).
- Contact/get, /query, /changes, /set; AddressBook/get, /changes, /set
- Task/get, /query, /changes, /set
- JMAP blob upload (`/jmap/upload/{accountId}`) and download (`/jmap/download/...`)
- WebSocket push and JMAP requests over `/jmap/ws` (JWT from HttpOnly cookie, no Authorization header); Request frames route through the same execution envelope as HTTP.
- Read receipt endpoint (`POST /auth/me/read-receipt`, body `{messageId, consent}`) — MDN RFC 3798. The **recipient** controls whether an MDN is ever sent via the per-user `read_receipt_policy` ∈ {ask (default), always, never} (V081); `send_read_receipt()` is the hard gate (`never` suppresses even with consent, `ask` needs consent). Set on the Privacy settings page
- Mailtips endpoint (`GET /auth/me/mailtips`) — compose-time warnings: large audience, external recipient, missing send-as, and **out-of-office (QoL #7)**. The OOO branch routes through the `recipients_ooo_status(p_mailbox_id, p_emails jsonb)` reducer (logic-where-the-data-is) — resolves each address via `resolve_identity` (external/unknown → absent, no directory-enumeration oracle) and returns **dates only** (`type:'ooo'`, `until` = end-date or null for indefinite), never the auto-reply body. Active-window logic verbatim from `deliver_group_vacation`.

**CalDAV (RFC 4791, `internal/caldav/`)**
- PROPFIND, REPORT, PUT, GET, DELETE on `/caldav/`
- iCalendar read/write with recurrence expansion (`ical.go`)
- iMIP parsing and delivery (`imip.go`)
- iTIP REQUEST/REPLY/CANCEL processing (`itip.go`) — a RECURRENCE-ID REQUEST/CANCEL applies to the recipient's local master via `jmap_calendar_event_set_occurrence('this', ...)` instead of the whole-series dedup/cancel (`retired-docs:superpowers/plans/archive/2026-07-08-recurring-event-occurrence-edit.md`). Round 6 (Astra HOLD): the series-CANCEL sweep is gated PER AFFECTED MAILBOX, not bound to the signer's domain — `cancelAffectedDomains` enumerates owner domains of every non-cancelled local copy sharing uid+organizer, each copy is cancelled only when its owner domain's `domainAcceptsCancelEvidence` policy accepts the authenticated evidence (S/MIME evidence must be covered by that domain's trust; DKIM/SPF evidence is not tenant-scoped; `SmimeTrustNone` accepts nothing), and the reducer is invoked once per accepted domain. External-organizer cancellations reach exactly the mailboxes whose policy trusts the evidence.
- Free/busy batch query (`freebusy_batch.go`)
- Calendar invite endpoint (`POST /calendar/free-busy`)
- Feature-toggle gated (`feature.caldav`)
- PROPFIND/REPORT property selection uses `internal/webdav.ResolveProperties`: requested and allprop catalogs are ordered, present values precede missing values in exact 200/404 propstats, typed nil is absent, and explicitly missing CalDAV values retain their namespace as empty XML elements. CalDAV owns only its typed request catalog/value installer.
- **Resource model: one CalDAV resource per uid.** A recurring master + its detached-occurrence override rows (`recurrence_override` set, same `uid`) render as ONE `.ics` resource: `listEvents`/`listEventsFiltered`/`getEventByUID` scope to the master row (`recurrence_override IS NULL`); `eventToICalWithOverrides` (`caldav.go`) renders the master plus one VEVENT per override inside a single `VCALENDAR`, each override tagged `RECURRENCE-ID` (`ical.go`'s `writeVEVENT`, split out of `eventToICal` for this). PUT parses the whole body via `ParseICalObjects` (Apple/Google send master + exception VEVENTs in one request; the single-object `parseICal` wrapper stays for every non-recurring caller) and reconciles exception VEVENTs/EXDATEs against existing override rows through `jmap_calendar_event_set_occurrence` — RFC 4791 PUT replaces the whole resource, so an exception dropped from the wire is dropped from the DB. EXDATE/RECURRENCE-ID parse both the bare UTC-Z form (Google) and `TZID=`/`VALUE=DATE` parameter forms (Apple), resolved to the same instant either way.

**CardDAV (RFC 6352, `internal/carddav/`)**
- PROPFIND, REPORT, PUT, GET, DELETE on `/carddav/`
- vCard 3.0/4.0 read/write (`vcard.go`)
- Feature-toggle gated (`feature.carddav`)
- PROPFIND/REPORT property selection uses the same `internal/webdav.ResolveProperties` authority and exact 200/404 grouping; CardDAV owns only its typed request catalog/value installer, including namespaced empty elements for explicitly missing properties.
- **GAL collection (`/carddav/gal/`, `gal.go`, read-only).** The org directory
  (webmail `/directory` + LDAP GAL's same audience) exposed as a third CardDAV
  addressbook, auto-appearing next to personal books in the home PROPFIND
  (Depth 1 on `/carddav/`) — no per-user opt-in. Members are
  `/carddav/gal/u{userID}.vcf`, `UID:setjoin-gal-u{userID}` (stable across
  renames), served straight off `directory_visible_users(p_mailbox_id)` — the
  SAME ADR-004 visibility seam webmail directory browsing and the LDAP GAL
  read from (one seam, three protocols; see `sql/AGENTS.md`). Guest P7 is
  enforced in that seam by excluding every `guest_accounts` discriminator row
  regardless of lifecycle state, so GAL/CardDAV never publishes guests. People only (no
  distribution groups / resource mailboxes as vCards). PROPFIND/GET/REPORT
  (addressbook-query with a parameterized `text-match` filter,
  addressbook-multiget, sync-collection via the `gal_changes` reducer) all
  work; PUT/DELETE (and the OPTIONS `Allow` list) are hard-rejected with a
  403 `DAV:cannot-modify-protected-property` — the directory is provisioned
  by admin/AD-sync, not by CardDAV clients, same stance as the LDAP GAL's
  `handleReadOnly`. Sync-collection token = `{maxUpdatedµs}-{visibleCount}`;
  a count mismatch (hard-delete, not just disable/hide) forces a full resync
  instead of ever serving a stale delta. Toggle `feature.gal_carddav`
  (default ON — parity with `feature.ldap_gal`; exposes nothing an
  authenticated user can't already browse at `/directory`), runtime-checked
  per request so an admin can flip it live; the whole bridge is still gated
  behind `feature.carddav` + `requireApp("contacts")`. `.well-known/carddav`
  and `.well-known/caldav` (RFC 6764, `main.go`'s `registerProtocolRoutes`)
  301-redirect to `/carddav/` / `/caldav/` so Apple/GNOME/DAVx5 auto-discover
  the server without a manual path — the GAL then rides the existing
  account's next collection-list poll.

**LDAP GAL** is a read-only [listener](crates/protocols/ldap/DOX.md).
Bind establishes the authenticated principal before directory Search or
Compare. People queries apply `directory_visible_users` and exclude hidden
mailboxes and guests. Contacts use the bound user's transaction.
See the listener contract for Groups, Resources, TLS and paging.

**SCIM 2.0 (RFC 7644, `internal/scim/`)**
- User and Group provisioning endpoints
- PATCH/PUT/DELETE for user lifecycle management
- Token validation via `scim_validate_token` reducer
- Every Group mutation carries the authenticated token's exact source
  generation. The reducer locks and rechecks `kind=scim,state=active,generation`
  in the mutation transaction; stale generations are BZ229 and inactive
  sources are BZ224.
- Optional; enabled via `SCIM_ENABLED=true`

### 4.2 Mail features

**Tag system (Phase 17)**
- Gmail-style multi-label model — `message_tags` junction table
- Exclusive groups: `location` {Inbox, Sent, Drafts, Trash, Spam}; `snooze` {Snoozed, Scheduled}
- Archive = remove location tag; All Mail = messages without Trash/Spam. The Archive **view** (A2) is the read side: `jmap_email_query`'s `inArchive` filter selects messages with no `location`-group tag
- State tokens: `jmap_email_state`, `jmap_mailbox_state`, `jmap_tag_state` (all bumped atomically in reducers via `notify_state_change`)
- NOTIFY channel: `tag:{mailbox_id}` → WebSocket fan-out

**Triage (A2 — V083)**
- **Quick Steps**: `quick_steps` table (per-mailbox named action macros) + `quick_step_{list,set,delete,apply}` reducers (`sql/reducers/quick_steps.sql`). A macro is an ordered array of a SUBSET of the rule-engine action vocabulary (move_to/categorize/flag/mark_read/forward_to) run through the shared `apply_action`. The allowlist (`quick_step_action_allowed`) is enforced at BOTH set and apply time — privileged rule actions (add_header/discard/delete) are rejected (`BZ043`), never silently passed through. Errors `BZ040`–`BZ043` (see `docs/reducer-error-codes.md`).
- **Flag for follow-up**: `messages.flag_due_at` / `flag_reminder_at` columns; set/cleared via `jmap_email_set_update` (`flagDueAt`/`flagReminderAt` patch keys; clearing `$flagged` nulls both), echoed by `jmap_email_get`. A2 only **stores** the instants — A6's `scan_due_reminders()` + `remind` handler fire the reminder (no parallel timer).
- **`jmap_email_get` property-projection contract (offline #1a):** when the client sends `properties: [...]` in an `Email/get` call, `jmap_email_get` projects only the requested columns. The offline sync engine requests exactly `METADATA_PROPS` (12 fields: `id`,`threadId`,`mailboxIds`,`keywords`,`receivedAt`,`hasAttachment`,`preview`,`subject`,`from`,`to`,`cc`,`bcc`) so sync fetches never over-fetch body content. Body content is fetched separately on open via an unrestricted `Email/get`. Callers must not add body properties to the sync projection.

**Message delivery**
- `deliver` reducer (`sql/reducers/deliver_group_vacation.sql`): alias resolution, group expansion, spam verdict, quota enforcement, vacation auto-reply, rule application, journal, retention tag
- **Focused/Other inbox split (V078)**: an Inbox message is Focused (no `Other` tag) or Other (carries the `Other` system tag — `exclusive_group=NULL`, `imap_expose=FALSE`, like `Muted`; absence = Focused). `deliver`'s Inbox arm calls `classify_focus` (deterministic, NOT ML — first match wins: per-sender override → contacts → internal sender → List-Id → first-time-external → else Focused); a TRUE verdict tags `Other`. `set_message_focus` moves a message + upserts a per-sender preference in `focus_sender_overrides` (per-user RLS). Read side: `jmap_email_query`'s `focus` filter (`'focused'`/`'other'`). Endpoint `POST /messages/{id}/focus` (`user/focus.go`, body `{focused}`). Webmail UI deferred.
- **Per-sender remote-image trust (WAVE-5 #5, V091)**: `user_image_allow(user_id, sender)` — EXACT-ADDRESS grain (not domain: a domain grain would trust every local-part at a shared big provider off one opt-in), FORCE RLS self policy copying V078 `focus_sender_overrides`'s shape. `internal/user/image_allow.go` (`GET/POST /settings/trusted-senders`, `DELETE /settings/trusted-senders/{sender}`), every statement via `dbscope.RunUserScoped` + an explicit `user_id=$1` predicate (R1–R3). Ungates the webmail's remote-image FETCH only — HTML always still passes DOMPurify sanitize.
- Soft-delete / Trash / permanent purge lifecycle (`jmap_email_set_destroy`, `jmap_email_purge`)
- Deleted-items recovery (`jmap_email_query_deleted`, `jmap_email_recover`)
- [Session discovery](crates/domains/jmap/DOX.md#deleted-items-discovery) and the [scheduled sweep](crates/worker-adapters/DOX.md#deleted-items-sweep) share the effective deleted-items interval. Zero disables scheduled removal. Unknown values retain mail and leave the interval absent from discovery.

**Outbound send**
- `send` reducer (`sql/reducers/send.sql`): authorization, send-as delegation, DLP check, local delivery, SMTP outbound queue, identity rules (signature injection, auto-BCC)
- Scheduled send (B2): `sendAt` field on EmailSubmission; `process_message_timers` cron wakes them; listed via `jmap_email_submission_get/query`
- Undo send (Stage 1.6): cancel within configurable delay window — `POST /messages/{id}/undo`; user configures delay at `PUT /settings/undo-send`; `user/undo_send.go`
- Message recall (after delivery): `POST /messages/{id}/recall`; 5-minute window; `internal/user/recall.go`, `sql/reducers/recall.sql`
- Message snooze (B1): `message_snooze` reducer applies Snoozed tag + `snooze_until`; `process_message_timers` cron wakes; `SnoozePicker.svelte` in webmail
- Tag-on-send (B3): add tag atomically during send via `send` reducer `p_tag_on_send` parameter

**Distribution groups + shared mailboxes**
- Distribution group expansion in `deliver` reducer
- Shared mailboxes via `mailbox_delegates` (not mailbox type)
- `deliver_group_vacation.sql` handles both

**Vacation auto-reply / Out-of-Office (A5)**
- Configured per mailbox; throttled (one reply per sender per day)
- Triggered in `deliver` reducer; respects RFC 3834
- **Separate internal vs external reply bodies** (Outlook OOO parity, V086): external senders get `body_external`, internal senders get the internal body; `external_audience` ∈ all/contacts/none gates whether external senders are replied to (`contacts` = only the owner's saved contacts)
- Self-service: `GET/PUT /user/automatic-replies` (`user/auto_reply.go`) → `get_vacation`/`set_vacation` reducers; mailbox derived from auth (R2). The settings PAGE is a later webmail step

**Out-of-office approval delegation / entrust (QoL #23, V105)**
- A date-range "entrust" distinct from the mail vacation reply: while active, an incoming **approval** request that resolves to the delegator is rerouted to the delegate. `approval_resolve_approver` calls `approval_active_delegate(user_id)` at resolution time (before the approver is snapshotted onto the request), so only requests created *during* the window are reassigned — already-created ones are untouched (DingTalk/Feishu semantics). Single-hop only (a delegate who is themselves OOO is not chained). Only the `user` kind is substituted; `role_group`/`skip` are untouched.
- `approval_delegations` (V105) deliberately has **NO RLS** (mirrors `vacation_settings`, not `approval_requests`): the resolution read runs on behalf of the *approver*, a different user than the requester, so FORCE RLS would hide the row — reads/writes are scoped by the `p_user_id` param instead (app-layer R1–R4 by propagation).
- Reducers: `approval_active_delegate` (resolver hook), `set_approval_delegation`/`get_approval_delegation` (user CRUD; BZ119 on invalid window / self / cross-domain delegate). Self-service: `GET/PUT /user/approval-delegation` (`user/approval_delegation.go`), delegator derived from auth (R2). Webmail: `src/routes/settings/approval-delegation/+page.svelte` (delegate picker reuses `directorySearch` + native `datetime-local` window).

**Send-as / delegation**
- Authorized via `mailbox_delegates` table; checked in `send` reducer (BZ003 on unauthorized)
- Send-as aliases: `jmap_identity_get` returns all user aliases as From identities

**User signatures**
- Multiple named signatures per user; applied by `send` reducer identity rules
- CRUD at `GET/PUT/DELETE /settings/signatures`; `user/signatures.go`

**Email annotations / external sender banner**
- External sender visual banner injected at read time; configurable threshold via `PUT /settings/external-sender`
- `EmailAnnotations.svelte`, `ExternalSenderBanner.svelte`

**RFC 8058 one-click unsubscribe**
- `POST /messages/{emailId}/unsubscribe`; `user/newsletter.go`, `NewsletterBundle.svelte`

**Raw .eml download**
- `GET /messages/{emailId}/download` — user self-service; `user/raw_email.go`

**Message recall (post-delivery)**
- `POST /messages/{id}/recall`; `user/recall.go` → `recall_message()` reducer (ARCH-002 — no raw cross-mailbox UPDATE in Go). Handler keeps the `isSender` + 5-min-window pre-checks as defense-in-depth, then routes the recall through the reducer (the structural gate). Recall is **unread-only + local-only + soft-to-Trash + visible stub** (the residual bound — Message-ID is forgeable; see `retired-docs:superpowers/plans/archive/2026-06-19-recall-harden.md`). The HTTP response is caller-safe `{status, recalled}` only (no cross-mailbox count / recipient list — that is a recipient-enumeration oracle); verdict→status: success→200, notFound→404, alreadyRecalled→409, disabled→404. `sql/reducers/recall.sql`.

**Sender allow/block lists**
- Per-user allow list (never-block) and block list at `GET/PUT /settings/senders`; `user/sender_list.go`

**View preferences + IMAP visibility**
- `GET/PUT /settings/view` — view density, thread grouping; `user/view_prefs.go`. Includes `offlineWindow` (default `"30d"`) — the offline sync retention window requested by the client. Validated against the enum `{7d,30d,90d,180d,365d,all}` by `validOfflineWindow` in `view_prefs.go` (mirrors `lib/offline/window.ts OFFLINE_WINDOWS`); read by the webmail's sync engine to compute the cache cutoff. Back-filled from the default map when the stored row predates the field.
- `GET/PUT /settings/imap` — IMAP folder visibility flags; `user/imap_settings.go`

**Migration (Phase 18)**
- Self-service user migration: IMAP, EWS (Exchange), Microsoft Graph / M365
- ICS calendar import, VCF contact import
- PST file import: `internal/pst/` — Microsoft Outlook PST parser
- Orchestrator: `internal/migration/orchestrator.go` dispatching on source_type
- Admin job control: list, cancel, retry, pause, resume; `admin/` + `user/migration.go`
- Admin bulk actions: `POST /admin/migration/test-connection` + `POST /admin/migration/start` (one job per target); `internal/migration/admin_api.go` (`migration.AdminAPI`), both `mail.pipeline`-gated
- Global source configs stored encrypted in `system_config` (EWS, M365)
- Admin-scoped: `PUT /admin/migration/source/{type}`, M365 OAuth consent flow
- **M365 admin-consent states (`V234` + reducers, med-shard2-023 SHIP)**: the consent lifecycle is reducer-authoritative — `m365_consent_state_mint` (one server-side single-use expiring state + same-actor spent/expired prune in one tx, DB-clock expiry), `m365_consent_state_consume` (guarded consumption commits before OAuth verification, so a competing callback can never double-consume; consumption deliberately survives verification failure), `m365_consent_complete` (final config+audit in one tx). The gateway (`internal/user` M365Connect) only orchestrates: random 32-byte token, calls mint inside `dbscope.RunUserScoped`; ownership (`actor_user_id`) is bound in every statement (R1/R3), never GUC-only. V234 is ENABLE+FORCE RLS with actor equality in `USING`/`WITH CHECK` (denial, not filtering). pgTAP covers replay/verify-failure; concurrent same-token exactly-one-winner is reducer-guaranteed.
- Operator docs + source×capability coverage matrix (mail/calendar/contacts/delta/rules, all 3 connectors + Zimbra): `docs/guides/M365_MIGRATION.md`. No native Zimbra connector — deliberate (ACCEPTED-RISK, `docs/audit/2026-07-04-ga-gap-list.md` G0-007): Zimbra migrates via the generic IMAP connector + `.ics`/`.vcf` upload, documented as a runbook in that guide. EWS's `SyncFolderItems`/`FetchDeltaItems` is built + tested but does **not** implement `DeltaLinker` — unlike M365, it is not orchestrator-wired for incremental resync (one-shot bulk pull only; M365 is the only connector with real delta resume via `orchestrator.go`'s `DeltaLinker` restore/persist).

**App passwords**
- Per-app scoped HTTP Basic credentials; no TOTP bypass; time-limited or permanent
- `GET/POST/DELETE /auth/me/app-passwords`; admin oversight at `/admin/users/{id}/app-passwords`
- `user/app_passwords.go`, `admin/admin_app_passwords.go`

**User webhooks**
- User-scoped outgoing webhooks with HMAC-SHA256 signing; self-service creation is always explicit `scope=self`
- `POST/GET/DELETE /auth/me/webhooks`; `user/user_webhooks.go`

**Org chart + directory**
- `GET /auth/me/org-chart` → recursive manager/reports chains; `user/org_chart.go`
- `DirectorySidebar.svelte`, `DirectoryMemberList.svelte`, `OrgChart.svelte`

**Security score**
- Per-user security posture score (MFA enrollment, passkeys, recent activity)
- `GET /user/security-score`; `user/security_score.go`

**Login history + device management**
- `GET /user/login-history`, `POST /user/login-history/{id}/report`
- `GET /user/devices`, `DELETE /user/devices/{fingerprint}/sessions`
- `user/login_history.go`, `user/devices.go`

**Notification preferences**
- Push, email, DND scheduling, per-device preferences
- `GET/PUT /user/notification-preferences`; `user/notification_prefs.go`
- Also carries the per-user `read_receipt_policy` (Track A privacy; `ask`/`always`/`never`). PUT validates the value and, when omitted, defaults to `ask` on insert but **preserves** the existing value on update (so saving unrelated notification prefs never resets the receipt choice) — this preserve-on-update contract only actually held for the global (NULL `device_fingerprint`) row after **V123** (`sql/dbschema/V123__notification_prefs_dedup.sql`) fixed a pre-existing bug: `user_notification_prefs`' `UNIQUE(user_id, device_fingerprint)` was a PLAIN unique constraint, and Postgres treats every NULL as distinct from every other NULL under a plain UNIQUE, so `ON CONFLICT (user_id, device_fingerprint) DO UPDATE` (SetPrefs' only write path) never actually conflicted for the global row — every save silently INSERTed a duplicate instead of updating one, and GetPrefs's `ORDER BY device_fingerprint NULLS FIRST` (no secondary sort key) then returned an arbitrary tie. V123 switches to `NULLS NOT DISTINCT` (PG15+, already used at V015/V041/V109) after a dedup DELETE for any deployment that already accumulated duplicates.
- **VIP senders (QoL #10a)**: `GET/PUT /user/vip-senders` on the same handler → `vip_sender_set`/`vip_senders_list` reducers (`sql/reducers/vip_senders.sql`), table `vip_senders` (V106, per-user FORCE RLS, `sql/dbschema/V106__vip_senders.sql`). Deliberately reuses `user_notification_prefs` + the existing Muted-tag mute-thread path rather than a new prefs table (H3). Webmail: star toggle in `SenderCard.svelte` (`$lib/stores/vipSenders.svelte.ts`), VIP filter chip in the inbox topbar (hidden until ≥1 VIP; composes a single `from:` search term — ponytail, no OR-of-senders in v1).

### 4.3 Security features

**SMTP inbound pipeline checks** (all in `internal/smtp/`)
- SPF (RFC 7208) — `spf.go`
- DKIM (RFC 6376) + ARC (RFC 8617) — `dkim.go`, `arc.go`
- DMARC (RFC 7489) + DMARC aggregate report receiver — `dmarc.go`, `dmarc_report.go`; feature-toggle gated (`feature.dmarc_reporting`)
- Greylisting
- RBL / Spamhaus DROP
- ClamAV antivirus — `clamav.go`
- Milter protocol support
- Attachment sandbox (CAPE behavioral analysis) — `sandbox.go`; fail-open by default
- Anti-phishing: display-name spoofing (`antiphish_display.go`), lookalike domain detection (`antiphish_lookalike.go`), contact trust checks (`antiphish_contact.go`), confusable Unicode characters (`confusables.go`)

**Outbound security**
- DKIM signing — `pipeline_modify_dkim.go`; per-domain keys managed via admin
- DANE/TLSA verification — `dane.go`
- MTA-STS policy enforcement — `mtasts.go`
- TLS-RPT report submission — `tlsrpt.go`; feature-toggle gated
- Outbound TLS policy per domain — `tls_policy.go`; admin at `GET/PUT /admin/outbound-tls-policy`

**Link protection**
- URL rewriting to signed `/link-protect` redirect; Google Safe Browsing + Spamhaus DBL scanners
- `internal/linkprotect/`; click audit log at `/admin/link-protect/audit`

**S/MIME**
- Per-user certificate upload, signing, verification
- `internal/smime/`, `admin/admin_smime.go`
- User CRUD at `/auth/me/smime/certs`
- Inbound verify (`feature.smime_verify`) chains against **per-recipient-domain** trust pools: bundled Mozilla roots ∪ deployment-wide anchors (`smime_trust_anchors.domain_id IS NULL`) ∪ the recipient domain's anchors — one tenant's imported root cannot grant trust in another. Built lazily + cached per domain in `InboundServer.smimeDomainPools` (RWMutex-guarded), cleared on the `smime_trust_changed` notify (admin trust-anchor CRUD emits it). Pool is never nil (fail-open → empty pool → untrusted, delivery proceeds). Round 6 (Astra HOLD): admin import persists ONE ROW PER CERTIFICATE of an uploaded PEM (each row its own single-cert PEM + fingerprint, via `smime.ParseAnchorChain`), and `smime.BuildTrustPool([]smime.AnchorPEM)` loads only certs whose DER fingerprint equals the authorizing row — a bundle can never smuggle unfingerprinted roots into a pool. `InboundServer.smimeAnchorTrustScope` resolves a validated chain's anchor into the tri-state `caldav.SmimeTrustScope` — unrestricted (bundled root via `smime.IsBundledRoot` or deployment-wide row), domain-scoped (tenant row's domains), or NONE (unknown/removed/unresolvable anchor or DB error — fail closed). Admin trust store: `admin/admin_trust_anchors.go`, `sql/dbschema/V015__smime_trust_anchors.sql`.

**WORM / S3 Object Lock (compliance)**
- Governance or compliance mode; configurable retention days (default 2557 / 7 years)
- `startup.InitWORM`; retention registry wired into blob handler
- `sql/dbschema/` (WORM schema integrated in initial schema)

**DLP (Data Loss Prevention)**
- Pattern library managed at `/admin/dlp/patterns`; applied inline on `send` reducer
- admin DLP config; `admin/admin_dlp.go`
- Consolidation migration: `V075__dlp_consolidate.sql`

**Threat interceptor (shared)**
- `shared/threat/interceptor.go` — 8-step pipeline: feed-block → IP-rules → geo-block → lockout → spray-detect → CAPTCHA → tarpit → rate-limit
- Wired into gateway at startup; also used by authserver
- Policy engine + conditional access: device trust, IP risk scoring, conditional access policies

**Conditional access policies (CA-F substrate — V025; CA-0a engine + write path)**
- Admin CRUD at `/admin/conditional-access/policies`; `admin/admin_conditional_access.go`. Create and Update each wrap `ca_policy_upsert` plus optional `set_session_control` in one transaction, so BZ098/BZ080 cannot commit a partial policy mutation.
- Break-glass read/write: `GET /admin/conditional-access/break-glass` (resolves set to display data) + `PUT /admin/conditional-access/break-glass` (calls `ca_break_glass_set` reducer); `ConditionalAccessHandler.GetBreakGlass`/`SetBreakGlass`. Gated: `access.policy_read`/`access.policy_write`. V222 serializes this write with policy and admin-authority mutations; deferred database validation rejects a commit that would remove the last enabled, permanent, non-JIT escape admin.
- Resolve-principals: `GET /admin/conditional-access/resolve-principals?users=…&groups=…` — batch id→display for exclude picker; `ConditionalAccessHandler.ResolvePrincipals`. Gated: `access.policy_read`.
- All CA routes now use `access.policy_read` (read) / `access.policy_write` (write) (adopted from CA-F §F5; replaced prior `requireAuthPerm`/`requireIdentityWrite`).
- **CA-F substrate (`V025__ca_foundation.sql`)**: `user_group_members` table (+ RLS FORCE); `user_devices.device_id` FK→`devices.id` (SET NULL; canonical device model F3); `oauth_tokens.family_id` (refresh-family UUID, inert until CA-3); `access.policy_read`/`access.policy_write` seeds in `admin_permissions`; `ca_fail_mode` seed in `system_config` (`"closed"` default); `ca_validate_policy_document(p_conditions jsonb, p_grants jsonb) RETURNS boolean` SQL allow-list CHECK helper (F6 mirror of `shared/threat/policyschema.go`).
- **`ca_notify_policy_change(p_reason TEXT)`** reducer (`reducers/ca_notify_policy_change.sql`): the single choke point that announces any CA policy mutation. Calls `app_notify('conditional_access', …)`. Error BZ079 on empty reason. All admin CA write paths call this reducer; both servers subscribe to the resulting NOTIFY.
- **`ca_break_glass_set(p_actor, p_ip, p_ids[])→VOID`** reducer: writes `system_config.ca_break_glass_user_ids`, appends `admin_audit_log` row, calls `PERFORM ca_notify_policy_change('break_glass_set')`. Requires non-empty array (22000). See `sql/AGENTS.md` for details.
- **`conditional_access` NOTIFY channel**: the single fixed channel both mailserver and authserver LISTEN on. Mailserver: `listener.Subscribe(ctx, "conditional_access", …)` calls `policyEngine.InvalidateCache()` + `policyStore.LoadBreakGlass` + `policyEngine.SetBreakGlass` (CA-0a Task 9). Authserver: same pattern in the LISTEN goroutine. `InvalidateCache()` flushes BOTH the policy-set cache and the F8 per-principal decision cache; `SetBreakGlass` refreshes the break-glass snapshot so changes propagate within the engine's TTL window.
- **`session_revoke` NOTIFY channel** (CA-3a): fixed global channel; gateway LISTENs once at startup and applies each `{user_id, scope, not_before, expires_at, jti?, family_id?}` payload to both `SessionDenylist` (indexed future request/handshake rejection) and the process-wide `ProtocolSessionRegistry` (immediate closure of established IMAP/SMTP/WS/SSE transports). Paired access/refresh tokens carry the same family; WS/SSE's client signal uses exact all/JTI/family semantics rather than a user-wide fallback. Missing-`iat` push tokens are refused. The 30 s reconcile repairs missed notifications; refreshes serialize and merge concurrent `Apply`, and both caches compact keys and prune expired enforcement. `revoke_user_sessions` is the sole producer: all scope is the complete user boundary and compacts to one watermark, family scope also revokes matching OAuth anchors, and JTI scope removes its persisted web session. V172 requires expiry and adds targeted indexes; audit evidence remains separate. Expired rows are pruned daily. Possession gate (V273): the same boundary also deletes the first-factor gate's artifacts — all scope deletes every `mfa_reauth_step_ups`/`webauthn_ceremonies` row for the user; family/JTI scopes delete the rows whose `refresh_family_id`/`session_jti` match (narrow predicate — no widening).
- **`sessions` table population (web-session-revoke Tier 1)**: authserver's `issueTokensWithFactors` now INSERTs one row per web login (id = the access token's jti); before this the table was only ever written by tests. `GET /user/sessions` (`internal/user/sessions.go` `SessionsHandler.List`) surfaces these alongside OAuth/IMAP families. `sessions_auth_method_check` (V001 baseline + V066 + V094) must stay a superset of every value authserver's `authMethodFromFactors` can emit.
- **Break-glass startup load (CA-0a Task 9)**: at startup (after `policyEngine.CheckFailModePosture()`), both mailserver and authserver call `policyStore.LoadBreakGlass(ctx)` and `policyEngine.SetBreakGlass(bg)` so the engine honours the break-glass set immediately on boot.
- **IMAP/SMTP post-auth gate (CA-F F1)**: after a successful LOGIN/AUTHENTICATE (IMAP) or AUTH PLAIN (SMTP submission), `threat.ThreatInterceptor.EvaluatePostAuth(ctx, &meta)` runs a user-scoped CA evaluation with resolved UserID/GroupIDs. A `threat.ActionReject` result disconnects the session. Wired at the IMAP LOGIN+AUTHENTICATE completion points and the SMTP PLAIN/LOGIN completion points.
- **`scripts/guards/check-migration-allocation.sh`**: CI guard (wired into `scripts/test.sh`) — confirms V025 is the true next-free migration and BZ079 is unused before CA-F allocation. Self-tested by `check-migration-allocation-selftest.sh`.
- **CA-0b sign-in log (`V027__ca_signin_log.sql`, CA-F §6 structured-decision-log)**: the `ca_signin_log` table is append-only telemetry (BZ083 on UPDATE or unauthorized DELETE — see [`docs/reducer-error-codes.md#BZ083`](../docs/reducer-error-codes.md)). Each row records: `user_id`, `source_ip`, `protocol`, `client_type`, `device_fp`, `country`, `matched_policy_id`, `decision`, `report_only`, `evaluated` (jsonb — ordered per-policy outcome trace: `applied`/`would_block`/`would_step_up`/`would_notify`/`skipped`/`excluded`), `correlation_id` (opaque `CA-<hex>` reference minted on enforcing or report-only evaluations), `occurred_at`. No hash-chain; retention pruned by the `prune-ca-signin-log` cron (see below). **CA-F §6 satisfied**: `ca_signin_log` records all resolved attributes (trust_tier, ip_band/score, geo_tier, auth_method/acr via `evaluated` jsonb + `protocol`/`client_type`), matched `policy_id`, decision, principal, source_ip, ts, report_only flag, and correlation_id — the structured decision log the CA-F §6/CONDITIONAL_ACCESS_BREAK_GLASS deferred TODO required.
- **`ca_signin_log_append(p_row jsonb)→VOID`** reducer (`reducers/ca_signin_log_append.sql`): the single write seam for telemetry rows; called by `shared/threat/recorder.go` (`pgxSignInRecorder`). Best-effort — a write failure is logged and never blocks the sign-in.
- **`ca_signin_log_prune(p_retain_days int)→VOID`** reducer (`reducers/ca_signin_log_prune.sql`): deletes rows older than `p_retain_days` days. Must run on the `DB_WORKER_DSN` (`setjoin_worker`, BYPASSRLS) pool — `setjoin_app` cannot DELETE from `ca_signin_log` (BZ083). Wired as the `prune-ca-signin-log` cron task (`internal/cron/tasks.go`, daily at 03:45, retention from `system_config.ca_signin_log_retain_days`, default 30 days).
- The [conditional access console](crates/domains/conditional-access/DOX.md#console-reports-and-risk-314-760)
  mounts under `/api/admin/conditional-access`. Organization-wide
  `access.policy_read` and `access.policy_write` grants govern location and
  strength lists and writes respectively. The sign-in log checks user reach
  or requires global authority for a correlation ID. Simulation loads a fresh
  policy snapshot and leaves the sign-in log unchanged.
- `GET /named-locations` returns `ip_ranges`, `countries` and `is_trusted`.
  Write `cidrs`, `countries`, `is_trusted`, `name` and `description`.
  DELETE soft-deletes a location. Include `?include_deleted=1` to list
  deleted rows and `POST /named-locations/{id}/restore` to restore one.
- `GET /auth-strengths-list` returns `requirement`. Write `combinations` to
  `POST /auth-strengths` or `PUT /auth-strengths/{id}`. Built-ins reject PUT
  and DELETE with 400. A custom DELETE returns 204, records the no-op audit,
  notifies listeners and retains the strength.
- `GET /api/admin/conditional-access/doctor` checks enablement, break-glass
  configuration, report-only policies and coverage gaps. Read the health
  checks, remediation steps, stale report-only policies and time to first
  policy without writing audit or notifications. Require organization-wide
  `access.policy_read`.

**Device lockdown (CA-2 — 终端安全)** — `feature.device_lockdown` (DEFAULT OFF via the toggle registry; fail-closed)
- The [runtime gate](bins/setjoind/runtime-access.DOX.md) checks device
  compliance and revocation before lockdown. Lockdown requires conditional
  access and a nonempty break-glass exclusion.
- **IMAP/SMTP enforcement**: `ConnectionMeta.DeviceBound=false` / `DeviceID=0` set for IMAP and SMTP connections (legacy protocols cannot carry X-Device-* headers); `EvaluatePostAuth` blocks them when a `client_type:legacy` policy is enforcing. `user_imap_settings.imap_enabled` (V033) is a per-user IMAP kill switch (default `true`).
- The [device adapter](crates/admin-adapters/src/devices.rs) serves the
  approval queue, device list and enrollment, approval and revocation
  under `/api/admin/devices`. See the [device contract](crates/domains/devices/DOX.md).
- **Webmail device-approval console** (`src/routes/admin/device-lockdown/+page.svelte`): DeviceEnrollBadge state map, two-tab queue/by-user layout, revoke-confirm dialog. End-user lockout screen shown when the bridge cannot produce a device proof under lockdown (DeviceNotApprovedBanner / lockout route).
- **`effective_capabilities` block**: `device_lockdown` boolean emitted in the `features` block of the JMAP session capabilities (default `false`); the SPA reads it to decide whether to show the lockout screen / request deviceProof from the `window.setjoinNative` bridge.
- **Schema**: V033 (`devices` enrollment columns, `device_enroll_events`, `user_imap_settings.imap_enabled`, toggle seed, `device-lockdown` ca_template). V034 (`ca_validate_policy_document` updated for `device_bound` / `require_compliant_device`). Reducer: `device_enroll_transition` (BZ095). Tests: `device_lockdown_schema.pg`, `device_enroll_transition.pg`, `ca_template_instantiate.pg` (17/17).

**Mobile Device Management (MDM / MAM)**
- Device check-in, policy engine, compliance evaluation, remote wipe
- The [MAM adapter](crates/admin-adapters/DOX.md#mam-routes) uses [device reducers](../sql/DOX.md#rust-mam-data-transactions-311) to commit policy changes, required evidence and `device_policy` notifications together. The gateway logs these notifications. The JMAP WebSocket path handles mailbox changes only. Clients pick up MAM changes on their next check-in.
- V335 installs the MAM policy, event and notification reducers.

**ACME / TLS certificate management**
- Let's Encrypt autocert via TLS-ALPN-01, HTTP-01, or DNS-01 (lego multi-provider)
- Stable TLSA SPKI hash via key reuse or 2×TLSA rolling rollout
- Admin import of static certs; TLS status/config at `/admin/tls/`
- `internal/acme/`, `internal/tlsutil/`

**GeoIP blocking**
- DB-IP Lite auto-downloaded at startup; `internal/geoip/`
- Country block list via `GEO_BLOCK_COUNTRIES` env or conditional access policy

**Auth log**
- Full auth event log at `/admin/auth-log`; `admin/admin_auth_log.go`

### 4.4 Compliance features

**Journaling (BCC archive)**
- Policy-based journaling: match by direction (inbound/outbound/all), domain, user
- `journal_if_policy_matches` reducer + `drain_journal_queue` cron
- `sql/reducers/journal.sql`

**Retention management**
- Per-domain and global retention policies; litigation hold exemption
- `tag_retention` at delivery; `enforce_retention` cron hard-deletes expired messages
- Admin CRUD at `/admin/retention/policies`; `admin/admin_retention.go`
- MRM templates for named policy sets; `admin/admin_templates.go`

**eDiscovery**
- KQL (Keyword Query Language) parser: `internal/kql/`
- `POST /admin/ediscovery/search` — search across mailboxes; export selected; legal hold
- Case management: `/admin/ediscovery/cases` CRUD
- `admin/admin_ediscovery.go`, `admin/admin_ediscovery_cases.go`

**Content Search & Purge**
- Admin hard-delete across mailboxes: `POST /admin/content-search/delete`
- `content_purge_messages` reducer logs single audit entry; skips litigation-held messages
- `admin/admin_content_search.go`, `sql/reducers/content_purge.sql`

**Audit log**
- Append-only `admin_audit_log` table (trigger blocks UPDATE/DELETE)
- CSV export; cryptographic chain verification (`GET /admin/audit/verify`)
- `admin/admin_audit.go`; schema: `V050__admin_audit_log.sql`
- Audit policy singleton (`audit_policy` table, `V038__audit_policy.sql`): `GET/PUT /admin/audit/policy` — level (`lean`/`full`) + reason-required areas; PUT gated `audit.export`, always requires non-empty reason, self-audits with before/after core entry. Handler: `admin/audit_policy.go`.

**WORM immutability** — see Security features above.

**Xinchuang (国产) compliance**
- `internal/xinchuang/db/` — PostgreSQL adapter, error map, NOTIFY bridge
- Supports domestic Chinese platform requirements

### 4.5 Admin capabilities

**Users + mailboxes**
- Full CRUD: `/admin/users`, `/admin/mailboxes`; CSV import
- Alias management; quota per user; password reset
- Folder management per mailbox (create, update, delete)
- Import/export per mailbox (`.eml` / ICS / VCF)
- `admin/admin_users.go`, `admin/admin_mailboxes.go`, `admin/admin_import_export.go`

**Domains**
- Domain CRUD at `/admin/domains`; per-domain settings (greylisting, DLP, retention)
- `admin/admin_domains.go`

**Departments**
- Hierarchical department tree; user assignment; org chart backing store
- `/admin/departments`; `admin/admin_departments.go`

**Rules engine**
- Admin transport rules + per-user rules; OR grouping; stop-processing flag
- Rule templates with visibility control at `/admin/rule-templates` and rule management at `/admin/rules`.
- [Unsaved transport and DLP policy previews](crates/domains/rules/DOX.md#admin-policy-replay) require live global grants and commit access audit before reading up to 1,000 messages.
- End-user own-rule CRUD at `/settings/rules*` (`user/user_rules.go`, non-transport, own-mailbox-scoped)
- **Rule rescue (#767).** Inbound delivery and sweeps record personal rule applications. A qualifying Inbox return or accepted user reply protects the message and sender in replay for the rest of the 168-hour window. See the [SQL contract](../sql/DOX.md#rule-attribution-and-rescue).
- [Rule Health cleanup (#804)](crates/domains/rules/DOX.md#rule-health-cleanup) checks owner scope, per-rule dismissals and explicit confirmation in memory in `setjoin-rules`.
- **Preview a personal rule (#766).** `POST /api/settings/rules/replay` checks the admitted owner's primary mailbox in a read-only transaction. See [preview and protection](crates/domains/rules/DOX.md#personal-rule-preview).
- [Server rule delivery (A07 Stage A, #978)](crates/domains/rules/DOX.md#server-rule-delivery) plans synthetic classifications, retries and vacation replies in `setjoin-rules`.
- [Smart Rules agent bridge (#770)](crates/domains/agent/DOX.md#smart-rules-agent-bridge) models replay, single-use human confirmation and grant narrowing in memory in `setjoin-agent`. No tools are registered.
- [Inbox hygiene review (#768)](crates/domains/rules/DOX.md#inbox-hygiene-review) checks triage and cleanup evidence and plans confirmed actions in memory. No rule, dismissal or unsubscribe request is issued.
- **Apply rule retroactively (#834).** `POST /settings/rules/{id}/apply` accepts a `90d`, `1y` or `all` window and returns 202 with a sweep handle. `GET /settings/rules/apply/{actionId}` reports progress and the initial message estimate. The WorkQueue consumer evaluates at most 200 messages per transaction and 5,000 per sweep. Organize-only execution suppresses forwarding rules and send-time actions. The scheduled-action dispatcher handles outstanding pre-V321 sweeps. See the [rules contract](crates/domains/rules/DOX.md).

**DNS wizard**
- Generate and verify SPF/DKIM/DMARC/MX/TLSA DNS records
- `GET /admin/dns/records`, `GET /admin/dns/verify`; `admin/admin_dns.go`

**DMARC dashboard**
- Live feed + failure details + trend; `admin/admin_dmarc.go`

**Spam classifier dashboard**
- Per-user Bayesian model management; reset/disable/enable
- `GET /admin/spam`; `admin/admin_spam.go`

**Outbound queue dashboard**
- List, force-retry, bounce; `/admin/queue`; `admin/admin_queue.go`

**Quarantine**
- Admin: list, preview, release, reject; `/admin/quarantine`. **Preview returns RAW stored `body_html`** (no server-side sanitize/mutation — forensic fidelity). The webmail client sanitizes (DOMPurify) + sandboxes + CSP-locks the render; the prior false-safety string-replace blocklist in `admin_quarantine.go` was deleted (2026-06-19; see CONTEXT.md "Layered containment for untrusted HTML").
- User self-service: list count, release, reject; `/quarantine`; `user/quarantine.go`
- User spam/phishing report: `POST /report`; `user/report.go`

**SMTP pipeline config**

**Anti-phishing config**
- Domain-level protection; `GET/PUT /admin/anti-phish`; `admin/admin_antiphish.go`

**Message trace**
- Per-message delivery trace events (SMTP inbound, rules, delivery, errors)
- `GET /admin/trace`, export CSV; `admin/admin_trace.go`

**Alerts**
- Health-check-driven alerts; acknowledge, unsuppress, configure thresholds
- `/admin/alerts`; `admin/admin_alerts.go`

**Reports**
- Summary reports (message volume, spam, quota); `admin/admin_reports.go`

**Live monitor**
- Real-time protocol connection stats; `GET /admin/monitor/live`; `admin/admin_monitor.go`

**Branding**
- Logo upload, color, org name; stored in S3 blob store
- `GET/POST /admin/branding`; `admin/admin_branding.go`

**AD sync**
- LDAPS sync of Active Directory identities; paged search; `uSNChanged` delta cursor
- Config, test, sync-now, log, health, conflict resolution, field policy
- `admin/admin_ad.go`; `internal/ad/`
- Normalized sources honor the catalog's exact host/port, `ldaps|starttls|none`
  transport, base DN, user filter, and `objectGUID|msDS-ConsistencyGuid`
  immutable anchor. The legacy singleton/domain-discovery constructor remains
  only for the compatibility path.

**LDAP sync**
- Generic LDAP identity sync; `internal/ldapsync/`
- `admin/admin_ldap.go`; same admin API shape as AD sync
- Normalized sources honor the exact endpoint/TLS mode, base DN, user filter,
  and operator-approved immutable subject; no DN/email fallback is permitted.

**Auth methods**
- List and update per-method config (Basic, Kerberos, etc.)
- `GET/PUT /admin/auth/methods`; `admin/admin_auth.go`

**Identity + RBAC**
- SAML/OIDC group-to-role mappings; `admin/admin_identity.go`
- Role CRUD + member assignment; `admin/admin_roles.go`. Mutating endpoints enforce **P2 hardening** (spec `2026-06-21-rbac-role-editor-design.md` §9): **grant-only-what-you-hold** (CreateRole/UpdateRole reject any permission the acting admin does not hold via `claims.HasPermission`; AssignMember fetches the role's permissions and rejects if the actor lacks any → 403) and **mutation-scope-confinement** (only when `middleware.DomainScopeFromContext > 0`: a scoped admin may create/edit/delete only roles whose `domain_scope` equals their scope — out-of-scope roles are 404, never leaked — and may assign only in-scope target users to roles whose effective `COALESCE(domain_override, domain_scope)` equals their scope). UpdateRole, DeleteRole, and AssignMember acquire the V172 `admin_authority_fence` immediately after opening their transaction and before any role/principal/scope `FOR UPDATE`, preserving advisory→row order with assignment/group triggers. The legacy `IsAdmin`/super-admin bridge holds all perms and is unscoped, so both authorization rules are inert for it.

**Email Address Policies** (`internal/admin/admin_email_address_policy.go`, `internal/eapjobs/worker.go`)
- Conditional policy engine: condition→template→priority; CJK pinyin via `cjk_to_ascii`
- REST CRUD + preview + match-count + bulk-apply enqueue + reorder: `GET/POST /admin/email-address-policies`, `PUT/DELETE /admin/email-address-policies/{id}`, `/reorder`, `/{id}/preview`, `/match-count`, `/apply`, `/apply/{jobId}`
- Async apply worker (`eapjobs.NewWorker`): drains `eap_apply_jobs` (status=`queued`) by calling `email_address_policy_apply_bulk`; started as a goroutine in `cmd/mailserverd/main.go`; uses the `DB_WORKER_DSN` (worker pool)
- Gated by `feature.email_address_policy` toggle (DEFAULT OFF); per-recipient opt-out via `users.address_policy_enabled`

**Feature toggles**
- The Admin Portal reads `GET /api/admin/switches` and updates registered switches with `PUT /api/admin/switches/{key}`. The [platform contract](crates/domains/platform/admin.DOX.md#groups-added-by-443-all-27-system-features-routes-are-on) covers authorization, readiness and audit.
- `GET /admin/features`, `PUT /admin/features/{key}`; changes propagated via `config_changed` NOTIFY. Each list row additively projects the shared operator semantics (`changeMode`, `disableBehavior`, non-null `dependencies`, `confirmationRequired`) without changing the behavior registry digest or generated SQL. Unknown/unannotated keys project no warning semantics. Webmail and mailctl consume this server-owned metadata rather than maintaining key-name heuristics.
- **Exception — `dengbao.sod_mode` (等保三级 SoD):** the generic `PUT /admin/features/{key}` **refuses** this key (4xx). It is flipped only via the dedicated gated route `PUT /admin/dengbao/sod-mode` (`admin.SodModeHandler`, gated on `security.write` not a role), which runs `admin_sod_precheck()` + the toggle UPDATE in **one transaction** — any precheck violation rolls back and returns 409 (toggle stays OFF); a clean precheck commits + writes an `admin_audit_log` row. Turning OFF is unconditional + audited. (Historical note: the legacy `is_admin`→`AllPermissions` bridge and the SSO `users.admin_role` write path the SoD gate once tightened are both GONE — the RBAC cut-over deleted the bridge and `V017` dropped `users.admin_role`; authorization is now pure permission-set membership, and SSO group→role writes target governed `admin_role_assignments`.) Toggle key constant: `toggle.FeatureDengbaoSodMode` / `admin.SodModeToggleKey` (DEFAULT OFF).

**Config management**
- Key/value `system_config` table; get/set/export/import
- SIGHUP or `POST /admin/reload` for hot reload

**Storage (SeaweedFS)**
- Status, DR scan (integrity check), reconcile, blob-level storage migration
- `/admin/storage/`; `admin/admin_storage.go`, `admin/admin_storage_migrate.go`

**Backup + disaster recovery** (the ARCH-007 collapse had dropped the `backup_runs` table, leaving this dormant; rebuilt 2026-06-21)
- [Backup manifest signing and rotation](crates/backup/DOX.md#manifest-signing-and-key-rotation) covers the Ed25519 and ML-DSA-65 formats, verified incremental reuse, independent restore pins and rollback. [Shared artifact signatures](crates/config-secret/DOX.md#artifact-signatures) specify the key formats and algorithm binding for backup, offline updates, jurisdiction packs and Exchange receipts.
- **Blob backup to S3/OSS/B2.** A `backup_runs` row — admin `POST /admin/system/backup` or a scheduled insert — fires `trg_backup_runs_notify` → the worker CAS-claims it (single-flight; a startup drain reprocesses stranded `pending` rows), snapshots live blobs, idempotently copies them (HeadObject **size**-skip + post-write size check), emits the manifest set (`manifests/incr-<ts>.json`, `config-<ts>.json`, the `backup-manifest-<ts>.json` index + the `backup-manifest.json` latest pointer written LAST as the commit point), mirrors to the optional cross-region replica (async, best-effort), then applies **real GFS tiered retention** (the `7d4w12m` counts are tier depths — retain the newest run per the most-recent `daily` distinct days, `weekly` distinct ISO-weeks, `monthly` distinct months; prune only runs in no retained bucket, so old monthly snapshots survive — prunes index objects, never blobs; per pruned run the secondary incr/config objects delete FIRST and the self-contained `backup-manifest-<ts>.json` index LAST, and the run's remaining deletes abort at the first failure: the `backup_runs` row is removed only after every object delete of that run succeeded (D-MAILSERVER-INTERNAL-BACKUP-F-003), so a failed pass keeps row + surviving objects for the next-pass retry). Restore treats that embedded manifest as integrity evidence only: it automatically applies reducer-classified safe configuration and quarantines every operator-approved/protected/unknown row; no public boolean can promote an embedded-only backup to a trusted source.
- **OSS driver transport posture** (storage-s3-plaintext-downgrade SHIP): empty `Endpoint` with explicit `Secure=false` is rejected before client construction (the region-derived default endpoint is always TLS); nil/true keep TLS — same contract as the backup-S3 constructor, enforced in direct construction and `NewDriver`. Loopback-HTTP compatibility and both scheme-conflict rejections unchanged. Migration `setStatus` detached writes are timeout-bounded (10s) and never silently ignored (errors log migration ID + intended status for reconciliation).
- **Restore.** `mailctl restore` drives the gateway setup-mode `POST /setup/{preflight,restore}` for config + blob restore (`internal/restore`, SHA-256-verified, hash-validated, single-flight). The full DB dump/restore (`pg_dump`/`pg_restore`) is operator-run via `mailctl backup-db`/`restore` with operator creds — the gateway's `setjoin_app` role is RLS-constrained, so it cannot dump every row. A full restore does blob-restore-through-the-gateway FIRST (while the system is empty, past the no-users guard) then `pg_restore`.
- **Encrypted-at-rest mail = two non-blob backup dependencies (SP1).** S/MIME recipient-encrypted mail (SP1) stores ONLY ciphertext in the blob and NULLs the body columns. Recovering it needs two secrets that live **outside** the blob store the Engine snapshots: (1) `user_smime_certs.private_key_enc` — per-user keys encrypted via `pgp_sym_encrypt` (`admin/admin_smime.go`), captured ONLY by the `pg_dump` (NOT the blob snapshot); and (2) `DB_ENCRYPTION_KEY` (= the `app.encryption_key` GUC set per-connection in `internal/db/pool.go`), captured by NO backup artifact at all — it must be stored separately in the operator secret store. Lose the key ⇒ every `private_key_enc` is undecryptable ⇒ every encrypted-at-rest body is permanently unrecoverable. The DR runbook MUST restore `DB_ENCRYPTION_KEY` before starting `mailserverd`. Full detail + the planned P5 post-restore zero-decryptable-rows assertion: `retired-docs:superpowers/plans/archive/2026-06-21-backup-restore-dr.md` §"S/MIME keystore + encryption key — permanent-loss risk".
- Design: `docs/design/archive/storage-ha-backup-restore.md`, `docs/design/mail/archive/mailctl-restore-lock-replication.md`. Plan: `retired-docs:superpowers/plans/archive/2026-06-21-backup-restore-dr.md`.
- `internal/backup/engine.go`, `internal/restore/engine.go`
- Admin: `POST /admin/system/backup`, list, download, delete
- WORM Object Lock on backup bucket: governance or compliance mode; configurable retention days

**HA Deploy wizard (Phase 37)**
- SeaweedFS HA deployment planner; scale-up/scale-down; systemd unit generation
- `GET/POST/DELETE /admin/deploy/`; `admin/admin_deploy.go`, `internal/deploy/`

**System + upgrade**
- The legacy `POST /admin/system/upgrade/{check,apply,rollback}` compatibility routes fail closed with typed RFC 9457 `410 Gone` before parsing input or touching the filesystem/database. `GET /admin/system/upgrade/status` remains read-only. No web or CLI path accepts a caller binary/path mutation.
- U0/V178 provides signed Community/Enterprise release and intent authority. U1 adds the root-owned no-listener observer, isolated updater credential, journal, and recovery guide. U2 adds immutable staging/adoption, fixed migration/systemd/rollback adapters, and `/usr/libexec/setjoin-recovery`. U3/V179 binds the current database timeline, HMACed application recovery set, exact intent recovery UUID/digest, and separate isolated restore proof; `shared/recoveryset` is the portable verifier. U4 exposes only bounded reducer-authoritative `/admin/system/upgrades*` routes for console/preview/challenge/intent/cancel/diagnostics/recovery evidence. V183+ release manifests additionally bind feature-registry digest/mode/rollback compatibility; updater preflight checks it before host mutation and rechecks post-commit/rollback. The daemon loads its fixed compiled mutation catalog only when root execution config, database execution gate, and verified recovery evidence all agree. Disposable-Ubuntu recovery/switch/rollback and the bilingual browser state matrix pass; production rollout flags remain OFF.
- The old path-based auto-update and separate maintenance-window routes remain authenticated compatibility shells only: every method returns typed RFC 9457 `410 Gone` before parsing or persistence and points operators to `/admin/updates/server`. No caller-controlled path can reach updater execution.
- `/admin/system/upgrade/`, `/admin/system/auto-update`, `/admin/system/maintenance-window`; `admin/admin_upgrade.go`, `admin/admin_autoupdate.go`

**Webhooks**
- Admin-scoped outgoing webhooks + HMAC-SHA256 signing; event catalog; delivery log. Admin creation may explicitly select `self` or `organization`; all pre-V211 rows default to `self` and intended organization subscriptions must be recreated explicitly.
- `/admin/webhooks`; `admin/admin_webhooks.go`; `internal/webhook/`
- `feature.webhook_publication_outbox` is DEFAULT OFF and gates only new durable enrollment. The unconditional WorkerPool drain converges committed residue. Delivery rows are atomically leased through the worker credential only when the fixed executor has capacity; active/retry policy and total attempts are rechecked at claim, and settlement is lease-owner fenced. Migrated groups include `user.created|updated|deleted`, `migration.completed|failed`, and committed `mail.received|mail.sent`. Mail facts are enrolled by worker-only protocol reducers with database-derived user/mailbox subjects; payload remains exact SMTP-envelope `{from,to}`, one stable event per recipient. Held/denied/system/local-fanout/group-recursion paths do not invent facts; scheduled and approved sends publish only when they actually commit. OFF compatibility dispatches only after commit through `DispatchForMailbox`. HTTP is at-least-once and receivers deduplicate by stable CloudEvent `id`. Operator contract: `docs/guides/WEBHOOK_DELIVERY.md`.

**Air-gap update feed**
- Admin uploads binary bundle; clients download locally (no internet required)
- `POST /admin/updates/airgap/upload`, `GET /updates/appcast`; `internal/updates/`

**Client version control**
- Track device update status; push update to specific devices
- `/admin/updates/`; `admin/admin_updates.go`

**Telemetry**
- Privacy-first device telemetry; no PII stored; admin opt-in via `device_telemetry` toggle
- `POST /telemetry`; `internal/telemetry/`

**Client download page**
- Desktop client distribution with version cache; `GET /downloads`; `internal/downloads/`

### 4.6 Discovery + well-known + the public booking surface

- `GET /.well-known/setjoin` — SetJoin client discovery (crypto profile, MAM, login field)
- `GET /api/discover` — SRV/MX/.well-known auto-discovery for client setup
- `GET /.well-known/jmap` — JMAP session discovery (auth required)
- `GET /.well-known/autoconfig/mail/config-v1.1.xml` — Thunderbird (and compatible clients') autoconfig, unauthenticated (`internal/wellknown/autoconfig.go`). `r.Host` (port stripped, lowercased) must match an `is_local=TRUE` row in `domains`, else plain `http.NotFound` (the consumer is an XML client, not JSON — no RFC7807 problem body). Renders Mozilla's config-v1.1 XML: IMAP prefers implicit TLS (993/SSL) when `IMAPTLSAddr` is configured else STARTTLS (143); SMTP submission prefers implicit TLS (465/SSL) when a TLS submission listener is configured else STARTTLS (587) — today there is no dedicated 465 submission listener in `config.go`, so it always advertises 587/STARTTLS until one is added. This `.well-known` path works zero-DNS on the primary vhost; the `autoconfig.<domain>` subdomain convention some clients also probe is an optional manual DNS/SAN step, not auto-provisioned. MS Autodiscover is out of scope.
- **`/api/public/booking/*` — the FIRST unauthenticated public app surface** (feature #6, `feature.booking_pages`, DEFAULT OFF; `internal/booking.PublicHandler`; mounted in `registerPublicRoutes` outside `requireAuth`, exactly like the routes above): `GET /{slug}` (page meta) · `GET /{slug}/slots` · `POST /{slug}/book` · `POST /confirm` · `POST /cancel`. Toggle-off and an unknown/disabled slug are byte-identical 404s (enumeration parity — no oracle for "does this org even have booking enabled"). Two dedicated `HybridRateLimiter`s (read 60/min, write 5/15min); the global `middleware.SecurityHeaders` CSP still applies (proven for this surface by a dedicated test, not assumed). Full threat model + the recommended reverse-proxy/vhost exposure pattern: `docs/adr/DES-007-public-booking-surface.md`.

### 4.7 First-boot setup

- `GET /` → 302 to `/setup` when no users exist (`needsSetup()` checks `SELECT COUNT(*) FROM users`)
- Public HTTP exposes only read-only `GET /setup/status`. The former public mutation routes are absent from the router and OpenAPI contract. The setup SPA is status/instructions only and never accepts bootstrap or restore secrets.
- `mailctl bootstrap-admin` connects through the local owner database credential. `ensure_default_admin` takes the transaction-scoped bootstrap advisory lock and atomically refuses creation when any user already exists.
- **Local restore control** (`cmd/mailserverd/setup_control.go`, `admin/admin_setup.go`, consuming `internal/restore.Engine`): `mailctl restore` dials the filesystem-permissioned Unix socket (`SETJOIN_CONTROL_SOCKET`, default `/run/setjoin/control.sock`; directory 0750, socket 0600). The socket alone mounts `POST /setup/preflight` and `POST /setup/restore`; the public TCP listener never does. Restore remains synchronous, re-checks the no-users rail, uses the reducer-authoritative single-flight job, and finalizes job state with a bounded request-independent context so a disconnected operator cannot strand the lease. Signed recovery trust, stored source profiles/secret references, and quarantine-on-untrusted-restore remain owned by the active security-boundary plan.
- `admin/admin_setup.go`; local control listener at `cmd/mailserverd/setup_control.go`; read-only setup SPA at `webmail/src/routes/setup/`

### 4.8 Webmail SPA (thin map — detail in `webmail/AGENTS.md`)

The production SPA responder is `cmd/mailserverd/static_responder.go`, shared
directly by production and table tests. At startup it validates the build-bound
representation manifest and refuses a mismatched/tampered artifact. It serves
Brotli, then gzip, then identity with representation-correct strong ETags and
`Vary: Accept-Encoding`; Range stays identity. Hashed `_app/immutable` assets
are one-year immutable, while HTML, the service worker, and mutable manifests
revalidate. Path containment and the pinned API/SPA fallback boundary remain
fail closed. Performance verification enters through
`bash scripts/ci/verify-webmail-performance.sh`; details are owned by the webmail
DOX and `docs/guides/WEBMAIL_PERFORMANCE_VERIFICATION.md`.

| Area | Routes | Key components |
|---|---|---|
| Inbox + mail | `/inbox`, `/quarantine` | `ComposeModal.svelte`, `ShadowDomEmail.svelte`, `EmailAnnotations.svelte`, `UndoToast.svelte`, `SnoozePicker.svelte`, `NewsletterBundle.svelte` |
| Calendar | `/calendar` | `CalendarApp.svelte` (+ `lib/components/calendar/`: `RecurrenceEditor.svelte`, `RoomFinder.svelte`, `ShareCalendarDialog.svelte`); RRULE compose/parse helper `lib/calendar/rrule.ts`. A3 wired: recurrence editor, occurrence-vs-series prompt, open-shared-calendar, share dialog, room finder, send-update, delegate respond, in-editor scheduling assistant |
| Contacts | `/contacts` | `DirectorySidebar.svelte`, `DirectoryMemberList.svelte` |
| Tasks | (integrated) | — |
| Directory | `/directory` | `OrgChart.svelte` |
| Settings | `/settings/**` | Language, TOTP, signatures, notifications, appearance, security score, login history, migration |
| Admin — mail | `/admin/(mail)/**` | users, mailboxes, domains, departments, rules, templates, quarantine, queue, reports, retention, DMARC, DNS, TLS, SMTP pipeline, spam, trace, migration, storage |
| Admin — identity | `/admin/(identity)/**` | auth methods, conditional access, identity / group mappings |
| Admin — system | `/admin/(system)/**` | features, alerts, deploy, system, updates, webhooks, logs, audit, eDiscovery, content-search, MAM, welcome email |
| UI library | `src/lib/components/ui/` | 28 primitives: Avatar, Badge, Button, Card, Checkbox, DateTimePicker, Dialog, EmptyState, IconButton, Input, Menu, Pagination, Progress, Radio, Resizer, Tooltip, + utilities |

---

## 5. Work Guidance

- All rules from root `AGENTS.md` apply here (DB security, PL/pgSQL conventions, webmail gates).
- Server-side Rust code, HTTP/protocol handlers, and background workers live under `server/` (see `server/AGENTS.md` and `server/bins/setjoind/DOX.md`).
- When adding a reducer, update `sql/reducers/README.md` and the relevant pgTAP tests. Ship schema, seed and changed reducer bodies through forward migrations for `mailctl schema apply`.
- Edge drift and coverage guards use `contracts/edge/openapi/edge.v1.yaml` and compile `server/crates/edge-contract/src/route_catalog.rs`. Run `scripts/guards/check-edge-contract-drift.sh` and `scripts/guards/check-edge-contract-ratchet.sh` after changes to registrations, mounts or middleware.
- The expected database-schema version is **derived** from the embedded `V<NNN>__*.sql` files in `sql/dbschema/` via `server/crates/schema/` — adding a `V<NNN>__*.sql` bumps it automatically, with no manual constant to increment.

---

## 6. Verification

```bash
# Build Rust server binaries (setjoind, mailctl, asrbotd)
bash scripts/ci/build.sh

# Rust server tests and conformance gates
bash scripts/guards/check-server-rust.sh

# Reducer tests (requires test DB)
pg_prove -d mailserver_test sql/tests/*.pg

# Webmail type-check (must be 0 errors, 0 warnings)
(cd webmail && npm run check)

# Webmail unit tests
(cd webmail && npm test)

# Full suite
bash scripts/test.sh

# E2E protocol tests
bash scripts/dev/e2e.sh          # all
bash scripts/dev/e2e.sh imap
bash scripts/dev/e2e.sh smtp
bash scripts/dev/e2e.sh ldap
```

The IMAP E2E lane starts two loopback-only disposable servers: Alpine Dovecot
for plaintext protocol compatibility and the digest-pinned Apache James demo
for verified STARTTLS. Both consume the same three-message/flag fixture and
must pass connection, full fetch, cursor resume and bad-credential cases. The
test-only loopback dial injection does not relax the production migration SSRF
policy.

---

## Workspace layout and crate ownership

Use the owner below for implementation contracts and the nearest `AGENTS.md` for work instructions.

- `Cargo.toml` — workspace (resolver 2, edition 2021, `rust-version` 1.97.1):
  - `bins/setjoind` owns subsystem selection, socket activation, listener admission, ordered dispatch and drain. See the [host contract](bins/setjoind/DOX.md) and [HTTP listener ownership checks](bins/setjoind/DOX.md#verification).
  - `crates/http-adapters` (`setjoin-http-adapters`) binds HTTP, JMAP, DAV and streaming capabilities to the host. See the [HTTP contract](crates/http-adapters/DOX.md).
  - `crates/admin-adapters` (`setjoin-admin-adapters`) binds account, directory, platform and [Agent requests](crates/admin-adapters/DOX.md#agent-requests) to HTTP. See the [administration contract](crates/admin-adapters/DOX.md).
  - `crates/worker-adapters` (`setjoin-worker-adapters`) binds claim leases, stores, clients and supervised jobs. See the [worker contract](crates/worker-adapters/DOX.md).
  - `bins/asrbot` (`setjoin-asrbot`, #356) — Rust `asrbotd`, the Meet captions room bot: [contract](bins/asrbot/DOX.md).
  - `crates/authz` (`setjoin-authz`) — shared `authorize` chain; [contract](crates/authz/DOX.md#shared-authorize-chain-moved-verbatim-from-server-rustagentsmd-385).
  - `crates/contracts` (`setjoin-contracts`) — typed command/authority
    contracts (`SetMessageSeen`, `CommandSheet`, `CommandEnvelope::validate`,
    `OperationResult`, `EffectRequirement`, `SavepointPolicy`). No SQL, I/O or
    credentials.
  - `crates/db` (`setjoin-db`) — pure transaction-lifecycle model
    (`recover(CommitObservation)`). No database driver is linked here.
  - `crates/domains/blobs` (`setjoin-blobs`, #265) — F16 HTTP, verified contact photos, S3, retention, [deferred promotion](crates/domains/blobs/DOX.md#deferred-promotion) and supervised cleanup. See [DOX.md](crates/domains/blobs/DOX.md).
  - `crates/domains/jmap` (`setjoin-jmap`, #214/#316) — F18 ContactCard writes, verified first and deduplicated Email/set attachments, mail and mailbox methods including Inbox returns and reply submission on `setjoin-pg`; [contract](crates/domains/jmap/DOX.md).
    - The [organization template planner](crates/domains/jmap/DOX.md#organization-templates-u02-stage-a-986) (#986) checks scoped saves and builds insert, reply and plain-text previews in memory.
    - [A18 notifications and accessibility](crates/domains/jmap/DOX.md#cross-terminal-notifications-and-accessibility) (#984) checks synthetic keyboard paths, preview privacy, duplicate delivery and click access in memory.
    - [Mail follow-up tasks (A08, #979)](crates/domains/jmap/DOX.md#mail-follow-up-tasks) model task and calendar views, owner-only mail references and reminder retries in memory.
  - `crates/domains/static` (`setjoin-static`, #271) — F20/F22 public surface, bundled API reader and Assist; read [DOX.md](crates/domains/static/DOX.md).
  - `crates/domains/recording` (`setjoin-recording`) — [recording publication](crates/domains/recording/DOX.md)
    over injected trusted stores and [slide narration export validation](crates/domains/recording/DOX.md#slide-narration-export-1147-d17-stage-a).
  - `crates/pg` (`setjoin-pg`) — capability pools, direct listeners and standalone
    operator connections. Authz and pg tests use the private `crates/pg-mint` witness; [contract](crates/pg/DOX.md).
  - `crates/sql-catalog` (`setjoin-sql-catalog`, #541) — zero-proc-macro typed
    SQL contract catalog (`SqlContract`, `SqlScope`, `pg_rfc3339!`);
    [contract](crates/sql-catalog/DOX.md).
  - `tests/conformance` — shared inputs and live protocol and state assertions. See the [fixture contract](tests/conformance/DOX.md).
  - `tests/sql-contracts` (`setjoin-sql-contracts`, #541) — disposable-Postgres SQL verifier (`scripts/guards/check-rust-sql-contracts*.sh`); [contract](crates/sql-catalog/DOX.md).
- `fuzz/` — standalone libFuzzer parser harness (excluded from main workspace); see [fuzz/README.md](fuzz/README.md).
- `tools/bench-mark-read/` — see [benchmark details](DOX.md#benchmark-details).

### Domain, binary, and foundation crate ownership index

- `bins/mailctl` — operator CLI, offline Exchange reports, backups, migration rehearsals and process checks: [contract](bins/mailctl/DOX.md) (#352–#355).
- `crates/push` (`setjoin-push`) — shared push transports; [contract](crates/push/DOX.md) (#354).
- `crates/schema` (`setjoin-schema`) — embedded canonical SQL catalog; [contract](crates/schema/DOX.md) (#354).
- `crates/backup` (`setjoin-backup`) — backup formats and transports; [contract](crates/backup/DOX.md) (#355).
- Unflagged request admission: [authz DOX](crates/authz/DOX.md).
- Rust operation receipts: [foundation contract](crates/pg/DOX.md#mail-effect-receipts-257265779).
- Protected audit GUCs: [named foundation allowlist](crates/pg/DOX.md#protected-audit-gucs).
- F16 defaults ON with qualified replays; [family contract](crates/domains/blobs/DOX.md).
- `crates/domains/office` (`setjoin-office`, #270) — F15 Office with the shared curated-app response format, [desktop handoff checks](crates/domains/office/DOX.md#desktop-handoff-1062), [offline recovery](crates/domains/office/DOX.md#offline-recovery-1065) and native Drive version handoffs for [DOCX](crates/domains/office/DOX.md#native-docx-version-handoff-1066), [multi-sheet XLSX edits](crates/domains/office/DOX.md#pinned-xlsx-handoff-1067) and [PPTX](crates/domains/office/DOX.md#pptx-version-handoff-1068).
- `crates/domains/office` (`setjoin-office`, #270) — F15 Office with the shared curated-app response format, [desktop handoff checks](crates/domains/office/DOX.md#desktop-handoff-1062), [offline recovery](crates/domains/office/DOX.md#offline-recovery-1065) and native Drive version handoffs for [DOCX](crates/domains/office/DOX.md#native-docx-version-handoff-1066) (P01 checks source and output), [XLSX](crates/domains/office/DOX.md#pinned-xlsx-handoff-1067) and [PPTX](crates/domains/office/DOX.md#pptx-version-handoff-1068).
  - [External editor qualification and exit](crates/domains/office/DOX.md#external-editor-qualification-and-exit-1063) checks isolated callbacks and models session admission and exit without changing admin intent. Probe receipts cannot authorize production. Real WOPI provider and native Office LTSC 2024 channel parity remain pending.
- Authenticated Drive user scope: [foundation contract](crates/pg/DOX.md#authenticated-user-scope), used by F15.
- [Direct database tests](bins/mailctl/DOX.md#direct-database-commands-354) verify V003 through V006 retirements, including rollback and unchanged migration, device, timer and quarantine data. Fixture restoration releases partition locks between DDL statements.
- `crates/domains/approvals` (`setjoin-approvals`, #269) — F10; read its [DOX.md](crates/domains/approvals/DOX.md).
- `crates/domains/chat` (`setjoin-chat`, #266) — [F12 slices and compliance adapters](crates/domains/chat/DOX.md) and [in-memory team channel membership](crates/domains/chat/DOX.md#team-channel-membership-g05-stage-a-1166).
- `crates/domains/chat` (`setjoin-chat`, #266) — [F12 and compliance adapters](crates/domains/chat/DOX.md) and [internal DM and group sends](crates/domains/chat/DOX.md#internal-dm-and-group-sends) (#1167).
- `crates/domains/approvals` (`setjoin-approvals`, #269) — [F10 governance](crates/domains/approvals/DOX.md) and [file migration freeze and cutover](crates/domains/approvals/DOX.md#file-migration-freeze-and-cutover).
- `crates/domains/chat` (`setjoin-chat`, #266) — F12 slices and compliance adapters; [contract](crates/domains/chat/DOX.md).
- Shared [UUID, JSON, command digest, CSV and timestamp formats](crates/contracts/DOX.md) (#266, #682).
- Conformance fixture boundaries: [contract](tests/conformance/DOX.md) (#266).
- F12 user channel scope and HTTP tests: [Chat contract](crates/domains/chat/DOX.md#user-channel-scope-267) (#267).
- `crates/domains/guests` (`setjoin-guests`, #272) — F11; [contract](crates/domains/guests/DOX.md).
- `crates/domains/calendar` (`setjoin-calendar`, #296–#298/#426–#427) — F17 booking and iMIP mail, contacts, DAV, HTTP and both workers. See [contract](crates/domains/calendar/DOX.md).
- `crates/domains/drive` (`setjoin-drive`, #273) — F14 slices; [contract](crates/domains/drive/DOX.md).
  - [Sync revocation](crates/domains/drive/DOX.md#sync-revocation-f05-stage-a-1041) checks reconnects and late receipts in memory and distinguishes managed cache from plaintext exports.
  - [F04 sync resume](crates/domains/drive/DOX.md#sync-resume-f04-stage-a-1040) checks per-attempt receipts, retry deadlines and root rescans in memory.
- `crates/domains/drive` (`setjoin-drive`, #273) — [F14 contracts](crates/domains/drive/DOX.md) and [offline replay](crates/domains/drive/DOX.md#offline-replay-f02-stage-a-1039) for restart and watcher gaps in memory.
  - [Photo and scan index](crates/domains/drive/DOX.md#photo-and-scan-index-f15-stage-a-1004) checks version access and plans local scans in memory.
  - [F11 file views](crates/domains/drive/DOX.md#recent-shared-and-favorite-files-f11-stage-a-1002) plan scoped pages and recheck hits, suggestions and previews in memory.
- [Administration adapters](crates/admin-adapters/DOX.md) bind HTTP requests to the [identity domain](crates/domains/admin-identity/DOX.md), including complete user reads and required nullable grantor IDs.
- `crates/domains/directory-sync` (`setjoin-directory-sync`, #283) — [F02 AD, LDAP and SCIM](crates/domains/directory-sync/DOX.md), [address book segmentation](crates/domains/directory-sync/DOX.md#address-book-segmentation), and [Exchange proxy addresses and IMCEAEX resolution](crates/domains/directory-sync/DOX.md#exchange-proxy-addresses).
- [Administration adapters](crates/admin-adapters/DOX.md) bind HTTP requests to the [identity domain](crates/domains/admin-identity/DOX.md), including complete user reads and required nullable grantor IDs. The domain also verifies [team cutover recovery](crates/domains/admin-identity/DOX.md#team-cutover-recovery) offline.
- `crates/domains/directory-sync` (`setjoin-directory-sync`, #283) — F02 AD+LDAP+SCIM; [contract](crates/domains/directory-sync/DOX.md).
- `crates/domains/meet` (`setjoin-meet`, #285) — F13 HTTP, RTC, LiveKit and supervised reconciliation. [Contract](crates/domains/meet/DOX.md).
- `crates/domains/notes` (`setjoin-notes`, #999) — E03/V012 Notes notebooks, sections, pages, conflict copies, same-source search and `/api/notes/*` HTTP adapter; `feature.notes` defaults OFF. [Contract](crates/domains/notes/DOX.md).
  - [E04 shared notebook guard](crates/domains/notes/DOX.md#shared-notebook-guard-e04-stage-a-1037) checks membership, page and snippet access, download revocation and attached page creation in memory.
  - [E02 Outlook import planning](crates/domains/notes/DOX.md#outlook-import-planning-e02-stage-a-1036) checks source identity, field differences, retries and per-record corrections in memory.
  - [E07 canvas layout](crates/domains/notes/DOX.md#freeform-canvas-e07-1111) validates object bounds, table spans and file printout references in memory.
  - [E11 OneNote import planning](crates/domains/notes/DOX.md#onenote-preflight-and-import-plan-e11-1114) covers permission checks, per-item losses and in-memory retries. A real parser, native parity (E12, #1149) and live server/SQL wiring remain pending.
  - [E13 quick capture guard](crates/domains/notes/DOX.md#capture-guard-e13-stage-a) checks destination grants and live source access, bounds in-memory receipts and lists the caller's offline failures.
- `crates/domains/mailboxes` (`setjoin-mailboxes`, #292) — F05 slices (#293 migration); [contract](crates/domains/mailboxes/DOX.md).
  - [U10 account switch isolation](crates/domains/mail/DOX.md#account-switch-isolation) checks sender, folder, autocomplete and cache access across switches and logout in memory.
  - [Per-message Sent copy](crates/domains/mailboxes/DOX.md#per-message-sent-copy-u03-stage-a-987) checks folder access and plans copy-only recovery in memory (U03, #987).
  - [Standard client mail](crates/domains/mail/DOX.md#standard-client-mail) (A14 Stage A, #981) checks synthetic IMAP, POP3 and SMTP submission evidence offline. Live comparison remains pending.
- `crates/domains/devices` (`setjoin-devices`, #310–#312) — F07 MDM/MAM/offline; [contract](crates/domains/devices/DOX.md).
- [Complete query results](crates/pg/DOX.md#complete-query-results-760) are required before returning a successful list.
- `crates/config-secret` — [EK01 codec](crates/config-secret/DOX.md) and [PdfSet envelope encryption](crates/config-secret/DOX.md#pdfset-envelope-encryption-1532).
- `crates/protocols/ldap` (`setjoin-ldap`, #342) — [inbound GAL listener](crates/protocols/ldap/DOX.md) and [address book policy adapter](crates/protocols/ldap/DOX.md#address-book-policies-ex13-18-stage-b-1566).
- `crates/protocols/imap` (`setjoin-imap`, #343–#345) — IMAP listener (all commands, Inbox MOVE attribution, shared threat admission #202); [contract](crates/protocols/imap/DOX.md).
- `crates/domains/compliance` (`setjoin-compliance`, #289) — F04 eDiscovery, retention/audit and slice ownership. See the [contract](crates/domains/compliance/DOX.md) and [collaboration retention and case holds](crates/domains/compliance/DOX.md#collaboration-retention-and-case-holds-g21-stage-a-1153).
  - [Mail retention review](crates/domains/compliance/DOX.md#mail-retention-review) (A17 Stage A, #983) compares recovery and hold evidence and checks each exported item against its grant and audit receipt in memory.
- `crates/domains/mail-security` (`setjoin-mail-security`, #320) — F06 HTTP, [link notices](crates/domains/mail-security/DOX.md#link-notices), scoped moderation, policy and report workers. See [contract](crates/domains/mail-security/DOX.md), per-slice detail in `slices/*.md`.
- [Mail sensitivity labels](crates/domains/mail-security/DOX.md#mail-sensitivity-labels) (U01 Stage A, #985) distinguish advisory labels from enforced restrictions and check recipient grants in memory.
  - The [attachment and receipt guard](crates/domains/mail-security/DOX.md#attachments-and-receipts) (A16 Stage A, #982) checks preview access, file integrity and signature policy in memory. It keeps delivery and read reports separate.
- `crates/domains/platform` (`setjoin-platform`, #299) — F08 HTTP, curated-app and Office responses, configuration, storage, jobs and webhook delivery. See [contract](crates/domains/platform/DOX.md).
  - [Feature flags and external integrations](crates/domains/platform/DOX.md#feature-flags-and-external-integrations) (#913, W23 Stage A) checks switch previews, Office activation and webhook receipts in memory.
- [User settings and profile](crates/domains/user-settings/DOX.md) own bounded preferences, synchronization, profile and native `suite_settings` checks.
  - [Quick commands](crates/domains/user-settings/DOX.md#quick-commands) (U13 Stage A, #991) plan personal pin edits in memory and check current access on activation.
  - [Webmail 15 Stage A](crates/domains/user-settings/DOX.md#webmail-15-stage-a-905) checks draft protection, rule recovery, signature fidelity and welcome mail receipts in memory.
- [Conditional access](crates/domains/conditional-access/DOX.md) covers policy evaluation, location and strength formats, risk, console operations and the [Web collaboration pilot](crates/domains/conditional-access/DOX.md#web-collaboration-pilot-1152-g04-stage-a).
- [User settings and profile](crates/domains/user-settings/DOX.md) own bounded preferences, [collaboration accessibility](crates/domains/user-settings/DOX.md#collaboration-accessibility), synchronization, profile and native `suite_settings` checks.
- [Twelve-round candidate audit](crates/domains/conditional-access/DOX.md#twelve-round-candidate-audit) cross-checks 65 candidates and 17 downgrade proposals for J02 Stage A (#1011).
- The [collaboration authorization matrix](crates/domains/conditional-access/DOX.md#collaboration-authorization-matrix) checks synthetic Stage 0 expectations for six entry families in memory (#1005).
- [Restricted collaboration pilot approval](crates/domains/conditional-access/DOX.md#restricted-collaboration-pilot-approval) checks independent SP-0 and SP-A decisions, evidence and operation scope (G02 Stage A, #1043).
- [Conditional access](crates/domains/conditional-access/DOX.md) covers policy evaluation, location and strength formats, risk, console operations and [DM migration isolation](crates/domains/conditional-access/DOX.md#dm-migration-isolation).
- [Conditional access](crates/domains/conditional-access/DOX.md) covers policy evaluation, location and strength formats, risk, console operations and the [Stage 0 collaboration evidence ledger](crates/domains/conditional-access/DOX.md#collaboration-acceptance-evidence-g03-stage-0-1122).
- [Conditional access](crates/domains/conditional-access/DOX.md) covers policy evaluation, location and strength formats, risk, console operations and the [Stage 0 collaboration evidence ledger and its limits](crates/domains/conditional-access/DOX.md#collaboration-acceptance-evidence-g03-stage-0-1122).
- `crates/protocols/federation` (`setjoin-federation`, #346) — native socket-activated peer protocol and residue reaper; [contract](crates/protocols/federation/DOX.md).
- `crates/domains/rules` (`setjoin-rules`, #329) — F09 EdgeContract rule and template routes, scoped reducers, atomic audit/state, rule rescue, personal preview and retroactive sweep admission and polling. [Contract](crates/domains/rules/DOX.md) and [personal rule diagnostics with live fixture coverage](crates/domains/rules/DOX.md#personal-rule-diagnostics).
- `crates/protocols/smtp` (`setjoin-smtp`, #348–#351) — native listener, enabled inbound security, mail authentication and outbound delivery; [contract](crates/protocols/smtp/DOX.md).
- `crates/mime` (`setjoin-mime`, #348) — shared MIME parser and quoted-printable encoder, plus the candidate pure [Office package preflight](crates/mime/DOX.md#office-package-preflight-992). See [contract](crates/mime/DOX.md).
- Typed worker error projection: [PG contract](crates/pg/DOX.md#typed-worker-query-failures-348).
- `bins/auth` (`setjoin-auth`, #112) — identity HTTP library and [sign-in documents](bins/auth/DOX.md#sign-in-documents) for dedicated and combined hosts with fail-closed native HTTP IP-rule admission; [contract](bins/auth/DOX.md).
- `bins/setjoind` (#543, #685) — unified binary (`--subsystems`), `AuthAuthority`, `ListenHub`, strict schema refusal, socket handoff, graceful drain and [rule rescue and preview integration tests](bins/setjoind/DOX.md#verification). See the [contract](bins/setjoind/DOX.md).
- `crates/domains/identity` (`setjoin-identity`, #112) — F21 login/session/token, MFA and connector slices; [contract](crates/domains/identity/DOX.md).
- Authentication-time user transactions: [pg contract](crates/pg/DOX.md#authentication-time-user-transactions-112).
- `crates/tls` (`setjoin-tls`, #413, #559, #560) — slim pure-`rustls` TLS transport, atomic PEM hot-reloading (`ReloadingPem`), and optional HTTP mTLS `PeerCertificate`; [contract](crates/tls/DOX.md).
- Shared HTTP runtime gates and F03 evaluator (#187): [gateway contract](bins/setjoind/runtime-access.DOX.md).
- Terminal HTTP denials and mailbox-less guest discovery (#188): [gateway](bins/setjoind/DOX.md#terminal-shared-admission-406) and [authz](crates/authz/DOX.md#mailbox-less-http-guest-proof-406).
- Mailbox-less user transaction scope (#188): [PG contract](crates/pg/DOX.md#mailbox-less-user-transactions-188).
- `bins/mailctl` (`setjoin-mailctl`, #355/#778) — operator CLI for signed package verification, schema handoff, backup/restore, and database maintenance; [contract](bins/mailctl/DOX.md) and [release packaging](../deploy/packages/README.md).
- `crates/threat` (`setjoin-threat`, #202) — shared auth runtime, protocol admission and fallible HTTP IP-rule lookup; [contract](crates/threat/DOX.md).
- `crates/http-wire` (`setjoin-http-wire`, #681) — shared HTTP response framing, Edge Problem Details, ordinary JSON encoding and bounded request decoding, query handling, conditional requests, byte ranges and HTML/XML escaping. [Contract](crates/http-wire/DOX.md).
  - `crates/boot` (`setjoin-boot`, #415/#681) — host configuration, private auth paths, pre-listener checks and notification drain. See the [boot contract](crates/boot/DOX.md).
- Shared mailbox mail-read grants (#419): [authz contract](crates/authz/DOX.md#mailbox-mail-read-grants-419).
- Mailserver-local F21 self-service (#494): [identity contract](crates/domains/identity/SELF_SERVICE.md).
- [Strict UUID parsing](crates/contracts/DOX.md#uuid-identifiers-760) and persisted command fingerprints.
- `crates/spam` (`setjoin-spam`, #526) — shared keyed FTRL model and inbound batch scorer; [contract](crates/spam/DOX.md).
- `crates/certificates` — shared certificate/PEM profile and recipient trust cache; [contract](crates/certificates/DOX.md).
- `crates/calendar-format` — shared calendar parser; [contract](crates/calendar-format/DOX.md).
- [`crates/office-docx`](crates/office-docx/DOX.md) (`setjoin-office-docx`, #993) — pure narrow WordprocessingML body slice: paragraphs/runs/styles/whitespace round trip, paragraph/run insertion and deletion plus explicit mixed-run rewrites, read-only detection, independent copy save; no runtime wiring.
- `crates/presentation-format` (`setjoin-presentation-format`, #996) — pure PPTX narrow-slice seam for slide add/duplicate/reorder, hide, placeholder-bound text shapes with mixed-run edits, layout-seeded placeholder creation and whole-revision undo/redo, with read-only reasons and original bytes for unsupported input; [contract](crates/presentation-format/DOX.md).
- `crates/spreadsheet` (`setjoin-spreadsheet`, #994) — pure XLSX C01 slice: explicitly supported values/formats/active-sheet round trip, sheet insert/copy/move and row/column insert/delete reference translation (formulas, defined names, merges, column groups), append-only styles and no-clobber save, with unsupported objects refused; no database, auth or runtime wiring. [Contract](crates/spreadsheet/DOX.md); ARCH-043 direction (the accepted ADR is a read-only root-workspace reference and is not in this baseline).
- [`crates/workqueue`](crates/workqueue/DOX.md) (#548/#549/#681) — durable WorkQueue, per-item heartbeat guard, `worker_schedules` leases, DLQ (`operator`), privileged `worker` (family-isolated). `crates/worker-adapters/src/supervisor/` owns `WorkerSupervisor`, boot `BYPASSRLS`, WORM arming, drain-then-retire.
- `SyncWakeupHub` (`crates/domains/jmap/src/sync_hub.rs`, #552), `chat_changes` (`#553`), IMAP CONDSTORE/QRESYNC (`#554`): [setjoind DOX](bins/setjoind/DOX.md), [IMAP DOX](crates/protocols/imap/DOX.md).
- `crates/search` (`setjoin-search`, #556/#557/#558) — foundation two-tier search, pure-MIT `tantivy` + extraction/indexing + PG re-auth/eDiscovery/purge compaction/HA RPC; [contract](crates/search/DOX.md).
- `crates/edge-contract` (`setjoin-edge-contract`, #561) — [native gateway/auth routes and middleware](crates/edge-contract/DOX.md), [ERP reducer DTOs](crates/edge-contract/DOX.md#erp-reducer-contracts) and plain `serde` DTOs generated from `contracts/edge/openapi/edge.v1.yaml` (zero OpenAPI proc-macros, `scripts/guards/check-openapi-proc-macro-ban.sh` + `scripts/guards/check-edge-contract-drift.sh`).
- [Agent Access Door](crates/domains/agent/DOX.md) (`setjoin-agent`, #719) owns Agent REST, OAuth and MCP contracts, step-up grant management, [reply draft confirmation](crates/domains/agent/DOX.md#reply-drafts) and metadata-only audit. [Grant review](crates/domains/agent/DOX.md#grant-review-evidence) and [collaboration app and bot admission](crates/domains/agent/DOX.md#collaboration-app-and-bot-admission) remain inactive. The [adapter](crates/admin-adapters/DOX.md#agent-requests) preserves protocol errors.
- [Agent Access Door](crates/domains/agent/DOX.md) (`setjoin-agent`, #719) owns Agent REST, OAuth and MCP contracts, step-up grant management, [reply draft confirmation](crates/domains/agent/DOX.md#reply-drafts) and metadata-only audit. The [grant review classifier](crates/domains/agent/DOX.md#grant-review-evidence) and [monthly report verifier](crates/domains/agent/DOX.md#monthly-report-resume-i02-stage-a-1185) have no runtime wiring. The [adapter](crates/admin-adapters/DOX.md#agent-requests) preserves protocol errors.

## Office engine slice index

Relocated verbatim from `server/AGENTS.md` to preserve child-rail byte headroom.

- [Native macro replay](crates/domains/office/DOX.md#native-macro-replay-i04-stage-a-1048) checks approved business results, per-action consent and rollback evidence in memory.
- [VBA and legacy macro audit](crates/domains/office/DOX.md#vba-and-legacy-macro-audit-i05-stage-a-1049) inventories dependencies and compares approved synthetic captures in memory without running macros.
- [Windows COM and VSTO boundary](crates/domains/office/DOX.md#windows-com-and-vsto-boundary-i11-stage-a-1051) checks isolated original add-in eligibility and exit evidence in memory.
- [VSTO runtime evidence](crates/domains/office/DOX.md#vsto-runtime-evidence-i13-stage-a-1126) compares synthetic lifecycle, isolation and uninstall observations in memory.
- [I12 COM add-in comparison](crates/domains/office/DOX.md#com-add-in-comparison-i12-stage-a-1125) checks synthetic lifecycle traces and post-failure sessions in memory.
- [DOCX Drive handoff guard](crates/domains/office/DOX.md#docx-drive-handoff-guard-p09-stage-a) checks immutable version advances in memory.
- [Office DOCX slice](crates/office-docx/DOX.md) (`setjoin-office-docx`, #993) — paragraph/run/whitespace round trip, insertion, deletion and explicit mixed-run rewrites. Unsupported content opens read-only. Copy saves enforce compressed and expanded sizes. No runtime wiring. Native Word reopen unverified.
- [DOCX contract pagination](crates/domains/office/DOX.md#docx-contract-pagination-b02-stage-a-1024) checks synthetic CJK/Latin reflow, paragraph placement and physical print ranges in memory.
- The [DOCX copy planner](crates/domains/office/DOX.md#docx-independent-copies-b01-stage-a-993) checks B01 source and destination scope, paragraph edits and copy readback in memory.
- [DOCX complex objects](crates/domains/office/DOX.md#docx-complex-objects-b15-stage-a-1132) checks B15 editability, inert handling and round-trip identity in memory.
- [Mail merge preview](crates/domains/office/DOX.md#mail-merge-preview-b09-stage-a-1026) checks scoped CSV and XLSX selections and returns isolated previews or row diagnostics in memory.
- [Document exchange](crates/domains/office/DOX.md#document-exchange-b16-stage-a-1027) binds B16 choices to one Drive version and verifies the original and separate copy in memory.
- [Mail merge generation plan](crates/domains/office/DOX.md#mail-merge-generation-plan-b10-1131) checks preview bindings and policy before returning per-recipient DOCX, PDF and draft outputs.
- [DOCX caption integrity](crates/domains/office/DOX.md#docx-caption-integrity-b06-stage-a-1130) tracks figure and table numbering and stable cross-reference IDs in memory.
- [DOCX review relay](crates/domains/office/DOX.md#docx-review-relay-b04-stage-a-1025) checks two reviewers’ turns, anchored discussions and author-scoped revision decisions in memory.
- [DOCX paragraph co-editing](crates/domains/office/DOX.md#p06-paragraph-co-authoring-1129) covers in-memory conflicts, reconnect authorization and private exit journals.
- [DOCX notes and bibliography](crates/domains/office/DOX.md#docx-notes-and-bibliography-b07-stage-a-1071) checks note pairs and citation keys and plans renumbering in memory.
- [DOCX review merge](crates/domains/office/DOX.md#docx-review-merge-1074) checks scoped B17 inputs and retains both reviews in unresolved paragraph conflicts.
- [Contract PDF gate](crates/domains/office/DOX.md#contract-pdf-gate-b08-stage-a-1072) checks review disclosures, pagination, embedded fonts and revision binding in memory.
- [DOCX styles and sections](crates/domains/office/DOX.md#docx-styles-and-sections-b14-stage-a-1073) checks template inheritance, header and footer bindings and page numbering in memory.
- [DOCX outline and TOC](crates/domains/office/DOX.md#docx-outline-and-toc-b05-stage-a-1070) checks cached entries and navigation trees against paginated headings in memory.
- [DOCX table pagination](crates/domains/office/DOX.md#docx-table-pagination-b03-stage-a-1069) plans measured rows and checks repeated headers, page breaks and floating figures in memory.
- [XLSX copy guards and style limits](crates/domains/office/DOX.md#pinned-xlsx-handoff-1067).
- [P10 XLSX handoff guard](crates/domains/office/DOX.md#pinned-xlsx-handoff-1067) validates prepared bytes, write grants and version changes in memory.
- [XLSX cross-sheet recalculation](crates/domains/office/DOX.md#xlsx-cross-sheet-recalculation-c02-stage-a-1028) checks stale caches and typed incremental, full and reopened results on synthetic workbooks.
- [Protected workbook exchange](crates/domains/office/DOX.md#protected-workbook-exchange-c14-stage-a-1030) checks C14 copy scope and reports format, risk and protection differences in memory.
- [XLSX round trip (C01)](crates/domains/office/DOX.md#xlsx-round-trip-c01-stage-a-994) stages edits by sheet ID and verifies references before returning a handoff payload.
- [Pivot chart refresh](crates/domains/office/DOX.md#pivot-chart-refresh-c07-stage-a-1162) checks source, pivot and chart bindings in memory.
- [Print area PDF](crates/domains/office/DOX.md#print-area-pdf-c08-stage-a-1029) checks CSV previews, visible print ranges and version-bound report replacement in memory.
- [XLSX copy guards and style limits](crates/domains/office/DOX.md#pinned-xlsx-handoff-1067) and [workbook data model policy](crates/domains/office/DOX.md#workbook-data-model-policy-c12-1163-stage-a).
- [XLSX coauthoring policy](crates/domains/office/DOX.md#xlsx-coauthoring-policy-c16-stage-a-1173) checks edit revisions, pending drafts and comment threads in memory.
- [D04 PPTX playback](crates/domains/office/DOX.md#pptx-playback-d04-stage-a-1034) guards in-memory display changes and focus restoration with an acknowledged blank on all surfaces.
- [PPTX slide object copies](crates/domains/office/DOX.md#pptx-slide-object-copies-d03-stage-a-1033) check D03 group and connector preservation, editable payloads and accessibility in memory.
- [PPTX master edit rehearsal](crates/domains/office/DOX.md#pptx-master-edit-rehearsal-1032) checks D02 title and theme inheritance, text diagnostics and layout reapplication in memory.
- [PPTX round-trip verification](crates/domains/office/DOX.md#pptx-round-trip-verification-d01-stage-a-996) replays scoped D01 edits and checks history and the reopened engine export in memory.
- [Basic PPTX transitions](crates/domains/office/DOX.md#basic-pptx-transitions-1141) validate direction and timing, then sample D06 slide layers with a reduced-motion option.
- [PPTX version handoff](crates/domains/office/DOX.md#pptx-version-handoff-1068) covers P11 Stage A validation and the in-memory Drive head comparison.
- [D16 deck coauthoring policy](crates/domains/office/DOX.md#d16-deck-coauthoring-policy-1146) covers shape conflicts, version checks and anchored comments in memory.
- [D19 deck compatibility](crates/domains/office/DOX.md#d19-deck-compatibility-1035) checks synthetic LTSC 2024 and 365 legacy-deck operations, keyframes and timing per effect.
- [XLSX lookup verification](crates/domains/office/DOX.md#xlsx-lookup-verification-1164) checks INDEX, MATCH and XLOOKUP on decoded cells in memory.
- [D09 transition validation](crates/domains/office/DOX.md#d09-transition-validation-1144) checks PPTX effect parameters and selects a reduced-motion fallback in memory.
- [PPTX mask transitions](crates/domains/office/DOX.md#pptx-mask-transitions-1142) validate D07 variants, grid dimensions and edge settings before applying reduced motion.
- [Microsoft 365 function comparisons](crates/domains/office/DOX.md#microsoft-365-function-comparisons-c15-stage-a-1031) isolate LTSC controls, release differences and preview probes for synthetic review.
- [Microsoft 365 text and statistics verifier](crates/domains/office/DOX.md#microsoft-365-text-and-statistics-verifier-x31-stage-a-1140) computes offline reference results for seven worksheet functions.
- [XLSX entity field verification](crates/domains/office/DOX.md#xlsx-entity-fields-x30-stage-a-1139) covers FIELDVALUE and dot paths in tenant-scoped snapshots.
- [XLSX lexical evaluation](crates/domains/office/DOX.md#xlsx-lexical-evaluation-x10-stage-a-1138) covers bounded numeric expressions and array callbacks in memory.
- [XLSX array verifier](crates/domains/office/DOX.md#xlsx-array-verifier-x08-stage-a-1137) checks captured slicing, stacking and wrapping results in memory.
- [X05 array verifier](crates/domains/office/DOX.md#xlsx-array-verifier-x05-stage-a-1135) compares decoded SEQUENCE and seeded RANDARRAY results in memory.
- [XLSX automation review](crates/domains/office/DOX.md#xlsx-automation-review-i15-stage-a-1052) compares synthetic script, cloud connector and Python behavior in memory and reports data destinations.
- [XLSX external refresh policy](crates/domains/office/DOX.md#external-refresh-policy-c11-stage-a-1134) checks manual source approvals, limits and DNS answers in memory. Refresh defaults OFF.
- [Monthly pivot validation](crates/domains/office/DOX.md#monthly-pivot-validation-c06-stage-a-1133) checks internal C06 refreshes, slicers and cache consistency in memory.
- [X07 dynamic array verifier](crates/domains/office/DOX.md#dynamic-array-verifier-x07-stage-a-1136) computes bounded reference spills from decoded cells in memory.
- [Remote presentation](crates/domains/office/DOX.md#remote-presentation-d18-stage-a-1108) checks presenter controls and viewer access to visible slides in memory.
- [Slide media validation](crates/domains/office/DOX.md#slide-media-validation-1107) checks embedded payloads, trims, fades, volume and external playback policy in memory.
- [PPTX animation timeline](crates/domains/office/DOX.md#pptx-animation-timeline-1106-d12-stage-a) validates slide-local effect dependencies and preserves click groups in reduced motion.
- [PPTX Zoom path validation](crates/domains/office/DOX.md#pptx-zoom-path-validation-1105) checks deck-scoped links and replays bounded D11 show paths in memory.
- [PPTX transition timing](crates/domains/office/DOX.md#pptx-transition-timing-1104) validates slide sound bindings and resolves click and timer advances in memory.
- [XLSX CUBE verification](crates/domains/office/DOX.md#xlsx-cube-verification-x29-stage-a-1103) checks literal formulas, tenant grants and availability in memory.
- [XLSX web function policy](crates/domains/office/DOX.md#xlsx-web-function-policy-x28-stage-a-1102) checks local transforms and default-denied HTTPS endpoints in memory.
- [XLSX database functions](crates/domains/office/DOX.md#xlsx-database-functions-x26-stage-a-1100) evaluate and verify bounded database and criteria grids in memory.
- [XLSX information verifier](crates/domains/office/DOX.md#xlsx-information-verifier-x25-1099) checks X25 results against workbook-local values and metadata.
- [X24 engineering verifier](crates/domains/office/DOX.md#x24-engineering-verifier-1098-stage-a) supplies independent scalar reference values for complex arithmetic, BESSELJ, ERF and ERFC.
- [XLSX engineering verifier](crates/domains/office/DOX.md#xlsx-engineering-verifier-x23-stage-a-1097) checks scalar base, bitwise and unit conversions in memory.
- [XLSX depreciation and fractional dollars](crates/domains/office/DOX.md#xlsx-depreciation-and-fractional-dollars-x22-1096) covers the in-memory X22 Stage A verifier.
- [X21 bond and security verifier](crates/domains/office/DOX.md#x21-bond-and-security-verifier-1095) checks numeric worksheet results in memory.
- [XLSX cash flows and interest](crates/domains/office/DOX.md#xlsx-cash-flows-and-interest-x20-stage-a-1094) verifies X20 numeric inputs in memory.
- [X19 discrete distribution verifier](crates/domains/office/DOX.md#x19-discrete-distribution-verifier-1093) checks five scalar worksheet functions in memory.
- [X17 continuous distribution verifier](crates/domains/office/DOX.md#x17-continuous-distribution-verifier-1091) checks scalar densities, CDFs and normal quantiles in memory.
- [X18 statistical verifier](crates/domains/office/DOX.md#xlsx-statistical-verifier-x18-stage-a-1092) checks confidence margins and significance tests on bounded numeric samples.
- [XLSX legacy statistics verifier](crates/domains/office/DOX.md#xlsx-legacy-statistics-verifier-1101) compares X27 calls and their successors in memory.
- [X15 Stage A statistics verifier](crates/domains/office/DOX.md#xlsx-statistics-verifier-x15-stage-a-1089) checks variance, standard deviation, percentiles, quartiles and ranks in memory.
- [XLSX date and workday verifier](crates/domains/office/DOX.md#xlsx-date-and-workday-verifier-x13-1087) checks X13 calculations in the Excel 1900 system.
- [X11 text verifier](crates/domains/office/DOX.md#x11-text-verifier-1085-stage-a) checks UTF-16 and East Asian byte positions, Unicode codes and width folding in memory.
- [XLSX logic and error verifier](crates/domains/office/DOX.md#xlsx-logic-and-error-verifier-x09-1084) checks decoded X09 calls in memory.
- [X14 statistics verifier](crates/domains/office/DOX.md#xlsx-statistics-verifier-1088) checks decoded Excel calls and captured results in memory.
- [X12 text verification](crates/domains/office/DOX.md#x12-text-verification-1086) checks scalar text operations and numeric formatting in memory.
- [X04 numeric verifier](crates/domains/office/DOX.md#x04-numeric-verifier-1083) checks combinatorics, matrices and series sums in memory.
- [X03 math verifier](crates/domains/office/DOX.md#x03-math-verifier-1082-stage-a) checks scalar trigonometric and hyperbolic results in memory.
- [XLSX numeric verifier](crates/domains/office/DOX.md#xlsx-numeric-verifier-x02-stage-a-1081) checks scalar results and worksheet errors in memory.
- [XLSX spill recovery](crates/domains/office/DOX.md#xlsx-spill-recovery-c04-stage-a-1076) previews collisions and recovery after workbook edits.
- [XLSX calculation controller](crates/domains/office/DOX.md#xlsx-calculation-controller-c03-stage-a-1075) checks cache freshness and circular calculation results in memory.
- [XLSX sum and rounding verifier](crates/domains/office/DOX.md#xlsx-sum-and-rounding-verifier-x01-stage-a-1080) checks decoded ranges and decimal rounding in memory.
- [XLSX copy guards and style limits](crates/domains/office/DOX.md#pinned-xlsx-handoff-1067) and [C09 workbook and formula preflight](crates/domains/office/DOX.md#xlsx-scale-limits-c09-stage-a-1078).
- [XLSX what-if analysis](crates/domains/office/DOX.md#xlsx-what-if-analysis-c13-stage-a-1079) guards data table placement, Goal Seek convergence and scenario rollback in memory.
- [XLSX tables, names and validation](crates/domains/office/DOX.md#xlsx-tables-names-and-validation-c05-stage-a-1077) checks decoded declarations and candidate values in memory.
- [X16 forecast verifier](crates/domains/office/DOX.md#x16-forecast-verifier-1090-stage-a) checks single-predictor regression and forecast results in memory.
- [PdfSet sidecar](crates/domains/office/DOX.md#pdfset-sidecar-p01) gates engine calls on [P01 PDF admission](crates/mime/DOX.md#pdfset-admission-p01). The CLI stays disabled without a configured executable.
- [PdfSet Phase B viewport](crates/domains/office/DOX.md#pdfset-phase-b-viewport-1521) checks WASM dependencies, worker limits, DOM messages and tile parity (default-OFF).
- [PdfSet oracle qualification](crates/domains/office/DOX.md#pdfset-oracle-qualification-1534) grades captured pdfcraft results against PDF24, Stirling PDF and Acrobat Pro offline.
- [Office version relay](crates/domains/office/DOX.md#current-version-relay-p02-stage-a-1023) verifies P02 opens, locks, replay receipts and conflict branches in memory.
- [Offline Office recovery](crates/domains/office/DOX.md#offline-recovery-1065) models grant checks, local writes and reconnect conflicts against P02 projections. No desktop integration.
- [Edit history and restore](crates/domains/office/DOX.md#edit-history-and-restore-1061) pins Office comparisons and guards append-only restores in memory.
- [Editor keyboard navigation](crates/domains/office/DOX.md#editor-keyboard-navigation-p07-stage-a-1064) validates focus shortcuts, toolbar and modal exits, and screen-reader announcements in memory.
- [Office.js host capabilities](crates/domains/office/DOX.md#officejs-host-capabilities-i07-stage-a-1124) checks original manifests against exact host builds and guards entries and events in memory.
- [Offline edit journal](crates/domains/office/DOX.md#offline-edit-journal-p08-stage-a) verifies ordered local edits and preserves the verified prefix and conflict branches.
- [Desktop handoff](crates/domains/office/DOX.md#desktop-handoff-1062) checks Office packages and live grants. The [P04 return plan](crates/domains/office/DOX.md#desktop-return-plan-p04-stage-a) compares scoped versions and save evidence in memory. Native launch stays gated. [Office copy inspection](bins/mailctl/DOX.md#office-copy-inspection-992) runs offline.
- [External editor qualification and exit](crates/domains/office/DOX.md#external-editor-qualification-and-exit-1063) keeps isolated receipts out of production and preserves the admin toggle during outages. Real WOPI provider and native Office LTSC 2024 channel parity remain pending.
- [Legacy extension inventory](crates/domains/office/DOX.md#legacy-extension-inventory-i03-stage-a-1007) compares approved synthetic metadata without running macros or loading plug-ins.
- [Desktop handoff](crates/domains/office/DOX.md#desktop-handoff-1062) checks Office packages, live grants and Drive versions in memory. Native launch stays gated. [Office copy inspection](bins/mailctl/DOX.md#office-copy-inspection-992) runs offline.
- [External editor channel guard](crates/domains/office/DOX.md#external-editor-channel-guard-p05-stage-a) (#1063) checks provider evidence and plans launch-bound exits in memory. Real WOPI and native Office parity remain pending.
- [Office.js sample](crates/domains/office/DOX.md#officejs-sample-i08-stage-a-1155) checks synthetic host events, save retries and reopened objects per add-in and host.
- [MS Compatibility gradient](crates/domains/office/DOX.md#ms-compatibility-gradient-1535) compares WordSet, SlideSet and GridSet against Office 2024 LTSC captures. The offline runner checks capture integrity, Strict fidelity and two consecutive months of graduation evidence.
- [PPTX Morph transition](crates/domains/office/DOX.md#pptx-morph-transition-1145) matches slide objects and interpolates transforms in memory.
- [PPTX transition validation](crates/domains/office/DOX.md#pptx-transition-validation-1143) checks D08 geometry and timing and resolves reduced motion for Dynamic Content and 3D presets.
- [Spreadsheet engine](crates/spreadsheet/DOX.md) extends the pure XLSX C01 slice with no DB/auth/runtime wiring; native Excel reopen is unverified. See [calc modes](crates/spreadsheet/DOX.md#calculation-modes-c03-1075), [charts](crates/spreadsheet/DOX.md#editable-charts-c07-1162), [X01–X29](crates/spreadsheet/DOX.md#worksheet-functions), [X30](crates/spreadsheet/DOX.md#entity-fields-x30-1139), [X31](crates/spreadsheet/DOX.md#microsoft-365-increment-x31-1140), [Power Query](crates/spreadsheet/DOX.md#controlled-external-data-and-power-query-preview-c11-1134), [data models](crates/spreadsheet/DOX.md#data-models-relationships-and-measures-c12-1163), [what-if](crates/spreadsheet/DOX.md#what-if-analysis-c13-1079), [read-only exchange](crates/spreadsheet/DOX.md#read-only-workbook-exchange-c14-1030) and [co-authoring](crates/spreadsheet/DOX.md#offline-co-authoring-c16-1173).
- Presentation format (#996) has a [PPTX engine](crates/presentation-format/DOX.md) and [local copy editor](crates/presentation-format/DOX.md#local-copy-editor) without DB/auth/runtime wiring. Native PowerPoint acceptance remains 未验. Covers [embedded media](crates/presentation-format/DOX.md#embedded-media-1107), [local review](crates/presentation-format/DOX.md#local-review-and-version-comparison-1146), and [offline courseware](crates/presentation-format/DOX.md#offline-courseware-1147-d17).
- Setjoin spreadsheet slice: `cargo test --locked --offline -p setjoin-spreadsheet` in `server/`; see [contract](crates/spreadsheet/DOX.md#verification).

## Stage A feature index
- [First-round candidate audit](crates/domains/conditional-access/DOX.md#first-round-candidate-audit) checks provenance for 68 supplemental candidates and preserves Classic lifecycle dates (J01, #1010).

- [Admin applicability](crates/domains/conditional-access/DOX.md#admin-applicability) (J04, #1013) checks tenant access and reports five independent evidence conclusions per app, platform, version and workflow in memory.
- [Self-hosted extension approval](crates/domains/conditional-access/DOX.md#self-hosted-extension-approval) (#1050, I06) checks package, session and object permissions in memory and closes stale or revoked reviews.

### Mail and channel history

  - [Organization address map review](crates/domains/calendar/DOX.md#organization-address-maps) covers U06 (#1019) destination disclosure, copy fallback and confirmation checks in memory.
  - [Classic directory, delegation and calendar](crates/domains/mail/DOX.md#classic-directory-delegation-and-calendar) checks synthetic A11 (#1057) observations and scopes proposed availability reads in memory.
  - [Monthly report PDF draft](crates/domains/mail-security/DOX.md#monthly-report-pdf-draft) covers offline approval and duplicate checks for I01 Stage A.
- [Shared mailbox offline access](crates/domains/mail/DOX.md#shared-mailbox-offline-access) covers A13 (#1015) grant expiry, residual copies and reconnect checks in memory.
- [Personal address book and calendar sync](crates/domains/calendar/DOX.md#personal-address-book-and-calendar-sync) checks synthetic projections, offline conflicts, deletion and account removal in memory (A15, #1016).
- [Policy archive and controlled export](crates/domains/compliance/DOX.md#policy-archive-and-controlled-export) covers U04 (#1017) server copy previews, hold checks and scoped manifest verification in memory.
- [vCard exchange](crates/domains/calendar/DOX.md#vcard-exchange-u05-stage-a-1018) checks bilingual previews, selected fields and import conflicts in memory.
- [Native My Day](crates/domains/jmap/DOX.md#native-my-day-u07-stage-a-1020) plans ordered task references, original-task completion and local-date rollover in memory.
- [Online archive (U12, #1021)](crates/domains/mail/DOX.md#online-archive-u12-stage-a-1021) checks owner-scoped search results, revocation and restore plans in memory.
- [Protected mail](crates/domains/mail-security/DOX.md#protected-mail-u14-stage-a-1022) checks S/MIME and OME send plans and identity-bound content release in memory.
- [Outlook Web add-in guard](crates/domains/conditional-access/DOX.md#outlook-web-add-in-guard) rechecks mailbox capabilities, host events and send approval in memory (#1156, I09).
- [Classic incremental sync](crates/domains/mail/DOX.md#classic-incremental-sync-a10-1014) checks paired mailbox traces, reconnect positions and send retries offline for A10.
- [Exchange GA-2 Stage A](crates/http-adapters/DOX.md#exchange-ga-2-stage-a) grades journeys 1–6 and checks AD revocation across all six protocols in memory (#1530).
- [Migration project authorization](crates/domains/platform/DOX.md#migration-project-authorization) isolates read-only Files and Teams inventory by owner, source and run (H01, #1006).
- [Teams preflight](crates/domains/platform/DOX.md#teams-preflight) inventories membership periods, channel history and restricted file references in memory (H03, #1046).
- [Channel history import](crates/domains/platform/DOX.md#channel-history-import) checks scope, sequence, retries and notification suppression in memory.
- [Journey 7 cutover reconciliation](crates/domains/mailboxes/DOX.md#journey-7-cutover-reconciliation) verifies exactly-once mail recovery and rollback evidence in memory (#1531).
- [Mail merge dispatch](crates/domains/rules/DOX.md#mail-merge-dispatch) models B12 confirmation and pause/resume in memory.
- [Journal delivery policy](crates/domains/compliance/DOX.md#journal-delivery-failures) covers Stage A dead letters, alerts, participant checks and mailbox-specific replay receipts.
- [Mail merge batch approval](crates/domains/rules/DOX.md#mail-merge-batch-approval) checks tenant limits and dual review in memory before release.

### Drive and sync

  - [Retention and holds](crates/domains/drive/DOX.md#retention-and-holds-f14-stage-a-1003) cover per-version lifecycle decisions, export grants and source governance checks in memory.
  - [Files-On-Demand](crates/domains/drive/DOX.md#files-on-demand-f08-stage-a-1151) models verified hydration, pinning and local eviction in memory.
  - [OneDrive preflight](crates/domains/drive/DOX.md#onedrive-preflight-h02-1045) checks scoped cloud histories, desktop visibility, effective shares and cursor retries in memory.
  - [Quarantine batch resume](crates/domains/drive/DOX.md#quarantine-batch-resume-h05-1123) verifies isolated file histories and receipts in memory.
  - [Sync diagnostics](crates/domains/drive/DOX.md#sync-diagnostics-f16-stage-a-1121) scope reports to one managed root and reserve recovery planning for its owner.
  - [Collaborative saves](crates/domains/drive/DOX.md#collaborative-saves-f13-stage-a-1120) model session locks and conflict copies in memory.
  - [Transfer policy](crates/domains/drive/DOX.md#transfer-policy-f12-stage-a-1119) tracks confirmed uploads, quota reservations and bandwidth in memory.
  - [Multi-space sync planning](crates/domains/drive/DOX.md#multi-space-sync-planning-f09-stage-a-1118) covers local exclusions, shortcut grants and reversible root moves in memory.
  - [Sync restore planning](crates/domains/drive/DOX.md#sync-restore-planning-f06-stage-a-1117) checks recycle-bin and history sources in memory and preserves concurrent edits on main.

### Notes and imports

  - [Migration identity and disposition](crates/domains/admin-identity/DOX.md#migration-identity-and-disposition) checks H04 identity approvals, item decisions and read-only custody before cutover.
  - [Protected page recovery](crates/domains/notes/DOX.md#page-recovery-and-protected-sections-e10-1113) checks the session unlock and live grants on each in-memory history operation.
  - [Offline page edits](crates/domains/notes/DOX.md#offline-page-edits-e06-1110) require fresh permission and session checks before in-memory replay or conflict recovery.
  - [Sticky note sharing](crates/domains/notes/DOX.md#sticky-note-sharing-e05-1109) plans a new shared page in memory and keeps source provenance private.
  - [OneNote preflight and retries](crates/domains/notes/DOX.md#onenote-preflight-and-import-plan-e11-1114) run in memory on decoded inventories. Native parsing and live writes remain pending.
  - The [cross-system reference verifier](crates/domains/notes/DOX.md#cross-system-references-h07-stage-a-1190) checks tenant-bound mappings and explicit share reissues in memory.
  - [Quick Notes convergence](crates/domains/notes/DOX.md#quick-notes-convergence-e14-1115) verifies two devices in memory and preserves offline edits that race a soft delete.

### Server feature links

- [Assistant processing governance](crates/domains/conditional-access/DOX.md#assistant-processing-governance) (#1008, I16 Stage A) checks consent, live scope and human confirmation in memory.
- [Platform comparison](crates/domains/conditional-access/DOX.md#platform-comparison) (J05 Stage A, #1055) checks synthetic deployment, offline and accessibility evidence per device in memory.
- [Rolling candidate audit](crates/domains/conditional-access/DOX.md#rolling-candidate-audit) checks provenance and source classes for 68 slots and keeps the last two rounds observation only (J03 Stage A, #1012).
- [Server](AGENTS.md) — Rust server (`setjoind`, `mailctl`, `asrbotd`), Edge routing, protocols, authz, [JMAP method and push entitlements](crates/domains/jmap/DOX.md#http-push-and-synchronization-685), workers, [PPTX version handoff](crates/domains/office/DOX.md#pptx-version-handoff-1068), Exchange, [MAPI ICS checkpoints](crates/http-wire/DOX.md#mapi-ics-checkpoints) and [OST permissions and conflicts](crates/http-adapters/DOX.md#mapi-ics-admission), and conformance.
- [Office offline edit journal](crates/domains/office/DOX.md#offline-edit-journal-p08-stage-a) — scoped recovery and reconnect checks under [Server](AGENTS.md).
- [Server](AGENTS.md) — Rust server (`setjoind`, `mailctl`, `asrbotd`), Edge routing, protocols, authz, [JMAP method and push entitlements](crates/domains/jmap/DOX.md#http-push-and-synchronization-685), [screen sharing and remote control](crates/domains/recording/DOX.md#screen-sharing-and-remote-control), workers, Exchange, and conformance.
- [Server](AGENTS.md) — Rust server (`setjoind`, `mailctl`, `asrbotd`), Edge routing, protocols, authz, [JMAP method and push entitlements](crates/domains/jmap/DOX.md#http-push-and-synchronization-685), [directory presence](crates/domains/devices/DOX.md#directory-presence-g22-stage-a-1183), workers, Exchange, and conformance.
- [Server](AGENTS.md) — Rust server (`setjoind`, `mailctl`, `asrbotd`), Edge routing, protocols, authz, [JMAP method and push entitlements](crates/domains/jmap/DOX.md#http-push-and-synchronization-685), [channel history import](crates/domains/platform/DOX.md#channel-history-import), workers, Exchange, and conformance.
- [Server](AGENTS.md) — Rust server (`setjoind`, `mailctl`, `asrbotd`), Edge routing, protocols, authz, [JMAP method and push entitlements](crates/domains/jmap/DOX.md#http-push-and-synchronization-685), [team migration freeze gate](crates/domains/approvals/DOX.md#team-migration-freeze-gate), workers, Exchange, and conformance.
- [Server](AGENTS.md) — Rust server (`setjoind`, `mailctl`, `asrbotd`), Edge routing, protocols, authz, [JMAP method and push entitlements](crates/domains/jmap/DOX.md#http-push-and-synchronization-685), [mail merge dispatch](crates/domains/rules/DOX.md#mail-merge-dispatch), workers, Exchange, and conformance.
- [Server](AGENTS.md) — Rust server (`setjoind`, `mailctl`, `asrbotd`), Edge routing, protocols, authz, [JMAP method and push entitlements](crates/domains/jmap/DOX.md#http-push-and-synchronization-685), [offline Notes edits](crates/domains/notes/DOX.md#offline-page-edits-e06-1110), workers, Exchange, and conformance.
- [Server](AGENTS.md) — Rust server (`setjoind`, `mailctl`, `asrbotd`), Edge routing, protocols, authz, [JMAP method and push entitlements](crates/domains/jmap/DOX.md#http-push-and-synchronization-685), [mail merge dispatch](crates/domains/rules/DOX.md#mail-merge-dispatch), [contract PDF gate](crates/domains/office/DOX.md#contract-pdf-gate-b08-stage-a-1072), workers, Exchange, and conformance.
