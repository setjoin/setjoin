# setjoind — unified Setjoin server binary (#543)

## Purpose

`setjoind` is the unified Rust server binary composing `http`, `auth`, `protocols`, and `workers` in one process (`--subsystems=all` by default) or any chosen subset (`--subsystems=http,protocols,workers`, `--subsystems=auth`, `--subsystems=workers`, etc.).

## Composition

`src/runtime/routes.rs` builds the ordered table. `src/routes.rs` resolves compiled registrations and `src/router.rs` serves the selected handler. The [HTTP](../../crates/http-adapters/DOX.md), [administration](../../crates/admin-adapters/DOX.md) and [worker](../../crates/worker-adapters/DOX.md) crates bind concrete services. No adapter owns a second router. Target the host's consolidated test binaries when checking the full dispatch path.

## Contract

- **Subsystem selection:** `--subsystems=all|http,auth,protocols,workers` (also `--subsystems <val>`), fallback `SETJOIND_SUBSYSTEMS`, fallback `argv[0]` basename (`setjoin-server` or the former name `/usr/bin/setjoin-gateway` → `http,protocols,workers`; `setjoin-auth` → `auth`; `setjoind` → `all`). Duplicate/conflicting flags or unknown names fail closed with exit code `2`.
- **`AuthAuthority` seam:**
  - When `auth` is enabled, `setjoind` constructs `InProcessAuthAuthority` (gated on the `in-process-authority` Cargo feature, allowlisted exclusively to `setjoin-auth` and `setjoind`) backed by `AuthServer` with shared `DB_DSN`/`DB_WORKER_DSN` pools and the shared `ThreatGate`. Public HTTP requests to `/auth/*` and `/.well-known/*` dispatch directly in-process with zero loopback hop. The [shared boot guard](../../crates/boot/DOX.md#private-auth-paths) blocks `/auth/scim/disable`, `/auth/agent/token` and auth's private `/admin/reload` on both co-located and split public listeners.
  - When `auth` is disabled (`--subsystems=http,protocols,workers`), `setjoind` never loads `JWT_SECRET` or `SM2_PRIVATE_KEY_FILE`, authenticating via `RemoteAuthAuthority` (`Jwks` + optional `SM2_PUBLIC_KEY_FILE` / `DRIVE_NATIVE_TOKEN_SECRET`).
  - In unified mode (`http` + `auth`), `auth` uses the HTTP listener and its edge TLS. It ignores `LISTEN_ADDR` and serves a dedicated auth socket only if systemd supplied `Slot::Auth`. Without `http`, `auth` uses `Slot::Auth` or binds `LISTEN_ADDR`.
- **Capability pools (#674):** HTTP and protocol nodes construct one `TxFactory` over the request pool with a shared `GroupResolver` subscribed to the process `ListenHub`. The worker supervisor verifies the separately configured, shared `WorkerPool` before registering leased maintenance. An explicitly selected leased cron task requires this pool before the node can signal readiness.
- **Single `ListenHub`** uses one `DB_DIRECT_DSN` PostgreSQL `LISTEN` connection for all active subsystems. The host keeps a dedicated cancellation guard for this actor so it can close the connection if startup fails or is interrupted. On normal shutdown, cancelling the root token starts peer settlement while the actor remains available. The host shuts the actor down last within the same deadline.
- **Strict pre-bind schema verification:** `setjoin_boot::run_for_subsystems(subsystems, true)` refuses any schema version mismatch (`actual != expected`) before binding any listener or accepting connections on inherited systemd FDs.
- **Partial startup** keeps an inherited auth socket idle through all startup checks and listener binds. Workers validate and register schedules during preflight. The supervisor waits for successful startup checks and listener binds before launching any task. On a TLS or bind failure, the host cancels its root token and closes its copies of the sockets without sending `READY=1` or accepting a queued request. With systemd retaining the listening socket, the replacement can serve the same connection.
- **Interrupted startup** leaves normal process termination in effect while asynchronous preflight may block. The host installs shutdown handlers after that work and before launching peers. A root token cancelled before or during preflight stops startup without announcing readiness.
- **Shutdown** handles `SIGINT` and `SIGTERM` from the moment readiness is announced. Auth-only and combined hosts each have one 30-second deadline. `RuntimeOptions::extra_tasks` holds futures until preflight succeeds. The runtime starts them in the same `JoinSet` as its other background tasks so a timeout cannot detach a listener. Worker settlement proceeds concurrently and reports errors through the exit status.
- **Socket activation & `sd_notify`:** Inherited `LISTEN_FDS` are atomically wrapped in `OwnedFd` with `FD_CLOEXEC`, validated against active subsystems (`Slot::Auth`, `http`, `https`, `imap`, `imaps`, `smtp`, `smtps`, `submission`, `federation`; retired `acme` socket is refused fail-closed per `#560`), and closed on any refusal. `NOTIFY_SOCKET` is scrubbed at startup; `READY=1` is sent only after all active listeners bind, and `STOPPING=1` is sent when the unified 30-second concurrent graceful drain begins.
- **Retired inventory override:** a nonempty `GATEWAY_ROUTE_INVENTORY` is rejected at startup in both `setjoind` and the standalone `setjoin-server` shim. Unset or empty selects the native route catalog.
- **Release N compiled ELF compatibility shims (#544):** `setjoin-server-shim` (packaged as `setjoin-server`, fixed `http,protocols,workers`) and `setjoin-auth-shim` (packaged as `setjoin-auth`, fixed `auth`) are `std`-only compiled ELF binaries (plus `libc` on Linux for `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` + `fstat` + `execveat(AT_EMPTY_PATH)` / `fexecve`). They answer `--version`/`-V` as `setjoin-server <ver>` / `setjoin-auth <ver>` for `smoke-rust-floor.sh`, fail closed (exit `2`) on conflicting `--subsystems` or `SETJOIND_SUBSYSTEMS`, normalize `SETJOIND_SUBSYSTEMS`, verify single-link regular non-writable sibling `setjoind` via `current_exe()`, and preserve PID plus inherited FDs `3..11` with zero leaked non-`CLOEXEC` FDs.

## Verification

`suite_misc` includes `socket_activation::failed_http_bind_preserves_the_activated_auth_queue_for_restart`, which queues a health request on a parent-owned socket, forces a bind failure, then restarts on the same socket under [ARCH-042](../../../docs/adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md). Only the replacement may serve that request or probe the sidecar.

`socket_activation::sigterm_during_schedule_registration_cannot_start_the_host` blocks schedule registration in a private database, sends `SIGTERM` and verifies that releasing the lock cannot bring the interrupted process online.

`in_process_boot` checks cancellation before and during startup, immediate shutdown signals, and socket release after failed TLS preflight. HTTP, a cooperative task, a stalled task and the worker supervisor share one shortened drain deadline. A subscription succeeds during worker settlement and fails after the host returns. Rebinding the ports before the test exits catches detached listeners.

In `suite_misc`, `rule_replay` and `rule_rescue` share the `rules_session`
HTTP and login fixture. The personal preview case checks divergent
actor and mailbox IDs, FORCE RLS between two owners, overlapping signals,
a blocked read with recovery and the saved exception. It compares mail,
rules, trace, audit and JMAP state around successful and failed previews.

`rule_rescue` starts the HTTP and auth subsystems against real app and worker credentials. It checks two mailboxes, simultaneous Inbox returns, expired evidence, a submitted reply and scoped sender replay. `workers_standalone` requires a finished sweep and cleanup of expired evidence in an idle mailbox.

`agent_access::agent_write_local_and_audit_attribution_end_to_end` selects a
reply parent over MCP and proves the REST draft endpoint preserves it on an
unrelated edit and detaches it on explicit clear.

In `agent_pending_action_confirmation_flow_724`, a controllable S3 fixture
holds each calendar upload while the test checks the committed event and
the outbound queue. Refusal and failed storage leave the queue empty.
A stored request and its cancellation each enqueue once for the attendee.

- `cargo test --manifest-path server/Cargo.toml -p setjoind -- --test-threads=1`
- `cargo test --manifest-path server/Cargo.toml -p setjoind --test suite_misc -- shims:: --test-threads=1`
- `python3 scripts/guards/check-rust-family-isolation.py`

## HTTP and worker contracts

[Calendar](../../crates/domains/calendar/DOX.md),
[Mail Security](../../crates/domains/mail-security/DOX.md) and
[Platform](../../crates/domains/platform/DOX.md) own their HTTP handlers,
input parsing and worker decisions. The gateway provides verified admission,
`TxFactory`, request and worker stores, network clients and supervised tasks.
Cross-family calls use the owning domain's interface. The same
[HTTP wire crate](../../crates/http-wire/DOX.md) supplies common responses
and input rules. `../../crates/http-adapters/src/office.rs` uses Platform's [shared response
projection](../../crates/domains/platform/DOX.md) for Office and curated
apps. Each route keeps its own admission and success handling.

Historical front-door and per-family qualification details below document how each surface transferred into `bins/setjoind/`:

The host's `RouteTable` resolves ownership, mounts and methods through the
[compiled Edge registrations](../../crates/edge-contract/DOX.md). Ordered local
adapters retain their PolicyGate, session and credential requirements. The final
catchall owns SPA and subtree fallbacks. The `recorded-routes` feature restricts
fixtures to conformance tests. Explicit transport adapters own their clients.
`RequestContext` carries the resolved client identity alone. The direct Rust auth proxy
supports streamed bodies, upgrades and server-sent events. It replaces
client-supplied forwarding headers using its configured trusted proxies.
See [socket activation](../../DOX.md#socket-activation).
See [route budgets](../../DOX.md#rate-limits-and-threat).
Validate jobs and register schedules before binding. Start supervised tasks only after the selected listeners and services have passed preflight.
`WorkerSupervisor` runs periodic jobs through `ScheduleRunner`. A worker-bearing
process registers the selected `RUST_WORKERS_ON=cron:<task>` entries in
`worker_schedules`. Competing processes claim due tasks with `SKIP LOCKED` and
renew their leases while a task runs. The scheduler drains expired operation
receipts in batches of 5,000 when cron entries are configured. Each batch acquires
the per-task advisory lock in a READ COMMITTED transaction, then checks the current
lease owner, fencing token and expiry before deleting. A busy lock leaves the task
due for retry. A stale callback leaves its successor’s lease and receipts intact.
Explicit `chat-unfurl-reap` and `mail-recovery-cleanup` entries run hourly on the
supervisor's worker pool. Task failures during shutdown grace and a deadline that interrupts supervisor settlement propagate to the process exit status. The work-queue promoter takes precedence for
`dispatch-scheduled-actions` when active.

The leased maintenance schedule also registers `prune-rule-applications`
every minute on the worker credential, including on a workers-only host.
The SQL reducer removes at most 5,000 expired rows per pass and skips
locked rows. Its deadline is 30 seconds. The [replay predicate](../../../sql/DOX.md#rule-attribution-and-rescue)
enforces the 168-hour cutoff independently of physical cleanup.

The supervisor starts `RulesRetroWorker` on every worker-bearing process with a
verified worker pool, including `setjoind --subsystems=workers`. It claims one
`rules.retro_chunk` lease at a time, heartbeats the claim and runs the fenced SQL
executor in a bounded worker transaction. The worker wakes on the `work` bus and
polls every five seconds as a fallback. Shutdown stops new claims and gives the
active transaction time to settle. The supervisor can release its fenced lease
if the drain deadline interrupts execution. A standalone reclaimer runs when
the scheduled-action WorkQueue consumer is absent.

`../../crates/worker-adapters/src/workers.rs` provides the cron scheduler: families explicitly register
their own task callbacks by frozen Go task name, schedule and timeout; no
cron task transfers merely by being present in the catalog, and the
executable starts only tasks named `RUST_WORKERS_ON=cron:<task>` (see
[cron handover](../../DOX.md#cron-handover-per-task-locks)). Checks every second,
catches up missed cron minutes, and cancels and joins work on lock loss or
shutdown.
When collaboration sidecars are configured, the workers subsystem samples their control endpoints in parallel and writes four bounded status rows on the worker credential. This runs outside request handling. The [admin switch contract](../../crates/domains/platform/DOX.md) defines the expiry and audit semantics.
SMTP reloads switch authority after `config_changed` notifications and reconciles every 30 seconds. It reconnects a closed listener and evicts registered submission sessions when the switch is off.
The gateway starts the session denylist refresh and notification listener
whenever its database runtime is configured. The legacy
`session-denylist-refresh` worker name is still accepted in existing
configuration. Snapshot reads run on the worker credential and the listener
uses `DB_DIRECT_DSN`. HTTP and push admission refuse a cold cache and honor
positive revocations. The separate protocol registry retains revocations until
expiry. The composed `PolicyRuntime` obtains its snapshot reader from its
existing `WorkerPool` and owns that reader's refresh lifecycle.
The HTTP listener accepts HTTP/1.1 (including upgrades) and HTTP/2 prior knowledge
(h2c, #413) through the same dispatch and client identity seam. HTTP shutdown
stops acceptance and drains active requests for up to 30 s.
Native TLS and the live certificate/ticket consumers are wired in #413;
see [HTTPS runtime](#https-runtime-413) and the [transport contract](../../crates/tls/DOX.md).
`GATEWAY_ENABLED` defaults to true. An explicit false value fails startup.
`--version` prints the Cargo package version without starting the server.
Split deployments route identity traffic to the configured Rust auth upstream.
The Rust identity process handles registered `/auth/*` operations and exclusive
auth paths. Gateway registrations own shared probes, discovery and public
reload. Unknown auth paths on the public listener use the root mux.
`GATEWAY_RUST_AUTH_UPSTREAM` selects the separate Rust identity process.
A delegated request without an available authority returns 503.
`GET /terms/pending` and `POST /terms/accept` use Rust auth (#363).
Edge dual registrations serve these paths, `/setup/status`, `/rtc`, `/rtc/`,
`/auth/admin/` and `/auth/admin/users/{id}/impersonate` at the root and
literal `/api/` mount. Delegated dual paths lose the literal mount before
forwarding and preserve their query. The exact impersonation POST outranks
the wildcard subtree. `../../crates/admin-adapters/src/auth_admin.rs` (#365) owns `gateway * /auth/admin/`
(`local-rust` ON, zero `.forward(` calls): bare `/auth/admin` and `/api/auth/admin` redirect
`307` -> `/auth/admin/` before auth; subtree requests authenticate as `Scope::Member` via
`deny::admit` + `deny::native_or_unauthorized`, require live `IDENTITY_WRITE` via
`setjoin_platform::authority` (writing durable `console.denied` on 403), and return
Go's bare `404 page not found\n` when authorized. The standalone and unified executables
reject a nonempty `GATEWAY_ROUTE_INVENTORY` before startup. Only conformance tests
can construct a subset of historical registrations. The compatibility metrics
at `GET /_gateway/metrics` keep both `setjoin_gateway_proxied_to_go_total`
and `setjoin_gateway_proxied_to_go_by_family_total` at zero.

JMAP (`../../crates/domains/jmap/src/http/`, #215/#216/#315): `POST /jmap` serves the qualified Email
commands natively regardless of `feature.rust_mark_read` and
`feature.rust_inbox_list`. Those retired pilot flags never select the command
implementation or a Go fallback. Mark-read and inbox-list retain their qualified
specialized adapters; general update/destroy and query shapes use the JMAP1
adapters. Every command uses `authorize_request` once after global CSRF: security gates,
ES256/JWKS, guest/session checks and mailbox scope still apply. Security reads
are bounded; a stalled admission read gets one precheck bound. Wave 2b (#328/#356)
serves encrypted `Email/get` decrypt-on-read and `EmailSubmission/set` S/MIME +
attachment preprocessing natively (`../../crates/domains/jmap/src/http/smime_decrypt.rs`,
`../../crates/domains/jmap/src/http/smime_outbound.rs`); remaining unported shapes retain whole-request
forwarding before writes. See the JMAP1 details below and
[family contract](../../crates/domains/jmap/DOX.md).

F05 (#292): every registration is an `/admin` console route, so the Edge catalog mounts the
family at `/api` like F01; the mailboxes slice is served by `../../crates/http-adapters/src/mailboxes.rs` (contract:
[Mailboxes DOX](../../crates/domains/mailboxes/DOX.md)). Import/export (#425) and all migration
shapes (#446) are native; [Microsoft provider contract](../../crates/domains/mailboxes/MICROSOFT.md)
and [provider oracle](../../tests/conformance/migration/README.md).
F05 worker slice (#295): [worker contract](../../crates/domains/mailboxes/DOX.md#worker-slice-295).
`mail-work` and `mailbox-lifecycle` require named Go-off handover; their webhook events
go through the shared dispatcher (#457).

F07 (#310): the `/admin` consoles of the family (`/admin/mdm/*`, `/admin/devices*`) mount at `/api`; the
`mdm` slice is served by `../../crates/admin-adapters/src/devices.rs` (contract: [Devices DOX](../../crates/domains/devices/DOX.md)).
The MAM slice (#311) also defaults ON through this adapter after its recorded oracle. Offline (#312) uses `../../crates/admin-adapters/src/offline.rs`; all its JSON registrations, including the user `/offline/*` paths, mount at `/api`. All 36 F07 routes default ON after recorded qualification; both global and per-route rollback restore Go and its counters. The MDM observer runs by default with the process, preserving Go's refused subscription and no shared effects.

## Drain workers (#408)

With a database configured, legacy `setjoin-server` enables `notify-intent-drain` by default, including when `RUST_WORKERS_ON` is unset. It stays idle only when `RUST_WORKERS_ON` is explicitly empty and `GO_WORKERS_OFF` lists `notify-intent-drain`. The unified worker subsystem also enables notification delivery. Gateway and unified hosts use the [shared boot drain](../../crates/boot/DOX.md#notification-intent-drain) on `DB_WORKER_DSN`, delay the first poll by 50 ms, and retain periodic stale-row pruning.

`RUST_WORKERS_ON=push-intent-drain` selects the push delivery worker in `../../crates/worker-adapters/src/push_drain.rs`.

`RUST_WORKERS_ON=security-event-delivery` (#304, `setjoin_platform::secevents` with `../../crates/worker-adapters/src/secevents.rs`) takes Go's
`secevents.Worker` the same way (refuses without `GO_WORKERS_OFF=security-event-delivery`,
worker credential only: the outbox is FORCE-RLS deny-all). Go builds it with a **nil
sink** (no production sink is admitted), which is fully inert, and so does the
executable: no connection, claim, sweep or retention. The full drain is ported
behind the `Sink` trait (claim, generation-fenced settlements, backoff, 5-attempt
cap, exhausted sweep, `security_event_outbox_prune()` reducer, 200-row batch, 90 s
deadline) and oracle-tested with an injected test sink (`tests/secevents_recorded.rs`,
Go overlay `secevents_tick_test.go.txt`); a later ticket that admits a producer passes
its sink to `SecurityEventDelivery::new`.

`RUST_WORKERS_ON=tls-rpt-report` (#323, #282, `setjoin_mail_security::worker::tls_rpt` with `../../crates/worker-adapters/src/tls_rpt.rs`) owns TLS-RPT report
submission on the worker credential (first pass after 10 minutes, then every 24 h,
only while `feature.tls_rpt` is ON). Per (domain, report URI) pair for yesterday's
UTC date: `https://` URIs POST `application/tlsrpt+json` via the SSRF-guarded client
(no redirects) and delete session rows ONLY on 2xx responses (non-2xx keeps rows for
retry); `mailto:` URIs enqueue an RFC 8460 `multipart/report; report-type="tlsrpt"`
message with gzip+base64 `application/tlsrpt+gzip` attachment into `outbound_queue`
and delete session rows on successful enqueue; other/empty schemes keep rows. DB
connect/query failures (including missing `tls_rpt_sessions` on active schema) are
logged explicitly rather than silently swallowed. The organisation name is `HOSTNAME`.
Tests: `tests/tls_rpt_recorded.rs`, `tests/tls_rpt_startup.rs`.

`smime-trust-listener` (#328/#526, `setjoin_mail_security::worker::smime_trust` with `../../crates/admin-adapters/src/smime_trust.rs`) observes
`smime_trust_changed` in each process owning a trust cache. Native inbound SMTP
starts it automatically; `RUST_WORKERS_ON=smime-trust-listener` also starts it
without SMTP. Go retains its own process-local subscription until Go is deleted;
no `GO_WORKERS_OFF` transfer is required. Native SMTP and this listener share the
same `setjoin-certificates::trust::TrustCache` (F06 keeps its public re-export).
Needs only `DB_DIRECT_DSN` (LISTEN), reads and writes nothing; unlike Go it also
clears on every (re)connect (divergence record). `smtp_inbound_trust` proves actual
SMTP badges follow that shared invalidation cache. Oracle: `tests/smime_trust_recorded.rs` (Go overlay `smime_trust_tick_test.go.txt` runs
Go's real listener wiring and `smimeRootsForDomain`: seed, observe, change the table, observe
the stale cache, one notification, observe), `tests/smime_trust_startup.rs`.
Owner-approved security fix 2026-11-05 (#465): no cached pool while the LISTEN
connection is down, cache cleared on reconnect (`tests/smime_trust_reconnect.rs`; mutants
`smime-no-reconnect-reload`, `smime-cache-while-deaf` via `scripts/dev/test-smtp-secfix-mutants.py`).

- **notify**: Go's statement verbatim (1 s, batch 500, `FOR UPDATE SKIP LOCKED`,
  full batches repeat inside one tick, one no-op `DELETE` per idle tick, always
  on). With `feature.notify_decouple` ON this is the only NOTIFY emitter, so the
  LISTEN clients under webhooks, SSE and WS depend on it.
- **push**: 3 s tick, three legs plus reaps in Go's order: mail (claim lease,
  `push_should_notify`, payload, devices, dispatch, done/retry/failed), chat
  (coalesce, per-member `chat_push_should_notify`, always done after fan-out),
  guest digest (per-guest transaction spanning the object-store write and the
  `outbound_queue` insert). Payload JSON is built with Go's key order and
  HTML-escaping; the digest `%q` is a `strconv.Quote` port. Device tokens decrypt
  in SQL, so `DB_ENCRYPTION_KEY`/`AUDIT_HMAC_KEY` configure transaction-local worker GUCs. Provider transports and capability-URL
  scrubbing stay in `crates/push`; the executable refuses without an object store.
  `HOSTNAME` (default `localhost`) feeds the digest sender and webmail URL; the
  gateway resolves the same YAML/environment value before worker wiring (#414).
- The guest digest keeps Go's multi-statement transaction in the worker: it spans
  an S3 write, so no reducer can own it (ARCH-028 exception, parity with Go).
- Known gaps: a non-ASCII digest subject longer than one encoded word is not
  split like Go's `mime.QEncoding`; DB error text in `push_intents.last_error`
  differs from pgx's wording.

Oracle: `tests/{notify,push}_drain_recorded.rs` run frozen Go's real `Worker.Run`
for one tick (recording-only overlays in `tests/conformance/drain/`, container
via `drain_oracle::GoTick`) over a seeded DB, then replay the Rust `tick()`
against the goldens: rows, `pg_notify` payloads, every request seen by the
owned Python push peer (reused from `bins/mailctl/tests`: APNs HTTP/2 with
client certificate, decrypted Web Push, RS256 OAuth, FCM/HMS via CONNECT) and
the stored digest MIME. Record: `GOFREE_RECORD_DRAIN=all GOFREE_GO_SOURCE=<sha>`.
`*_startup.rs` cover the refusal, the worker credential (restricted request
DSN) and decoupled events reaching a LISTEN client through Rust.

## Webhook delivery (#302)

`../../crates/worker-adapters/src/webhook.rs` provides the worker store and HTTP client for
`setjoin_platform::webhook`. One `Dispatcher` per process uses a fixed executor
(8 tasks, queue 8, 16 admission tokens; started lazily by the first submit or claim), per
subscription circuit breaker (10 failures, 2 min), SSRF-safe client (public addresses only at
dial time, no proxy, no redirects), signing secret opened per delivery. `dispatch*` is the
legacy best-effort fan-out (user-lifecycle routes call `dispatch_for_user` after the commit);
`enqueue_durable`, `deliver_pending_event` and `retry_pending` drive `webhook_delivery_claim`
and `webhook_delivery_complete`. Claims take turns, each bounded at 5 s for connect plus claim and
5 s for its COMMIT. Claims with invalid rows or more rows than reserved
slots roll back. Delivery and secret lookup start only after a confirmed
COMMIT. If confirmation times out, any committed lease remains subject to
normal expiry and retry limits, including the last attempt. Go has no
claim timeout. Workers: `RUST_WORKERS_ON=webhook-retry` (claim at start,
then every 60 s) and `=webhook-publications` (drain at start, then every 5 s, prune every 12 h);
each refuses to start unless `GO_WORKERS_OFF` lists the same name, uses the worker credential
and is not process-local. Callers (#457): mail-work and mailbox-lifecycle (`enqueue_durable`), the
migration runner's terminal events (`dispatch_for_mailbox`/`dispatch_for_user`), IMAP
`auth.login`/`auth.login_failed` (`imap_runtime::AuthEvents`, `dispatch`) and `system.health_alert`
(`setjoin_platform::health_alerts`, one transition tracker for `/health` and `/admin/health`) all use the
process's one `Dispatcher`; no Rust path drops or forwards a webhook event to Go. Caveat: Go's
handlers that still dispatch (SMTP) drop events once Go's `webhook-retry` is off, because Go's
executor only starts with that worker; flip it only when their callers are Rust or accept the loss.
Producer oracles share `tests/common/webhook_receiver.rs` (fake receiver, masked ids/times) and Go's
real Dispatcher through the `webhook_unguarded_export.go.txt` overlay file (`GoTick::run_with`):
`mail_workers_recorded.rs`, `migration_terminal_recorded.rs`, `imap_auth_webhooks_recorded.rs`,
`health_alerts_recorded.rs`. Oracle: `tests/webhook_workers_recorded.rs` (Go one-tick overlays in
`tests/conformance/drain/webhook_*_tick_test.go.txt`, in-process fake receivers, signatures
verified under the seeded secrets), `tests/webhook_dispatch.rs`, `tests/webhook_workers_startup.rs`.
Record: `GOFREE_RECORD_DRAIN=all GOFREE_GO_SOURCE=<sha>`.

## Meet host adapters (#410, #683)

The [Meet crate](../../crates/domains/meet/DOX.md) owns HTTP, LiveKit, RTC
and worker orchestration. `../../crates/http-adapters/src/meet.rs` retains gateway admission, the
verified factory and implementations of the public database operations.

- **`/rtc`, `/rtc/`** (plus `/api/rtc`, `/api/rtc/` alias, `../../crates/http-adapters/src/rtc.rs`, F13, ON): reverse proxy to the
  LiveKit SFU signal upstream derived from `LIVEKIT_URL` (defaulting to `SFU_SIGNAL` `127.0.0.1:7880`
  when unset or invalid, `#215`), never behind `requireAuth` (LiveKit checks its own
  token). Mirrors prefix strip over the decoded path (re-escaped), `SetXForwarded`, hop-by-hop
  removal, upgrade tunnel (first side to end closes both), Go's transport gzip (`Accept-Encoding:
  gzip` added and the answer decoded when the client sent neither it nor `Range`), empty 502 on
  failure, `ServeMux` 307 for unclean paths, and Go's middleware envelope (security headers,
  `Cache-Control: no-store` except on a hijacked 101, `X-Request-ID`). When LiveKit is not configured, bare `/rtc` skips the outer guest belt and delegates to `CatchallRoute::serve_spa_or_404` (SPA fallback with a website, 404 without, and no non-GET 308 redirect), while `/api/rtc` (including `%72tc`) runs the guest belt and answers native API 404. When configured, it enforces Go's guest belt natively: the production executable enforces it once at the front door
  via `PolicyGateHttpAdapter` (`RtcRoute::without_guest_belt`, replacing `SessionAdmission` in `#679`), while standalone `RtcRoute` runs
  `PolicyGate::check_optional_guest_belt` (active guests follow `guest_allowlist`; disallowed or off-program
  guests answer 404, inactive guests 401, unavailable state 503; unauthenticated or invalid JWTs
  proxy to the SFU for LiveKit token validation). The gateway catchall owns the `/meet` and `/meet/` fallbacks (#416).
- **`meet-reconcile`** (`../../crates/worker-adapters/src/meet_worker.rs`) binds the domain worker to
  `WorkerSupervisor`, the dedicated worker credential, S3 and cancellation.
  `RUST_WORKERS_ON=meet-reconcile` opts in to the 60-second tick.
  Legs and gates are Go's (`mailserver/internal/meet/worker*.go`): unconditional drains
  (recording reconcile, ingest, staging reaper, semantic sweep and exports, Drive-History,
  lease expiry) then, when `feature.meet` and LiveKit are on, lobby expiry, `ListRooms`,
  `DeleteRoom` retries, breakout presence, lost-webhook GC, captions (tolerating NULL
  `captionsSince` without aborting the leg, `#215`). The semantic export
  composer is nil in Go, so claimed exports complete failed with Go's reason. The breakout
  absence grace map is process-local. Oracle: `tests/meet_worker_recorded.rs` (frozen Go with
  only this worker on, first tick 60 s after launch, so each recording takes ~75 s).
- **`dmarc-report`** (`setjoin_mail_security::worker::dmarc_report` with `../../crates/worker-adapters/src/dmarc_report.rs`, #324, #245): `RUST_WORKERS_ON=dmarc-report` with
  `GO_WORKERS_OFF=dmarc-report` (startup refuses otherwise) and only while
  `feature.dmarc_reporting` is on (read once at start, absent row = on). Worker credential;
  first pass 5 min after start, then 24 h after each finished pass. Per
  `(report_uri, domain)` older than 1 h it resolves real `source_ip` from `message_trace` when
  present, emits accurate per-row/per-outcome `dkim`/`spf` `<record>` blocks with deterministic
  org-name ordering (`ORDER BY end_time DESC, id DESC LIMIT 1`), gzip-compresses and base64-encodes
  the `dmarc.xml.gz` attachment, queues the inline email in `outbound_queue`, and deletes that
  domain's `dmarc_reports` (#245). Oracle: `tests/dmarc_report_recorded.rs` (post-parity diffs
  pinned in `tests/conformance/drain/divergences.json`) and `tests/dmarc_report_startup.rs`.

Verification after integration changes: replay `rtc_recorded`, `rtc_dispatch`,
`meet_worker_recorded`, `meet_worker_startup`, then `inventory_guard` serially
with `REQUIRE_DB=1` and `--test-threads=1`. Reload the assigned disposable database
from this worktree before each target; clear `GOFREE_RECORD_GO_BINARY` so replay
cannot overwrite the frozen-Go goldens. `rtc_dispatch` needs loopback port 7880;
replay peers in `rtc_recorded` use ephemeral ports. Preserve the other
families' worker registration/shutdown wiring when resolving integration
conflicts.

## Drive workers (#409)

`RUST_WORKERS_ON=drive-maintenance` and `RUST_WORKERS_ON=drive-preview`
(`../../crates/worker-adapters/src/drive_workers.rs`) take Go's two Drive loops. Each refuses to start unless
`GO_WORKERS_OFF` lists the same name, uses `DB_WORKER_DSN` for each cross-tenant step and needs the object store (`S3_*`), as Go does. They
have shared effects (row deletes, S3 deletes and puts): never leave both copies on.

- **drive-maintenance** (5 min): per tick, error-isolated, in Go's order:
  `drive_maintenance_sweep()` (its queue enqueue feeds the GC of the same tick),
  zero-ref chunk GC (200 rows; re-referenced rows only dequeue, `retain_until` in
  the future stays queued, the rest delete the row then the object under the
  per-key advisory lock in Go's two transactions), canonical-orphan reaper
  (`drive/` inventory, 200 keys per tick, process-local `start-after` cursor,
  exact key grammar incl. Go's `ParseInt` sign quirk, 24 h age, absence check
  under the lock), `tmp/upload/` reaper (24 h) and WORM retry (`worm_pending`
  chunks in `s%` scopes, `PUT ?retention`, mode default `governance`, then
  `worm_applied_until`). `DriveMaintenance::new(.., retention)`: `false` is Go's
  nil `SetRetention` handle (no retries; chunks stay pending). The executable
  always passes `true`.
- **drive-preview** (15 s): up to 5 `preview_status='pending'` versions per tick:
  assemble content chunks (64 MiB source bound, declared and streamed), run
  `DRIVE_PREVIEW_CMD` (`sh -c`, `{in}`/`{outdir}`, 2 min), first `.pdf`, 64 MiB
  output bound, 4 MiB `drive/<scope>/<sha>` chunks stored as `application/pdf`,
  `drive_preview_attach(.., 'ready')`; any error attaches `'failed'`. Unset
  command: the worker returns at once (inert).
- Tests: `tests/drive_workers_recorded.rs` (frozen Go's real `tick()` through
  overlays in `tests/conformance/drain/`, fake stateful S3 in
  `tests/drive_workers_oracle/fake_s3.rs`, fake preview command; goldens in
  `tests/conformance/drain/goldens/drive-*.json`), `tests/drive_workers_startup.rs`.
  Record: `GOFREE_RECORD_DRAIN=all GOFREE_GO_SOURCE=<sha>`; S3 requests compare as
  a multiset (Go interleaves list pages with deletes; the sets are identical).

## Blob cleanup worker (#411, Wave 2.4 #551)

The [Blobs crate](../../crates/domains/blobs/DOX.md) owns F16 HTTP, S3,
retention, recovery and GC orchestration. The host binds authenticated
principals to request adapters and the dedicated worker credential to
maintenance adapters. The supervisor holds a current schedule lease through
each bounded object deletion, including terminal recovery chunks.

`RUST_WORKERS_ON=blob-cleanup` (alias `blob-gc`, `../../crates/worker-adapters/src/blob_cleanup.rs` + `../../crates/worker-adapters/src/blob_gc.rs`)
runs as a distributed `WorkerSupervisor` periodic schedule (`@every 300s`,
`timeout_secs = 300`, `safe_to_release = false`, decoupled from `cron_specs`) on
`DB_WORKER_DSN` (`setjoin_worker`, `BYPASSRLS`) with `S3_*`.
Legacy `blobs.ref_count` and `blob_cleanup_queue` were retired in `V293`. Per
tick (bounded by a wall-clock tick budget and cooperative cancellation between
items, never aborting mid-Tx 2B):

- **Phase 1 Mark & Phase 2 Two-Tx Sweep:** marks unreferenced unheld blobs past
  the `>= 24h` grace floor `reclaim_eligible`, claims `purging` past cooldown
  (Tx 2A), and deletes under per-`sha256` advisory lock + `FOR UPDATE OF s, b`
  followed by a fresh second-statement `READ COMMITTED` snapshot re-check of
  `blob_has_live_reference` and `blob_is_held_or_retained`, using version-aware
  `S3Store::delete_blob_checked` (Tx 2B).
- **orphaned_message_blobs:** inline text is dequeued; legacy bare 64-hex rows
  present in `public.blobs` are dequeued for Mark-and-Sweep ownership; prefixed
  keys (`inbound/*`, `blobs/*`, `dmarc/*`) acquire `pg_advisory_xact_lock`,
  re-check all raw references including active recovery quarantine, delete via
  `delete_blob_checked`, and dequeue.
- **abandoned `tmp/blob-upload/*` sweep:** removes staging objects older than 24h
  not referenced by any pending/leased `blob.promote_recover` or `blob.promote_verify`
  work item.
- **WorkQueue consumers (`../../crates/worker-adapters/src/supervisor/worm.rs`):** `WormArmConsumer` drains
  `blob.worm_arm` and atomically records `worm_locked_until` in `blob_gc_state`;
  `BlobPromoteConsumer` drains `blob.promote_recover` and `blob.promote_verify`;
  `BlobReapRetryConsumer` safely drains residual pre-cutover `blob.s3_reap_retry`.
- Tests: `tests/blob_mark_and_sweep_gc.rs` (concurrency races, 6 Wave 2.4 stress
  & regression suites, `WorkerSupervisor` schedule claim), `tests/blob_cleanup_recorded.rs`,
  `tests/blob_cleanup_startup.rs`.

## Compliance (#289)

F04 console registrations mount at `/api`, including while forwarded to Go.
`compliance.rs` translates eDiscovery requests; family authority and database
operations live in `crates/domains/compliance` ([contract](../../crates/domains/compliance/DOX.md)).
The recorded HTTP/effect suite is `tests/compliance_recorded.rs`; the 12 eDiscovery
entries are ON after their case floors, route/family mutants and commit-loss
qualification. `main.rs` installs request/worker executors, process-local search
jobs and the shared S3 client. `compliance_export.rs` owns bounded HTTP streaming;
all business writes remain statements or family reducers. WORM hold/release
applies S3 `PutObjectLegalHold` (`legal_hold_with_retries` on `S3Store`) natively
when `WORM_MODE` is non-empty and `WORM_LEGAL_HOLD_ENABLED` is unset or parses true
under Go `strconv.ParseBool` (`1`, `t`, `T`, `true`, `TRUE`, `True`); any other value
skips S3 calls while still counting attached blobs like Go `SetLegalHold`.
F16 PutObjectRetention is qualified by #301/#419. A quoted-NUL KQL is refused locally (400)
(owner-approved security fix 2026-11-05, #436; frozen Go's parser hung). Both inventory OFF and the global switch
restore Go ownership. The retention/audit (#290) and chat compliance (#291) slices are ON.

## Exchange replacement (#294)

F05 Exchange HTTP dispatch and recorded oracle: [family contract](../../crates/domains/mailboxes/DOX.md#exchange-replacement-294).

`exchange-assessment-deletion` is an explicit shared-effect worker transfer;
its startup requires the same name in `RUST_WORKERS_ON` and `GO_WORKERS_OFF`,
a worker database, S3 and the continuity signing key. The Exchange HTTP artifact
routes and deletion task share the [mailboxes Exchange contract](../../crates/domains/mailboxes/DOX.md#exchange-replacement-294).

Shared raw JSON compaction (`../../crates/domains/jmap/src/http/reply.rs::go_compact`) validates through
borrowed `RawValue`, preserving Go RawMessage's unbounded numeric tokens and
JSONB field order. F04's recorded `read-huge-json` response guards the precision
boundary (#291); materializing a machine number here incorrectly returns500.

Chat compliance ZIP uses the maintained `async_zip` streaming writer, SHA-256
from `sha2`, bounded duplex/channel buffers and the existing Go 2 KiB response
framer. Messages preserve PostgreSQL JSONB text (including spaces); the manifest
is last. A producer failure abandons the archive without a central directory.
HEAD drains the same producer; disconnect cancels it and its dedicated snapshot.


Chat compliance registers its production adapter from `main.rs`. All13 slice
entries are ON, with173 immutable Go HTTP/effect recordings,13 status mutants,
16 real COMMIT cuts with authenticated receipt lookup and both-switch byte
preservation proofs. Its detailed scope, snapshot, audit and oracle contracts
live in [Compliance DOX](../../crates/domains/compliance/DOX.md#chat-compliance-291).

F04 retention/audit/content-search adapter and its scoped reducers (#290):
[family contract](../../crates/domains/compliance/DOX.md#retention-and-audit-290).
`main.rs` registers `retention_audit.rs` with the request executor and a clone of
the configured Compliance worker executor. All 14 entries are ON after 150 Go
recordings, route/effect mutants, seven write-shape commit cuts and both switches.
`tests/retention_audit_recorded.rs` requires bundled ON decisions and no Go upstream.
A NUL in content-search KQL is a local 400 (#436, owner-approved security fix 2026-11-05).
`tests/conformance/retention-audit/catalog.py` creates only Go-derived projections
and the slice's qualification metadata; other slice records remain unchanged.

## Catch-all mux and SPA (#416)

Catch-all qualification and recording seam: [oracle](../../tests/conformance/catchall/README.md).
The F22 root and API mount and F12/F14/F13 fallback registrations belong to
this gateway boundary. More-specific family handlers retain their authority.

`RouteTable::with_catchall` installs the last adapter and enables the root mux's
clean-path redirects before concrete dispatch. The six structural registrations
are ON unconditionally (#359; Go forwarding and `GATEWAY_ENABLED=false` are
retired, and `REHEARSAL-FORWARD-SITES = 0`). API unknowns have Go's outer guest
belt; Chat/Drive/Meet additionally require authentication (`deny::admit` with
`Scope::DriveUser` for `/drive/` and `Scope::User` for `/chat/`, `/meet`,
`/meet/`), live feature state, and app entitlement before their inner 404/405.
All credential refusals answer natively via total `deny::native` with zero Go
forwarding. No catch-all request writes business data. Headers and problem
bodies use shared gateway helpers.

`WEBSITE_DIR` build validation, streamed representations, cache/validator rules
and the public bootstrap predicate: [static contract](../../crates/domains/static/DOX.md#webmail-representations-and-catch-all-416).
`SETJOIN_CONFIG` root pages use the resolved startup configuration (#414);
the executable serves them without a Go upstream.

## ACME retirement (#560) and the setup control socket (#305)

Built-in ACME (`crates/acme`, `setjoin-acme.socket`, `acme-renewal` worker, HTTP-01 / TLS-ALPN-01 / DNS-01 issuance) and Go TLS session-ticket DB rotation (`tls-ticket-keys`) were retired in Release N+1 (`#560`).

- **Fail-closed startup guard (`setjoin_platform::acme`):** `acme::retirement_error_from_env` (invoked via `vars_os()` before `std::env::vars()`, boot, DB pools, or listener binds in both `setjoin-server` and `setjoind`) refuses startup whenever any non-empty `ACME_*`, `TLS_DNS_*`, or `TLS_AUTOCERT_*` variable (exempting `TLS_AUTOCERT_CACHE_DIR` for `POST /admin/tls/import-cert`, and preserving Go/Rust bool parity on `TLS_AUTOCERT_ROLLOUT`), or `RUST_WORKERS_ON=acme-renewal`, is set — logging sorted trigger names only (never secret or non-Unicode values) and pointing operators to `docs/guides/EDGE_TLS_ACME_MIGRATION.md` and `TLS_CERT`/`TLS_KEY` (`TLS_CERT_FILE`/`TLS_KEY_FILE`). `activation::plan` also refuses the retired `acme` socket descriptor fail-closed.
- **Certificate monitoring (`src/tls_runtime.rs`):** `cert-monitor` remains active with `ReloadingPem`-backed `setjoin_tls::Frontend::served_chain()`.
- **Setup control socket (`../../crates/http-adapters/src/setup_control.rs` and `setjoin_platform::setup_control`):** `RUST_WORKERS_ON=setup-control` serves the local setup/restore Unix socket (`setup_control_recorded.rs`). Contract: [Platform DOX](../../crates/domains/platform/DOX.md#slice-acme-control-305).

JMAP1 (#315): `Email/changes` is served by `../../crates/domains/jmap/src/http/changes.rs` with no feature
toggle (`authorize_request`; the inventory entry is the switch). Order as Go:
account (own mailbox; a mailbox with no delegate grant is `accountNotFound`,
delegated accounts forward), malformed `sinceState` (`cannotCalculateChanges`),
reducer. Goldens: `email-changes*` in `tests/conformance/jmap/goldens`.
`Email/get` (#315, `../../crates/domains/jmap/src/http/get.rs`): one call, `accountId` + 1..=256 string `ids`
(+ optional `properties`); malformed ids fold into `notFound` as Go's `addNotFound`
(sorted-key re-marshal). Read plus `email_get` audit row in one `exec.run`
statement; `smime-encrypted` entries run native decrypt-on-read
(`../../crates/domains/jmap/src/http/smime_decrypt.rs`: `120/min` per-user budget before key/S3 work,
`$actor`-scoped `worker.read_scoped` with `AUDIT_SCOPE` `app.encryption_key`,
OpenSSL CMS unwrap via `setjoin_smtp::smime`, `email_decrypt_read` audit-gated
release of transient `bodyText` and 256-byte pre-lossy `preview`). Oracle:
`tests/jmap_email.rs` +
`tests/jmap_email_oracle/` (one case table, recorded with
`tmp/gofree/jmap1-rec.sh`; fixture IDs are named per table, timestamps scrubbed).
General `Email/query` (#315, `../../crates/domains/jmap/src/http/query.rs`): `accountId` + optional `filter`/`sort`
(raw JSON passed to `jmap_email_query` as written), integer `position`/`limit`
(limit clamped to 50 outside 1..=256). A reducer error is Rust's answer only when the
database reported it deterministically (`setjoin_jmap::classify_failure`: BZ006/BZ011/BZ002,
SQLSTATE 22/23/42/P0001 as Go's `serverFail`/`database error`); anything else forwards.
The specialized inbox-list adapter serves its shape regardless of either retired
pilot flag; other supported queries use this general path. Cases of commands whose catalog suite also holds `jmap_recorded` cases
live in that binary (`mod jmap_email_oracle`): one suite replays from one test binary.
General `Email/set` (#315, #356 Wave 2a, `../../crates/domains/jmap/src/http/set.rs`): handles `create`
(with R1 `owned_blob_set` attachment ownership gate on `BYPASSRLS` worker, calling
`jmap_email_set_create(..., "{}")` even when all items are denied), `snoozeUntil`
entries (RFC3339Nano parsed -> per-message `message_snooze`), ordinary `update`,
`destroy` (folding malformed IDs into `notDestroyed`, passing empty typed array if
all malformed), `ifInState`, and zero-phase `{accountId}` / `destroy: []` — running
present `[create, ordinary update, destroy]` + one `email_set` audit row (`details.operation`)
inside `TxFactory::run_mailbox_locked_tx` (`#758`). Per Wave 2a Q1, `updated` stays an array for pure ordinary or
ordinary + all-failed snoozes, becomes a `{"<id>": null}` map for pure snooze, and
merges both ordinary and snooze IDs into an RFC 8620 map when ordinary updates and
>=1 snooze succeed. Goldens `email-set-*` with row effects; Wave 2a cases in `tests/jmap_batch_delegate.rs`.
`Email/recover`/`Email/purge` (#315, #356 Wave 3, `../../crates/domains/jmap/src/http/batch.rs`): `ids` of valid/malformed IDs, one reducer call in
`run_receipted_command` (Go writes no audit row, so the receipt is a `rust_operation_receipts`
row, family `jmap`); malformed ids fold into `notRecovered`/`notPurged`, and missing/`null`/empty `ids` returns `serverFail` after account resolution without bumping state (matching Go `NULL` array behavior). `Email/deletedQuery`
and `Email/bundles`: paged `READ ONLY` reads (cap 256/200, else 50; bundles wraps as Go's
sorted map). Purge also inserts `orphaned_message_blobs` (global table): oracle cases clear
the fixture's fixed raw refs before and after each run.
`Email/nudges`/`Email/nudgeDismiss` (#315): `feature.stale_nudges` (registry default OFF) is read
from the toggle row (`gates::toggle_state`; process-env overrides are Go's alone). OFF answers Go's
inert empty list / `dismissed: []` natively; ON calls `stale_thread_nudges_list` or the receipted
`nudge_dismiss` reducer (writes `users.view_prefs`; Go writes no audit row). The recorder sleeps
500 ms after toggling so Go's notification-fed flag cache catches up.
`Email/recoveryReceipt` (#315, #356 Wave 2a, `../../crates/domains/jmap/src/http/recovery.rs`): checks `feature.client_recovery_receipts == true`,
`services.continuity_signer.is_some()` and `services.continuity_boot.is_some()` before arg decode
(else `forbidden`; unreadable toggle -> `serverFail`), strictly decodes `1..=64` IDs, runs
`continuity_recovery_receipt_context` via `run_receipted_command` and releases the tx before streaming
S3 verification (`S3Store::digest_object`, `50 MiB` abort limit), then signs `ReceiptClaims` (`v: 1`)
with `ContinuitySigner` and returns order-preserving `notFound`.

## JMAP WebSocket and Chat presence (#318/#418)

`main.rs` installs `jmap::push::WebSocketRoute` and `jmap::presence::PresenceRoute`
with one connection registry, beside the shared `JmapCommands` (including JMAP2
services and JMAP3 worker). Both inventory
entries are ON. SSE (#319) clones the same `hub` and `registry` exposed by
WebSocketRoute. Domain/API contract: [JMAP DOX](../../crates/domains/jmap/DOX.md).
`Intercept::shutdown` runs after front-door acceptance stops and evicts upgraded
sockets before the HTTP drain. Registry callbacks never run under its lock. The three original Chat presence
floors now replay through `chat_deferred_recorded` with Go unset and zero proxy
counters (#418), alongside the live WS/SSE lifecycle recordings.

Push requires an explicit `DB_DIRECT_DSN`; a missing value cannot fall through
to libpq defaults or use the request pool. Its process-local device snapshot
uses `DB_WORKER_DSN` for global reads, refreshes on demand
at five seconds and fails closed before its first successful snapshot. Keep Go's
process-local caches running until Go is deleted; no shared-effect worker is
transferred here. Production origin policy mirrors Go's `TLS_CERT_FILE` and `HTTP_MODE=proxy` test
(built-in `TLS_AUTOCERT_DOMAINS` was retired in Release N+1, `#560`), including its
second upgrader check.
Cookie authentication, 1000-client and 10MiB bounds, ping30/pong70/revalidate300 (±20% jitter, #390),
app admission and targeted revocation are exercised over live sockets.
SM2 (`smx`/`hybrid`) and ES256 push credentials are verified natively by `Jwks` + `ProfileKeys`
(#356a/#758, `tests/jmap_push_profiles_recorded.rs`); header shape never selects Go and HS256 is rejected.
Without `SM2_PRIVATE_KEY_FILE` (or `JWKS`) they are refused. Shared HTTP security
admission for presence remains #420. No new rollback path is added.
The route catalog binds the recorded suite and one planted status mutant per
route; native replays require total Go proxies zero. Deferred batches separately
prove unchanged frames, one Go attribution and absence of preceding Rust writes.

## JMAP2 folder methods (#316)

The unflagged `POST /jmap` adapter also serves Mailbox/get, query, changes,
queryChanges and set. The [family contract](../../crates/domains/jmap/DOX.md#mailbox-methods-316-jmap2)
owns phase atomicity, receipt recovery and frozen-Go input defaults.
`tests/jmap_other.rs` replays Go-recorded response bytes, rows and notifications
without a Go upstream, including per-method changed-status mutants.

JMAP2 HTTP discovery/upload/download use `JmapServices` for the explicit worker
pool, public hostname/upload bounds and existing S3 client. Session GET may
write the native-device heartbeat through a receipt; live admin permissions,
SoD self-knowledge, configuration and delegate identities mirror Go.
Upload streams to a bounded local spool, puts a temporary S3 object, commits
`blob_upload_account` once, then promotes and removes the temporary object.
Unknown keeps the staged bytes and returns its operation ID. Download checks
Go's metadata-before-ownership order, then actor/delegate attachment scope,
object size and untrusted-content headers. Family detail stays in the
[crate contract](../../crates/domains/jmap/DOX.md).

Identity/get, changes and set are JMAP2's remaining submission-capability
methods. Read selectors are ignored as Go; Identity/set shares SetRequest and
its new atomic family wrapper. Database cancellation on JMAP2 methods returns
Go's serverFail locally; fault replays require zero proxy attempts. Shared
HTTP/WS batch/reference execution remains the #318 integration seam.
F18 EmailSubmission (#317): request translation is in `../../crates/domains/jmap/src/http/submission.rs`,
using `urn:ietf:params:jmap:submission` rather than the mail capability.
See the [family contract](../../crates/domains/jmap/DOX.md) and HTTP oracle
`tests/jmap_submission.rs`.

F18 submission REST (#317): `../../crates/domains/jmap/src/http/submission_actions.rs` serves the mounted
`/api/messages/{id}/undo|recall` actions. The Edge catalog mounts F18 `/messages/*`
registrations at `/api`, preserving pinned `/jmap` paths. `../../crates/domains/jmap/src/http/submission_input.rs`
mirrors Go's folded submission request structs, and `../../crates/domains/jmap/src/http/smime_outbound.rs`
handles native Wave 2b (#328/#356) attachment `multipart/mixed` assembly,
fail-closed `signSMIME` (security divergence in `divergences.json`), and
`encryptSMIME` (with `$actor`-scoped signing keys, domain journaling, and
mailbox-scoped `size_bytes` update) before `jmap_email_submission_set`. Go
error-branch reachability is recorded in the
[JMAP harness](../../tests/conformance/jmap/README.md).

F09 Rules (#329, #833, #769, #766) mounts 24 EdgeContract operations through the native
route catalog. The gateway applies body limits and RFC 9457 responses.
Personal previews require the admitted primary mailbox owner and a read-only
mailbox transaction within the two-second deadline. They accept only the
proposed rule program. No mailbox or protection values come from the client.
Unsaved transport and DLP replay require global `mail.pipeline` and
`mail.security` respectively, audited reads and a two-second deadline.
The sync hub delivers Rule wakeups to primary mailbox owners.
[Family contract](../../crates/domains/rules/DOX.md).

Federation whole-listener swap (#347): `main.rs` starts the native inherited
`federation` socket, product-feature snapshot, admitted Chat typing producer,
and guarded independent residue reaper. Configuration, oracle and shutdown
contracts: [Federation DOX](../../crates/protocols/federation/DOX.md#native-activation-and-delivery-347).

F18 SSE (#319, #264): `main.rs` constructs `EventSourceRoute::new(&push)` after WS
production-origin configuration, then installs it beside WS and Chat presence.
All three use one registry; the two push transports also share the client
counter and direct-DSN notification hub. Idle SSE streams emit server-side
`: keepalive\n\n` comment frames every 30 s when the client sends no `ping`
or a larger interval, apply the 120 s write deadline per write (so healthy idle
streams survive past 120 s across keepalives), jitter periodic 300 s session
re-validation by ±20% (#390), deliver control notifications (`offline.wipe`,
`capsChanged`, `MailWorkEvent`) instead of discarding them, prefix every line of
multiline JSON payloads with `data: `, and cap/check `?ping=` intervals (`<= 86400 s`)
without arithmetic overflow (#264). The SSE inventory row is ON; the
[family contract](../../crates/domains/jmap/DOX.md) and
[recorded oracle](../../tests/conformance/jmap/sse/README.md) define lifetime,
query, wire and ES256/SM2 (#356a/#758) parity (post-parity diffs pinned in
`tests/conformance/jmap/divergences.json`). No shared-effect worker or
Go-off setting changes. The executable test leaves the Go mail upstream unset;
its required auth-upstream setting is an unreachable #331 endpoint and receives
no request.

SMTP post-commit webhook adapter (#348): `smtp_events::DeliveryEvents` implements
`setjoin_smtp::DeliveryEvents` using the process-wide `webhook::Dispatcher` and
the reducer-derived mailbox/user subject. The staged listener receives it via
`with_delivery_events`; #351 wires activation. `smtp_events_recorded` compares
frozen Go's signed HTTP requests and delivery rows, including self-subscription
isolation; see [SMTP contract](../../crates/protocols/smtp/DOX.md).

F21 profile JWT verification (#331/#758): the existing shared JWKS source carries
`ES256` keys and optional `SM2_PRIVATE_KEY_FILE` (`smx`/`hybrid`) + `DRIVE_NATIVE_TOKEN_SECRET`
(`ProfileKeys`, Drive surface only); `HS256` user session JWTs are retired (`authserver-hmac-1` rejected).
[authz contract](../../crates/authz/DOX.md#first-party-key-custody-and-legacy-jwts-331).
The gateway and standalone auth process share `setjoin_http_wire::problem`, including the distinct
sorted-map CSRF response used by Go's shared middleware.
Qualified `rust-auth` entries now reach setjoin-auth under the front-door rate
budget. The retired blanket Go-auth deferral no longer bypasses that process;
its own handler owns #420/#405/#406/MFA handoff before effects.

SMTP outbound object reads (#350): `smtp_outbound::BlobSource` supplies the
protocol worker's raw objects through native S3, retaining MinIO date-header and
XML error behavior. An explicit `S3Store::with_region` matches a configured
MinIO region; unspecified regions keep discovery. Worker and oracle detail:
[outbound contract](../../crates/protocols/smtp/src/outbound/DOX.md).

SMTP outbound task handover (#350) is selected only by the two worker-name
lists, uses `DB_WORKER_DSN`, and is joined at shutdown. It emits no mail.sent
publication: that event belongs to committed submission, as in Go. Forward
preparation uses the existing LinkProtect token verifier and runs before DKIM;
[protocol contract](../../crates/protocols/smtp/src/outbound/DOX.md). #351 wires
native DANE/MTA-STS/TLS-RPT through `smtp_outbound::HttpPolicyFetch`, system DNS
and the worker credential. Its authoritative feature snapshot is mandatory at
startup and reloaded per tick; the MTA-STS cache is preloaded before scheduling.
Whole-listener activation remains staged pending #420 plus submission/inbound
security adapters; no listener ownership is transferred here.
Executable worker fixtures provide a valid request credential for Identity's
startup cache; the outbound fixture uses a read-only request connection and
proves its queue write is denied with SQLSTATE 25006. Direct-listener assertions distinguish the session
worker's `session_revoke` subscription from Identity's `config_changed` listener.
#333: `link_protect` re-exports its existing Go net/url authority parser from
`setjoin-authz::go_url`. Shared authz owns the literal-IP policy and outbound client.
Its `ssrf::valid_url` validates ASCII control bytes and path/fragment
percent-escapes while keeping query parsing lenient (#295).
This lets authserver admission reuse the foundation without importing a binary.

#333: Native Drive token issuance is a separate adapter before the Drive router.
It verifies the source, guest/revocation/CSRF policy, then delegates the narrow
mint to identity. Both Go upstreams may be unset for native shapes. Shared
runtime/CA components remain #405/#420 and guest program admission #406; no
completed-shape return-to-Go switch is introduced. Drive adapters use actual-path
scoped admission; non-Drive surfaces continue to reject mirrors.
The front door answers mailserver global CSRF denials before route budgets
(#406), including requests delegated to Rust auth. An auth-only
replay (auth rows present, no gateway rows) models the direct auth listener
and retains authserver's per-route CSRF ordering and response headers (#516).
`tests/proxy.rs::auth_csrf_is_scoped_to_the_listener` pins cross-origin TOTP
verify and WebAuthn login finish through both listeners and both auth targets,
with/without edge limiting; same-origin requests still reach the handler.
NativeTokenRoute retains a method-aware check when used directly.
The recorded csrf cases check wire bodies/headers and zero Go counters with the
upstream unset.

The process-local auth-chain listener (#333) starts when the enabled gateway has
DB_DSN and DB_DIRECT_DSN, reads configuration through the request credential and
uses only the direct DSN for LISTEN. It refreshes on reconnect and joins on drain.
Go keeps its own cache task. Native Drive, CalDAV, and CardDAV authenticate HTTP
Basic natively (#355a) via `dav_auth::DavBasicAuth` (app passwords only, shared
`ThreatGate` with `protocol="http"`, and `PolicyGate::admit_with_denied_user`), with
`PushIdentity::from_basic` minting 12 h Drive tokens; `Negotiate` is handled
natively (#355b) via `dav_auth::DavBasicAuth` (`libgssapi` FFI +
`PolicyGate::admit_with_denied_user`). (`dav_basic_auth` and `dav_negotiate_auth`
integration tests cover all runtime gates.)

The link-protect oracle accepts GOFREE_LINKPROTECT_DNS_IP (loopback only;
default 127.0.0.66), so independent workers can own different UDP53 fixtures.
GOFREE_RESOURCE_PREFIX namespaces and removes its temporary resolver file.
DNS responses and all golden assertions remain identical.
Edge mounts F06's public `/link-protect` at the root.
The link-protect HTTP corpus verifies the actual dispatch and parser together.

## HTTPS runtime (#413)

The socket-activated descriptor named `https` is a native TLS 1.2/1.3 listener, selected by
`RUST_WORKERS_ON=http-tls`. Startup requires `GO_WORKERS_OFF=http-tls,http-h2c`, a configured
certificate source, and the enabled Rust front door. It never becomes a plaintext listener or
an all-Go proxy. Plain HTTP/h2c and HTTPS share route dispatch, limits, metrics and a 30s drain;
ALPN selects the HTTP engine. Direct TLS overrides a trusted plaintext scheme header, and
HTTP/2 `:authority` becomes Host before forwarding. TLS handshakes have a single 30s budget.

`tls_runtime` starts `cert-monitor` only when explicitly selected, its Go copy is off,
and the HTTPS listener is present. It uses `DB_WORKER_DSN`, never an
owner credential, probes the actual `ReloadingPem` served chain immediately then every 24h
(picking up atomic PEM swaps on the next check), and cancels/drains on shutdown. TLS
session resumption uses `rustls`'s built-in in-process `Ticketer` (`tls-ticket-keys` and
Go ticket-key DB interchange were retired in `#560`; a lingering `RUST_WORKERS_ON=tls-ticket-keys`
token is tolerated with a deprecation log so immutable binary upgrades survive before
`upgrade.sh refresh-gateway-env` strips it).

Checks: `tls_front`, `tls_startup`, `http_lifecycle`, `cert_monitor`, `proxy`.
The DB-backed live-worker case compares the actual chain's health row to the recorded Go
seven-day oracle and verifies in-process TLS session resumption.
The executable case adopts separate HTTP/HTTPS descriptors and exits cleanly on SIGTERM.
Shared authenticated runtime gates, cache lifecycle and DSN split (#405): [runtime contract](runtime-access.DOX.md).

## Terminal shared admission (#406)

Gateway and protocol route construction receives the long-lived admission transaction
factory from the runtime (#675). Each authenticated request uses its request pool and
shared group membership subscription. Database-backed standalone startup obtains
worker credentials from `DB_WORKER_DSN` and subscribes via `DB_DIRECT_DSN`.
Attaching a worker to a route or its deploy wizard retains the factory's group
resolver. Routes constructed without a subscribed factory read memberships on
each request.


The global CSRF rejection is native before route budgets/authentication, including
when `GATEWAY_UPSTREAM` is unset. It uses `problem::middleware` (Go's sorted-map
wire format), retaining the security headers and request ID. Safe methods bypass
CSRF. `tests/authz_defer_recorded.rs` exercises the front-door HTTP seam.

`RouteTable::with_policy_gate` installs deployment-owned `PolicyGate` verification for
native terminal authentication answers. `Intercept::requires_session` names the
matched shapes wrapped by Go's `RequireAuth`; public/capability adapters retain
their own authentication. Invalid/expired session credentials get Go's 401 problem
and Negotiate/Bearer challenge without an upstream attempt. Basic/Negotiate
strategies remain owned by #420/#339. The executable and replay share this table.

All protected gateway adapters opt into the shared terminal session check;
composite F15/F16 adapters delegate to their matched child. Calendar booking,
approval email capabilities, public Meet/webhooks, SCIM, Office callbacks, attachment
capabilities, static public documents and push handshakes retain their distinct
seams. The executable oracle records expired/wrong-audience credentials on one
protected route in each of F01–F20 and F22, compares raw response bytes and headers,
and requires the total Go proxy counter to remain zero. F21 is the standalone
identity process. Corpus: `tests/conformance/authz-defer/invalid.json`.

A signature-valid session is also checked against `guest_account_status` on the
actor-bound request pool before any native adapter or route budget. A claimed guest
with no satellite row (verified on JMAP as well), or an inactive/expired satellite,
gets Go's unchallenged 401; a failed/bounded-out satellite read gets the gate's
503. The guest mismatch corpus pins this distinction from RequireAuth's challenged
401 across all gateway families.

The satellite belt also runs on public matched adapters: a live guest is hidden
with Go's plain-text 404 while the guest program is OFF, regardless of the token's
account-type claim. `guest-off.json` records 46 cases including public OpenAPI and
RTC. Test fixtures restore program toggles and delete their exact mailbox-less
users even after an assertion panic.

With the guest program ON, containment matches the frozen Go allowlist, copied
verbatim as native tuples in `../../crates/http-adapters/src/guest_allowlist.rs`. Go source is not a Rust
build input. Invalid rules fail initialization; unlisted methods/paths deny with
the same hidden 404.
`guest-on.json` records 38 denied member-claim/guest-claim paths. No token-owned
identity can bypass the satellite or select a guest host domain.

Guest JMAP discovery (`GET /.well-known/jmap`) uses the shared user proof and
returns Go's empty accounts/capabilities plus the fail-closed guest capability
projection before any mailbox lookup. App flags, user entitlements and profile
hints keep their authenticated-user predicates. `guest-session.json` records
both explicit and satellite-forced guest claims at the executable boundary.

Allowed Chat/Meet/Drive guest requests use sealed user-only database scope; both
explicit and stripped guest claims reach the same canonical reducers. Guest
conversation attachments remain disabled as Go specifies. `guest-domains.json`
records native reads and reducer-refused creates. The shared guest proof replaces
F4's old whole-request handoff before route budgets; per-target checks remain in
family reducers.

Full OpenAPI documents now resolve Go's live governed grants and write native
`console.denied` rows before the exact bare 403. Signed non-admin `system.config`
and scoped-member grants retain Go's behavior. `full-spec.json` records both
formats under five authority shapes, raw denial bytes, audit rows and successful
content hashes. Problem bodies use the central FIX3 encoder.

Meet entitlement refusals now answer locally using Go's typed Forbidden problem
and the existing canonical app_blocked audit statement. The shared twelve-case
corpus covers list/create/get, repeats, full-policy audit rows and lean suppression.
The executable entitlement test runs with Go unset and requires zero forwards.

The terminal guest belt precedes route budgets, while RequireAuth follows them.
`jwt-route-budget.json` pins expired JWT responses at 401, then 429 in one admin
bucket; the request never reaches Go or a family handler.

Positive cached or durable session revocations answer Go's sorted-map
`session_revoked` problem after route budgeting. The durable predicate uses the
verified uid/iat/jti/fam only and covers every gateway family (`denylist.json`).

Deployment startup validates the feature-registry singleton and loads initial
`session_revocations` before listening, refusing native startup on failure
independent of CAE. In direct HTTP gate evaluation, cold/nil session denylist
state answers the exact runtime 401; positive revocations remain authoritative
first. Process-local refresh runs in both languages during migration. Other
CA/device runtime work remains owned by #405.

Fault corpora cover a worker guest probe blocked beyond one second (503 and
same-process recovery), unavailable JWKS (challenged 401), missing registry
(startup refusal), and a permission-failed startup denylist (native startup
refusal independent of CAE; Go corpus records CAE cold 401).
The crypto profile corpus exercises ES256, SM2, and retired-HS256 signatures on every gateway
family plus a member read: all profiles reject `authserver-hmac-1` (`401`), standard accepts ES256/ignores SM2, and configured hybrid/smx accept SM2.

`authority-error.json` originally captured frozen Go's permission-resolution bug
(retaining signed `system.config` when the assignment SELECT fails); on live
authority lookup errors, Rust now drops signed permissions and answers an audited
403 (`console.denied`). Healthy live authority still replaces claims.

The CSRF corpus covers every family plus Go URL userinfo/Referer handling,
Origin precedence, Fetch-Site, opaque/invalid origins and mixed-port IPv6. Safe
GET crosses Origin checks without changing the headers passed to its adapter.

SMX deployment startup requires SM2_PRIVATE_KEY_FILE, as Go does; the immutable
`smx-key-absent.json` observation pins refusal before any listener opens.

JMAP and socket batches retain positive cached revocations even after durable
rows disappear. A cold cache refuses admission. The HTTP worker-cache regression installs production terminal admission
and checks native 401s rather than an old Go handoff. F22 recorded full-spec
refusals likewise install terminal admission and require zero forwards; denial
fixtures remove their exact synthetic console audits.

Terminal guest dispatch also covers F21 auth-proxy entries. It follows Go's
root mux: canonical redirects precede the belt; ordinary SPA GETs bypass it;
API mounts and registered legacy mutations pass through it before routing.
`guest-dispatch.json` pins these boundaries, live disabled/expired satellites,
and expired-JWT mux404/method405/legacy308 versus protected Chat401.

Main pairs CatchallRoute::with_terminal_auth with RouteTable::with_policy_gate.
That builder admits user-scoped guests and lets already-gated public mux/alias
outcomes finish locally. Its RequireAuth classification names only the outer
Chat/Drive/Meet mounts. The existing injected with_auth builder retains its
member-only contract; no deployment rollback control is added.

## Native refusals for `admit` (#354, #359)

`crates/http-adapters/src/deny.rs` maps every `setjoin_authz::Refusal` natively (zero Go
forwarding; `REHEARSAL-FORWARD-SITES = 0`): 401 RA with `WWW-Authenticate` for
no/invalid credentials, the approved missing-`iat` and `uid<=0` divergences,
and the owner-approved non-DAV `AlternativeCredential` divergence
(`non-dav-alternative-credential-401`; DAV and Drive native-token keep native
Basic + Negotiate via `#355a`/`#355b`); `Guest` as Go's plain 404;
`GuestInactive` as plain 401; `Revoked` as `session_revoked`; `MailboxBlocked`
as 403 `about:blank` `"mailbox access is suspended"`; `Unavailable` as 503.
`setjoin_authz::admit` natively admits positive-integer `act` impersonation,
mailbox-less members (with per-handler Go parity across JMAP, messages, offline,
calendar, and rules), and suspended mailboxes (enforced on JMAP only).
`native_or_unauthorized` stays strictly fail-closed (`401`/`503`) for DAV and
AuthAdmin surfaces. `main.rs` resolves `GATEWAY_RUST_AUTH_UPSTREAM` (falling
back to legacy `GATEWAY_AUTH_UPSTREAM` with a deprecation warning on pre-#359
upgraded hosts), ignores stale `GATEWAY_UPSTREAM`, rejects
`GATEWAY_ENABLED=false`, and starts Rust workers/listeners without requiring
`GO_WORKERS_OFF`/`GO_LISTENERS_OFF`. The five approved divergences are
registered in `tests/conformance/authz-deny/divergences.json`.

## Gateway configuration (#414)

`inventory_guard::platform_slice_ownership_is_exhaustive_and_disjoint` pins
`POST /admin/reload` as F08's sole ON `configuration` entry. The ON `admin-switches` slice owns
`GET /admin/switches` and `PUT /admin/switches/{key}`. The standalone gateway validates
an HTTP route-inventory override before starting workers or probing sidecars.

`src/configuration` exposes [boot's HostConfig](../../crates/boot/DOX.md#host-configuration)
as `Settings`. The loader applies frozen Go's defaults,
optional `SETJOIN_CONFIG` YAML, then overrides only for existing keys using
Go's first-underscore/double-underscore transform and unique conventional-name
fallback. `config.env` is supplied by systemd as the process environment, as in
Go. The YAML parser is the workspace's `serde-saphyr`; scalar conversions
preserve Go and `auth.login_field` / `auth.login_domain_hint` are decoded from
YAML and environment overrides (`#284`). The recorded precedence table and
recording overlay live in [gateway-config](../../tests/conformance/gateway-config/README.md).

`Runtime` publishes a newly validated config snapshot on SIGHUP and
`POST /api/admin/reload`; both refresh `trusted_proxy_ips` through the request
credential and update live profile-dependent surface handlers (`ReloadingSurfaceRoute`
overlays `Runtime::current_settings()` onto `/.well-known/setjoin`, `/downloads/asset/*`,
and autoconfig on every request, `#284`). Missing/malformed/empty proxy arrays retain
the prior set; a nonempty array replaces it, discarding invalid members. The executable
defaults to Go's loopback proxy trust unless `GATEWAY_TRUSTED_PROXIES` is supplied.
The reload loop is process local, coalesces signals, and joins on shutdown. Direct DSNs
remain LISTEN-only.

The HTTP report is `{"status":"reloaded"}`. Static boot route registration (SCIM,
website assets, AD enablement) retains startup configuration; `config.env` changes
need a process restart. The public bare reload path remains the 308 API alias; auth's
same-named internal route belongs only to its direct listener. The conformance harness checks both listener modes (#516).
Reload uses Go's `system.config` gate,
including signed scoped grants, and the existing durable console-denial audit.
The oracle includes raw responses, audits, repeat/invalid loads, native zero-Go
counts, a status mutant and HTTP/SIGHUP client-IP rate-budget proofs.


A disabled SCIM registration reaches the configured root mux, as Go does:
404 without `WEBSITE_DIR`, SPA content with a valid website. The recorded
`f7-disabled-scim.json` verifies the latter's body and representation headers;
the startup fixture verifies the former for every concrete SCIM registration.
An explicitly supplied YAML configuration runs the same validation before bind
as HTTP/SIGHUP reload; an invalid encryption algorithm never opens a listener.


`authserver.jwks_url` is optional. Without a JWKS URL (e.g. `smx` or public-only gateway), the executable
uses configured SM2 (`ProfileKeys`) plus an empty ES key source and rejects retired `HS256` tokens (`401`); public config stays
native (`gateway_serves_public_config_without_jwks_url_and_rejects_hs256`).

## HTTP listener resource bounds (#413)

`src/http_limits.rs` applies to native HTTPS and loopback HTTP/h2c. Production
read/write/idle budgets are 30s/120s/120s, matching Go's public server. Reads
cover headers plus the complete request body without refreshing on each byte;
write budgets cover handler execution, response streaming and pending socket
output through flush (body EOF alone is not completion). Queued DATA bytes
retain the request lifetime through HTTP/2 flow control without copying payloads. An expired
connection deadline closes the transport and cancels its pending handlers.
An active response keeps its request budget instead of becoming idle. HTTP/2
also probes at 60s with a 30s acknowledgement timeout; answering PINGs does not
extend the independent 120s request-idle deadline. HTTP/1 keep-alive waiting is
separate from the next request's full header deadline. Both TLS and h2c
prefaces also have a 30s read budget before entering HTTP/2 idle waiting.

One semaphore is shared by both listener clones. `GATEWAY_MAX_CONNECTIONS`
(default 1024, positive supported integer, startup-only) configures capacity.
Overflow sockets are dropped immediately, before TLS negotiation; acceptance
never waits for a permit. A permit stays with the transport through upgrades
and is returned on disconnect, handshake failure or shutdown. Application
WebSocket lifetimes remain owned by the existing upgrade handlers.
`Gateway::with_http_limits` exposes the same policy with shorter durations for
socket tests. `tls_front` checks idle h2, slow h1 bodies, pending h1/h2 responses,
shared TLS/loopback overflow and capacity recovery. No database or Go change.

## Shared protocol threat runtime (#420)

Named IMAP descriptors load the shared `setjoin-threat::Gate` and its independent
configuration listeners before activation. There is no allow-all default. The
runtime's process-local denylist feeds IMAP's registry through `apply` on NOTIFY
and `reconcile` on durable refresh; all-scope revocation closes password sessions.
IMAP accepts no sessions until a bounded initial revocation snapshot succeeds;
failed loads retry with shutdown cancellation. After every successful LISTEN
subscription, a bounded refresh immediately repairs missed notifications before
the notification loop resumes; failed refresh retains the prior snapshot and the
independent 30-second timer retries. This is the owner-requested #420 security
hardening of Go's delayed reconnect reconciliation.
Every listener and cache task belongs to a JoinSet and ends on shutdown/drop.
IMAP uses configured IMAP_TLS_*_FILE, then TLS_*_FILE, then native TLS_CERT/TLS_KEY.
Server boot before listener/worker construction (#415): [boot contract](../../crates/boot/DOX.md).
Executable tests with `DB_DSN` use `tests/common/boot.rs`'s `CommandBootExt`:
owned private config file and local S3 peer, explicit worker/owner defaults,
valid request credential, and fixture teardown restoring boot-upgradable
secret rows and newly written MinIO health rows. Children are killed/reaped
before teardown. Run these tests serially; explicit test configuration,
including empty environment values, remains authoritative. Storage-worker
peers must answer bootstrap location/list/ping operations before recording
their worker tick; bootstrap operations belong to the boot oracle.
The IMAP refusal fixture keeps BOOT's request database live and makes the direct
policy-subscription connection unavailable; it asserts boot completed before refusal.
Short executable TCP readiness guards allow 30 s for the complete boot on a
shared host; their admission and refusal assertions remain the same. Shutdown
and worker cadence bounds are independent of that startup allowance.
The SMTP executable fixture grants an owned `gofree_boot_smtp_request_<pid>`
role read access plus boot's config/health writes, verifies queue UPDATE is
denied, then drops its grants and role in the assigned disposable database.
A read-only request connection cannot run Go's secret-locking boot phase.
Federation's delayed first snapshot fixture uses a worker-only search-path
view and advisory barrier, keeping boot and HTTP toggle reads available. SSE's legacy
origin-rejection recording now states its mismatched Host explicitly; a new
matching-authority Go recording covers cookie acceptance after Host preservation.

F16 conditional/ranged attachment reads (#419) and lazy multipart streaming: [Blobs contract](../../crates/domains/blobs/DOX.md#read-paths).

F12 URL sends (#418) stay native with Go unset. `ChannelRoute` shares one safe
unfurl service/S3 store with cached-image reads; it starts enrichment only from a
committed send. Transaction, receipt and fetch bounds: [Chat contract](../../crates/domains/chat/DOX.md#url-send-enrichment-418).

HTTP authority compatibility (#418): synthesize `Host` from HTTP/2 `:authority`
only. HTTP/1 absolute-form requests without a Host header retain that absence,
including the frozen SSE cookie-origin 403. The unchanged SSE golden and native
TLS HTTP/2 authority test cover both wire shapes.

The shared Gate uses an 8-connection request pool and two worker pools (8 check, 2 record) on DB_WORKER_DSN, and refuses boot if that credential cannot run the lockout accessors (#367; see crates/threat/DOX.md).

## Static and Assist leftovers (#417)

`surface`, `assist`, `translate` and public `telemetry` share the existing
F20/F22 contract in [Static DOX](../../crates/domains/static/DOX.md). Native
secret loading uses the foundation codec; device-only authority comes from
`setjoin-authz`, and telemetry's single INSERT uses the worker credential.
An absent DAV redirect registration uses main's same startup catch-all snapshot.

F17 CalDAV HTTP method transfer (#426): [Calendar contract](../../crates/domains/calendar/DOX.md#caldav-http-slice-426). Post-Go Wave 5C (#302): `MKCALENDAR` via `caldav_create_calendar`, full organizer/attendee/VTODO/`SEQUENCE` projection, local TZ conversion + DST `VTIMEZONE`, non-empty PUT update `ETag`, `calendar-multiget`, nested `comp-filter` `time-range`, disambiguated `free-busy-query`, and RFC 4918/4791 `<resourcetype>` markers.

## Owner-approved security fixes (SECFIX3, #509, 2026-11-05)

The global CSRF gate runs before the over-budget branch (#491). A spent
core or route bucket returns 429. A bare auth subtree path is subject to
guest admission and budgets before a trailing slash redirect. Genuinely
unclaimed auth spellings use the root SPA or 404. Matching decodes the
first segment without treating `%2F` as a separator (#357, #378, `src/unmatched.rs`).
Persisted Go TLS ticket keys #503 were retired alongside `tls-ticket-keys` in
#560 in favor of rustls's in-memory `aws-lc-rs` `Ticketer`.

Failed live authority lookups fail closed in rules, `system.config` and the JMAP session (#484).
Tests: `secfix3_csrf`, `secfix3_rules`; divergences in `tests/golden/secfix3-divergences.json`.
OIDC OP public namespace closure (#339): `oidc_namespace::Namespace` is installed
by the executable before generic adapters and the positional final catch-all in both
public-only and database-backed tables. Appending it afterward breaks root fallback
dispatch. The qualified gateway `/oauth`, `/oauth/` and `/authorize/` registrations
are local terminal404s. Only the exact
allowlisted OP endpoints proxy to Rust auth. The direct auth listener's `/oauth/`
mount remains an OP namespace with its own CORS/threat tail; those are distinct
recorded contracts. Unknown children never reach the SPA or an auth upstream.
F17 CardDAV HTTP transfer and family closure (#427): [Calendar contract](../../crates/domains/calendar/DOX.md#carddav-http-slice-427). Post-Go Wave 5C (#210, #304): contacts CSV/vCard import runs under tenant mailbox context so `jmap_changes_journal` records imported contacts, partial CSV mapping defaults omitted fields to `-1`, vCard parses case-insensitively and renders canonical/legacy JSONB keys without duplicate `ROLE`/`NOTE`; CardDAV preserves supplied `FN`, uses mounted `/carddav/` hrefs, serves `/carddav/principals/{user}/`, emits `<resourcetype>` markers + well-formed `supported-report-set`, scopes `addressbook-multiget` by collection, enforces strict GAL `u<id>.vcf` member names, and rejects future GAL sync tokens with 403.

SMTP listener swap (#501): `smtp_runtime.rs` serves inbound `smtp`/`smtps` and `submission`
from named systemd FDs (`activation.rs`), refuses to start unless `GO_LISTENERS_OFF` lists
`smtp` / `submission`, the webhook dispatcher and the shared gate (`imap_runtime::load_security`
bootstrapped once in `main.rs` before routing so DAV/Drive Basic auth and IMAP/SMTP share one
gate/watchers pair; `shared_security` still enforces `GO_LISTENERS_OFF` when IMAP starts directly) are wired. Flags are the gate's live `feature_toggles`
snapshot; `smtp.env` carries the allow-listed settings (`SMTP_INBOUND_MAX_CONNS`,
`SMTP_SUBMISSION_MAX_CONNS`, `SMTP_PER_USER_MAX_CONNS`, `SMTP_INBOUND_TLS_ENFORCE`,
`SMTP_TLS_CERT_FILE`/`SMTP_TLS_KEY_FILE` or TLS_CERT/TLS_KEY, and the derived link-protect keys; no master secret, so HS256 auth/device/attachment secrets stay unset and the /link-protect click route and forward un-rewrite use the derived keys). Submission revocation reuses `SessionDenylist::attach_protocol`.
Contract: [SMTP crate](../../crates/protocols/smtp/DOX.md#submission-and-the-listener-swap-501).
OIDC OP completion POST (#523, owner-approved security fix 2026-11-05):
The native auth listener registers both `GET /auth/oidc/op/complete` and
`POST /auth/oidc/op/complete`. The gateway forwards the CSRF-protected POST
to the Rust auth owner with its method and query intact.

## Message REST routes (#469, JMAP1B)

`../../crates/domains/jmap/src/http/messages.rs` mounts `POST focus`, `GET|HEAD download`, `GET|HEAD attachments.zip` and
`POST unsubscribe` under `/api/messages/{id}/` on `JmapCommands`, behind the same admission as undo/recall
(unadmitted requests forward whole to Go, #331). Focus decodes its body like Go's `json.Decoder`
(first value only, case-insensitive keys, `null` ignored). Download resolves the owned message, then
runs the native `/jmap/download` with only the Authorization header and answers `message/rfc822`
(any non-200 inner status is Go's 404 `email not found`). `../../crates/domains/jmap/src/http/messages_zip.rs` streams the zip
(`compliance_export::stream` framing, `async_zip`, one bounded S3 chunk at a time; a blob that cannot
be read leaves an empty entry as in Go; no size cap, as in Go). Unsubscribe validates with
`go_url_parse` (Go `ssrf.ValidateURL`), refuses non-public literal addresses before dialing
(the URL crate reads `2130706433` as 127.0.0.1) and POSTs on `webhook::safe_http_client` (public
addresses only, no redirects, no proxy, 15 s); a failed POST still records the audit row and the block.
Oracle: `tests/jmap_messages.rs` over the shared `jmap_email_oracle` runner (zip bodies are observed
through `tests/conformance/jmap/zip_listing.py`).

F08 updates-deploy recovery administration (#455): [Platform contract](../../crates/domains/platform/DOX.md#recovery-administration-455).
F08 signed offline update appcast/files (#455): [Platform airgap contract](../../crates/domains/platform/DOX.md#airgap-updates-455).

F08 deployment wizard lifecycle (#455): [Platform deploy contract](../../crates/domains/platform/DOX.md#deploy-wizard-455).
## Spam trainer (#451)

`setjoin_mail_security::worker::spam_trainer` owns the F06 collector and
flush. `../../crates/worker-adapters/src/spam_trainer.rs` supplies object reads and the worker credential,
with a per-user model-byte CAS and message ownership join. The complete
model and seed/tick oracle contract lives in [F06](../../crates/domains/mail-security/slices/spam-trainer.md#trainer-flush-451).
`RUST_WORKERS_ON=spam-trainer` requires the exact Go-off token, worker DSN for
model writes and direct DSN for `spam_train`. It schedules the first flush at
30 s, bounds the event queue at 1000, reconnects LISTEN and cancels/joins on
shutdown. Executable proof: `tests/spam_trainer_startup.rs`.

## Optional HTTPS client certificates (#468)

Before opening HTTPS, `tls_runtime::client_verifier` reads operator-owned global
`auth_methods` through the request credential and loads the first enabled certificate
method's `ca_bundle_path`. Bad JSON, unreadable/empty bundles and unreadable/unparseable
`crl_paths` skip the method as in Go. No user identity comes from this read. CA admission
reuses the F06 Go certificate profile; `setjoin-tls` (`aws-lc-rs`) verifies the TLS chain and proof of
key possession, allowing certificate-free clients. With no usable method, system roots
and empty CA hints match Go's nil ClientCAs. With no configured or system roots,
a rejection-only policy still permits certificate-free clients and rejects every presented
peer; it performs no cryptographic operation or verification assertion. This startup snapshot is independent of HTTP config reload,
as Go's listener holds the original pool. CRL-file admission does not move per-request
certificate-login revocation policy into TLS. The first verified peer leaf travels in
request extensions to F06's status route; certificate headers supply no identity.
`mailsec_smime::cert_status_uses_configured_client_ca` exercises DB configuration → real
TLS → authenticated status; `cert_status_from_the_actual_tls_peer` covers the transport
constructor directly. Both also pin the no-peer response despite forged headers.

The HTTPS activation fixture honors `GOFREE_RESOURCE_PREFIX` for its owned directory
and gateway executable; its default namespace and assertions are unchanged.
F08 storage execution and joined task lifetime (#459): [Platform storage](../../crates/domains/platform/storage.DOX.md).

## Mailserver-local identity self-service (#494)

`identity_self_service` serves qualified mailserver-only F21 registrations
locally, using verified user context. It never forwards a matched shape to Go.
Authserver remains a distinct process. [Contract and transaction map](../../crates/domains/identity/SELF_SERVICE.md).

The #494 migration adapter is `identity_migration.rs`, composed after the same
verified-session admission. Owned status/history SQL stays in identity; existing
migration worker and config custody are composed in the gateway.
SMTP inbound FTRL and the spam dashboard share the process-local `setjoin-spam`
store gauges (#526); [model and batch contract](../../crates/spam/DOX.md).

Calendar byte parsing uses the shared [calendar-format foundation](../../crates/calendar-format/DOX.md); SMTP and calendar HTTP/workers share Go parsing without a family dependency (#526).

SMTP6 wires deployment ClamAV, CAPE timeout/failure mode, anti-phish domain/name/cache
settings and pre-derived link-protect keys (`SMTP_LINK_PROTECT_KEY`/`_KEY_PREVIOUS`/`_VERSION`, never `JWT_SECRET`; `link_protect::TokenKeys::from_derived_env`) into the same native pipeline as
the toggle-ON Go replays. The shared live gate drives FTRL batch posture logging at
startup and on flips; this process-local observer stops with the runtime. Installer
SMTP sockets default ON on fresh and legacy upgrades; explicit empty addresses remain
operator disables. `scripts/deploy/test-smtp-systemd.py` qualifies actual rendered units,
Go-free enabled delivery and condemnation, capabilities, restart and posture logs.

F21 cancellation replay (#494) also pins the existing runner's ICS/VCF I/O
lifetime: upload phases subscribe to the job cancellation signal, drop the pending
upload future on cancellation and use the same reducer finalizer. The actor's
HTTP control remains admission only; no second request-side writer is added.

F21 multipart migration input uses `Orchestrator::store_upload` after an
actor-owned job lookup, with a 64 MiB total body bound. It keeps Go's ordered raw
ICS/VCF PUTs and ignored-error200 sizes; [self-service contract](../../crates/domains/identity/SELF_SERVICE.md) and signed S3 effect replays document partial persistence.

All eight exact migration registrations use the existing mailbox-less user proof
when the actor has zero owned mailboxes; other self-service admission stays strict.
IMAP testing reuses the shared DNS-policy connector under a 30-second total deadline,
rejects caller private exceptions and returns Go's sanitized result without a job.
The HTTP oracle and mixed-answer connector test pin the outbound boundary.

Owner-approved security fixes 2026-11-05 (#547, `tests/secfix13.rs`, `scripts/dev/test-secfix13-mutants.py`):
every self-service JSON body (test-imap, migration start, webhook, app password, read receipt)
is capped at 1 MiB (`identity_self_service::BODY_CAP`, 400 over it); `tls_mode` `none` is refused
(400) on test-imap, and an IMAP start allows only `tls` or `starttls` (an omitted mode would inherit
`imap.defaults`'s); the runner also refuses `none` for any job that is not `self_service: false`
after defaults are merged (jobs created earlier included); webhook registration resolves the URL's host through the
route's `HostResolver` (system resolver in production, five seconds) and refuses a name that does
not resolve or answers any non-public address, where delivery-time `PublicOnly` still applies; and
the runner (`migration_runner::imap_config`) never lets a job that is not administrator-created
(`self_service: false`) inherit `imap.defaults`'s `private_hosts`/`private_cidrs`, so a user's
host override cannot reach an allowlisted internal host (an admin who wants users to reach a
private IMAP server migrates them through the admin API).

## Structural fallback routing (#472, #682)

Only the catchall can serve the wildcard rows `/`, `/api/`, `/chat/`,
`/drive/`, `/meet` and `/meet/`. Concrete GET and POST registrations
at `/api/meet` retain their own adapters. The selected Edge router computes
the sorted Allow header for a 405, including implicit HEAD for GET. App
routers expose their own methods only after the app checks. An unknown
path returns 404 without an Allow header. See `tests/subtree_dispatch.rs`.

## JMAP families (#369-#377)

The remaining frozen-Go JMAP methods are ported per family under
`../../crates/domains/jmap/src/http/family/`. Each family owns exactly one stub file (two for #371 and
#373) that exports `METHODS`. The rows must equal
`mailserver/internal/jmap/testdata/methods.golden` (`registry_matches_frozen_go`).
A listed, ready method is claimed for every well-formed call, so
unified `ws_request::execute` serves it natively without forwarding to Go, and it is answered in Go's
`dispatchInvocation` order: args object check, app entitlement (`app_blocked`
audit without IP), handler.

Family files reach the database only through `family::seam`:
- `resolve` (Go `parseAccountID`, including delegate gates and the lifecycle check) is the only way to obtain a `Scope`.
- `read` / `read_rows` / `write` / `set_batch` take static SQL that is exactly one reducer call (`read_sql!`, `write_sql!`, `set_sql!`; a single-line literal, never `concat!`, a macro or leaked text). The seam binds `$1` (scope mailbox) and `$2` (the verified actor, the session user) on every scoped statement and `$3` (operation) on a write; family params follow and `$2` may only be a reducer's second argument. `call::db::actor_arguments_are_seam_bound` checks every call to a public reducer in a family, scoped or worker statement (any argument shape; builtins and no-argument calls are skipped) against a CLOSED vocabulary, for supplied and omitted (defaulted) parameters: each parameter must be (a) an `ACTOR_ARGUMENTS` name on the actor placeholder (`$2` scoped, `$1` worker), (b) `p_mailbox_id`/`p_account_id` on `$1` (and `$1` lands nowhere else), (c) an exact `REVIEWED_PAIRS` (reducer, parameter, evidence) pair, or (d) a `REVIEWED_NEUTRAL_ARGUMENTS` (reducer, parameter, evidence) entry; anything else fails whatever its spelling, and unnamed parameters fail. `KNOWN_REDUCER_GAPS` (issue #434: reducers that recheck authorization only at the top) are tolerated only for six frozen (origin, text) literals in `GAP_GRANDFATHERED` (the delegate RSVP, calendar event self-RSVP, and four task-list worker statements); any other statement, including an edited copy of one of them, fails citing #434 until the reducer is fixed. Arguments must be a plain `$n[::cast]` (named notation, parentheses, `ROW`, `0+$3` fail) except one reviewed expression in `REVIEWED_EXPRESSIONS`. Missing signatures fail (reviewed `KNOWN_MISSING`). Adding a port adds pairs or neutral entries with reducer evidence (e.g. a self-RSVP omitting `p_on_behalf_of`). Without a database the case prints `CONFORMANCE-SKIP` and the lane turns it red under `REQUIRE_DB=1` (repo convention). The token scan forbids `Cx::new`; `ScopedExecutor::from_dsn(`, `MailboxAuthContext::from_authenticated_session(`, `Cx::new(`, the `setjoin_pg`/`setjoin_contracts` uses, `include_str!(`, `std::fs::read_dir`/`read_to_string`, `env!("CARGO_MANIFEST_DIR")` and `#[tokio::test]` are exempt only inside `family/mod.rs`'s `#[cfg(test)] mod tests`; only re-exports, `JmapServices`, `go_compact` and `metadata` are exempt file-wide. `worker_read`/`worker_write` bind `cx.primary.actor()` itself as the user.
- A Go statement that is not one reducer call is a reviewed, method-bound `ScopedQuery` variant run by `query` (Calendar/getShared, CalendarEvent/getShared, QuickStep/apply).
- `rsvp_on_behalf` builds the manager scope only from a `full_access`/`manage_calendar` grant on a primary mailbox the caller holds and never returns it; `Cx::email` is the verified token email.
- JMAP and Agent Access send committed invitations through `setjoin_calendar::imip`.
  `../../crates/http-adapters/src/jmap/imip.rs` binds the verified request actor, app credential and
  gateway object store. Calendar retries storage before a single enqueue
  attempt. `deliver` requires an authorized sender (the caller or a `send_as`/`full_access` mailbox), an exact sender addr-spec, and Go's closed seven-header block with an exact From. It checks the 500-recipient limit before filtering and caps MIME at 10 MiB. Each envelope recipient that fails the ASCII dot-atom check is logged as `invalid recipient address` without the address (#398). The invite is queued for the remaining recipients, or dropped if none remain. Families reach egress through `seam::send_imip`, which counts each attempted invite toward the 100-message limit per method call (`Cx`). Bounds are recorded in `tests/conformance/jmap/seam-security-fixes.json`.
- The reducer-error projection is chosen by the method: `CALENDAR_A3_METHODS` (drift-tested against Go `calendarA3Error`) map BZ001 to `forbidden`; all others use `mapReducerErr`.
- The worker credential is reachable only through the closed `WorkerRead` / `WorkerWrite` statement table, keyed to `WORKER_METHODS` and bound to the verified user.

`seam::tests::family_files_use_only_the_seam` rejects any other access. Reducer
errors map through `reducer_error` (a port of `shared/reducererr`, drift-tested).

Oracles share `tests/jmap_family_oracle/mod.rs`. It owns one sequence floor
per table (`FLOORS`, distinct by test; families never set floors) and its
cleanup removes comment edit chains, calendars (then their journal),
creator-pinned sharing defaults, department test hierarchies (`path LIKE '/jmap370-%'`),
and seeded shared mailboxes before the fixtures. Goldens live in
`tests/conformance/jmap/families/<family>/` and are recorded only by the
dispatch-only `gofree-record.yml` (gateway mode,
`-f test=jmap_family_<file> -f go_upstream=none -f go_source=<branch head>`).
Catalog entries are per-issue fragments in
`tests/conformance/route-catalog.d/jmap-<issue>.json`, merged by the adequacy
gate. Each fragment suite declares gate/app/account/mutator/state, and the
gate enforces denial kinds (delegate, suspended, entitlement, foreign-object)
with unchanged effects and exactly one `no-tenant-filter` mutant per fragment.
`CalendarEvent/*` (#369, `calendar_event.rs`, 13 methods) owns event reads/mutations, ICS import,
free/busy & slot queries, recurrence occurrence edits, resource booking finalization, iMIP egress
via `seam::send_imip` (`set`, `counter`, `setOccurrence`, `sendUpdate`), and self/delegate RSVP
(self omits `p_on_behalf_of`; delegate runs `rsvp_on_behalf`); oracle & mutants live in
`tests/jmap_family_369.rs` and `tests/conformance/route-catalog.d/jmap-369.json`.
`Continuity/*` is always claimed natively and returns `forbidden` when the continuity signing key is not loaded
(`setjoin_gateway_jmap_continuity_signer_missing 1`).
- `#371` (`calendar.rs`, `calendar_delegate.rs`, `tests/jmap_family_371.rs`, `jmap-371.json`): `Calendar/*` (7 methods: `Calendar/get`, `Calendar/changes`, `Calendar/set`, `Calendar/getShared`, `Calendar/shareGet`, `Calendar/shareSet`, `Calendar/delegateList`) run natively with `Gate::Personal`, app `"calendar"`, `WorkerRead::CalendarDelegates`, and `CALENDAR_A3_METHODS` (`project_calendar`).
- `#370` (`contact_card.rs`, `tests/jmap_family_370.rs`, `jmap-370.json`): `ContactCard/*` (10 methods, `personal` gate, `contacts` app, `accountId`). `ContactCard/set` mirrors frozen Go G1 (`jmap_contactcard_set_{create,update,destroy}` remain in `seam/call.rs::KNOWN_MISSING` -> `serverFail` when populated).
- `#375` (`address_book.rs`, `tests/jmap_family_375.rs`, `jmap-375.json`): `AddressBook/*` and `ContactGroup/*` (7 methods, `personal` gate, `contacts` app, `accountId`). Runtime HTTP (`reply::collect_created_ids`) and WebSocket (`ws_request.rs`) paths dispatch via `family::{classify_call,serve_call}` and aggregate `/set` `created` maps into top-level `createdIds` to match Go `ExecuteBatch`.

Vendor mail methods (#376, `../../crates/domains/jmap/src/http/family/vendor_mail.rs`): `SavedSearch/{list,set,delete}`,
`QuickStep/{get,set,apply}`, and `EmailTemplate/{list,set,delete}` run natively on both HTTP
and WebSocket under `urn:setjoin:params:jmap:mail` with `Gate::Personal` and no app gate.
`SavedSearch/*` and `EmailTemplate/*` use scoped reads/writes (`saved_search_*`,
`email_template_*`), preserving JSONB inner key order and Go HTML escaping (`raw_map`).
`QuickStep/get` calls `quick_step_list`; `QuickStep/set` dispatches `quick_step_delete`
(`destroy: true`) or `quick_step_set`; `QuickStep/apply` runs `ScopedQuery::QuickStepApply`
and maps a missing/foreign message (`null`) to `notFound` (`message not found`).
Only an owner macro that starts outside Inbox and finishes inside it records
a [rule rescue](../../../sql/DOX.md#rule-attribution-and-rescue). Oracle
cases and mutants live in `tests/jmap_family_376.rs` and fragment
`tests/conformance/route-catalog.d/jmap-376.json` (`no-tenant-filter` on `quick_step_list`).

Reminder and Continuity (#377): `../../crates/domains/jmap/src/http/family/reminder.rs` serves
`Reminder/{get,dismiss,snooze}` (`urn:setjoin:params:jmap:reminders`, personal
gate) via `reminders_get`, `reminder_dismiss`, `reminder_dismiss_all` and
`reminder_snooze`. `../../crates/domains/jmap/src/http/family/continuity.rs` serves
`Continuity/{get,present}` (`urn:ietf:params:jmap:mail`, read delegate gate)
when `ContinuitySigner` and `continuity_boot` are loaded and
`feature.client_recovery_receipts` is enabled, calling `continuity_context_issue`
(and `continuity_client_witness_record` after Ed25519/freshness/scope
verification); `recoveryIntakeAllowed` stays `false`. Oracle cases and mutants:
`tests/jmap_family_377.rs` and `tests/conformance/route-catalog.d/jmap-377.json`
(goldens recorded via `gofree-record.yml`).

`MailDraft/{get,open,lease,save,replace}` and `MailComment/{get,set}` (#372,
`../../crates/domains/jmap/src/http/family/mail_draft.rs`): gate `feature.shared_mail_drafts` /
`feature.shared_mail_comments` before argument/account checks (`serverUnavailable`
when off), distinguish Go `*string` null vs empty via `Args::opt_str`, hash the
Go-ordered request structs (`go_compact` + SHA-256) for `mail_work_operations`
idempotency (`p_operation_id` as `$4`/`$5`, distinct from the seam's `$3` receipt
operation), and invoke the existing `mail_draft_*` / `mail_comment_*` reducers
through `family::seam` (`Gate::Read` for `/get`, `Gate::Collaborate` for
mutations). Oracle: `tests/jmap_family_372.rs` and fragment
`tests/conformance/route-catalog.d/jmap-372.json`.

MailWork/* (#374, `../../crates/domains/jmap/src/http/family/mail_work.rs`) serves all ten `MailWork*` methods
under `feature.shared_mail_work` (plus `feature.shared_mail_integrations` for
`MailWork/action`, `feature.shared_mail_notifications` for `MailWorkNotificationPreferences/*`,
and `feature.shared_mail_analytics` for `MailWorkMetrics/get`), validating SLA timezones
through `seam::ics::load_location` and computing Go-canonical `json.Marshal` SHA-256
request digests; oracle `tests/jmap_family_374.rs`, catalog fragment
`tests/conformance/route-catalog.d/jmap-374.json`.

Issue `#373` ports all 13 `urn:ietf:params:jmap:tasks` methods across
`../../crates/domains/jmap/src/http/family/task.rs` (`Task/get`, `Task/query`, `Task/changes`,
`Task/set`, `TaskComment/get`, `TaskComment/set`, account-scoped under
`setjoin_app`) and `../../crates/domains/jmap/src/http/family/task_list.rs` (`TaskList/get`,
`TaskList/set`, `TaskListMember/set`, `TaskList/tasks`, `TaskList/taskSet`,
`TaskAssigned/get`, `TaskAssigned/setStatus`, cross-tenant worker-pool handlers
gated by `feature.shared_task_lists`). `family::serve` attaches top-level
`createdIds` for `/set` responses, `Args::opt_str` distinguishes absent/`null`
from `""` for Go `*string` fields, `tests/jmap_family_oracle/mod.rs` cleans
`task_activity`, `tasks`, and `task_lists` before `jmap_changes_journal`,
and oracle cases/catalog entries live in `tests/jmap_family_373.rs` and
`tests/conformance/route-catalog.d/jmap-373.json`.

## JMAP HTTP/WS batch & non-Family delegated accounts (#356)

`POST /jmap` and `/jmap/ws` share one native batch execution engine (`jmap/mod.rs`
`execute_batch_verified`, `execute_batch`, `execute_call`):
- **Auth-first HTTP:** `admit_http` (`deny::admit` + `deny::answer` + `SessionDenylist` checks) runs before buffering the body on `/jmap`, `/jmap/*` peripherals, `/api/messages/*/undo|recall`, and `/api/messages/*/{focus,download,attachments.zip,unsubscribe}`. Native refusals (`401`/`503`) answer directly without forwarding; only owner-deferred credential classes (`Basic`/`Negotiate`/guests/impersonation/no-mailbox/blocked) forward untouched. Verified callers buffer up to `JMAP_BODY_CAP` (10 MB; over-cap or unreadable streams return HTTP `400` `notJSON`, matching Go's `MaxBytesReader` + `json.NewDecoder` error), while Focus enforces `FOCUS_BODY_CAP` (64 KiB, returning `413` on overflow and `400` on invalid streams/JSON).
- **Zero JMAP Go forwards (#356 Wave 3, #97):** Every registered JMAP call—including empty-`ids` `Email/recover`/`Email/purge`, `#`-result-referenced calls, Unicode case-folded or duplicate struct keys, `Continuity/*` without a loaded signer (`forbidden`), and `Request` frames on `/jmap/ws` (returning RFC 8887 `RequestError` with `status` 400/500 via `request_error_status`)—executes natively without `DeferToGo`, `preflight_batch`, `forward_unported`, `unported_push_target`, or raw WS `client_async`.
- **Non-Family delegated accounts:** `jmap/account.rs` (`resolve_account`, shared by `family::seam::account::resolve`) re-reads the primary mailbox, queries `mailbox_delegates` under `exec.read_user_scoped(ActorId(user_id), ...)` (V090 FORCE-RLS), enforces `Gate` (`Personal` on `Identity/set`, `Read`/`Mutate`/`Submit` per method; `Identity/{get,changes}`, `Core/echo`, `Blob/*` keep primary-only `Gate::Personal` without `resolve_account`; `Email/recoveryReceipt` checks its toggle first), checks `mailbox_lifecycle_access_allowed`, and scopes domain calls by `target_auth`.
- **Widened classifiers:** `struct_arguments` (exact or Unicode case-folded, unknown/non-ASCII keys ignored, last duplicate wins), `go_string`-escaped arbitrary `client_id`s, `raw_account_id` echoing, removed 256-item destroy/recover/purge caps, and shared HTTP/WS `createdIds` envelope collection (`reply::http_batch_response` always includes `methodResponses`). Tests: `tests/jmap_batch_delegate.rs`.

## Native DAV and Drive Kerberos/SPNEGO (`Authorization: Negotiate`, #355b)

`DavBasicAuth::authenticate_negotiate` (`../../crates/http-adapters/src/dav_auth.rs`) serves `Authorization: Negotiate`
natively on `/caldav/*`, `/carddav/*`, and `POST /api/drive/native-token` (zero Go forwards;
`DELETE-GATE-MATRIX` `gateway` Hop cells = 0). `caldav.rs` and `carddav.rs` pass verified requests to Calendar HTTP handlers. They evaluate
`deny::admit` (Bearer/Cookie priority 10) before falling through on `Refusal::AlternativeCredential`
to Negotiate (priority 20) or Basic (priority 30), matching Go's chain precedence. Kerberos
requires `kerberos.enabled` + readable keytab (`kerberos.keytab`, fallback
`${CONFIG_DIR:-/etc/mail}/mail.keytab`) + live `auth_chain::Chain::kerberos_allowed()`
(`chain: None` fails closed), verifies tokens via `setjoin_authz::kerberos::GssapiVerifier`
(dynamic `libgssapi` MIT krb5 FFI, `FILE:` keytab store, `KRB5` mech only), enforces single-burn
`ThreatGate::intercept`, IP lockout escalation on bad SPNEGO (`record_ip_failure`), targeted
account lockout (`check_account_lockout`), fail-closed guest refusal before `event='login'`,
TOTP refusal, and `PolicyGate::admit_with_denied_user` (`Proof::kerberos`). Tests:
`tests/dav_negotiate_auth.rs`, `tests/delete_gate.rs`.

## Mark-and-Sweep S3 Blob GC (`../../crates/worker-adapters/src/blob_gc.rs`, #550)

The [Blobs GC contract](../../crates/domains/blobs/DOX.md#mark-and-sweep-s3-blob-gc-550-v292-551-v293)
describes mode selection, retries and lock ordering. `../../crates/worker-adapters/src/blob_gc.rs` owns
the worker transactions, including the fresh READ COMMITTED root check
after blocking and the audit preamble for Object Lock deferral. The
supervisor checks its schedule owner, fencing token and expiry before a
destructive action. Tests in `tests/blob_mark_and_sweep_gc.rs` cover a
takeover while waiting for row locks.

## Scope-keyed `SyncWakeupHub` and live `scope_revoked` detachment (#552)

`../../crates/domains/jmap/src/sync_hub.rs` multiplexes five `ListenHub` channels (`sync` cap 2048, `scope_revoked` cap 4096, `drive_access` cap 1024, `group_membership_changed` cap 1024, `chat_ephemeral` cap 1024) per process:
- **Opt-in & wire compatibility:** `GET /.well-known/jmap` advertises `X-Setjoin-Sync-Wakeup: 1` without altering JMAP Session JSON bodies; `/jmap/ws` sends no unsolicited `SyncReady` frame on connect and handles `ScopeAttach` / `ScopeDetach` (`MAX_ATTACHED_SCOPES = 512`, `"primary"` mailbox alias, string `scopeId`/`subtreeAnchorId`, partial denials in `ScopeAttachResponse`).
- **Batched off-loop authorization:** `ScopeAttach` runs up to 3 batched `= ANY($2::bigint[])` `UserPrincipal`-scoped queries (`ATTACH_AUTH_DEADLINE = 5s`), enforcing owner/`read`/`full_access` vs `manage_calendar`/`calendar_acls` (`Calendar`/`CalendarEvent` only) vs denied `send_as`/`send_on_behalf`, keeping scopes unroutable until authorized, and re-checking revocation watermarks post-attach.
- **Priority control rail vs coalescing wakeup rail:** `ScopeRevoked` / `SessionRevoked` / `offline.wipe` flow on a dedicated cap-64 rail that closes with `CloseCode::Restart` on overflow (never dropping revocations), while `SyncWakeup` coalesces per-connection (`MAX(seq)` for `space`/`channel`, `0` for `mailbox`, `<= 64` `dataTypes`).
- **Live revocation & `ResyncRequired`:** Reads `public.scope_revocations` (or `drive_access_invalidations`, ignoring grants and `tree_move`) on the worker pool and re-verifies live effective access before detaching (preventing spoofed or post-regrant revokes). `ListenEvent::ResyncRequired` replays missed `scope_revocations` rows and re-verifies every attached scope (fail-closed `CloseCode::Restart` on DB error).
- **Guest SSE & retention:** `/jmap/eventsource` auto-attaches up to 512 authorized Chat channels and Drive spaces (`drive_user_has_space_access`), emits named `sync_wakeup` and priority `scope_revoked` events exempt from the 16-event per-channel cap, and `supervisor/schedule.rs::wave2_maintenance_tasks` registers `prune-scope-revocations` (`prune_scope_revocations(90)`, aligned `>=` Drive's 90-day floor) and `prune-chat-changes` (disjoint from `cron_catalog::CATALOG`'s `prune-changes-journal`; uniform `GREATEST(configured_offline_window_days, 30)` + high-water cap, advancing `sync_tombstone_floor`, `#553`). `GET /api/chat/channels/{id}/changes` serves monotonic `chat_changes_since` deltas with strict query parsing and `BZ011` → HTTP `409` `{"type":"cannotCalculateChanges"}`. Tests: `tests/sync_wakeup_hub.rs`, `tests/chat_changes_retention.rs`.

## Live policy admission (#679)

The gateway constructs one `PolicyRuntime` with the request pool, worker pool and process listener. Before spending a route rate-limit budget, the HTTP adapter checks the optional guest restriction. Protected routes receive a sealed `GateAdmission` in request extensions. Conditional Access adds `LimitedWeb(true)` to restricted requests. Device proof verification covers the external request path, query and bounded body. Attachment downloads use the current or previous transfer key.

CalDAV, CardDAV and Drive native-token issuance pass their TLS, Basic, Negotiate or bearer context to the corresponding policy surface. DAV entitlement denials record the blocked access and return 403. Authentication challenges retain their protocol headers. The Agent credential surface uses the same configured policy runtime, including its country database. Human confirmation consumes the HTTP member admission attached by the gateway. The confirmation service rechecks current Agent policy before executing an approved action.

JMAP WebSocket and EventSource handshakes use the shared gate and register active sessions with its denylist. Both transports reevaluate sessions and subscribed applications at a jittered 300-second interval. WebSocket also rechecks admission on inbound requests and before accepting scope attachments. The runtime owns revocation subscriptions and shuts them down when the listener drains.
