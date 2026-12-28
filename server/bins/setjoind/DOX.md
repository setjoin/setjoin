# setjoind — unified Setjoin server binary (#543)

## Purpose

`setjoind` is the unified Rust server binary composing `http`, `auth`, `protocols`, and `workers` in one process (`--subsystems=all` by default) or any chosen subset (`--subsystems=http,protocols,workers`, `--subsystems=auth`, `--subsystems=workers`, etc.).

## Composition

`src/runtime/routes.rs` builds the ordered table. `src/routes.rs` resolves compiled registrations and `src/router.rs` serves the selected handler. The [HTTP](../../crates/http-adapters/DOX.md), [administration](../../crates/admin-adapters/DOX.md) and [worker](../../crates/worker-adapters/DOX.md) crates bind concrete services. The host also selects the optional [Exchange and Drive Git paths](#exchange-http) before SPA fallback. Target the host's consolidated test binaries when checking the full dispatch path.

## Contract

- `--subsystems=all` or `--subsystems <list>` selects `http`, `auth`, `protocols` and `workers`. The explicit selector takes precedence over `SETJOIND_SUBSYSTEMS`, then the default is all. The executable name has no effect. Invalid arguments exit 2. Startup refusals exit 1. `--version` and `-V` work alone and print `setjoind <version>`.
- **`AuthAuthority` seam:**
  - When `auth` is enabled, `setjoind` constructs `InProcessAuthAuthority` (gated on the `in-process-authority` Cargo feature, allowlisted exclusively to `setjoin-auth` and `setjoind`) backed by `AuthServer` with shared `DB_DSN`/`DB_WORKER_DSN` pools and the shared `ThreatGate`. Public HTTP requests to `/auth/*` and `/.well-known/*` dispatch directly in-process with zero loopback hop. The [shared boot guard](../../crates/boot/DOX.md#private-auth-paths) blocks `/auth/scim/disable`, `/auth/agent/token` and auth's private `/admin/reload` on both co-located and split public listeners.
  - When `auth` is disabled (`--subsystems=http,protocols,workers`), `setjoind` never loads `JWT_SECRET` or `SM2_PRIVATE_KEY_FILE`, authenticating via `RemoteAuthAuthority` (`Jwks` + optional `SM2_PUBLIC_KEY_FILE` / `DRIVE_NATIVE_TOKEN_SECRET`).
  - In unified mode (`http` + `auth`), `auth` uses the HTTP listener and its edge TLS. It ignores `LISTEN_ADDR` and serves a dedicated auth socket only if systemd supplied `Slot::Auth`. Without `http`, `auth` uses `Slot::Auth` or binds `LISTEN_ADDR`.
- **[Approval email](../../crates/domains/approvals/DOX.md#inputs-and-links)** uses one derived link key for the HTTP and worker subsystems. The [boot configuration](../../crates/boot/DOX.md#host-configuration) accepts its root from the private environment. The approval notifier requires a DNS hostname and this dedicated key before readiness. The personal queue stays available with links disabled.
- **Capability pools (#674):** HTTP and protocol nodes construct one `TxFactory` over the request pool with a shared `GroupResolver` subscribed to the process `ListenHub`. The worker supervisor verifies the separately configured, shared `WorkerPool` before registering leased maintenance. An explicitly selected leased cron task requires this pool before the node can signal readiness.
- **Single `ListenHub`** uses one `DB_DIRECT_DSN` PostgreSQL `LISTEN` connection for all active subsystems. The host keeps a dedicated cancellation guard for this actor so it can close the connection if startup fails or is interrupted. On normal shutdown, cancelling the root token starts peer settlement while the actor remains available. The host shuts the actor down last within the same deadline.
- **Strict pre-bind schema verification:** `setjoin_boot::run_for_subsystems(subsystems, true)` refuses any schema version mismatch (`actual != expected`) before binding any listener or accepting connections on inherited systemd FDs.
- **Partial startup** keeps an inherited auth socket idle through all startup checks and listener binds. Workers validate and register schedules during preflight. The supervisor waits for successful startup checks and listener binds before launching any task. On a TLS or bind failure, the host cancels its root token and closes its copies of the sockets without sending `READY=1` or accepting a queued request. With systemd retaining the listening socket, the replacement can serve the same connection.
- **Interrupted startup** leaves normal process termination in effect while asynchronous preflight may block. The host installs shutdown handlers after that work and before launching peers. A root token cancelled before or during preflight stops startup without announcing readiness.
- **Shutdown** handles `SIGINT` and `SIGTERM` from the moment readiness is announced. Auth-only and combined hosts each have one 30-second deadline. `RuntimeOptions::extra_tasks` holds futures until preflight succeeds. The runtime starts them in the same `JoinSet` as its other background tasks so a timeout cannot detach a listener. Worker settlement proceeds concurrently and reports errors through the exit status.
- **Socket activation & `sd_notify`:** Inherited `LISTEN_FDS` are atomically wrapped in `OwnedFd` with `FD_CLOEXEC`, validated against active subsystems (`Slot::Auth`, `http`, `https`, `imap`, `imaps`, `smtp`, `smtps`, `submission`, `federation`; retired `acme` socket is refused fail-closed per `#560`), and closed on any refusal. `NOTIFY_SOCKET` is scrubbed at startup; `READY=1` is sent only after all active listeners bind, and `STOPPING=1` is sent when the unified 30-second concurrent graceful drain begins.
- A nonempty `GATEWAY_ROUTE_INVENTORY` fails startup. Compiled Edge registrations select the routes.
- Socket-activated database-backed HTTP, protocol or worker hosts require explicit `WORM_MODE`. An empty value disables retention. Enabling it requires explicit storage configuration. The host validates this before asynchronous startup.
- **Packaged socket activation (#778)** uses `SETJOIND_SOCKET_<NAME>` in the rendered service to pin each named descriptor to its `ListenStream`. Any such setting selects this contract. `SETJOIND_SOCKET_HTTP` is mandatory. A bare port requires a wildcard bind. Explicit addresses must match the inherited TCP endpoint. The service checks the exact PID, positive decimal count, contiguous descriptors and individual names before accepting traffic. It requires `http` and any configured `https`. The other protocol units use `Wants`, so an occupied optional port may leave HTTP serving. An additive package handoff requires the whole configured set. See the [deployment contract](../../../deploy/DOX.md#socket-identity-during-package-upgrades-778).
- Standalone and split hosts without these service settings can still accept a single unnamed HTTP descriptor or the default `setjoind` and `setjoind.socket` names. Foreign PID activation leaves the normal standalone bind path intact. The separate `auth` descriptor stays outside the package catalog.

## Exchange HTTP

On HTTP startup, `SETJOIN_EXCHANGE_PROTOCOLS` overrides `RuntimeOptions.exchange_protocols`.
Leave it unset for the all-off default. Use a comma-separated subset of
`autodiscover`, `ews`, `eas`, `mapi_http` and `oab`.
Whitespace around names is allowed. Empty, repeated and unknown names fail startup.
Disabled endpoints stay reserved ahead of the website fallback and return 404
after normal CSRF and IP budget checks.
These paths have no Edge registrations. Enabled requests retain URL validation
and IP budgets. The gateway strips cookies and requires one explicit Authorization
credential. The production policy gate checks the original method, URI and headers.

EX13-02 Stage A (#1550, #1548) requires explicit selection in
`SETJOIN_EXCHANGE_PROTOCOLS` and a separate operator setting for each
qualification surface. Set `SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_EAS=1` for
`eas` and `SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_OAB=1` for `oab`. Both default
off and accept only the exact value `1`. Each requires the activated HTTPS
listener with TLS 1.2 or 1.3, auth authority, production mailbox backend and
HTTP policy gate. An injected service or provider fails this preflight.
Startup rejects the entire selection on failure. The parser recognizes
`drive_git` and `all`, but startup refuses both because Drive Git has no
production binding. Authenticated and bound EAS and OAB requests return 501 while device
enrollment and address book publication remain unavailable.

For EX13-01 (#1549), [the HTTPS backend](src/exchange_backend.rs) uses the
shared HTTP PolicyGate to verify a signed Bearer access token on every request.
The binary supplies its `DB_DSN` transaction factory. Exchange retains only
the `setjoin_app` pool and group resolver. Under FORCE RLS it matches the
signed email, actor, tenant, enabled primary mailbox, lifecycle, mail entitlement
and sole active refresh generation (family and access JTI). Missing, disabled
and revoked sessions receive the same 401 challenge. Client selectors cannot
grant access to another mailbox. `X-AnchorMailbox` and MAPI `MailboxId` must
each be unique and match the bound address. Only the DNS domain ignores ASCII
case. The header-only introspection provider remains
available to library callers and cannot authorize a mailbox from OAuth status.

The [explicit gateway](src/exchange_gateway.rs) shares its admission and response
code with the adapter conformance and GA journey tests. It accepts Bearer, Basic
and Negotiate for provider verification. Standalone NTLM is excluded at this
boundary. Only hosts that verify it directly can use the router's NTLM support.

When mounted as an explicit provider, [ServiceExchangeHostProvider](src/exchange_service_host.rs)
introspects one Bearer credential per request. Its backend must supply
`ProtocolHost::exchange_auth` for the admitted service, including the original
session ID, issuance and expiry, verified transport, trusted route policy and
independent live session state. The gateway checks the service tenant and
current grant and preserves the host's eviction callback. MAPI mailbox and
NSPI requests use separate profiles. Missing evidence fails closed.

Autodiscover uses the mailbox directory row and the configured `HOSTNAME` FQDN
for HTTPS URLs. Startup checks those URLs with the Autodiscover wire validator.
EWS and MAPI recheck the binding at dispatch. MAPI isolates
each request to its owner's mailbox and derives its DN from tenant and mailbox
IDs. It grants no directory membership or persistent handles. Unsupported
EWS reads return 501 and unsupported MAPI Connect and NSPI operations return
`MAPI_E_NO_SUPPORT`. A foreign mailbox DN returns 403.

The runtime passes the original cookie-free request through service dispatch
and preserves the validated HTTP `X-Request-ID` separately from MAPI
`X-RequestId`. Full-request dispatch routes Autodiscover through `AutodiscoverOabService`.
Both it and the gateway accept POX and SOAP POSTs plus authenticated v2 JSON GETs at
`/autodiscover/autodiscover.json` with `Email` or a `/v1.0/{mailbox}` suffix.
One `Protocol` selects the authorized mailbox's external EWS, MapiHttp or OAB URL.

`mapi_http` mounts `/mapi/emsmdb/` and `/mapi/nspi/` case-insensitively with
an optional trailing slash. Both dispatch paths pass NSPI to `MapiDispatchService`
with the transport's directory session and current address book policy.
MAPI admission returns `X-ResponseCode: 1` on both 401 and 403. Only 401 challenges.

The separate `GET /api/admin/exchange-protocols` report requires a signed
administrator with a live global `reports.read` or `mail.security` grant.
Match the verified user, email domain and family to exactly one active refresh
row and verify its [access JTI](../auth/DOX.md#listener-and-token-checks).
Older unbound access tokens need refresh or sign-in. Unsupported methods
share the Admin budget and return a 405 problem with `Allow: GET`.

## Library preflight helpers

- [Mounted JMAP admission](src/jmap_admission_hook.rs) runs
  `preflight_session` after HTTP authentication and before the handler reads
  a batch, upload, message action or attachment transfer request. It also
  covers message and blob downloads. WebSocket upgrades and each JMAP
  Request frame share the live session check after push admission.
  The mailbox-less session document retains its own discovery checks.
- The verified user must match the enabled, accessible primary mailbox,
  tenant and authority generation. A UUID family must have one unexpired,
  unrotated, unrevoked refresh row for that user with a matching access JTI.
  Only signed impersonation may omit the family. Malformed families, missing
  evidence and timeouts fail closed. Impersonation forbids non-batch POSTs
  and limits every call in a batch to `Email/query` or `Core/echo`.
  A refusal returns 403 before dispatch. Delegated accounts still require
  per-method authorization.
- The single-use operation helpers `AdmissionGuardChain`, `observe_terminal`
  and `UploadPermit` remain unwired on live HTTP traffic until the follow-up
  slice. The refusal and permit behavior below applies to library callers.

- `exchange_runtime_boot::ExchangeRuntimeBoot::prepare` is wired into
  `runtime::run_with_options` and runs before proxy refresh, workers and
  `READY=1`. When `SETJOIN_EXCHANGE_PROTOCOLS` and `options.exchange_protocols`
  are all off it is a no-op. Enabled surfaces require HTTPS, loaded TLS and
  `auth_authority`. The binary supplies the production factory and HTTP policy
  gate. Library callers may supply an explicit `ServiceBackend` for Autodiscover,
  EWS and MAPI. Provider-only wiring remains refused. Enabled surfaces mount strictly
  on the TLS `Gateway` clone and leave plaintext HTTP all-off. Live
  `GET /api/admin/exchange-protocols` status uses `Weak<HealthProbe>` attached
  only to that bound TLS listener (`unknown` when no probe is attached or once
  the host stops; never falsely reports `healthy`).
- `admission_http_adapter::evaluate_jmap_http_request` requires verified
  evidence and persistent guards. An HTTP refusal still records trusted
  revocations and holds before returning, without spending a bearer or quota.

## Verification

Run `suite_misc route_ownership::` with disposable PostgreSQL for the report.
The `jmap_admission_hook` unit tests use a loopback PostgreSQL wire peer to
exercise preflight with signed bearers and sealed principals.
Run `cargo test --locked -p setjoind --test suite_serial_mailsec_jmap mounted_jmap_preflight_pg17`
against disposable PostgreSQL 17 for the [mounted HTTP, WebSocket and upload cases](tests/jmap_email_oracle/preflight.rs).

Run the `exchange_runtime_boot` and `exchange_backend` library tests for
qualification settings, TLS, hostname validation and mailbox selectors.
Run `REQUIRE_DB=1 cargo test --locked -p setjoind --test exchange_prod_backend_e2e`
against disposable PG17 for HTTPS boot, qualification refusals, request IDs,
primary mailbox isolation and revocation.
Run `cargo test --locked -p setjoind --test exchange_protocol_mount` from
`server/` for TCP dispatch, challenges, revocation and disabled paths.
The fixture uses a local PostgreSQL wire peer for sealed principal issuance.
The mount and `exchange_service_host` library tests share the independent
[NSPI Bind, QueryRows and Unbind vectors](tests/exchange_nspi.rs).

The host supplies the monotonic clock for every shutdown budget calculation.
The positive TLS reap test fixes the elapsed samples at cooperative expiry
and worker timeout so a busy runner cannot select the expired branch. The
worker, cancellation, timers and blocked destructor still run in real time.
Run the full `runtime::tests` family to cover both expired and positive budgets.

Use the [isolated PostgreSQL lane](../../DOX.md#parallel-full-lane-550)
with `REQUIRE_DB=1`. The host tests send real requests and check complete
responses, committed rows, permission denials, audit, notifications and
peer calls. The [fixture contract](../../tests/conformance/DOX.md) describes
how to derive expected results from independent data. Some test targets
retain historical names ending in `_recorded` or `_oracle`.

In the [boot](tests/boot.rs) and [mail worker](tests/mail_workers_startup.rs)
process tests, let the child bind `127.0.0.1:0`. The
[HTTP probe](tests/common/host_fixture.rs) reads the bound address from
that child's stderr. The probe requires Linux procfs and fails if it
cannot confirm socket ownership. It checks the child's listening socket
before and after connecting, then sends a request on that stream.
The negative control supplies the parent process's S3 address. The probe
must reject it before sending any request, even though that peer can also
answer HTTP 200.

The boot probe requires HTTP 200 and the exact `ok` line at
`/_gateway/healthz` within five seconds. Each worker selection must answer
`/health` within fifteen seconds. HTTP 503 reports a degraded dependency
and still proves the selected host answered. Only HTTP 200 and 503 are
valid for this worker probe. Both deadlines include address discovery and
the complete response.

The `approvals_startup` case in `suite_misc` exercises split HTTP and worker
startup, key separation, refused credentials and executable route dispatch.
The `approvals` cases in `suite_admin` check atomic policy effects,
live authorization, delivery, link consent and replay. The [concurrency
tests](tests/approvals/races.rs) observe blocking backends, expiry and
the resulting audit and notification records on independent connections.

`suite_misc` includes `socket_activation::failed_http_bind_preserves_the_activated_auth_queue_for_restart`, which queues a health request on a parent-owned socket, forces a bind failure, then restarts on the same socket under [ARCH-042](../../../docs/adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md). Only the replacement may serve that request or probe the sidecar.

`host_launch::packaged_service_` cases cover wrong PID, count, names, omitted,
stray and swapped listeners, with an unconsumed request and no readiness on
refusal. The [handoff probe](../../../scripts/deploy/test-socket-handoff.py)
checks all eight protocols on retained descriptors across a restart.

`socket_activation::sigterm_during_schedule_registration_cannot_start_the_host` blocks schedule registration in a private database, sends `SIGTERM` and verifies that releasing the lock cannot bring the interrupted process online.

`in_process_boot` checks cancellation before and during startup, immediate shutdown signals, and socket release after failed TLS preflight. HTTP, a cooperative task, a stalled task and the worker supervisor share one shortened drain deadline. A subscription succeeds during worker settlement and fails after the host returns. Rebinding the ports before the test exits catches detached listeners.

In `suite_misc`, `rule_replay` and `rule_rescue` share the
[`rules_session`](tests/rules_session.rs) fixture for HTTP, login and cleanup. The personal preview case checks divergent
actor and mailbox IDs, FORCE RLS between two owners, overlapping signals,
a blocked read with recovery and the saved exception. It compares mail,
rules, trace, audit and JMAP state around successful and failed previews.

The [header case](tests/rule_replay.rs) combines synthetic manual filing
events with five committed deliveries. It submits one generated archive
draft per list through the owner’s preview session. It checks the message
IDs and receipt times, two marked collisions for one list and three safe
hits for the other. The fixture binds each request separately. The response
carries no evaluation timestamp or shared snapshot identifier.

The [rescue case](tests/rule_rescue.rs) feeds committed match and rescue
counters into [personal rule diagnostics](../../crates/domains/rules/DOX.md#personal-rule-diagnostics).
Two independent app-role transactions verify active FORCE RLS and reciprocal
rule visibility. Both cases stop the host and clean up owned records before
propagating assertion failures from these checks.

`rule_rescue` starts the HTTP and auth subsystems against real app and worker credentials. It checks two mailboxes, simultaneous Inbox returns, expired evidence, a submitted reply and scoped sender replay. `workers_standalone` requires a finished sweep and cleanup of expired evidence in an idle mailbox.

The [Agent adapter](../../crates/admin-adapters/DOX.md#agent-requests)
binds REST, OAuth and MCP requests to the [Agent domain](../../crates/domains/agent/DOX.md).
Use `suite_misc` groups `agent_access`, `agent_admin_governance` and
`agent_oauth21`. Check the matching OAuth authorization preview for
GET and HEAD, including malformed queries.

`agent_access::agent_write_local_and_audit_attribution_end_to_end` selects a
reply parent over MCP and proves the REST draft endpoint preserves it on an
unrelated edit and detaches it on explicit clear.

In `agent_pending_action_confirmation_flow_724`, a controllable S3 fixture
holds each calendar upload while the test checks the committed event and
the outbound queue. Refusal and failed storage leave the queue empty.
A stored request and its cancellation each enqueue once for the attendee.

- `cargo test --locked --manifest-path server/Cargo.toml -p setjoind -- --test-threads=1`
- `cargo test --locked --manifest-path server/Cargo.toml -p setjoind --test suite_misc -- host_launch:: cli_and_guards:: problem_bytes:: edge_contract_conformance:: --test-threads=1`
- `cargo test --locked --manifest-path server/Cargo.toml -p setjoind --test auth_process -- --test-threads=1`
- `python3 scripts/guards/check-rust-family-isolation.py`

## HTTP and worker contracts

[Admin user cases](tests/admin_identity.rs) exercise the live host and PostgreSQL.
They check every response against request-specific expectations and verify
all scoped rows, audit and alerts after each attempt, including repeats.
[Problem Details checks](tests/common/problem_bytes.rs) compare HTTP status
and the Edge schema, validate unique fields and allow the JMAP projection.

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
adapters retain their PolicyGate, session and credential requirements. Validate path text and gateway-owned queries before dispatch. Reject
malformed escapes and non-UTF-8 text with a 400 problem carrying the
request ID. The [subtree tests](tests/subtree_dispatch.rs) distinguish
an invalid byte from a valid encoded replacement character. The
[public Auth tests](tests/public_auth.rs) verify both split transports.
The final
catchall owns SPA and subtree fallbacks. The `route-tests` feature restricts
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
An explicit `chat-unfurl-reap` entry runs hourly on the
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

The [worker adapters](../../crates/worker-adapters/DOX.md) bind task names
to schedules, callbacks and credentials. The supervisor handles
[cron handover](../../DOX.md#cron-handover-per-task-locks) and cancels
and joins work on lock loss or shutdown.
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
(h2c, #413) through the same dispatch and client identity seam. Shutdown
stops both accept loops. An already admitted connection has up to 500 ms
from the first stop signal to finish TLS and start its first request.
HTTP/1 headers in progress retain their read deadline. Used connections
enter graceful shutdown immediately. Both listeners share the route
shutdown notification and the original 30 s limit. The host still ends
cooperative settlement after 25 s. The [handoff tests](tests/tls_front/handoff.rs)
cover first requests, silent peers and the parent listener queue.
Native TLS and the live certificate/ticket consumers are wired in #413;
see [HTTPS runtime](#https-runtime-413) and the [transport contract](../../crates/tls/DOX.md).
`--version` prints the Cargo package version without starting the server.
Split deployments route identity traffic to the configured Rust auth upstream.
The Rust identity process handles registered `/auth/*` operations and exclusive
auth paths. Gateway registrations own shared probes, discovery and public
reload. Unknown auth paths on the public listener use the root mux.
`AUTHSERVER_URL` selects the remote authority. `AUTHSERVER_JWKS_URL` may override its public key endpoint.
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
the bare `404 page not found\n` when authorized. Only conformance tests select a
subset of compiled registrations. `GET /_gateway/metrics` reports active worker
and storage metrics. Route tests assert responses and observed delegate requests.

[JMAP](../../crates/domains/jmap/DOX.md) serves `POST /jmap` and
`/jmap/ws` through the same command implementation. The two retired pilot
flags cannot change dispatch. Apply CSRF and verified admission before
buffering a request. Keep mailbox scope and delegate checks on the command.
The specialized mark-read and inbox-list paths use the same security
chain as general updates and queries.

F05 (#292): every registration is an `/admin` console route, so the Edge catalog mounts the
family at `/api` like F01; the mailboxes slice is served by `../../crates/http-adapters/src/mailboxes.rs` (contract:
[Mailboxes DOX](../../crates/domains/mailboxes/DOX.md)). Import/export (#425) and all migration
shapes (#446) are native; [Microsoft provider contract](../../crates/domains/mailboxes/MICROSOFT.md)
and [provider tests](tests/migration_providers.rs).
F05 worker slice (#295): [worker contract](../../crates/domains/mailboxes/DOX.md#worker-slice-295).
`mail-work` and `mailbox-lifecycle` send webhook events through the shared dispatcher (#457).
The [lifecycle tests](tests/mail_workers_recorded.rs) use a local Twirp peer
to check each participant removal, including the protobuf payload, room
grant and response. A successful empty protobuf response confirms the call.
The [startup test](tests/mail_workers_startup.rs) distinguishes a room-list
health check from eviction. Shutdown during the eviction horizon must leave
the target incomplete for the next worker.

F07 (#310): the `/admin` consoles of the family (`/admin/mdm/*`, `/admin/devices*`) mount at `/api`; the
`mdm` slice is served by `../../crates/admin-adapters/src/devices.rs` (contract: [Devices DOX](../../crates/domains/devices/DOX.md)).
The same adapter serves MAM. [Offline](../../crates/admin-adapters/src/offline.rs)
mounts its JSON routes at `/api`. Verify MDM and MAM in `suite_admin`,
offline in `suite_calendar_mail` and observer startup in `suite_misc`.

## Drain workers (#408)

A database-backed host starts a single [notification intent drain](../../crates/boot/DOX.md#notification-intent-drain) by default. Explicit `RUST_WORKERS_ON=notify-intent-drain` selects the same worker. The auth-only process polls immediately without pruning. Combined mode avoids duplicate drainers.

`RUST_WORKERS_ON=push-intent-drain` selects the push delivery worker in `../../crates/worker-adapters/src/push_drain.rs`.

`RUST_WORKERS_ON=security-event-delivery` (#304) uses the worker credential for the
FORCE-RLS deny-all outbox. Without a production sink it opens no connection
and performs no claim, sweep or retention. The full drain is available
behind the `Sink` trait (claim, generation-fenced settlements, backoff, 5-attempt
cap, exhausted sweep, `security_event_outbox_prune()` reducer, 200-row batch, 90 s
deadline). [Security event tests](tests/secevents_recorded.rs) exercise
a real drain through an injected sink.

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
without SMTP. Native SMTP and this listener share the
same `setjoin-certificates::trust::TrustCache` (F06 keeps its public re-export).
The observer uses `DB_DIRECT_DSN` only for LISTEN. Clear the trust cache
on each connection and keep it unavailable while disconnected.
[Trust notifications](tests/smime_trust_recorded.rs) in `suite_serial_drain`
exercise a table change and invalidation. `suite_misc` covers
`smime_trust_startup`, `smime_trust_reconnect` and `smtp_inbound_trust`
for the resulting SMTP badges.

- [Notification tests](tests/notify_drain_recorded.rs) subscribe before
  enqueue. A pending intent stays silent until the worker commits. Check
  full and idle batches and the notices sent to LISTEN clients.
- The push worker processes mail, Chat and guest digests. Device tokens
  decrypt in SQL under transaction-local worker settings. Provider
  transports and URL scrubbing belong to [Push](../../crates/push/DOX.md).
  A guest digest spans the S3 write and the outbound queue insert. The
  worker requires an object store. `HOSTNAME` supplies the sender and URL.
  Payloads use compact UTF-8 JSON. The Chat payload omits the message body.
- [Push tests](tests/push_drain_recorded.rs) use local providers to
  inspect delivery requests, decrypted Web Push and digest MIME. Run both
  drain modules in `suite_serial_drain` and the startup cases in `suite_misc`.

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
normal expiry and retry limits, including the last attempt.
Select `RUST_WORKERS_ON=webhook-retry` (claim at start,
then every 60 s) and `=webhook-publications` (drain at start, then every 5 s, prune every 12 h);
each uses the worker credential
and is not process-local. Callers (#457): mail-work and mailbox-lifecycle (`enqueue_durable`), the
migration runner's terminal events (`dispatch_for_mailbox`/`dispatch_for_user`), IMAP
`auth.login`/`auth.login_failed` (`imap_runtime::AuthEvents`, `dispatch`) and `system.health_alert`
(`setjoin_platform::health_alerts`, one transition tracker for `/health` and `/admin/health`) all use the
process's one `Dispatcher`.

In `suite_serial_drain`, exercise mail, migration, IMAP authentication and
health-alert producers. [Worker tests](tests/webhook_workers_recorded.rs)
check the delivery rows, retries and signatures against the local receiver.
In `suite_misc`, `webhook_dispatch` observes concurrent inserts on independent
connections and checks exact fan-out rollback and legacy admission.
`webhook_workers_startup` checks the host wiring.

## Meet host adapters (#410, #683)

The [Meet crate](../../crates/domains/meet/DOX.md) owns HTTP, LiveKit, RTC
and worker orchestration. `../../crates/http-adapters/src/meet.rs` retains gateway admission, the
verified factory and implementations of the public database operations.

- **`/rtc`, `/rtc/`** (plus `/api/rtc`, `/api/rtc/` alias, `../../crates/http-adapters/src/rtc.rs`, F13, ON): reverse proxy to the
  LiveKit SFU signal upstream derived from `LIVEKIT_URL` (defaulting to `SFU_SIGNAL` `127.0.0.1:7880`
  when unset or invalid, `#215`), never behind `requireAuth` (LiveKit checks its own
  token). Mirrors prefix strip over the decoded path (re-escaped), `SetXForwarded`, hop-by-hop
  removal, upgrade tunnel (first side to end closes both), transport gzip (`Accept-Encoding:
  gzip` added and the answer decoded when the client sent neither it nor `Range`), empty 502 on
  failure, `ServeMux` 307 for unclean paths, and the middleware envelope (security headers,
  `Cache-Control: no-store` except on a hijacked 101, `X-Request-ID`). When LiveKit is not configured, bare `/rtc` skips the outer guest belt and delegates to `CatchallRoute::serve_spa_or_404` (SPA fallback with a website, 404 without, and no non-GET 308 redirect), while `/api/rtc` (including `%72tc`) runs the guest belt and answers native API 404. When configured, it enforces the guest check: the production executable enforces it once at the front door
  via `PolicyGateHttpAdapter` (`RtcRoute::without_guest_belt`, replacing `SessionAdmission` in `#679`), while standalone `RtcRoute` runs
  `PolicyGate::check_optional_guest_belt` (active guests follow `guest_allowlist`; disallowed or off-program
  guests answer 404, inactive guests 401, unavailable state 503; unauthenticated or invalid JWTs
  proxy to the SFU for LiveKit token validation). The gateway catchall owns the `/meet` and `/meet/` fallbacks (#416).
- **`meet-reconcile`** (`../../crates/worker-adapters/src/meet_worker.rs`) binds the domain worker to
  `WorkerSupervisor`, the dedicated worker credential, S3 and cancellation.
  `RUST_WORKERS_ON=meet-reconcile` opts in to the 60-second tick.
  The [reconciler](../../crates/domains/meet/DOX.md#supervised-reconciliation-and-rtc-683)
  continues recording, staging and semantic cleanup when meeting creation
  is disabled. When enabled with LiveKit, it also handles lobby expiry,
  room deletion retries, breakout presence and captions. The breakout
  absence grace map is process-local. [Worker tests](tests/meet_worker_recorded.rs)
  check participant actions, object storage and the committed Drive version.
- **`dmarc-report`** (`setjoin_mail_security::worker::dmarc_report` with `../../crates/worker-adapters/src/dmarc_report.rs`, #324, #245): `RUST_WORKERS_ON=dmarc-report` only while
  `feature.dmarc_reporting` is on (read once at start, absent row = on). Worker credential;
  first pass 5 min after start, then 24 h after each finished pass. Per
  `(report_uri, domain)` older than 1 h it resolves real `source_ip` from `message_trace` when
  present, emits accurate per-row/per-outcome `dkim`/`spf` `<record>` blocks with deterministic
  org-name ordering (`ORDER BY end_time DESC, id DESC LIMIT 1`), gzip-compresses and base64-encodes
  the `dmarc.xml.gz` attachment, queues the inline email in `outbound_queue`, and deletes that
  domain's `dmarc_reports` (#245). Verify the [report](tests/dmarc_report_recorded.rs)
  in `suite_serial_drain` and `dmarc_report_startup` in `suite_misc`.

Use `suite_serial_rtc` for `rtc_recorded` and `rtc_dispatch`, then `suite_misc`
for `meet_worker_recorded`, `meet_worker_startup` and `route_ownership`.
Keep the listener tests isolated. The RTC dispatch fixture needs loopback
port 7880.

## Drive workers (#409)

`RUST_WORKERS_ON=drive-maintenance` and `RUST_WORKERS_ON=drive-preview`
(`../../crates/worker-adapters/src/drive_workers.rs`) select the maintenance and
rendition loops independently. Each uses `DB_WORKER_DSN` for cross-tenant steps
and requires the object store (`S3_*`).

- **drive-maintenance** runs every five minutes. The steps isolate errors.
  `drive_alarm_evaluate()` runs in its own transaction before
  `drive_maintenance_sweep()` (its queue enqueue feeds the GC of the same tick),
  zero-ref chunk GC (200 rows; re-referenced rows only dequeue, `retain_until` in
  the future stays queued, the rest delete the row then the object under the
  per-key advisory lock across two transactions), canonical-orphan reaper
  (`drive/` inventory, 200 keys per tick, process-local `start-after` cursor,
  exact key grammar, 24 h age, absence check
  under the lock), `tmp/upload/` reaper (24 h) and WORM retry (`worm_pending`
  chunks in `s%` scopes, `PUT ?retention`, mode default `governance`, then
  `worm_applied_until`). With retention disabled, chunks stay pending.
  The executable enables retention retries.
- **drive-preview** (15 s): up to 5 `preview_status='pending'` versions per tick:
  assemble content chunks (64 MiB source bound, declared and streamed), run
  `DRIVE_PREVIEW_CMD` (`sh -c`, `{in}`/`{outdir}`, 2 min), first `.pdf`, 64 MiB
  output bound, 4 MiB `drive/<scope>/<sha>` chunks stored as `application/pdf`,
  `drive_preview_attach(.., 'ready')`; any error attaches `'failed'`. Unset
  command: the worker returns at once (inert).
- Run [Drive worker tests](tests/drive_workers_recorded.rs) in
  `suite_serial_drain`. Check the database and object inventory after
  maintenance and preview using the local S3 peer and preview command.
  Verify `drive_workers_startup` in `suite_misc`.

## Blob cleanup worker (#411, Wave 2.4 #551)

The [Blobs crate](../../crates/domains/blobs/DOX.md) owns F16 HTTP, S3,
retention and GC orchestration. The host binds authenticated
principals to request adapters and the dedicated worker credential to
maintenance adapters. The supervisor holds a current schedule lease through
each bounded object deletion. The retired client ingest worker is absent from
the schedule. Remove its selector from `RUST_WORKERS_ON` before starting.
The [worker startup checks](tests/workers_standalone.rs) require the host to
reject the obsolete selector on every start.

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
  re-check all live raw references, delete via
  `delete_blob_checked`, and dequeue.
- **abandoned `tmp/blob-upload/*` sweep:** removes staging objects older than 24h
  not referenced by any pending/leased `blob.promote_recover` or `blob.promote_verify`
  work item.
- **WorkQueue consumers (`../../crates/worker-adapters/src/supervisor/worm.rs`):** `WormArmConsumer` drains
  `blob.worm_arm` and records `worm_locked_until` in `blob_gc_state` only on
  [fenced completion](../../crates/worker-adapters/DOX.md#worm-lease-loss).
  `BlobPromoteConsumer` renews each queue claim and delegates `blob.promote_recover`
  and `blob.promote_verify` to [Blobs](../../crates/domains/blobs/DOX.md#deferred-promotion).
  Staging cleanup requires acknowledged completion and a committed check that no sibling still needs the object.
  `BlobReapRetryConsumer` safely drains residual pre-cutover `blob.s3_reap_retry`.
- Tests: `tests/blob_mark_and_sweep_gc.rs` (concurrency races, 6 Wave 2.4 stress
  & regression suites, `WorkerSupervisor` schedule claim), `tests/blob_cleanup_recorded.rs`,
  `tests/blob_cleanup_startup.rs`.

## Compliance (#289)

[Compliance routes](../../crates/domains/compliance/DOX.md) mount under
`/api`. The host supplies separate request and worker credentials, search
jobs and the S3 client. A quoted NUL in KQL returns 400. For WORM legal
hold and release, a configured `WORM_MODE` and an unset or true
`WORM_LEGAL_HOLD_ENABLED` enable S3 `PutObjectLegalHold`. With the call
disabled, count attached blobs without changing the object hold.
Blob retention uses the separate `PutObjectRetention` operation.

The Chat export streams ZIP entries through bounded buffers, preserves
PostgreSQL JSONB text and appends the manifest last. A producer failure
abandons the central directory. HEAD drains the producer. Disconnect
cancels both the producer and its dedicated snapshot.

Run [suite_chat](tests/suite_chat.rs) for `compliance_routes`, `ediscovery`,
`chat_compliance` and `retention_audit`. Verify scoped results, complete
headers and values, audits, receipts, denial effects and storage operations.
Use the [export cases](../../tests/conformance/chat-compliance/CASES.md)
to verify the archive independently.

## Exchange replacement (#294)

[Exchange HTTP and worker cases](../../crates/domains/mailboxes/RUNNER_EXCHANGE.md#exchange-replacement-294)
use `suite_serial_mailsec_jmap` and the startup cases in `suite_misc`.
`exchange-assessment-deletion` requires explicit selection in `RUST_WORKERS_ON`,
the worker credential, S3 and the Exchange evidence signing key configured by
`CONTINUITY_SIGNING_KEY_FILE` and `CONTINUITY_SIGNING_KEY_ID`. Keep these
settings for Exchange even after retiring client-assisted mail ingestion.

## Catch-all mux and SPA (#416)

[Catch-all tests](tests/catchall_routes.rs) run in `suite_static_misc`.
Use `unmatched_recorded` and `subtree_dispatch` in `suite_misc` for
unmatched paths and precedence.
The F22 root and API mount and F12/F14/F13 fallback registrations belong to
this gateway boundary. More-specific family handlers retain their authority.

`RouteTable::with_catchall` installs the last adapter and enables the root mux's
clean-path redirects before concrete dispatch. The six structural registrations
are always active. API unknowns use the outer guest
belt; Chat/Drive/Meet additionally require authentication (`deny::admit` with
`Scope::DriveUser` for `/drive/` and `Scope::User` for `/chat/`, `/meet`,
`/meet/`), live feature state, and app entitlement before their inner 404/405.
`deny::native` handles credential refusals. Catch-all requests write no
business data. Use the shared gateway headers and problem builder.

`WEBSITE_DIR` build validation, streamed representations, cache/validator rules
and the public bootstrap predicate: [static contract](../../crates/domains/static/DOX.md#webmail-representations-and-catch-all-416).
`SETJOIN_CONFIG` root pages use the resolved startup configuration (#414);
the executable serves them locally.

## ACME retirement (#560) and the setup control socket (#305)

Built-in ACME (`crates/acme`, `setjoin-acme.socket`, `acme-renewal` worker, HTTP-01 / TLS-ALPN-01 / DNS-01 issuance) and Go TLS session-ticket DB rotation (`tls-ticket-keys`) were retired in Release N+1 (`#560`).

- **Fail-closed startup guard (`setjoin_platform::acme`):** `acme::retirement_error_from_env` (invoked via `vars_os()` before `std::env::vars()`, boot, DB pools, or listener binds in `setjoind`) refuses startup whenever any non-empty `ACME_*`, `TLS_DNS_*`, or `TLS_AUTOCERT_*` variable (exempting `TLS_AUTOCERT_CACHE_DIR` for `POST /admin/tls/import-cert`, and preserving Go/Rust bool parity on `TLS_AUTOCERT_ROLLOUT`), or `RUST_WORKERS_ON=acme-renewal`, is set — logging sorted trigger names only (never secret or non-Unicode values) and pointing operators to `docs/guides/EDGE_TLS_ACME_MIGRATION.md` and `TLS_CERT`/`TLS_KEY` (`TLS_CERT_FILE`/`TLS_KEY_FILE`). `activation::plan` also refuses the retired `acme` socket descriptor fail-closed.
- **Certificate monitoring (`src/tls_runtime.rs`):** `cert-monitor` remains active with `ReloadingPem`-backed `setjoin_tls::Frontend::served_chain()`.
- **Setup control socket (`../../crates/http-adapters/src/setup_control.rs` and `setjoin_platform::setup_control`):** `RUST_WORKERS_ON=setup-control` serves the local setup/restore Unix socket (`setup_control_recorded.rs`). Contract: [Platform DOX](../../crates/domains/platform/DOX.md#slice-acme-control-305).

## JMAP mail commands

See the [mail command contract](../../crates/domains/jmap/DOX.md#mail-command-contracts)
for actor resolution, audit, receipt lookup and state changes. The
[mail tests](tests/jmap_email.rs) in `suite_serial_mailsec_jmap` check
the projections and effects of each call, including malformed IDs,
foreign messages, repeated writes and real commit interruptions.

- Reads finish before returning results. `Email/query` checks filters,
  sorting, position and limit. `Email/changes` checks mailbox authority
  before processing `sinceState`. `Email/get` audits the read and separately
  audits any S/MIME plaintext release.
- `Email/set` validates attachment ownership, orders create, ordinary
  update and destroy inside the mailbox transaction, and calls
  `message_snooze` for snoozes. A no-op mark-read writes only the audit.
- `Email/recover` and `Email/purge` record the operation ID in their
  mailbox audits. `Email/deletedQuery`, `Email/bundles` and `Email/nudges`
  use scoped paged reads. Dismissing a nudge preserves unrelated preferences.

## JMAP WebSocket and Chat presence (#318/#418)

JMAP WebSocket, EventSource and Chat presence share a connection registry.
The two push transports also share the notification hub. Stop accepting
new sessions before evicting upgraded sockets and draining HTTP. Registry
callbacks run outside the lock. Verify presence through
[chat_deferred_recorded](tests/chat_deferred_recorded.rs) in `suite_misc`
and [push lifecycle cases](../../tests/conformance/jmap/push/README.md)
in `suite_jmap_family`.

Push requires an explicit `DB_DIRECT_DSN`; a missing value cannot fall through
to libpq defaults or use the request pool. Its process-local device snapshot
uses `DB_WORKER_DSN` for global reads, refreshes on demand
at five seconds and fails closed before its first successful snapshot.
Origin checks account for TLS and `HTTP_MODE=proxy`, including the
second check during the upgrade.
Cookie authentication, 1000-client and 10MiB bounds, ping30/pong70/revalidate300 (±20% jitter, #390),
app admission and targeted revocation are exercised over live sockets.
SM2 (`smx`/`hybrid`) and ES256 push credentials are verified natively by `Jwks` + `ProfileKeys`
(#356a/#758, [profile tests](tests/jmap_push_profiles_recorded.rs)).
Reject HS256 user sessions. Verify cookie, revocation and credential
refusals against the live listeners.

## JMAP2 folder methods (#316)

The [mailbox methods](../../crates/domains/jmap/DOX.md#mailbox-methods-316-jmap2)
run scoped reads and one atomic set reducer. [jmap_other](tests/jmap_other.rs)
verifies reads, phase order, notifications and commit recovery.

The host supplies the explicit worker pool, public hostname, upload bounds
and S3 client. Discovery may write a native-device heartbeat. Upload streams
to a bounded spool, stages the object, commits `blob_upload_account` once,
then promotes and removes the temporary object. An unknown commit retains
staged bytes and returns 503 without an operation ID. Downloads check metadata, actor
or delegate access, object size and untrusted-content headers.

Identity and EmailSubmission methods use `urn:ietf:params:jmap:submission`.
The submission adapter validates the exact `signSMIME` and `encryptSMIME`
properties. Ambiguous intent returns per-item `invalidProperties`.
Check attachment assembly, actor-bound signing, encryption, journaling
and mailbox-scoped size changes in [jmap_submission](tests/jmap_submission.rs).
Edge mounts undo and recall at `/api/messages/{id}/` and preserves the
pinned `/jmap` paths. See the [integration guide](../../tests/conformance/jmap/README.md).

## Rules and protocol adapters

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
and guarded independent residue reaper. Configuration, testing and shutdown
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
without arithmetic overflow (#264). Verify lifetime, query handling,
framing and credential checks through the [SSE tests](../../tests/conformance/jmap/sse/README.md).

SMTP post-commit webhook adapter (#348): `smtp_events::DeliveryEvents` implements
`setjoin_smtp::DeliveryEvents` using the process-wide `webhook::Dispatcher` and
the reducer-derived mailbox/user subject. The staged listener receives it via
`with_delivery_events`. [SMTP event tests](tests/smtp_events_recorded.rs)
verify signed HTTP requests, delivery rows and self-subscription isolation.
See the [SMTP contract](../../crates/protocols/smtp/DOX.md).

F21 profile JWT verification (#331/#758): the existing shared JWKS source carries
`ES256` keys and optional `SM2_PRIVATE_KEY_FILE` (`smx`/`hybrid`) + `DRIVE_NATIVE_TOKEN_SECRET`
(`ProfileKeys`, Drive surface only); `HS256` user session JWTs are retired (`authserver-hmac-1` rejected).
See [key custody](../../crates/authz/DOX.md#first-party-key-custody-sm2-and-drive-native-jwts-331-758).
The host and auth listener share [HTTP problems](../../crates/http-wire/DOX.md).
Delegated identity requests consume the front-door rate budget and pass
the service's own admission checks before effects.

SMTP outbound object reads (#350): `smtp_outbound::BlobSource` supplies the
protocol worker's raw objects through native S3, retaining MinIO date-header and
XML error behavior. An explicit `S3Store::with_region` matches a configured
MinIO region; unspecified regions keep discovery. Worker and test detail:
[outbound contract](../../crates/protocols/smtp/src/outbound/DOX.md).

Select outbound SMTP with `RUST_WORKERS_ON=outbound-mail` (#350).
It uses `DB_WORKER_DSN` and is joined at shutdown. It emits no mail.sent
publication: that event belongs to committed submission. Forward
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
#333: `link_protect` re-exports its authority parser from
`setjoin-authz::go_url`. Shared authz owns the literal-IP policy and outbound client.
Its `ssrf::valid_url` validates ASCII control bytes and path/fragment
percent-escapes while keeping query parsing lenient (#295).
This lets authserver admission reuse the foundation without importing a binary.

#333: Native Drive token issuance is a separate adapter before the Drive router.
It verifies the source, guest/revocation/CSRF policy, then delegates the narrow
mint to identity. Shared runtime and conditional access follow #405 and #420,
with guest admission under #406. Drive adapters use actual-path
scoped admission; non-Drive surfaces continue to reject mirrors.
The front door answers mailserver global CSRF denials before route budgets
(#406), including requests delegated to Rust auth. An auth-only
fixture (auth rows present, no gateway rows) models the direct auth listener
and retains authserver's per-route CSRF ordering and response headers (#516).
`tests/proxy.rs::auth_csrf_is_scoped_to_the_listener` pins cross-origin TOTP
verify and WebAuthn login finish through both listeners and both auth targets,
with/without edge limiting; same-origin requests still reach the handler.
NativeTokenRoute retains a method-aware check when used directly.
The CSRF cases check response bodies, headers and native metrics.

The process-local auth-chain listener (#333) starts when the enabled gateway has
DB_DSN and DB_DIRECT_DSN, reads configuration through the request credential and
uses only the direct DSN for LISTEN. It refreshes on reconnect and joins on drain.
Drive, CalDAV and CardDAV authenticate HTTP
Basic natively (#355a) via `dav_auth::DavBasicAuth` (app passwords only, shared
`ThreatGate` with `protocol="http"`, and `PolicyGate::admit_with_denied_user`), with
`PushIdentity::from_basic` minting 12 h Drive tokens; `Negotiate` is handled
natively (#355b) via `dav_auth::DavBasicAuth` (`libgssapi` FFI +
`PolicyGate::admit_with_denied_user`). (`dav_basic_auth` and `dav_negotiate_auth`
integration tests cover all runtime gates.)

Edge mounts `/link-protect` at the root. Verify dispatch, parsing and
local peer requests in `mailsec_linkprotect` in `suite_serial_mailsec_jmap`.

## HTTPS runtime (#413)

The socket-activated `https` descriptor uses TLS 1.2 or 1.3. It requires the HTTP
subsystem, `RUST_WORKERS_ON=http-tls` and a configured certificate source.
HTTP/h2c and HTTPS share dispatch, limits, metrics and a 30-second drain.
ALPN selects the HTTP engine. Direct TLS overrides a trusted plaintext scheme header, and
HTTP/2 `:authority` becomes Host before forwarding. TLS handshakes have a single 30s budget.

`tls_runtime` starts `cert-monitor` when explicitly selected with the HTTPS
listener present. It uses `DB_WORKER_DSN`, never an
owner credential, probes the actual `ReloadingPem` served chain immediately then every 24h
(picking up atomic PEM swaps on the next check), and cancels/drains on shutdown. TLS
session resumption uses `rustls`'s built-in in-process `Ticketer` (`tls-ticket-keys` and
Go ticket-key DB interchange were retired in `#560`; a lingering `RUST_WORKERS_ON=tls-ticket-keys`
token is tolerated with a deprecation log so immutable binary upgrades survive before
`upgrade.sh refresh-gateway-env` strips it).

Checks: `tls_front`, `tls_startup`, `http_lifecycle`, `cert_monitor`, `proxy`.
The live TLS test checks the health row against the served certificate
chain and verifies in-process session resumption.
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

Global CSRF runs before route budgets and authentication. Safe methods
bypass this check. A refusal uses `problem::middleware` and retains the
security headers and request ID. Preserve Origin precedence, Fetch-Site
checks and the original headers passed to the adapter.

`RouteTable::with_policy_gate` installs the long-lived gate.
`Intercept::requires_session` identifies routes that require a session.
Composite routes delegate this decision to the matched child. Public
booking, approval email, Meet, SCIM, Office callbacks, attachment capabilities,
static documents and push handshakes retain their own authentication.

- Check the guest account using the verified actor before spending the
  route budget. A guest claim without a matching row, or an inactive or
  expired guest, receives an unchallenged 401. A failed or timed-out read
  returns 503. When the program is off, hide live guests with 404 even
  on public adapters. Otherwise use the [allowlist](../../crates/http-adapters/src/guest_allowlist.rs)
  and hide disallowed methods and paths.
- Guest JMAP discovery resolves the user and guest capabilities without
  looking up a mailbox. Chat, Meet and Drive accept a sealed user scope.
  Each reducer checks its target. Guest conversation attachments stay
  disabled. Removing a claim cannot remove the stored guest restriction.
- Apply session checks after route budgeting. An invalid token first gets
  a challenged 401 and a spent budget returns 429. Check revocation against
  verified user, issue time, token ID and family only. A positive cached
  revocation survives disappearance of the durable row. A cold cache
  refuses admission. Load the feature registry and initial revocations
  before listening, independently of CAE.
- Resolve live administrator grants before releasing the full OpenAPI
  document. A failed lookup drops signed admin grants and returns an
  audited 403. Meet entitlement refusals return a typed 403 and use
  `app_blocked` according to the audit policy.
- Canonical redirects precede guest checks. Ordinary SPA GETs bypass
  them. API mounts, auth dispatch and registered legacy mutations keep
  their route checks. The catch-all classifies only the outer Chat,
  Drive and Meet mounts as session-protected.

Run [terminal admission cases](tests/authz_defer_recorded.rs) in `suite_misc`.
They exercise the executable with revoked, missing, expired, wrong-audience
and guest credentials, unavailable JWKS, a slow guest query with recovery,
failed authority lookup and startup refusal. Verify challenge headers,
complete error documents, metrics, denial audits and unchanged tenant data.
The standard profile admits ES256. Configured hybrid and SMx profiles
support SM2. SMx requires its key at startup. Reject HS256 user sessions
across all profiles.

## Native refusals for `admit` (#354, #359)

[HTTP refusals](../../crates/http-adapters/src/deny.rs) use the shared
problem builder. Missing credentials, invalid tokens, missing issue times,
unserved subjects and unsupported alternative credentials return 401 with
`WWW-Authenticate`. DAV and Drive native-token routes can try Basic and
Negotiate. A disallowed guest gets a plain 404, an inactive guest gets
401 without a challenge, revocation gives `session_revoked`, and a blocked
mailbox gives 403. Unavailable authority returns 503.

The verified context can carry a positive impersonation ID or a member
without a primary mailbox. The owning handler enforces any mailbox
requirement. DAV and AuthAdmin use `native_or_unauthorized`. Check the
[host cases](tests/authz_deny_final.rs) in `suite_serial_platform`.

## Gateway configuration (#414)

The `route_ownership` suite checks that `POST /admin/reload` resolves to the
platform adapter and that `GET /admin/switches` and `PUT /admin/switches/{key}`
resolve to the platform endpoints. The host rejects retired configuration
overrides before starting workers or probing sidecars.

`src/configuration` exposes [boot's HostConfig](../../crates/boot/DOX.md#host-configuration)
as `Settings`. [Gateway configuration tests](tests/gateway_config.rs) cover
compiled defaults, optional `SETJOIN_CONFIG` YAML and ordered environment
overrides, including aliases, login fields and domain hints. Use nested
maps for YAML. A literal dotted key cannot override a nested setting.
Systemd supplies `config.env` through the process environment.

`Runtime` publishes a newly validated config snapshot on SIGHUP and
`POST /api/admin/reload`; both refresh `trusted_proxy_ips` through the request
credential and update live profile-dependent surface handlers (`ReloadingSurfaceRoute`
overlays `Runtime::current_settings()` onto `/.well-known/setjoin`, `/downloads/asset/*`,
and autoconfig on every request, `#284`). Missing/malformed/empty proxy arrays retain
the prior set; a nonempty array replaces it, discarding invalid members. The executable
defaults to loopback proxy trust unless `GATEWAY_TRUSTED_PROXIES` is supplied.
The reload loop is process local, coalesces signals, and joins on shutdown. Direct DSNs
remain LISTEN-only.

The HTTP report is `{"status":"reloaded"}`. Static boot route registration (SCIM,
website assets, AD enablement) retains startup configuration; `config.env` changes
need a process restart. The public bare reload path remains the 308 API alias; auth's
same-named internal route belongs only to its direct listener. The conformance harness checks both listener modes (#516).
Reload checks `system.config` and audits console denials.
[Configuration tests](tests/gateway_config_runtime.rs) in `suite_static_misc`
verify repeated and invalid reloads, the HTTP and SIGHUP paths and client
rate budgets. Disabled SCIM uses the root mux. Check 404 without
`WEBSITE_DIR` and the SPA body and headers with a valid website.
An explicitly supplied YAML configuration runs the same validation before bind
as HTTP/SIGHUP reload; an invalid encryption algorithm never opens a listener.


`authserver.jwks_url` is optional. Without a JWKS URL (e.g. `smx` or public-only gateway), the executable
uses configured SM2 (`ProfileKeys`) plus an empty ES key source and rejects retired `HS256` tokens (`401`); public config stays
native (`gateway_serves_public_config_without_jwks_url_and_rejects_hs256`).

## HTTP listener resource bounds (#413)

`src/http_limits.rs` applies to native HTTPS and loopback HTTP/h2c. Production
read/write/idle budgets are 30s/120s/120s, for the public listener. Reads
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
shared TLS/loopback overflow and capacity recovery.

## Read-only LDAP GAL

The `protocols` subsystem binds the [GAL listener](../../crates/protocols/ldap/DOX.md)
directly before readiness. No address is enabled by default. With an address
configured, the request pool must read exactly one `feature.ldap_gal` row.
False skips activation. A missing or unreadable decision fails startup.

- Set `LDAPS_ADDR` to an IP address and port and `LDAP_DOMAIN` to the DNS
  name used for the directory base and CN binds. `LDAP_MAX_CONNS` defaults
  to 100 and must be positive. Leave `LDAP_ADDR` empty. The protocol refuses
  STARTTLS and plaintext Bind, so startup rejects that address when enabled.
- Supply a matching `LDAP_TLS_CERT_FILE` and `LDAP_TLS_KEY_FILE` pair.
  The fallback pairs are `TLS_CERT_FILE` with `TLS_KEY_FILE`, then `TLS_CERT`
  with `TLS_KEY`. A partial or invalid selected pair fails before bind.
- The listener requires the shared threat gate, request transaction factory
  (`DB_DSN`), verified `setjoin_worker` pool (`DB_WORKER_DSN`), initial
  revocation snapshot and live `DB_DIRECT_DSN` notification hub. The host
  denylist forwards revocations to the GAL session registry.
- The host rechecks the switch after subscribing to `config_changed`, on
  notifications and every 30 seconds. Turning it off or losing the ability
  to read it closes the GAL socket and sessions until restart. A listener
  error initiates host shutdown. Directory sync is configured separately.

Run `cargo test --locked -p setjoind --lib runtime::ldap::tests` from
`server/` for configuration, TLS handshake and shutdown checks.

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
hardening of reconnect reconciliation.
Every listener and cache task belongs to a JoinSet and ends on shutdown/drop.
IMAP uses configured IMAP_TLS_*_FILE, then TLS_*_FILE, then native TLS_CERT/TLS_KEY.
Server boot before listener/worker construction (#415): [boot contract](../../crates/boot/DOX.md).
Executable tests with `DB_DSN` use `tests/common/boot.rs`'s `CommandBootExt`:
owned private config file and local S3 peer, explicit worker/owner defaults,
valid request credential, and fixture teardown restoring boot-upgradable
secret rows and newly written MinIO health rows. Children are killed/reaped
before teardown. Run these tests serially; explicit test configuration,
including empty environment values, remains authoritative. Storage-worker
peers must answer bootstrap location, list and ping requests before the
worker tick. Check bootstrap and worker operations separately.
The IMAP refusal fixture keeps BOOT's request database live and makes the direct
policy-subscription connection unavailable; it asserts boot completed before refusal.
The default boot notification deadline is 30 s on a shared host. The
[HTTP process probes](#verification) enforce their own shorter deadlines. Shutdown
and worker cadence bounds are independent of that startup allowance.
The SMTP executable fixture grants an owned `gofree_boot_smtp_request_<pid>`
role read access plus boot's config/health writes, verifies queue UPDATE is
denied, then drops its grants and role in the assigned disposable database.
A read-only request connection cannot run the secret-locking boot phase.
Federation's delayed first snapshot fixture uses a worker-only search-path
view and advisory barrier, keeping boot and HTTP toggle reads available.
Check SSE cookie acceptance with a matching Host and refusal on mismatch.

F16 conditional/ranged attachment reads (#419) and lazy multipart streaming: [Blobs contract](../../crates/domains/blobs/DOX.md#read-paths).

F12 URL sends (#418) use the native service. `ChannelRoute` shares one safe
unfurl service/S3 store with cached-image reads; it starts enrichment only from a
committed send. Transaction, receipt and fetch bounds: [Chat contract](../../crates/domains/chat/DOX.md#url-send-enrichment-418).

HTTP authority compatibility (#418): synthesize `Host` from HTTP/2 `:authority`
only. HTTP/1 absolute-form requests without a Host header retain that absence,
including the SSE cookie-origin 403. The SSE and TLS tests exercise both
wire forms.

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
Use `secfix3_csrf` and `secfix3_rules` in `suite_misc`.
OIDC OP public namespace closure (#339): `oidc_namespace::Namespace` is installed
by the executable before generic adapters and the positional final catch-all in both
public-only and database-backed tables. Appending it afterward breaks root fallback
dispatch. The qualified gateway `/oauth`, `/oauth/` and `/authorize/` registrations
are local terminal404s. Only the exact
allowlisted OP endpoints proxy to Rust auth. The direct auth listener's `/oauth/`
mount remains an OP namespace with its own CORS/threat tail; those are distinct
listener contracts. Unknown children never reach the SPA or an auth upstream.
F17 CardDAV HTTP transfer and family closure (#427): [Calendar contract](../../crates/domains/calendar/DOX.md#carddav-http-slice-427). Post-Go Wave 5C (#210, #304): contacts CSV/vCard import runs under tenant mailbox context so `jmap_changes_journal` records imported contacts, partial CSV mapping defaults omitted fields to `-1`, vCard parses case-insensitively and renders canonical/legacy JSONB keys without duplicate `ROLE`/`NOTE`; CardDAV preserves supplied `FN`, uses mounted `/carddav/` hrefs, serves `/carddav/principals/{user}/`, emits `<resourcetype>` markers + well-formed `supported-report-set`, scopes `addressbook-multiget` by collection, enforces strict GAL `u<id>.vcf` member names, and rejects future GAL sync tokens with 403.

`smtp_runtime.rs` serves inbound `smtp`/`smtps` and `submission` on named
systemd sockets. Submission requires the webhook dispatcher and the shared
threat gate. `imap_runtime::load_security` creates one gate and watcher pair for
DAV, Drive Basic auth, IMAP and SMTP. Policies use its live `feature_toggles`
snapshot. Configure `SMTP_INBOUND_MAX_CONNS`,
`SMTP_SUBMISSION_MAX_CONNS`, `SMTP_PER_USER_MAX_CONNS`, `SMTP_INBOUND_TLS_ENFORCE`,
`SMTP_TLS_CERT_FILE`/`SMTP_TLS_KEY_FILE` or TLS_CERT/TLS_KEY, and the derived link-protect keys; no master secret, so HS256 auth/device/attachment secrets stay unset and the /link-protect click route and forward un-rewrite use the derived keys). Submission revocation reuses `SessionDenylist::attach_protocol`.
After startup checks, a runtime with one or both inbound sockets writes one
FTRL memory warning to stderr before spawning listener tasks. Submission alone
does not trigger it. When `feature.ml_spam` is active, each inbound connection
can retain up to 50 user models in its [scoring batch](../../crates/spam/DOX.md).
Contract: [SMTP crate](../../crates/protocols/smtp/DOX.md#submission-and-the-listener-swap-501).
OIDC OP completion POST (#523, owner-approved security fix 2026-11-05):
The native auth listener registers both `GET /auth/oidc/op/complete` and
`POST /auth/oidc/op/complete`. The gateway forwards the CSRF-protected POST
to the Rust auth owner with its method and query intact.

## Message REST routes (#469, JMAP1B)

`../../crates/domains/jmap/src/http/messages.rs` mounts `POST focus`, `GET|HEAD download`, `GET|HEAD attachments.zip` and
`POST unsubscribe` under `/api/messages/{id}/` on `JmapCommands`, behind the same admission as undo/recall
(#331). Focus requires one complete object with an explicit `focused` boolean.
Download resolves the owned message, then
runs the native `/jmap/download` with only the Authorization header and answers `message/rfc822`
(any non-200 inner status is a 404 `email not found`). `../../crates/domains/jmap/src/http/messages_zip.rs` streams the zip
(`compliance_export::stream` framing, `async_zip`, one bounded S3 chunk at a time; a blob that cannot
be read leaves an empty entry with no size cap). Unsubscribe validates with
`go_url_parse`, refuses non-public literal addresses before dialing
(the URL crate reads `2130706433` as 127.0.0.1) and POSTs on `webhook::safe_http_client` (public
addresses only, no redirects, no proxy, 15 s); a failed POST still records the audit row and the block.
Check [message routes](tests/jmap_messages.rs) in `suite_serial_mailsec_jmap`
and verify ZIP contents with the [independent reader](../../tests/conformance/jmap/zip_listing.py).

F08 signed offline update appcast/files (#455): [Platform airgap contract](../../crates/domains/platform/DOX.md#airgap-updates-455).

F08 deployment wizard lifecycle (#455): [Platform deploy contract](../../crates/domains/platform/DOX.md#deploy-wizard-455).
## Spam trainer (#451)

`setjoin_mail_security::worker::spam_trainer` owns the F06 collector and
flush. `../../crates/worker-adapters/src/spam_trainer.rs` supplies object reads and the worker credential,
with a per-user model-byte CAS and message ownership join. The complete
model and worker test contract lives in [F06](../../crates/domains/mail-security/slices/spam-trainer.md#trainer-flush-451).
`RUST_WORKERS_ON=spam-trainer` requires the worker DSN for
model writes and direct DSN for `spam_train`. It schedules the first flush at
30 s, bounds the event queue at 1000, reconnects LISTEN and cancels/joins on
shutdown. Executable proof: `tests/spam_trainer_startup.rs`.

## Optional HTTPS client certificates (#468)

Before opening HTTPS, `tls_runtime::client_verifier` reads operator-owned global
`auth_methods` through the request credential and loads the first enabled certificate
method's `ca_bundle_path`. Bad JSON, unreadable/empty bundles and unreadable/unparseable
`crl_paths` skip the method. No user identity comes from this read. CA admission
reuses the F06 certificate profile; `setjoin-tls` (`aws-lc-rs`) verifies the TLS chain and proof of
key possession, allowing certificate-free clients. With no usable method, system roots
and empty CA hints match Go's nil ClientCAs. With no configured or system roots,
a rejection-only policy still permits certificate-free clients and rejects every presented
peer; it performs no cryptographic operation or verification assertion. This startup snapshot is independent of HTTP config reload,
as the listener retains its original pool. CRL-file admission does not move per-request
certificate-login revocation policy into TLS. The first verified peer leaf travels in
request extensions to F06's status route; certificate headers supply no identity.
`mailsec_smime::cert_status_uses_configured_client_ca` exercises DB configuration → real
TLS → authenticated status; `cert_status_from_the_actual_tls_peer` covers the transport
constructor directly. Both also pin the no-peer response despite forged headers.

The HTTPS activation fixture honors `GOFREE_RESOURCE_PREFIX` for its owned directory
and gateway executable; its default namespace and assertions are unchanged.
F08 storage execution and joined task lifetime (#459): [Platform storage](../../crates/domains/platform/storage.DOX.md).

## Mailserver-local identity self-service (#494, #760)

Serve the F21 self-service registrations locally. The
[identity transaction contract](../../crates/domains/identity/SELF_SERVICE.md)
covers command limits, admission, receipts, scoped SQL, job signals and
S/MIME. Run `suite_admin::identity_self_service` with the PostgreSQL
lane wrapper. Migration tests exercise the shared runner with local
IMAP and object-store peers, including storage failures.

Owner-approved security fixes 2026-11-05 (#547, `tests/secfix13.rs`):
Each self-service command (test-imap, migration start, webhook, app password, read receipt)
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

The [method table](data/jmap_methods.tsv) binds each method to its
capability, app and delegation requirements. Keep the client capability
table and [family fixture](../../crates/domains/jmap/tests/family_methods.tsv)
in sync. HTTP and WebSocket use one executor. Validate the argument shape
and check app entitlement before invoking the registered handler.

[Family handlers](../../crates/domains/jmap/src/http/family/) access the
database through [family::seam](../../crates/domains/jmap/src/http/family/seam/mod.rs).

- `resolve` checks the account, delegate grant and mailbox lifecycle before
  issuing a `Scope`. The seam binds `$1` to that mailbox, `$2` to the verified
  actor and `$3` to the operation on writes. Family arguments follow.
- `read_sql!`, `write_sql!` and `set_sql!` select named SQL catalog entries.
  The tests resolve the SQL and check actor arguments against the reducer
  signature, including omitted defaults and reviewed exceptions. Use a
  reviewed method-bound `ScopedQuery` for shared calendars and QuickStep
  application. Worker operations use a closed table bound to the verified
  user at `$1`.
- `rsvp_on_behalf` builds the manager scope only from a `full_access`/`manage_calendar` grant on a primary mailbox the caller holds and never returns it; `Cx::email` is the verified token email.
- JMAP and Agent Access send committed invitations through `setjoin_calendar::imip`.
  `../../crates/http-adapters/src/jmap/imip.rs` binds the verified request actor, app credential and
  gateway object store. Calendar retries storage before a single enqueue
  attempt. `deliver` requires an authorized sender, an exact sender
  address and a closed seven-header block. Check the 500-recipient limit
  before filtering and cap MIME at 10 MiB. Log invalid recipients without
  their addresses. Each invite attempt counts toward the limit of 100
  per method call.
- The registered method selects the [reducer error projection](../../crates/domains/jmap/src/http/family/reducer_error.rs).
  `CALENDAR_A3_METHODS` map BZ001 to `forbidden`. Only `WORKER_METHODS`
  can select the `WorkerRead` and `WorkerWrite` operations.

Run `family_files_use_only_the_seam` and `actor_arguments_are_seam_bound`
with the domain tests. In [suite_jmap_family](tests/suite_jmap_family.rs),
each `jmap_family_369` through `jmap_family_377` module owns its inputs
and expected effects. Use [JMAP checks](tests/jmap_checks.rs) and
[database observations](tests/jmap_effects.rs) after setup, action and
repeat. Check entitlement, foreign-object, suspended and delegated cases
with unchanged unrelated rows. Read-only cases also use a WebSocket
request with an independent session and request ID.

`CalendarEvent/*` (#369, `calendar_event.rs`, 14 methods) owns event reads/mutations, ICS import,
free/busy, [personal availability](../../crates/domains/jmap/DOX.md#personal-calendar-availability),
slot queries, recurrence occurrence edits, resource booking finalization, iMIP egress
via `seam::send_imip` (`set`, `counter`, `setOccurrence`, `sendUpdate`), and self/delegate RSVP
(self omits `p_on_behalf_of` and delegates use `rsvp_on_behalf`).
See [Calendar event cases](tests/jmap_family_369.rs).
- `#371` (`calendar.rs`, `calendar_delegate.rs`, `tests/jmap_family_371.rs`): `Calendar/*` (7 methods: `Calendar/get`, `Calendar/changes`, `Calendar/set`, `Calendar/getShared`, `Calendar/shareGet`, `Calendar/shareSet`, `Calendar/delegateList`) run natively with `Gate::Personal`, app `"calendar"`, `WorkerRead::CalendarDelegates`, and `CALENDAR_A3_METHODS` (`project_calendar`).
- `#370` (`contact_card.rs`, `tests/jmap_family_370.rs`): `ContactCard/*` (10 methods, `personal` gate, `contacts` app, `accountId`). `ContactCard/set` calls `jmap_contact_set_{create,update,destroy}`. New photo hashes require an available upload by the owner. Missing address books return a per-item `notCreated`. The repeat case checks two committed batches and unchanged contact state.
- `#375` (`address_book.rs`, `tests/jmap_family_375.rs`): `AddressBook/*` and `ContactGroup/*` (7 methods, `personal` gate, `contacts` app, `accountId`). Runtime HTTP (`reply::collect_created_ids`) and WebSocket (`ws_request.rs`) paths dispatch via `family::{classify_call,serve_call}` and aggregate `/set` `created` maps into top-level `createdIds`.

Vendor mail methods (#376, `../../crates/domains/jmap/src/http/family/vendor_mail.rs`): `SavedSearch/{list,set,delete}`,
`QuickStep/{get,set,apply}`, and `EmailTemplate/{list,set,delete}` run natively on both HTTP
and WebSocket under `urn:setjoin:params:jmap:mail` with `Gate::Personal` and the shared `mail` entitlement check.
`SavedSearch/*` and `EmailTemplate/*` use scoped reads/writes (`saved_search_*`,
`email_template_*`) with ordinary UTF-8 JSON responses.
`QuickStep/get` calls `quick_step_list`; `QuickStep/set` dispatches `quick_step_delete`
(`destroy: true`) or `quick_step_set`; `QuickStep/apply` runs `ScopedQuery::QuickStepApply`
and maps a missing/foreign message (`null`) to `notFound` (`message not found`).
Only an owner macro that starts outside Inbox and finishes inside it records
a [rule rescue](../../../sql/DOX.md#rule-attribution-and-rescue).
Check [vendor mail cases](tests/jmap_family_376.rs).

For reminders (#377), `../../crates/domains/jmap/src/http/family/reminder.rs` serves
`Reminder/{get,dismiss,snooze}` (`urn:setjoin:params:jmap:reminders`, personal
gate) via `reminders_get`, `reminder_dismiss`, `reminder_dismiss_all` and
`reminder_snooze`. Verify [reminders](tests/jmap_family_377.rs).
The [batch tests](tests/jmap_batch_delegate.rs) require `unknownMethod` for
retired client ingestion methods on HTTP and WebSocket. [Dispatch tests](tests/f16_dispatch.rs)
exercise the retired URLs, active blob routes and member admission on the listener.

`MailDraft/{get,open,lease,save,replace}` and `MailComment/{get,set}` (#372,
`../../crates/domains/jmap/src/http/family/mail_draft.rs`): gate `feature.shared_mail_drafts` /
`feature.shared_mail_comments` before argument/account checks (`serverUnavailable`
when off), distinguish null and empty via `Args::opt_str`, use the
[persisted request digest](../../crates/contracts/DOX.md#uuid-identifiers-760) for `mail_work_operations`
idempotency (`p_operation_id` as `$4`/`$5`, distinct from the seam's `$3` receipt
operation), and invoke the existing `mail_draft_*` / `mail_comment_*` reducers
through `family::seam` (`Gate::Read` for `/get`, `Gate::Collaborate` for
mutations). See [draft and comment cases](tests/jmap_family_372.rs).

MailWork/* (#374, `../../crates/domains/jmap/src/http/family/mail_work.rs`) serves all ten `MailWork*` methods
under `feature.shared_mail_work` (plus `feature.shared_mail_integrations` for
`MailWork/action`, `feature.shared_mail_notifications` for `MailWorkNotificationPreferences/*`,
and `feature.shared_mail_analytics` for `MailWorkMetrics/get`), validating SLA timezones
through `seam::ics::load_location` and computing the persisted request digest.
See [MailWork cases](tests/jmap_family_374.rs).

Issue `#373` ports all 13 `urn:ietf:params:jmap:tasks` methods across
`../../crates/domains/jmap/src/http/family/task.rs` (`Task/get`, `Task/query`, `Task/changes`,
`Task/set`, `TaskComment/get`, `TaskComment/set`, account-scoped under
`setjoin_app`) and `../../crates/domains/jmap/src/http/family/task_list.rs` (`TaskList/get`,
`TaskList/set`, `TaskListMember/set`, `TaskList/tasks`, `TaskList/taskSet`,
`TaskAssigned/get`, `TaskAssigned/setStatus`, cross-tenant worker-pool handlers
gated by `feature.shared_task_lists`). `family::serve` attaches top-level
`createdIds` for `/set` responses, `Args::opt_str` distinguishes absent/`null`
from `""` for optional strings. Check task, activity, list and journal
effects in [task cases](tests/jmap_family_373.rs).

## JMAP HTTP/WS batch & non-Family delegated accounts (#356)

`POST /jmap` and `/jmap/ws` share the [batch executor](../../crates/domains/jmap/src/http/mod.rs).
Admit HTTP requests before buffering the body. Both transports enforce
the [advertised limits](../../crates/domains/jmap/DOX.md#http-push-and-synchronization-685)
before executing any method. A request over 10,000,000 bytes, a batch over
32 calls or a raw argument value over 2,000,000 bytes returns
`urn:ietf:params:jmap:error:limit` with the applicable `limit` name.
The WebSocket transport separately caps frames and messages at 10 MiB.
The separate focus endpoint returns 413 above 64 KiB and 400 for invalid JSON.

Require a nonempty `using` and an explicit `methodCalls` array. Reject
malformed UTF-8, duplicate decoded keys and trailing values with `notJSON`.
Valid JSON with an invalid request shape yields `notRequest`. Check every
capability in `using`, even for an empty call list. Unsupported entries
yield `unknownCapability`. Keep method errors in the ordered response. Preserve
`createdIds` and result references across calls. WebSocket transport
failures use `RequestError`.

Resolve the primary mailbox from the actor and check delegate grants
and lifecycle access for the selected target. A method chooses its own
personal, read, mutation or submission gate. Use the [batch tests](tests/jmap_batch_delegate.rs)
and [WebSocket cases](tests/jmap_push_lifetime/calls.rs) for both transports.

## Native DAV and Drive Kerberos/SPNEGO (`Authorization: Negotiate`, #355b)

`DavBasicAuth::authenticate_negotiate` (`../../crates/http-adapters/src/dav_auth.rs`) serves `Authorization: Negotiate`
on `/caldav/*`, `/carddav/*` and `POST /api/drive/native-token`.
`caldav.rs` and `carddav.rs` pass verified requests to Calendar HTTP handlers. They evaluate
`deny::admit` (Bearer/Cookie priority 10) before falling through on `Refusal::AlternativeCredential`
to Negotiate (priority 20) or Basic (priority 30), in that order. Kerberos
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
