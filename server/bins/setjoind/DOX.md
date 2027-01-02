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

The library-only [Exchange service wiring](src/exchange_service_wiring.rs)
validates one gated boot snapshot and the production HTTPS, authority, backend
and policy bindings. It mounts no routes. Dispatch checks the selected protocol
and a fresh grant for EWS, ActiveSync and OAB. MAPI store and ICS checks require
`mapi_http`. Only unavailable NSPI can use a separately qualified `oab` fallback
with host-supplied UTC time. The host still authorizes each operation and
rechecks access before delivery. Run the `exchange_service_wiring` filter in
the library and [exchange_protocol_mount](tests/exchange_protocol_mount.rs) tests.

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
grant access to another mailbox. When supplied, `X-AnchorMailbox`, EAS `User`
and MAPI `MailboxId` must each be unique and match the bound SMTP address.
Only the DNS domain ignores ASCII case. MAPI `MailboxId` also accepts the
native mailbox GUID at that domain, case-insensitively. An AD object GUID
cannot substitute for it. The header-only introspection provider remains
available to library callers and cannot authorize a mailbox from OAuth status.

The [explicit gateway](src/exchange_gateway.rs) shares its admission and response
code with the adapter conformance and GA journey tests. Every production mailbox
401 carries exactly one challenge, `WWW-Authenticate: Bearer realm="mailserver"`.
Legacy authentication requires a separate provider. For Autodiscover, only
an exact HTTPS path with `legacy_auth` set to `BasicOverTls` may pass Basic
credentials to the provider. Match the original path without the query,
including case and any v2 mailbox suffix. No other discovery path inherits
that permission. Standalone NTLM requires the HTTPS Negotiate/NTLM verifier on
MAPI or OAB. Provider 401s use the same route challenges even after a live
denial. Preserve full-request MAPI and OAB handshake continuations.

When mounted as an explicit provider, [ServiceExchangeHostProvider](src/exchange_service_host.rs)
introspects one Bearer credential per request. Its backend must supply
`ProtocolHost::exchange_auth` for the admitted service, including the original
session ID, issuance and expiry, verified transport, trusted route policy and
independent live session state. The gateway checks the service tenant and
current grant and preserves the host's eviction callback. MAPI mailbox and
NSPI requests use separate profiles. Missing evidence fails closed.

Autodiscover uses the mailbox directory row and the configured `HOSTNAME` FQDN
for HTTPS URLs. Startup checks those URLs with the Autodiscover wire validator.
The gateway and full-request service constrain [discovery publication](../../crates/http-adapters/DOX.md#autodiscover-and-oab-v4-1558)
to the intersection of the effective route selection and mailbox policy.
Production publishes only EWS, and only when `ews` is selected. Selecting
OAB, MAPI or ActiveSync does not advertise those services. The host resolves
requested aliases under the authenticated mailbox and tenant after parsing
the complete request. It checks every accepted alias again and rereads the
live account and session before delivering the reply. A revoked alias
withholds the entire reply. Verify both boot selections and a mid-request
revocation with `exchange_prod_backend_e2e` on disposable PG17.

EWS and MAPI recheck the binding at dispatch. MAPI isolates
each request to its owner's mailbox and derives its DN from tenant and mailbox
IDs. It grants no directory membership or persistent handles. Unsupported
EWS reads return 501 and unsupported MAPI Connect and NSPI operations return
`MAPI_E_NO_SUPPORT`. A foreign mailbox DN returns 403.

The production EWS host opts into [batched `GetItem`](../../crates/http-adapters/DOX.md#exchange-requests).
Validate all 1–100 canonical positive decimal item IDs before one audited
`email_get` read at one mailbox revision. Check the returned account, exact
row projection, unique hits and ordered misses including multiplicity.
Reconstruct results in request order, including repeated IDs. Foreign or
missing IDs receive `ErrorItemNotFound` and stale keys `ErrorInvalidChangeKey`.
An invalid request suffix prevents the item read and its audit. An invalid
stored result withholds the reply even when the read was already audited.

Only an owner requesting one item may expand `IdOnly`. Require one
`t:AdditionalProperties` child containing a single empty `t:FieldURI` with an
unqualified [FieldURI](https://learn.microsoft.com/en-us/exchange/client-developer/web-service-reference/fielduri)
attribute. Batches, FindItem and SyncFolderItems retain `IdOnly`.

- For `item:Subject`, omit `BodyType`. Escape the subject, omit a null value
  and reject unsafe text or more than 998 UTF-8 bytes.
- For `item:Body`, require `<t:BodyType>Text</t:BodyType>` between `BaseShape`
  and `AdditionalProperties` in [MS-OXWSCDATA §2.2.4.42](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxwscdata/dc0b60cf-fc6f-4e4d-9e98-b9c369f536d6)
  order. Return only the ID, ChangeKey and escaped [Body](https://learn.microsoft.com/en-us/exchange/client-developer/web-service-reference/body)
  with `BodyType="Text"`. The stored `bodyText` may contain literal markup.
  Its MIME origin is unspecified. Never render HTML, convert, decrypt or
  fetch a raw message, attachment or retained version for this projection.

For Body, project `id`, `bodyText` and `cryptoType` from the same audited read.
Require an explicit null or `"none"` crypto marker and 1–131,072 UTF-8 bytes
of text. Allow tab, CR and LF. Reject other controls and invalid XML characters.
The host accepts up to 1 MiB of reducer JSON for Body and 8192 bytes for
other shapes. These limits apply after the database read. An unavailable or
invalid body yields HTTP 503 without item data. A bare `item:Body` request
remains unsupported before the read. Verify with
[`exchange_prod_backend_e2e`](tests/exchange_prod_backend_e2e.rs).

EWS `SyncFolderItems` binds the signed page offset to the mailbox, folder and
full 64-bit email revision. A revision change or server restart requires a fresh sync.

EWS `UpdateItem` accepts read-state changes under the same mailbox revision
fence. A confirmed `jmap_email_set_update` result supplies the new ChangeKey
for each matching ID in `updated`. A no-op retains the revision unless another
item changes in the same batch. Stale entries receive `ErrorInvalidChangeKey`.
An unknown commit or inconsistent reducer result yields no keys. Verify
`production_ews_update_item_committed_keys_and_retries` in `suite_misc` on PG17.

Scheduled `SetUserOofSettings` accepts only whole UTC days, including midnight
timestamps with all-zero fractions. The host stores the day before the exclusive
end as the inclusive vacation end date. `GetUserOofSettings` returns the next
midnight as the exclusive end.

Production streaming subscriptions cover Inbox `NewMailEvent` only. Bind each
in-memory lease to the tenant, owner, mailbox generation and token family for
at most 30 minutes or the remaining token lifetime. Recheck the session and
all leases while polling. Advance the journal cursor only after staging the
complete page against its previous cursor. A gap or more than 128 journal
rows revokes that lease. Before releasing a frame, apply the [delivery and
replay checks](../../crates/http-adapters/DOX.md#ews-streaming-delivery) after
the live lookup. Losing one lease ends the shared stream. Losing the session
revokes all its opened leases.

The runtime passes the original cookie-free request through service dispatch
and preserves the validated HTTP `X-Request-ID` separately from MAPI
`X-RequestId`. Full-request dispatch routes Autodiscover through `AutodiscoverOabService`.
Both it and the gateway accept POX and SOAP POSTs plus authenticated v2 JSON GETs at
`/autodiscover/autodiscover.json` with `Email` or a `/v1.0/{mailbox}` suffix.
One `Protocol` selects a published external URL or the `Autodiscoverv1` POX
endpoint. Unavailable protocols return 404.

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

The report keeps route selection (`enabled`) separate from `health`. Missing
or expired health evidence yields `unknown` for an enabled route. Only the
stock HTTPS mailbox backend supplies `implementation` on enabled rows.
Disabled rows, Drive Git, and custom providers omit it.

- Autodiscover reports `discovery-only` or `discovery-with-ews` according to
  the backend's published EWS setting. Missing or inconsistent publication
  settings omit the field.
- EWS reports `ews-subset`. The backend does not support `SendItem`.
- MAPI reports `mapi-no-support` for the Connect and NSPI refusals.
- ActiveSync and OAB report `qualification-only` and return 501 after admission.

### Exchange PostgreSQL fixtures

The `route-tests` exports below are unmounted. They leave the production
gates, 501 responses and `MAPI_E_NO_SUPPORT` unchanged. Use disposable PG17
with the indicated `suite_misc` filters.

- [`ex13_07_mapi_store_pg_e2e::retained`](tests/ex13_07_mapi_store_pg_e2e/retained.rs)
  drives one [retained transport](src/exchange_backend/mapi_store.rs) per
  connection under the JWT gate and request role. It supports Connect,
  Disconnect and one operation per Execute. Use private Logon to get the
  Inbox FID, then OpenFolder and GetContentsTable with zero table flags.
  The [contents reader](src/exchange_backend/mapi_store/contents.rs) lists
  at most 16 live Inbox messages in storage MID order. Each must have the
  matching primary tag and receipt time. An empty Inbox is valid. Overflow,
  duplicate MIDs and unrepresentable IDs fail the entire read with 403.
  SetColumns selects one to three distinct properties in wire order from
  FID, MID and read status. QueryRows requires a successful SetColumns and
  accepts 1 to 16 forward rows with optional NoAdvance. Use the returned
  IDs for read-only OpenMessage. Enumeration loads no headers or bodies.
  Each connection can hold four independent table cursors. Before every
  table operation and again before delivery, compare the live grant and
  the entire ordered snapshot, including off-page receipts, versions and
  read flags. A short reply leaves the projection and cursor unchanged.
  Release drops a table or all children of its logon. Releasing the folder
  alone leaves the table live.
  GetPropertiesSpecific requires an open read-only message in the same
  session and logon, zero flags, zero property size limit and Unicode.
  Request one to five distinct properties in any order. The reply preserves
  the handle table and returns the requested folder ID and MID as 64-bit
  integers, subject and plain body as Unicode strings, and read status as
  a Boolean. Only a body request loads body text. Each requested string
  must be present and fit in 2,047 UTF-16 units before its terminator.
  Empty strings are valid. The read leaves the message flags unchanged.
  Before delivery, recheck the grant, Inbox membership, object versions,
  projected values and read status. A stale or cancelled reply closes the
  transport.
  A FID or MID starts with little-endian REPLID 1 followed by a nonzero
  six-byte GLOBCNT, most significant byte first. The fixture supplies a
  replica GUID distinct from the mailbox GUID.
  Limit each transport to 256 successful handle issuances including Logon.
  Further opens return 413. Release, SetColumns, QueryRows and
  GetPropertiesSpecific remain available at the limit.
  `0x047d` consumes no issuance. There is no
  production replica catalog.
  P05 adds unmounted [`directory.rs`](src/exchange_backend/mapi_store/directory.rs)
  for decoupled EMSMDB and NSPI sessions on `RetainedMapiTransport` with
  non-locking V038 resolvers (`nspi_viewer_policy_resolve`,
  `nspi_gal_resolve_names`), `OwnedSessionHandle`, strict `POST` + envelope
  checks, strict zero-byte `PING` handling (`200/0` with `X-ExpirationInfo`,
  `200/10` on missing or monotonic-expired endpoint context with live bearer),
  shared bearer expiry (`401/1` destroying both slots), cross-endpoint
  wall-clock rollback checks, post-barrier snapshot verification, and typed
  `ResolveError` / `MailboxQueryError` mapping (`503/1` for infrastructure or
  entropy faults, `400/1` for `129` names, `413/1` for frame limit or SQLSTATE
  `54000`). On a late EMSMDB `503`, a staged initial `Connect` resets the
  adapter session via `AccountHost::reset_mailbox_session` and stays retryable
  (`New`, preserving a live sibling NSPI binding), whereas an established
  mailbox operation closes only the mutated mailbox slot while preserving a
  live sibling NSPI binding. Delivery-time lease expiry on a staged initial
  `Connect` closes the mailbox slot terminally while preserving live sibling
  NSPI. Post-`Disconnect` `Execute` remains `403/1`. Stock production routes
  keep refusing `PING` and `MAPI_E_NO_SUPPORT`.
- [`ex13_12_13_eas_sync_push_pg_e2e::owner_provision`](tests/ex13_12_13_eas_sync_push_pg_e2e.rs)
  drives the [owner Provision command](src/exchange_backend/eas_provision.rs).
  An independent enrollment source binds the signed fingerprint to the device
  row, company, exact wire ID and enrollment and revocation generations.
  Recheck enrollment and stored state before and after commit. A matching
  negative policy ACK commits `block_policy` once through the
  [bound reducer](../../../sql/reducers/ex13_09_11_ics_eas.sql), advances the
  grant and retains the key floor. Return 403 without WBXML. A malformed or
  stale ACK cannot consume the offer. An unknown commit returns 503 and
  requires a fresh lookup. To reopen a blocked partnership, `replace_policy`
  requires live unrestricted `mam.write` authority, the current binding,
  grant generation and key, and a strictly newer policy version.
  Replacement preserves prior activation and the key floor. The next offer
  skips the unused final key of a superseded offer. Wipe ACKs require the
  generation of a committed delivery. The other Sync and push cases use
  test-host checkpoints, watches and MIME callbacks.

## Optional HTTP services

[RuntimeOptions.stage_b](src/stage_b.rs) starts empty. The stock executable
installs no providers. An embedding must opt in separately for each service.
The [five API operations](../../../contracts/edge/modules/stage-b.tsp) have
session-protected Edge registrations on the HTTP gateway. Admin operations
use its Admin budget. None belong to direct auth. Missing bindings return a
plain 404 for every verb before CSRF, authentication, body reads, method
discovery or SPA dispatch. Headers and query parameters cannot enable them.

- `with_erp` requires an enabled [ErpHttpRouter](../../crates/http-adapters/DOX.md#erp-http)
  and an [ErpHost](src/stage_b/erp.rs). Only the gateway root wildcard accepts
  `POST /erp/{reducer}`. Only the `erp_` reducer namespace is reserved so
  web pages such as `/erp/shell` retain their routes. The `/api` spelling stays
  closed. The router selects the reducer and owns 405 responses, including
  empty HEAD responses.
  POST requires direct human admission. Requests with `X-Device-Body-SHA256`
  are refused because proof verification can read the body before admission.
  The host supplies fresh evidence for the admitted user and selected contract
  using the request factory. The stock executable leaves all 44 reducers closed.
- `with_pdfset` binds a [PdfHost](src/stage_b/pdfset.rs) to F14
  `POST /api/pdfset/{space}/{node}/{version}`. PolicyGate requires `pdf`.
  The current entitlement reducer rejects that app, so production rollout
  remains blocked. The host supplies a revocable Drive snapshot and isolated
  runner. Strip only the API mount after admission. The [adapter](../../crates/http-adapters/DOX.md#pdfset-phase-a-1533)
  checks the member, tenant and binding before 405. Preserve `Allow: POST`
  and private no-sniff tile responses. Only Drive may publish an audited copy.
- `with_sidecar_admin` requires an enabled configuration for one positive
  domain, verified release inventory and a drained audit channel. F08 serves
  `GET /api/admin/domains/{domain}/sidecars` and GET or PUT on `/{app}`
  beneath it. [SidecarAdminRoute](../../crates/admin-adapters/DOX.md#sidecar-administration-1536-stage-b)
  owns CSRF, live `apps.manage`, domain reach and audit reservation before
  mutation. Qualification never starts an engine.
- `with_pst_import` binds [PstJobs](src/stage_b/pst.rs) to F05
  `POST /api/admin/mailboxes/{id}/pst-import/{job}`. Send a single JSON
  object up to 1 KiB. Only `dry_run` (default true) and `batch_size` (1 to 50,
  default 50) are accepted. Check direct admin authority, `users.create` and
  mailbox reach before opening an existing job. [run_batch](../../crates/admin-adapters/DOX.md#pst-import-batches-ex13-21-stage-b-1569)
  rechecks authority and reconciles the fresh inventory against trusted
  checkpoints. Return durable counts separately from preview estimates.

## Library preflight helpers

See [session and protocol checks](HOST_DETAILS.md#library-preflight-helpers).

## Verification

Run the setjoind library tests for `stage_b` and the `suite_misc` tests for
`route_ownership`, `unmatched_recorded` and `subtree_dispatch`. Include the
adapter tests for `erp_http_router`, `pdfset_sidecar`, `sidecar_admin` and `pst_import` with
disposable PostgreSQL. See [full verification](HOST_DETAILS.md#verification).

## HTTP and worker contracts

See [HTTP, protocol and worker ownership](HOST_DETAILS.md#http-and-worker-contracts).

## Catch-all mux and SPA (#416)

See [fallback behavior](HOST_DETAILS.md#catch-all-mux-and-spa-416).

## HTTPS runtime (#413)

See [listener startup and swap](HOST_DETAILS.md#https-runtime-413).

## Terminal shared admission (#406)

See [admission and refusals](HOST_DETAILS.md#terminal-shared-admission-406).

## Gateway configuration (#414)

See [configuration and reload](HOST_DETAILS.md#gateway-configuration-414).

## P06 unmounted isolated MAPI session building blocks

- `src/exchange_mapi_cookies.rs`: pure, zero-I/O, zero-allocation pre-auth cookie capture (`<= 4096` B, `<= 16` pairs, `<= 256` B selected fields, global case-insensitive duplicate rejection, canonical lowercase `/mapi/emsmdb` and `/mapi/nspi` classifier, canonical 43-byte base64url tokens, sensitive RFC 6265 `Set-Cookie` and `Max-Age=0` clearing builders, redacted `Debug`).
- `src/exchange_mapi_session.rs`: unmounted flat-arena session store (`4/user`, `32/tenant`, `128/proc`, `256` live non-recycling handles in `1..u32::MAX`, `64/96/96` = `256 KiB/ctx`, `32 MiB/proc`, `8` global ops, `8 MiB/op`, `64 MiB` global scratch incl. pre-allocated `OpStaging` and `768 KiB` proof permits), unified `Arc<OpReservationInner>` lifetime, shared `Arc<Mutex<TrialGateCore>>`, inclusive arrival overlap fence, length-delimited `CanonicalRequest` (SHA-256 + byte equality, SMTP local-part case preserved), forward wall-clock tightening, race-free wake timer, strict 8-ROP / 3-NSPI allowlists, mandatory `FixtureSpec`, `GuardedBody` (`Bytes::from_owner`), and `PendingHeaderFence` finalized at `src/router.rs` before Hyper sends headers.
- `src/exchange_backend.rs`: `TrialResourceBinding` requires audit-keyed `AppPool` (`has_audit_keys()`), non-empty `config_id`, and valid `FixtureSpec` (always `None` on stock `ProductionExchangeBackend::new`); `BoundedBody` normalizes device-proof frames without modifying `http_gate.rs` or `exchange_gateway.rs:302`.
- `src/exchange_backend/mapi_store/session_adapter.rs`: unmounted `route-tests` PG17 `IsolatedMapiExecutor` reusing read-only SQL queries under `setjoin_app` RLS.

## P07 isolated Exchange trial host and revocation watcher

- `src/exchange_trial_host.rs`: port-independent exclusive `TrialHostLock` (`std::fs::File::try_lock()`), dedicated bounded audit-keyed `setjoin_app` pool (`!trial.shares_pool(&core)`), separate `GroupResolver`, explicit refusal of `BoundProvider::Service`, subscribe-first 9-channel `ListenHub` revocation watcher (incl. V039 `exchange_authority_changed`), non-network `TrialControlHandle` (`Off -> Probing -> Active -> Draining -> Off`, handle drop triggers `Draining`, 30s drain timeout stays in failed `Draining` while Core HTTPS remains online).
- `src/exchange_backend.rs`: `AccountHost::discovery_policy()` dynamically advertises `mapi_http: true` only for the admitted `active_allowed` identity while `Active` (withdrawn on `Draining`/`Off`), keeping `ProductionExchangeBackend::published_protocols()` EWS-only.
