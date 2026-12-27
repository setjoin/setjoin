# setjoind

The unified Rust host owns listener lifetime and dispatch. See the [workspace](../../DOX.md)
and the [prior detailed subsystem and test catalog](https://github.com/setjoin/setjoin/blob/29d3a9f124bb725e2731193feb64cfc5e676a218/server/bins/setjoind/DOX.md)
for historical qualification. The Exchange startup contract below supersedes that revision.

## Contract

`--subsystems` overrides `SETJOIND_SUBSYSTEMS`. Choose `all` (default) or a subset
of `http,auth,protocols,workers`. Invalid arguments exit 2. Startup refusals exit 1.
Unified HTTP uses the in-process [auth service](../auth/DOX.md). Split HTTP uses
remote verification and never loads private signing keys.

Validate schema and pool roles before serving. [Activation](src/activation.rs)
checks inherited descriptors against the selected subsystems. Packaged activation
requires the exact PID, count, names and endpoints declared by `SETJOIND_SOCKET_*`,
including HTTP. See [handoff](../../../deploy/DOX.md#socket-identity-during-package-upgrades-778).
Keep listeners idle and tasks deferred through preflight and binds. Failure cancels
the host without `READY=1`. Register signals before readiness. SIGINT or SIGTERM
starts one 30-second drain with `STOPPING=1`. Settle listeners, workers and extra
tasks concurrently, closing the shared ListenHub last.

## Exchange HTTP

[Runtime startup](src/runtime/mod.rs) calls
[ExchangeRuntimeBoot::prepare](src/exchange_runtime_boot.rs) after TLS setup
and before serving. `SETJOIN_EXCHANGE_PROTOCOLS` overrides
`RuntimeOptions.exchange_protocols` once. Unset with default options leaves all
six surfaces off, adds no TLS or service requirements and leaves ordinary HTTPS
intact. Empty, unknown, duplicate or non-UTF-8 settings fail startup.

Use comma-separated `autodiscover`, `ews` and `mapi_http`. The parser also accepts
`eas`, `oab`, `drive_git` and standalone `all`. Preflight rejects any selection
requiring full-request dispatch, including mixed lists. Every enabled selection
requires HTTP, activated HTTPS, a loaded TLS frontend, an auth authority and
a concrete [ExchangeBackend](src/exchange_service_host.rs) supplied through
`RuntimeOptions.exchange_backend`. A provider alone cannot satisfy this check.
The stock executable supplies no backend, so leave the setting unset.

Only the HTTPS gateway copy receives flags and the service provider. Disabled
paths return 404 even with a website or forwarded HTTPS scheme. The gateway
strips cookies and requires one explicit Authorization credential. Bind live
grants to the actor, resource and generation for each
[request](../../crates/http-adapters/DOX.md#exchange-requests).

[GET /api/admin/exchange-protocols](src/exchange_protocols_admin_http.rs)
requires a signed administrator, a live global `reports.read` or `mail.security`
grant and exactly one matching refresh generation with verified
[access JTI](../auth/DOX.md#listener-and-token-checks). Other methods receive
405 and `Allow: GET`. The report uses the receiving listener's flags. Disabled
surfaces skip probes. `ServiceBackend::with_health_probe` reads current evidence
from the dispatch backend per enabled surface after authorization. Return
`Unavailable` for missing, stale or unbound evidence. These cases, including
`ServiceBackend::new` without a probe and an expired host, map to `unknown`.
Only explicit probe results produce `healthy` or `unhealthy`.

## Library preflight helpers

`admission_http_adapter::evaluate_jmap_http_request` still requires caller
integration with verified evidence and persistent guards.

## HTTPS runtime (#413)

The `https` descriptor requires HTTP, `RUST_WORKERS_ON=http-tls` and a configured
certificate pair. TLS 1.2/1.3 uses ALPN. HTTP and HTTPS share connection limits,
TLS worker supervision and the drain deadline. See [TLS startup](src/tls_runtime.rs).

## Gateway configuration (#414)

[Host configuration](../../crates/boot/DOX.md#host-configuration) applies defaults,
nested YAML and environment overrides. SIGHUP and `POST /api/admin/reload`
refresh validated settings and trusted proxies. Exchange flags require restart.

## HTTP and worker contracts

[Route construction](src/runtime/routes.rs) binds [HTTP](../../crates/http-adapters/DOX.md)
and [admin](../../crates/admin-adapters/DOX.md) adapters to request capabilities.
[Supervised jobs](../../crates/worker-adapters/DOX.md) use the worker pool.
Keep direct connections for LISTEN and owner credentials out of runtime.

[Exchange assessment](../../crates/domains/mailboxes/RUNNER_EXCHANGE.md#exchange-replacement-294)
runs independently of the protocol flags. The deletion worker requires explicit
`exchange-assessment-deletion` selection, the worker credential, S3 and the
evidence signing key (`CONTINUITY_SIGNING_KEY_FILE`, `CONTINUITY_SIGNING_KEY_ID`).

## Terminal shared admission (#406)

Apply CSRF before budgets and authentication. Preserve [policy admission](runtime-access.DOX.md),
guest restrictions, protocol challenges and the shared membership resolver.

## Catch-all mux and SPA (#416)

Resolve [Edge ownership](../../crates/edge-contract/DOX.md) before adapter
predicates. Install the website fallback last. Preserve API and family denials.

## Verification

Run from `server/` for boot refusals, health, drain and protocol dispatch.

```sh
cargo test --locked -p setjoind --lib -- exchange_ runtime::tests
cargo test --locked -p setjoind --test exchange_protocol_mount
```

On disposable PostgreSQL
with `REQUIRE_DB=1`, run [route ownership](tests/route_ownership.rs),
`in_process_boot`, `rule_replay` and `rule_rescue` in `suite_misc`, plus
`suite_admin` for approval races and `suite_serial_tls` for listener lifecycle.
See the [full lane](../../DOX.md#parallel-full-lane-550).
