# Directory sync (F02, #283)

`setjoin-directory-sync` depends only on foundation crates. The gateway adapter
`crates/admin-adapters/src/directory_sync.rs` binds typed requests to the domain.
Accept one bounded object with exact field names. Reject duplicate keys,
unknown properties on closed requests and nulls in required values.

## Slice ownership

All 31 F02 inventory entries belong to exactly one of four slices.

- **`ad-admin` (slice 1, this crate, 8 routes, ON):** `GET /admin/ad/config`,
  `GET /admin/ad/sync-log`, `GET /admin/ad/conflicts`,
  `POST /admin/ad/conflicts/{id}/resolve`, `POST /admin/ad/conflicts/resolve-all`,
  `GET|PUT /admin/ad/field-policy`, `POST /admin/ad/principal`.
- **`ad-runtime` (#381, 4 routes, ON):** `PUT /admin/ad/config`, `POST /admin/ad/test-connection`,
  `POST /admin/ad/sync`, `GET /admin/ad/health` and the `ad-sync` worker, moved together
  (see AD runtime below). The gateway resolves YAML/environment enablement at
  startup (#414). Disabled handlers still apply the route permissions.
- **`ldap-runtime` (#284/#380, 7 routes, ON):** all `/admin/ldap/*` routes
  (`GET|PUT config`, `GET sync-log`, `POST test-connection`, `GET preview`, `POST sync`,
  `GET health`) and the `ldap-sync` worker, moved together (see LDAP runtime below).
- **`scim` (#375, 12 routes, ON):** the root-pinned `/scim/v2/*` routes (see SCIM below).

## Address book segmentation

[`AbpSegment`](src/abp_segmentation.rs) evaluates a trusted snapshot in memory
(EX13-18 Stage A, #1566, refs #1548). No protocol handlers are wired in this stage.
Resolve the viewer's authenticated tenant and current policy assignment before
search, counts, paging or export. A resolution error must stop the operation.

Only visible members of the enabled tenant-local GAL qualify. Room, address
and offline lists additionally require membership in the selected enabled list.
Room lists admit only rooms. OPATH and literal country and custom attribute
filters can narrow membership. Check each OAB candidate against the trusted
publication's tenant, policy and book ID.

## Authority

Resolve permissions and domain scope from current `admin_role_assignments`
for signed administrators. Other tokens keep their signed claims. Reads
require `users.read`, `identity.write`, `access.policy_read` or
`access.policy_write`. Writes require `identity.write`. A permission denial
writes `console.denied` and returns a [problem](../../http-wire/DOX.md).
The host handles missing credentials and authority failures locally.
Domain scope 0 is global. Sync log is global-only (scoped admins get `[]`).

## Writes

Conflict resolution updates `sync_conflicts` (setting `resolved_by` to the actor) and
writes a core audit row (`ad_conflict_resolve` / `ad_conflict_resolve_all`) atomically in
one CTE statement. The affected row count selects 204 or 404
(#157). Field policy keeps `admin_can_reach_perm` as a pre-check and repeats it inside
the write statement (R3), records `set_by` on upsert, writes a core audit row
(`ad_field_policy_set` / `ad_field_policy_clear`) atomically, and answers 500 on write
failure (#157). `POST /admin/ad/principal` calls the existing `ad_principal_set` reducer
unchanged after reach and old-principal reads; its user-row lock, live permission recheck,
audit and `admin:alert` notify commit in the reducer. Unknown commit outcomes answer 503
without an operation ID.

## Response contracts

Config values: encrypted rows or `*_enc` keys show `[ENCRYPTED]`, JSON strings are
unwrapped, `null` becomes an empty string and other JSON keeps its jsonb text. Config
prefix reads escape SQL wildcards (`LIKE 'ad\_sync\_%' ESCAPE '\'`, `LIKE 'ldap\_sync\_%'
ESCAPE '\'`), excluding unrelated keys such as `enable_%_reset` (#159). Conflict list
orders by `detected_at DESC, id DESC` (#159). Sync-log `limit` requires `1..=200` when
supplied and `field-policy` `user_id` requires a positive `i64`; invalid or overflowing
values answer 400 (#159).

## Failure handling and checks

Configuration writes accept a single object up to 1 MiB. Other directory write
bodies are bounded at 8 MiB. A lost commit acknowledgement returns 503 without
an operation ID. Sync health distinguishes a missing log entry from failure to
load or decode the log or pending conflicts. A failed read returns 500 and
discards partial data. With no configured worker the status is `unknown`.

Use `suite_admin` with the `directory_sync::` and `scim::` filters for administrative
routes, scoped access, paging, audit, notification and absence of operation receipts. See the
LDAP and AD sections below for the network and scheduled worker tests.

## SCIM (#375)

The [SCIM adapter](../../admin-adapters/src/scim.rs) calls `src/scim/` for
wire objects, filters, patches and BZ-to-HTTP status mapping. Validate the
complete UTF-8 JSON document and preserve SCIM's own error format.
Registration depends on startup configuration. Enabled routes use the
`SCIM_RATE_LIMIT` bucket and reject verified member credentials at the
guest gate. Disabled paths fall back to the root mux.

Authentication uses indexed lookup: `Bearer ` prefix (case-sensitive), SHA-256 hex lookup via
`scim_token_lookup` (`token_lookup_hash`) then bcrypt verify (`#758` retired the unindexed
`scim_list_active_tokens` full-table scan fallback); a lookup miss or wrong secret returns `401`.
Usage is recorded asynchronously. Order: auth, then Content-Type (non-GET/DELETE
need `application/scim+json` or `application/json`), then the handler. Source id and
generation come only from the token row; every read filters `source_id` and every write
passes the fence to the existing reducers (`identity_source_scim_apply`,
`scim_upsert_group`, `scim_apply_group_members`, `scim_remove_group_members`,
`scim_delete_group`). The session check uses the request pool. SCIM token lookups,
user and group reads and reducers use the worker pool. Group creation upserts
the group and replaces its members in one statement.

Return a SCIM 500 error for a failed user, group or membership read or a
malformed row. Only a successful lookup with no match can produce a 404.
An empty membership list requires a successful read of zero members.

Welcome mail (POST /Users) and session revocation (`POST $SCIM_AUTHSERVER_URL/auth/scim/disable`
with `INTERNAL_API_KEY`, default URL `http://localhost:8443`) are spawned after the
response. Both are best effort. Welcome mail uses the `deliver` reducer.

The SCIM implementation includes the corrections in #172.
Empty list pages always marshal `"Resources":[]`; invalid or foreign `syncToken`
values return `400 invalidValue`; invalid boolean/integer filter values and
`co`/`sw` on `active`/`id` return `400 invalidFilter`; `replace` with `"value":null`
and no path returns `400 invalidValue` (never deactivating users); `POST /Users`
with `active:false` provisions a disabled account (`201`) without sending welcome
mail; `PATCH /Users` revokes sessions only when `active` is explicitly set to
`false`; `GET /Groups/{id}` returns the canonical numeric group id; `PATCH /Groups/{id}`
validates all operations up front and executes them atomically in one transaction.
Remaining limits: a body over 1 MiB is `413` only when the first JSON value is
incomplete at the cap (`Connection: close`); duplicate JSON keys that differ only
by case apply in sorted key order.

Run the SCIM cases with an isolated database and the lane database wrapper.

## LDAP runtime (#380)

The LDAP client uses ldap3 and the shared `setjoin-tls` configuration with platform
roots and `SSL_CERT_FILE`. Require LDAPS or STARTTLS before binding and reject empty
passwords. Filters use RFC 4515 escaping. The worker performs dry runs, previews
and legacy email-based sync. Setting `ldap_sync_subject_attribute` selects the
identity-source inbox and immutable subjects. A stored checkpoint must be an
object with just one string field, `modifyTimestamp`. Validate it before searching.
Worker writes use fixed statements or reducers. `apply_user_update` writes columns
in deterministic order and `provision_account` supplies account defaults.

`LdapRuntime::reload` reads current settings on each request and tick. A missing
configuration yields 503 for operations that require a running worker. A preview
defaults to 25 rows. An explicit limit must be a positive i64 or the request
returns 400 without a directory search.

`PUT config` validates `ldap_sync_enabled`, `ldap_sync_tls`, `ldap_sync_user_filter`, and
`ldap_sync_subject_attribute` up front (400 with zero rows persisted, #179), seals `*_enc`
keys with `setjoin-config-secret` (the `[ENCRYPTED]` echo preserves the stored secret, an
absent one is `500 failed to save LDAP config`), upserts all keys in one
statement, reloads and wakes the loop once (coalesced `Notify`, #179).
`DryRun(5)` (test-connection) issues a single bounded paged search (`size=5`, `sizeLimit=5`)
and stops at the sample limit instead of paging the full directory (#179). Search failures are
classified distinctly (`ConnClass::Search`) from network errors (#179).

`RUST_WORKERS_ON=ldap-sync` starts LDAP sync on `DB_WORKER_DSN`.
Process-local state is derived from the
database, so routes work with or without the Rust worker; run routes and worker together.

Address normalization uses mailparse. LDAP attributes must decode as UTF-8.
The client parses the canonical filter again at search time. The worker coalesces
configuration changes into a single wakeup.

Run `cargo test -p setjoind --test ldap_runtime -- --test-threads=1` with an
isolated database. The tests use a loopback peer and the test CA under
`tests/conformance/directory-sync/ldap-fixture/`. Each HTTP request and worker
cycle has independent assertions for directory operations, configuration,
accounts, audit events, cursors and database effects.

## Exchange proxy addresses

[Stage A (#1554)](src/proxy_addresses.rs) works on caller-supplied snapshots
without changing AD sync or delivery. Use `LegacyExchangeDnResolver::build` to
reject conflicting claims before import. For existing data, `from_snapshot`
keeps disputed current and historical X500 names ambiguous within their tenant.
Lookups require a positive tenant ID. Replies require one owner and its
current primary SMTP address.

The IMCEAEX codec follows [MS-OXCMAIL] §2.1.3.1.2 and matches the
[LDAP codec](../../protocols/ldap/src/proxy_address_resolver.rs). A slash
becomes `_`, `=` stays literal and special bytes use `+HH` escapes, including
`+5F` for `_` and `+2B` for `+`. Decoding accepts either hex case and rejects
noncanonical escapes, controls and non-ASCII bytes. An `SMTP:IMCEAEX-` primary
is invalid. A secondary `smtp:IMCEAEX-` contributes its decoded X500 name to
duplicate checks and tenant-scoped resolution even when its local part exceeds
64 bytes. The entire address must fit in 254 bytes.

## AD runtime (#381)

Module `src/ad/` (`client`, `config`, `runtime`) over the shared `ldap::normalized` pipeline, plus
`observers`. `client`: `AdClient` (Go `NewClient`: `ad_sync_ldap_host` or DNS SRV
`_ldap._tcp.<domain>` through the `SrvResolver` trait, always `host:636` over implicit TLS,
first reachable server wins, base DN `DC=a,DC=b` from the domain), `search_users` (filter
`(&(&(objectClass=user)(objectCategory=person))(uSNChanged>=N))`, page 500, time limit 30,
`objectGUID` rendered as Go's mixed-endian text, `guid_from_string` inverse + RFC 4515 binary
filter escape, `find_user_dn_by_guid` fail-closed lookup, `change_password` verified LDAPS
old-password proof bind + RFC 3062 `PasswordModify` for `#301`, `Sscanf("%d")` semantics for
`userAccountControl` (unparsable is an error) and `uSNChanged` (unparsable skips the entry),
manager GUID lookups in chunks of 100). `config`: shared `EnvConfig`, `enabled_from_env`,
`escape_like_prefix`, `decrypt_env_password`, `decode_prefixed_rows`, `resolve_ad_config`,
`AdPasswordWriteback`, and on-demand `AdWriteback` (`#301`, shared by gateway `AdRuntime`/`LdapRuntime`
and `setjoin-auth`/`setjoind`). `SystemResolver` is hickory-resolver on
`/etc/resolv.conf`; `NameServerResolver` asks one server (tests).

All AD jobs use the identity source `legacy:ad` and the shared worker adapter in
`directory_sync_workers/ldap_normalized.rs`. Only an absent checkpoint starts at zero
implicitly. Stored checkpoints contain exactly one field `{"usn":"<n>"}` where `n`
is the canonical nonnegative decimal spelling of an i64. Reject other shapes before
fetching entries. Reject duplicate subjects before `identity_source_batch_begin`.
A paused or leased source reports a skip with duration. The worker pool
(`DB_WORKER_DSN`) owns the source lease and submits changes through reducers.

State: nothing cached. `AdRuntime::reload` runs on demand (no stale worker cache and SRV retried
per request/tick): not enabled means no worker; no `ad_sync_` rows (matched literally with
`LIKE 'ad\_sync\_%' ESCAPE '\'`, #159/#183) falls back to `AD_SYNC_*` env vars with
`AD_SYNC_PASSWORD_ENC` decrypted via `ConfigSecretCodec` when sealed as `EK01` (fail-closed if
undecryptable, #183); a row set without `ad_sync_domain` means no worker; discovery failure means
no worker plus an error (`PUT config` answers `500 saved AD config but could not activate it`).
Unparsable `uSNChanged` (logged and skipped) and `userAccountControl` (logged fail-closed error)
include the entry DN (#183). Enabled is Go's resolved `feature.ad_sync`, which pins to
`ad.sync_enabled` (env `AD_SYNC_ENABLED`) so the database toggle never matters.
The gateway resolves YAML/environment before wiring it (#414), and keeps disabled
handlers native; their worker is absent, as in Go.

AD configuration uses the shared `ldap::admin::put_config` with `Kind::Ad`
and description `AD sync config`. Health uses `health_for(.., "ad")`.

`RUST_WORKERS_ON` accepts `ad-sync`, `ad-toggle-observer`, `identity-toggle-observer`
and `identity-metrics`. AD sync and its toggle observer need `AD_SYNC_ENABLED=true`
and `DB_DSN`.
`ad-sync` runs `AdRuntime::run_until` (reload, cycle, wait the interval, wake on config
save or observer). The observers listen on `config_changed` over `DB_DIRECT_DSN`
(`observers::run_observer`; Go's keys: reload hints, `feature.ad_sync`,
`feature.identity_model_v2`, `identity.source.<id>`); the AD one wakes the AD loop, the
identity one signals the `Notify` the catalog runtime waits on (see Catalog runtime below; with
`identity-source-runtime` also Rust's, `identity-toggle-observer` is safe to switch off in Go).
`identity-metrics` is computed on every `/metrics` scrape by the
static surface, so it has no task.

Order SRV targets by priority and weight. Retry discovery on each request and tick.

Run `cargo test -p setjoind --test suite_serial_platform -- ad_runtime:: --test-threads=1`
with an isolated PostgreSQL database and permission to bind `127.0.0.1:636`.
The tests exercise the gateway and scheduled worker using a loopback LDAPS peer
and an ephemeral DNS SRV service. They check every request, operation sequence,
account, link, quarantine, log, audit, configuration and committed cursor.
Use the lane database wrapper to isolate the shared AD source and configuration.

## Gateway configuration (#414)

The executable resolves `SETJOIN_CONFIG` before building AD/LDAP/SCIM adapters.
SCIM registration and AD enablement are boot settings. AD handlers stay registered when disabled. On-demand LDAP clients read stored `ldap_sync_*` settings. Config reload leaves running workers in place.

## Security fix: field policy read needs reach (#510, #376)

The AD field policy checks scope on both the route and the SQL operation.
An out-of-scope user gets 403. Conflict listing and resolution use
`admin_can_reach_perm`. #157 surfaces write errors and records `set_by`,
`resolved_by` and core audit rows. See `bins/setjoind/tests/secfix4.rs`.

SCIM group member writes use the worker connection for `scim_apply_group_members`
and `scim_remove_group_members` (#390, owner-approved 2026-11-05).

## Field policy route permissions (#529, owner-approved 2026-11-06)

`GET /admin/ad/field-policy` checks the Auth console read permissions and `PUT`
requires `identity.write`. The reducers `field_policy_upsert` and `field_policy_delete`
repeat the check. See `field_policy_reach_uses_the_route_permission`.

See [catalog worker lifecycle and verification](CATALOG.md) for identity sources (#400).
