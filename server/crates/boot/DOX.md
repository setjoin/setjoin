# Server boot (#415)

Owning implementation: `src/`; process/seed oracle: `tests/recorded.rs` and
`tests/oracle/`; gateway wiring is checked by its `tests/boot.rs`.
The complete sequence is integrated; the immutable fault/effect matrix qualifies
each stage separately. The boot runs before local listeners or shared-effect workers.
The bare front door without a database retains its existing process contract.

Frozen authority is `mailserver/cmd/mailserverd/main.go`,
`internal/startup/`, `internal/geoip/`, and
`internal/admin/config_store.go`. Compare log **level and stable message**, exit
status, storage operations, secret-file shape/mode, and normalized SQL effects.
Random keys, timestamps, and backend-specific error details are not goldens.

Order: GeoIP ensure/validated open; request/worker/owner connection creation;
schema version (compiled migration catalog, newer databases allowed); S3 client
configuration validation; native-RLS catalogs; current/next monthly partitions;
crash recovery and optional admin report; WORM-aware bucket creation; stale
multipart cleanup; MinIO connectivity/health row; WORM policy; config.env;
security seed tripwire; connector secrets then named secrets in separate
transactions. No worker transfer flags select boot steps.

Credentials: `AppPool` handles schema/RLS, health/config/toggles. `WorkerPool` handles recovery and report transactions. The fixed `MonthlyPartitions` operation uses the optional owner DSN for
partition DDL (skipped when `DB_OWNER_DSN` is unset per DEPLOY-004 so runtime units
never attempt DDL as `setjoin_app`, #297); worker DSN for cross-tenant recovery/report.
No SET ROLE. Recovery and report call existing reducers. Config upgrades lock Go's
candidate rows, authenticate all existing envelopes before writes, seal through
`setjoin-config-secret`, and apply the batch through a reducer. A failed batch rolls back.

Post-Go fixes (#297): fatal boot refusals (DB pools, S3 init, partition ensure, startup
recovery, WORM init, toggle init, security seed tripwire, schema/RLS/config.env/EK01 errors)
all exit **1** (never 0). Stale multipart cleanup aborts only each stale upload's specific
`upload_id` without re-listing or aborting fresher concurrent uploads for the same key.
`create_monthly_partitions` keeps per-table isolation for known benign conditions
(`duplicate_table`, `lock_not_available`, `check_violation` on DEFAULT-backed parents) and
raises on non-benign DDL errors (such as `42501` insufficient privilege). `secrets::bootstrap`
preserves an active env `DB_ENCRYPTION_KEY` when generating `config.env`, and `upgrade::run`
uses the freshly generated key when `DB_ENCRYPTION_KEY` is unset so next-boot reloads succeed.
Non-fatal warnings (stale-upload listing/abort, MinIO ping, health recording, recovery-report
mail, GeoIP failures) still log and continue. `tests/oracle/oracle.py` keeps immutable
`goldens.json` intact while strictly asserting `#297` post-Go contracts.

Verification: `cargo test --locked -p setjoin-boot --test recorded --
--test-threads=1`, gateway `--test suite_misc boot::`, and pgTAP
`boot_config_secret_apply.pg` / `startup_recovery.pg`; use the disposable DSNs
and `REQUIRE_DB=1`. Replay requires Python 3 and psql; Go is never replayed.
The 58 recorded cases cover per-stage faults, database effects, report mail,
credential tags, authenticated secret upgrades, repeated boots and GeoIP input
authority. `tests/process-lane.py --output OWNED_DIRECTORY [--resume]` builds
and serially runs the process checks in `tests/process-targets.json` with five disposable DSNs. Cargo metadata
identifies the standalone targets and consolidated suites. Each label runs
exactly its own listed cases. Use repeated `--only LABEL` flags for a subset.
Resume requires a complete pass for that exact selection. The
receipts bind both the `setjoind` host and the test executable, runtime fixtures, runner, test arguments,
toolchain and database. Output is uncaptured so skip markers remain visible.
No ignored/zero-test/DB-SKIP/GOLDEN-SKIP result counts as passing evidence.

Recording: `tests/oracle/build-recorder.sh NEW_DIRECTORY` builds the frozen-Go
adapter in the CI image (optional `BOOT_GO_CACHE` retains its build cache).
`tests/oracle/record.sh RECORDER NEW_JSON [--case ID]` captures real process
exit/logs, SQL effects and S3 operations. `append.py NEW_JSON` only appends new
cases and refuses changing any existing golden. `go_source`/`recordings` retain
source provenance, including adapter/case/harness SHA-256 per recording.
Fixture-only `BOOT_DECRYPT` observations open selected known
secrets after boot; no production path reads these probe flags. Random file
keys and timestamps are normalized; the secret fixture is restored per case.

## Host configuration

`HostConfig` owns the compiled defaults, optional `SETJOIN_CONFIG` YAML,
ordered environment overrides and subsystem validation. Gateway exposes the
same type as `configuration::Settings`. Only explicit settings and their
documented aliases flow into the startup environment. The host installs
these before creating the async runtime. Gateway reload validates a fresh
snapshot without modifying the environment.

Auth retains its own listener, signing and threat settings. It uses explicit
inputs so an omitted `LISTEN_ADDR` cannot inherit the gateway bind address.
Direct auth requires TLS off loopback. A co-located auth subsystem uses the
HTTP listener. Nodes serving without auth need no private signing keys.
Runtime database pools require separate app and worker credentials.

## Private auth paths

`AuthPath::classify` receives the URI path without its query. It decodes
percent escapes, processes dot segments, collapses slashes and checks the
optional API mount and reserved names case-insensitively. Only the original
URI is dispatched. The public gateway and in-process authority deny
SCIM disable, agent token minting and auth reload before forwarding.
Malformed paths cannot reach the auth transport.

Direct auth retains its exact registrations and internal-key check. On
the gateway, `POST /admin/reload` redirects with status 308 to the privileged
`/api/admin/reload` operation and preserves the query. See the
[gateway contract](../../bins/setjoind/DOX.md#gateway-configuration-414).

## Notification intent drain

`notify_drain::NotifyIntentDrain` deletes up to 500 ordered intent rows and emits each channel/payload pair once, in first-seen order, in the same worker-role transaction. Locked rows remain available to another pass. Both schedules immediately redrain a full batch and skip missed ticks.

Standalone auth polls immediately and never prunes. Shutdown stops awaiting pool acquisition or the active batch query. For an active query it sends `ROLLBACK` on that connection, which PostgreSQL processes once the blocked statement completes or hits its statement timeout. An already-started commit finishes.

Gateway and unified hosts start polling after 50 ms and run a bounded 24-hour prune every 300 s. Shutdown waits for an active prune. Verification uses the gateway `suite_serial_drain` notification cases and the boot unreachable-pool regression.

## Subsystem-gated preflight & strict schema (#543)

`subsystems::Subsystems` (`http`, `auth`, `protocols`, `workers`; `ALL`, `NONE`,
`parse("--subsystems=...")`) parameterizes `run_for_subsystems(subsystems,
strict_schema)`: `secrets::bootstrap` runs only when `subsystems.auth` is set,
partition ensure and `startup_recovery()` run only when `subsystems.workers` is
set, S3/WORM checks run only when `subsystems.workers || subsystems.http`, and
`strict_schema == true` refuses both behind and ahead schema versions
(`actual != expected`) before any listener binds. `run()` delegates to
`(Subsystems::ALL, false)` for backward compatibility.

## Wave 1.9 Release N+1 fail-closed posture (#547)

`setjoin_boot::run()` returns `Result<BootPosture, Refusal>` and
unconditionally enforces `EnforcementMode::FailClosedReleaseNPlus1` with zero
bypass flags (`run_with_mode` and `WarnReleaseN` are removed from production
entrypoints, guarded by `scripts/guards/check-rls-fail-closed.sh`). It passes the
effective `worker_dsn` (so omitting `DB_WORKER_DSN` fails closed loudly instead
of reusing `DB_DSN`) and `raw_owner_dsn.as_deref()` (so production units
intentionally omitting `DB_OWNER_DSN` per DEPLOY-004 succeed while an
explicitly shared `DB_OWNER_DSN` fails closed). Any finding from
`RlsPreflightReport::fail_closed_errors(false)` — superuser/`BYPASSRLS` runtime
`DB_DSN`, direct or `pg_has_role(..., 'MEMBER')` ownership of any `FORCE RLS`
table, shared app/worker or app/owner roles (including username-less DSNs),
policy tables missing `ENABLE` or `FORCE ROW LEVEL SECURITY`, PG
`CVE-2026-14666` (`< 17.11` or `18.0–18.5`), or drifted roles / ARCH-018 scope
helpers — logs `ERROR` and refuses boot with exit `1` before binding any
listener. `tests/oracle/oracle.py` defaults Rust replay to `DB_APP_DSN` +
`DB_WORKER_DSN`, normalizes the documented Release N+1 INFO-event divergence
against immutable frozen-Go `goldens.json`, and asserts the documented `#547`
refusal divergence on `partition-ddl-denied-go-warns` (whose companion test in
`tests/recorded.rs` proves a distinct unprivileged `DB_OWNER_DSN` still boots
cleanly).
