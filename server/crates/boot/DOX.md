# Server boot (#415)

The startup sequence in `src/` runs before local listeners or shared-effect
workers. A bare front door without a database retains its existing process contract.
`tests/recorded.rs` exercises the public startup path in a child process.
`tests/boot/process.py` checks each ordered log level and stable message, exit
status, storage operation, secret-file contents and mode, and database effects
against the startup rules below. The gateway's `tests/boot.rs` checks wiring.

Order: GeoIP ensure/validated open; request/worker/owner connection creation;
schema generation and ledger (exact compiled head for strict startup); S3 client
configuration validation; native-RLS catalogs; current/next monthly partitions;
crash recovery and optional admin report; WORM-aware bucket creation; stale
multipart cleanup; MinIO connectivity/health row; WORM policy; config.env;
security seed tripwire; connector secrets then named secrets in separate
transactions. No worker transfer flags select boot steps.

Credentials: `AppPool` handles schema/RLS, health/config/toggles. `WorkerPool` handles recovery and report transactions. The fixed `MonthlyPartitions` operation uses the optional owner DSN for
partition DDL (skipped when `DB_OWNER_DSN` is unset per DEPLOY-004 so runtime units
never attempt DDL as `setjoin_app`, #297); worker DSN for cross-tenant recovery/report.
No SET ROLE. Recovery and report call existing reducers. Config upgrades lock
candidate rows, authenticate all existing envelopes before writes, seal through
`setjoin-config-secret`, and apply the batch through a reducer. A failed batch rolls back.

## Switch registry admission

The unified server uses strict schema checks. Startup requires the compiled
registry digest and zero unknown keys in either database mode. Only a
non-strict diagnostic reader can tolerate drift in observe mode. SQL observe
remains available for audited inventory and cleanup. Check the
[locked package path](../pg/DOX.md#package-registry-checks) before an upgrade.

## Startup failures

Fatal boot refusals (#297) (DB pools, S3 init, partition ensure, startup
recovery, WORM init, toggle init, security seed tripwire, schema/RLS/config.env/EK01 errors)
all exit **1** (never 0). Stale multipart cleanup aborts only each stale upload's specific
`upload_id` without re-listing or aborting fresher concurrent uploads for the same key.
`create_monthly_partitions` keeps per-table isolation for known benign conditions
(`duplicate_table`, `lock_not_available`, `check_violation` on DEFAULT-backed parents) and
raises on non-benign DDL errors (such as `42501` insufficient privilege). `secrets::bootstrap`
preserves an active env `DB_ENCRYPTION_KEY` when generating `config.env`, and `upgrade::run`
uses the freshly generated key when `DB_ENCRYPTION_KEY` is unset so next-boot reloads succeed.
Non-fatal warnings (stale-upload listing/abort, MinIO ping, health recording, recovery-report
mail, GeoIP failures) still log and continue.

Verification: `cargo test --locked -p setjoin-boot --test recorded --
--test-threads=1`, gateway `--test suite_misc boot::`, and pgTAP
`boot_config_secret_apply.pg` / `startup_recovery.pg`; use the disposable DSNs
and `REQUIRE_DB=1`. The child process tests use Python 3, psql and OpenSSL.
The 58 inputs in `tests/boot/cases.json` cover per-stage faults, database effects, report mail,
credential tags, authenticated secret upgrades, repeated boots and GeoIP input
authority. `tests/process-lane.py --output OWNED_DIRECTORY [--resume]` builds
and serially runs the process checks in `tests/process-targets.json` with five disposable DSNs. Cargo metadata
identifies the standalone targets and consolidated suites. Each label runs
exactly its own listed cases. Use repeated `--only LABEL` flags for a subset.
Resume requires a complete pass for that exact selection. The
receipts bind both the `setjoind` host and the test executable, runtime fixtures, runner, test arguments,
toolchain and database. Output is uncaptured so skip markers remain visible.
Empty, ignored or skipped results fail the lane.

Fixture-only `BOOT_DECRYPT` observations open selected known
secrets after boot; no production path reads these probe flags. Random file
keys and timestamps are normalized; the secret fixture is restored per case.

## Host configuration

`HostConfig` owns the compiled defaults, optional `SETJOIN_CONFIG` YAML,
ordered environment overrides and subsystem validation. Use nested YAML maps for
settings. Literal dotted keys cannot override a nested setting. Gateway exposes the
same type as `configuration::Settings`. Only explicit settings and their
documented aliases flow into the startup environment. The host installs
these before creating the async runtime. Gateway reload validates a fresh
snapshot without modifying the environment.

Auth retains its own listener, signing and threat settings. It uses explicit
inputs so an omitted `LISTEN_ADDR` cannot inherit the gateway bind address.
Direct auth requires TLS off loopback. A co-located auth subsystem uses the
HTTP listener. Nodes serving without auth need no private signing keys.
Runtime database pools require separate app and worker credentials.

[Approval email](../domains/approvals/DOX.md#inputs-and-links) requires a
separate private `APPROVAL_LINK_SECRET` for verification and delivery.
Encode 32 independently generated random bytes as 64 lowercase hex digits
under every crypto profile. Blank, malformed, all-zero or reused JWT material
fails startup. Omission disables links. An explicit `approval-notify`
worker requires this key and a DNS `HOSTNAME` for HTTPS links. Install the
same value on the HTTP and worker hosts and restart both to rotate it.
Existing links then expire. Pending requests remain available in the app.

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
and calls `setjoin_schema::compare_ledger` on every ordered row before binding.
Missing, duplicate, unknown or undecodable versions fail even if the head matches.
All database-backed boots require the current owner-stamped ledger generation.
Startup reads the ledger without applying migrations or provisioning roles. `run()` delegates to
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
listener. Tests default to separate `DB_APP_DSN` and `DB_WORKER_DSN`
connections. `shared-owner-refused` verifies refusal of a shared request and
owner role (#547). `tests/recorded.rs` proves a distinct unprivileged `DB_OWNER_DSN` still boots
cleanly.
