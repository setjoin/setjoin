# PostgreSQL infrastructure

`workers::DirectListener::listen`/`unlisten` (#318) add/remove validated channels
on one direct-DSN connection for the shared push dispatcher. Drop aborts its
owned driver, including when a socket/hub is cancelled; `close` joins it.
`connect_guarded` polls the connection under the SSO cache's write lock.
On EOF or error it evicts trust before releasing that lock. Cancelling the
driver also evicts trust, independently of queued notifications.

`AppPool::run_user_read_pipelined` (#318) serves mailbox-less user domains:
`BEGIN READ ONLY`, transaction-local `app.current_user_id` from a verified
`ActorId`, one admitted SELECT, COMMIT. It never invents a mailbox, sets a role
or pools a failed transaction. Family SQL retains its authenticated user WHERE.
`audit_app_blocked` writes an independent best-effort app-denial audit through
one `audit_write` statement; the actor comes only from verified authentication.

The request executor's contract remains in `src/lib.rs`. `operator` (#354)
provides standalone local CLI connections whose authority is the configured
operator credential. It never impersonates an HTTP user or changes role.
Statements bind parameters over the unnamed protocol, including on DB_DSN.
Schema changes require a direct `DB_OWNER_DSN`. The authenticated session
and current user must both be `setjoin_owner` on the expected database.
`OperatorConnection::lock_schema` takes advisory lock `(21322, 21840)` once,
before ledger selection. `LockedSchema` checks the PID, login, database and
lock through inspection, migration, provisioning and verification. Dropping
the handle aborts the connection driver. After a connection loss or unknown
commit, acquire a new lock and reconcile the complete ledger and evidence.

Owner reads and writes verify the schema generation and complete ordered ledger.
`apply_batch` admits only a pending prefix and rechecks it under the ledger table
lock. For signed steps, it checks expiry before each step and writes the release,
canonical filename and raw SQL digest to `schema_migration_evidence` in the DDL
transaction. Signed initial installation records V001 evidence with the baseline.
Even a current target requires grant repair and verification. Provisioning checks
exactly the owner, app and worker roles.
The cluster pass grants `setjoin_owner` SET on the Drive protection and
three SMTP parameters needed for function DDL. Before a V035 upgrade,
follow the [existing-cluster procedure](../../../docs/guides/UPGRADE.md#function-settings-before-v036).
The owner pass cannot grant cluster privileges and reports missing SMTP
settings with SQLSTATE `42501`.

The transient schema CREATE grant for ARCH-018 repair ends before the
database-local pass. That pass brackets each new transfer, including the
antiphish materialized view, and reapplies the [V036 matrix](../../../sql/DOX.md#mail-integrity-and-upgrade-v036)
after the broad grants. The owner pass checks for unexpected grantees,
grant options and PUBLIC execution before those grants. A failed repair
rolls back the whole pass. Source inspection permits repair of ordinary
app and worker grants. Both source and target inspection check the IMAP
APPEND header column against the installed ledger. V035 requires absence.
V036 requires nullable text without a default or uniqueness on the parent
and all its partitions. V037 also requires the paired
[IMAP date fields](../../../sql/DOX.md#imap-internal-dates-v037) and
their constraint throughout the partition tree. V036 and V037 each require
their matching COPY body. Both inspection modes read catalogs only.
Target verification compares all direct EXECUTE
grants, including each worker definer's explicit `setjoin_owner` grant.
For [EAS](../../../sql/DOX.md#provision-and-remote-wipe), check the immutable
wipe evidence, application read policy, trigger bindings and new enrollment
constraints. Both application writers use worker definers. Only the worker
can invoke their shared transition directly. Provisioning rejects stale
enrollment, retention and recovery bodies and never reconstructs historical
keys. The Email/recover and VANISHED invokers retain both callers. Check
their installed bodies and argument defaults together.
For [ERP allocation](../../../sql/erp.DOX.md#v036-allocation-and-migration),
verify the partial unique invoice index, the full FK index, the independent
external-reference constraint and both migration triggers. Provisioning
also checks the SMTP owner and delegated wrappers, routing plan and
extended send overload against the embedded definitions.
The Drive check verifies forced RLS and both trigger bindings, including
the exact policy columns and condition. Keep app execution for the existing
refcount trigger and deny it for the policy trigger. Verification also
checks definer ownership, search path, UTC and the function-local
SMTP dispatch, vacation and moderation replay settings. Both queue ID
defaults must use the same permanent, non-cycling sequence owned by the
cold queue. The next value must exceed the highest ID in either heap.
The checkpoint table must retain worker-only grants, forced RLS, zero
policies and a restrictive FK. Extra table or column grantees and disabled,
conditional, column-limited or misdirected queue guards block admission.

Run `cargo test --locked -p setjoin-pg --features operator --test suite_misc rls_preflight`
with a disposable `TEST_DB_DSN` and a matching direct `TEST_OWNER_DSN`.
Without the latter the test serializes temporary access to a dormant,
passwordless owner and restores it on exit.

`LockedSchema::backup_upgrade_input` returns JSON text from the owner-only
invoker. The flat object has the live installation, timeline
and schema, and the newest matching registration fields. A null `recoverySetId`
means no registration. Verify the source release, status, lifetime and signed
bytes independently. Never fall back to older evidence on refusal.

SCIM/S/MIME/push/sources use only `DB_DSN`.

This operator adapter is for trusted local operators only; request handlers use
authenticated scoped executors. The explicitly authorized compliance snapshot
below uses the separate worker adapter. Push device resolution sets its encryption key transaction-locally, filters the
selected user and revoked rows in the SELECT, and commits before outbound I/O.
SCIM/bootstrap invoke existing reducers; S/MIME uses separate one-statement
autocommit writes (a later default failure does not roll back the upsert).
No session GUC persists beyond
an operator command. Driver tasks are aborted when a connection is dropped.

## Package registry checks

The schema owner reads the installed registry under the existing database lock.
Both observe and enforce require a single valid state and no unknown switch rows.
[Package inspection](../../bins/mailctl/DOX.md#package-verification-and-schema-handoff-778)
compares the installed digest to the authenticated source or a reconciled newer
ledger. Target verification requires the compiled digest. A failed read or
comparison stops admission. Correct registry drift before retrying.

## Existing executor and worker contract

All pooled and direct connections append `-c TimeZone=UTC` to the DSN startup
options so PostgreSQL serializes `timestamptz` in UTC, including in JSON.
PgBouncer tracks `TimeZone` across transactions by default.

  - `crates/pg` (`setjoin-pg`, #213, updated `#758`) — scoped PostgreSQL executor
    (`tokio-postgres` 0.7.18 + `SetjoinPool`/`deadpool`; `deadpool-postgres` retired in `#758`): one transaction
    per command; `set_config('app.current_mailbox_id', $1, true)` from
    `MailboxAuthContext` only; unnamed
    statements (`query_typed_raw`) and simple-protocol BEGIN/COMMIT/ROLLBACK;
    refuses `SET`/`set_config`/transaction control; outcome is the
    `setjoin-db` lifecycle observation, `Unknown` never success and its
    connection discarded. `AppPool::run_mailbox_read_pipelined` runs one admitted
    SELECT in a `BEGIN READ ONLY` transaction scoped to a verified mailbox. `Timeouts` (pool wait,
    create, statement; `SET LOCAL statement_timeout` sent by the executor)
    bound every wait on a stalled database (`from_dsn`/`new` use
    `Timeouts::resolved()`: the defaults, widened only when
    `SETJOIN_PG_DEADLINE_MS` 1..=120000 is set). A read dropped mid-flight is
    discarded, never pooled. Crate docs (`src/lib.rs`) are the contract.
    Capability-backed writes commit business rows, audit and notification
    together. Use a unique operation ID for each command attempt.
    Large storage inventories and chat exports stream SELECT results through
    `WorkerTx::query_stream`. The stream borrows the transaction through the last row
    and reports database errors after previously delivered rows.
    Background workers use the feature-gated `WorkerPool` on `DB_WORKER_DSN`.
    `WorkerTx` applies audit keys transaction-locally. SMTP's single-statement
    operations use the pooled unnamed protocol. A migration job holds its
    session advisory lock on a dedicated worker backend. `workers::DirectListener`
    takes the separate direct DSN for LISTEN.

After [SMTP submission reservation](../protocols/smtp/DOX.md#v036-submission-reservation-and-ews-evidence),
`WorkerTx::set_smtp_submission_verified` hands the restored run versions to
one dispatch on that same worker transaction. It requires a fresh reservation
and refuses read-only transactions or a second pending proof. The fixed setting
uses transaction-local scope. Caller SQL cannot set it. The
[single-connection tests](tests/db_scope.rs) check both commit and rollback.

[Inbound SMTP routing](../protocols/smtp/src/delivery.rs) calls
`WorkerTx::disable_smtp_route_jit` only when direct lookup needs expansion.
The method refuses read-only transactions. It sets `jit` to `off` for the
rest of the worker write transaction, including later checks and delivery
reducers. Repeated calls leave JIT off. Commit and rollback restore the
session setting. Caller SQL still cannot use `SET` or `set_config`.

## Disaster recovery (#355)

The operator restore connection accepts the already separated password in driver
configuration. Its schema reset holds an ACCESS EXCLUSIVE lock on users, rechecks
zero users and replaces public in one transaction. This DDL
surface is local-owner-only; HTTP callers cannot invoke it. No user authority is
inferred from a request or from the archive. Archive ownership/grants are retained
by external pg_restore against the provisioned standard roles.

Backup uses `WorkerPool` for global live-blob and configuration inventories
and run bookkeeping.

Operator recovery snapshots use a dedicated direct backup worker connection and a read-only
repeatable-read transaction. The exported snapshot remains alive until external
pg_dump completes and its restore list is durable. This global inventory is an
explicit local operator operation; it never uses a request/authenticated pool.

Standalone operator connections also honor PGPASSWORD and the selected
PGPASSFILE (default HOME/.pgpass) when conninfo has no password. Passfile lookup
retains pgx's first-match, wildcard and escaped-field rules; the selected DSN
still supplies user, host, port and database. Worker configurations enter through
from_config and do not inherit unrelated operator credential defaults. The CLI's
`pgpass-auth` process oracle verifies the PostgreSQL authentication exchange
against an owned loopback peer that denies the connection before any SQL.

## Mail effect receipts (#257/#265/#779)

Ordinary writes carry the authenticated principal and operation envelope.
The operation ID correlates the database work and preserves the transaction
lock. It does not promise a durable lookup. A lost COMMIT acknowledgement
withholds the result. Never replay solely because an outcome is unknown.

A worker uses `WorkerTx::record_effect` with a closed `MailEffect` variant
for SMTP submission, inbound delivery or an applied external send or group
moderation release. JMAP uses `WorkerTx::lock_submission` before touching
the parent rows and `record_submission` only after a successful creation.
The marker commits in the effect transaction. A refused marker must abort
that transaction. No marker is due for an all-rejected batch or a cancellation.

`AppPool::lookup_submission` takes a freshly verified mailbox and operation ID.
It waits for the writer's advisory lock and reads the JMAP submission marker
in a separate READ COMMITTED statement. The key stored in the UUID column
is derived from the operation, mailbox and actor with a submission-specific
prefix. A timeout is an error. Neither an absent marker nor a committed one
reconstructs a response or authorizes replay.

V276 creates the receipt through the canonical forward schema path; V284 (#473)
indexes `committed_at`, restricts `setjoin_app` to SELECT/INSERT and grants
`setjoin_worker` SELECT/INSERT/DELETE (both restated by `scripts/provision-roles.sql`),
and installs the worker-only retention reducer `prune_rust_operation_receipts`
(default 30 days via `rust_operation_receipts_retain_days`). It is RLS-exempt
system metadata consisting of an opaque UUID, static family and command names,
commit timestamp and optional V335 digest UUID. Never add actor, mailbox,
payload or resource data. A successful webhook settlement writes one
`webhook/dispatch` receipt for the subscription and event key. Its
`payload_digest` binds that key to the event type and normalized body with a
domain-separated SHA-256 digest truncated to 128 bits.

`foundation_receipt_*` in `tests/db_scope.rs` covers real JMAP submission
commit and rollback, owner and ACL posture, in-flight lookup and PostgreSQL
wire loss on both sides of COMMIT. Check business rows independently of
the marker. The tests separately exercise foreign actor and mailbox scope.

## Protected audit GUCs

`AppPool::with_audit_keys` accepts only trusted deployment configuration.
The gateway binds `DB_ENCRYPTION_KEY` and `AUDIT_HMAC_KEY`. The executor
privately attaches these secrets to the
verified `MailboxAuthContext`; neither request fields nor JWT claims can provide
a GUC name or value. Secret Debug output is redacted. For every scoped write or
read it sets exactly `app.encryption_key` and `app.audit_hmac_key` with bound
`set_config(..., true)`, before command SQL. This transaction-local named
allowlist works with PgBouncer and dies on commit/rollback/cancellation. Empty
keys retain the unkeyed fallback. The mailbox GUC remains auth-derived.
Caller SQL still refuses ALL SET/set_config, including these two names; no
arbitrary-GUC or SET ROLE capability is exposed. The request and F16 worker
executors use the same deployment settings. `protected_audit_*` DB tests prove
V3 audit hashing, pool isolation and refusal of caller-supplied GUC mutation.

DB fixture teardown keeps FK cascades active; only append-only audit deletion
uses transaction-local replica mode. The RLS matrix removes aliases before
their mailbox lifecycle rows so the V340 alias trigger can check retention.
Message partition locks are released before
atomic mailbox/user deletion. This also removes membership UID-ledger children,
so subsequent standalone CLI dump/restore sees a valid schema and dataset.
Provisioning's receipt ownership footer tolerates the loader's pre-baseline pass.

`WorkerPool::with_audit_keys` accepts trusted worker configuration through
the same named allowlist. The [blob GC tests](../../bins/setjoind/tests/blob_mark_and_sweep_gc.rs)
exercise protected V3 audit writes when object retention prevents deletion.

`AppPool::run_mailbox_effect_write` (#270) keeps the operation lock while
allowing a bounded peripheral effect between transaction-scoped preflight
and the family's reducer. Office authorizes and locks before S3 copy, then
registers the canonical chunk. It never compensates canonical content on
Unknown. This adds no credential, arbitrary-GUC or pooled-role capability.

The restore's locked user-count recheck uses the operator adapter's unnamed
query protocol before schema DDL. Keep named prepared reads out of this teardown;
the full-schema roundtrip-rust process oracle covers this path.

## Authenticated user scope

Scoped request reads and writes also install `app.current_user_id` from the
verified context's actor (#269/#270). Office Drive chunks and approval
policies/requests require this independent user currency under FORCE RLS. It is transaction-local, bound by infrastructure
before caller SQL, and cannot be set by caller statements. Mailbox scope and
credentials retain their existing contracts. The populated approval-list HTTP
oracle and Office `put_file_acl_mode` exercise this through the constrained app
credential with distinct actor and mailbox IDs.

For ActiveSync, [authz](../authz/DOX.md) alone can call
`MailboxTx<ReadWrite>::bind_eas_device` with its mint witness. On the
`setjoin_app` transaction the fixed statement checks enabled primary ownership,
tenant, device row and signed fingerprint under RLS. It sets
`app.current_device_id` from that row once, transaction-locally. Missing
matches and an existing setting refuse the binding. Caller SQL still cannot
set GUCs. Verify commit and rollback on a single connection with
`setjoind` suite_misc filter `ex13_12_13_eas_sync_push_pg_e2e::owner_provision`.

## Business error projection (#269)

Treat `StatementFailure.message` and its optional `hint` as untrusted.
Classify SQLSTATE and project only the public fields of a recognized error.
`Rejection::log_summary` omits row values, messages and hints. The
[approval route tests](../../bins/setjoind/tests/approvals.rs) exercise
repeated commands and authority denials.

The same code can describe more than one failure. Use the structured
HINT type to distinguish BZ001 storage quota from calendar errors.
Keep database diagnostics out of the response.

The pooled guest worker (#272) invokes only the canonical bounded
expiry reducer, using trusted transaction-local audit keys and the worker DSN.
Check the expiry effects under that credential without fabricating a
request or mailbox identity.

## Complete query results (#760)

A read either yields the complete result or returns a failure. `AuthDb`,
the capability read pipeline and interactive `query_contract` calls propagate
PostgreSQL errors even after rows have arrived. Decode every required row.
Discard accumulated results on any statement, decoding or transaction-end
failure. Complete rollback before reusing a healthy connection. Existing
timeout and cancellation rules discard connections with uncertain state.

The `setjoin-pg` target `suite_misc` runs [capability_tx](tests/capability_tx.rs).
It checks a late division-by-zero on row 1,025, a rejected commit and
a subsequent differently scoped read on a single-connection pool. Use the
[disposable database roles](../../DOX.md#database-verification-prerequisites).
The [administration adapters](../admin-adapters/DOX.md#authority-and-responses)
also check required flags and nullable grantors at the HTTP boundary.

## Authorized compliance export snapshots (#291)

`WorkerTx::query_stream` streams one unnamed statement with backpressure on a
dedicated worker connection. Drain or drop its `WorkerRowStream` before the next
query. F04 first commits its token-bound, live-grant-gated export-begin reducer,
then uses the deployment worker credential for one organization-wide REPEATABLE
READ READ ONLY snapshot. All content, counts, chain pins and
federation/attachment metadata use that snapshot. No request chooses a credential
or installs a role/GUC. Dropping the snapshot aborts the dedicated driver and
rolls back server-side; connections are never returned dirty to a request pool.

## Legacy protocol password self-heal (#342)

The authz password-upgrade query is the authentication-time,
best-effort single-statement CAS from frozen `pwhash.CheckPassword`. Only call it
after verifying the exact old hash; user ID/email come from that authentication
lookup. User ID, email and old hash share the UPDATE predicate, so credential
rotation or email changes win. It uses the request credential and unnamed
protocol with the executor's usual bounded wait/discard behavior. It claims no
upgrade success after an unknown result; the independently verified login stays
valid, matching Go. No new transaction, audit or notify is added.

Dirty read-lease drop sends a bounded PostgreSQL CancelRequest before discarding
the client (#342). Dropping the client alone can queue Terminate behind an active
query, leaving a disconnected protocol client holding locks until the SQL
finishes. Clean answers return the lease without cancellation. The LDAP socket
regression holds a real relation lock, drops the TLS client, and observes that the
blocked backend disappears before its statement deadline.

## Protocol authentication writes (#343)

`AppPool::record_auth_event` (including Kerberos JSONB failure details, #355b) and `touch_app_password` are the only
pre-authentication writes: one autocommit statement each on the pool credential,
no tenant scope, fixed SQL (`auth_event_log` insert with the IP cast through text
to INET as Go's text parameter behaves; `app_passwords.last_used_at` and
`users.last_login_at` guarded by the verified user and token hash). Callers
ignore failures, as `pwhash.LogAuthEvent` does. Called through
`setjoin_authz::basic` (#355-0) and `setjoin_authz::kerberos` (#355b); new protocol listeners reuse those modules.

IMAP mailbox auditing (#344) is the post-authentication twin: one
autocommit `mailbox_audit_log` insert (mailbox and actor from the authenticated
session, never request fields) for IMAP's `auditLog`; callers ignore failures.

## Typed worker query failures (#348)

`WorkerTx::query` uses the same explicit worker credential,
parameters and unnamed query protocol as `query`, while retaining
`StatementFailure`'s SQLSTATE and HINT. The existing string-error API is
unchanged. Diagnostics remain untrusted and private; consumers must project
only an allowlisted reply class. SMTP needs HINT to distinguish BZ001 storage
quota from its unrelated meanings and to preserve BZ081/BZ099's dual-use rules.
Run the [submission cases](../protocols/smtp/tests/support/submission_contract.rs)
in `setjoin-smtp` target `suite_misc`. Check the real socket reply and
verify that private diagnostics stay off the wire.

## Authentication-time user transactions (#112)

`AuthDb::run_user_command_contract` accepts an ActorId from a proved credential,
an operation ID, one admitted SQL statement/reducer, and a pre-commit decoder.
It sets that user's transaction-local GUC and takes a per-user/operation
advisory lock. It invents no mailbox, uses DB_DSN and unnamed statements, and
waits for explicit COMMIT acknowledgement. A returned row from an autocommit
SELECT alone is insufficient evidence of a committed authentication mint.
Known statement and commit failures roll back. Transport loss or timeout at
COMMIT returns Unknown with the internal operation ID and discards the
connection. F21 HTTP wire-fault tests cut before and after COMMIT and
verify that no credentials escape. Check publication in the anchor rows.

#333: auth user commands also apply configured encryption/audit keys through the
executor's existing named infrastructure statement. Keys remain deployment-only
and transaction-local, with the same scope/role statement admission. The public
`db_scope::auth_crypto_context_is_local_on_commit_and_rollback` case observes
configured keys inside the command and no key in the next pooled transaction,
after both COMMIT and rollback. WebPush's single INSERT uses this context.
Authentication-time independent tails (#332): `run_user_command_with_tail` runs
a bounded best-effort callback after the one reducer result and before COMMIT.
Frozen refresh logs its auth event through another pool lease at this point,
so that log survives both COMMIT-loss cuts. The callback must never release
credentials; a tail failure does not change the main transaction outcome. The
ordinary `run_user_command` uses an empty tail. Pool capacity must allow the
independent lease. Auth `session_faults` tests both actual wire cuts.

User-command infrastructure also sets transaction-local `app.rust_operation_id`
from the server's opaque operation ID. Credential publication and revocation
retain their own proof checks, locks and anchor rows. Authentication does
not publish or look up a generic operation receipt.

Credential proof callbacks (#334): `run_user_proof_command` keeps the same
explicit user/operation transaction open across a fenced read, synchronous
cryptographic verification, and one `ProvenStatement` reducer write. Both
statements use unnamed typed parameters and the same deployment-only crypto
GUCs. Business writes remain in the reducer; the callback neither borrows a
connection nor releases credentials. Timeout/cancellation discards the lease;
statement admission also checks the selected reducer. Existing one-statement
commands and independent tails use the same lifecycle with no proof step.
`db_scope::credential_proof_and_reducer_share_transaction_scope_and_snapshot`
observes the same database transaction and local crypto/user scope across both
steps, followed by an empty scope on the next pooled lease.
The async form `run_user_async_proof_command_with_tail` keeps the same bounded
lease while a completion callback awaits independent read-only admission and
signing work, then runs its one reducer. Its independent tail has the existing
before-COMMIT best-effort semantics. No connection is exposed and no response is
published by either callback. `db_scope::async_credential_proof_keeps_the_user_fence_until_reducer_commit`
tries a concurrent user mutation during the awaited callback and observes55P03,
then verifies the final statement still uses the original transaction.
For CPU-heavy proof steps (e.g. guest-invite password history checks and
bcrypt/PBKDF2-SM3 hashing, `#383`), `run_user_async_proof_command_with_proof_timeout_and_tail`
(and `AuthDb::run_user_async_proof_command_contract_with_proof_timeout_and_tail`)
bounds the `prove` callback under an explicit `proof_timeout` (at least
`Timeouts::statement`) while keeping SQL preamble/read, follow-up write,
rollback and commit strictly under `Timeouts::statement`.

## Mailbox-less user transactions (#188)

The compatibility-named `MailboxAuthContext` can also carry a verified user with
`mailbox_optional() == None` and `ResourceScope::User(actor)`. Only the auth boundary
constructs it. Such transactions clear the mailbox GUC and set the real authenticated
user GUC; they never invent a MailboxId, change credential or SET ROLE. Mailstore
callers still require `mailbox()` and real mailbox authority. User-domain reducers
keep authenticated-user ownership/membership predicates.

User commands retain the legacy positional bindings. `$1` is zero for an
absent mailbox, `$2` is the verified actor and `$3` is the opaque operation.
Zero is only an unused compatibility binding, never a mailbox GUC or ownership
key. User command guards assert `$2 > 0`. Authority checks, rollback and Unknown
COMMIT behavior remain in the same executor/lifecycle. HTTP guest Chat/Meet/Drive
recordings exercise reads and reducer-refused writes without mailbox rows.

`audit_console_denied` (#188) executes one canonical `audit_write` statement with
trusted before-state JSON and a verified ActorId. As in Go's WriteSystem callback,
user_id/IP/target_id remain NULL; actor email, target and missing permission are
before_state, target type is console, notes is the Go path, tier is core. Audit
failure remains best effort and never grants access or changes the denial.

`protocol_query` (#202) is the returned-row form of the existing best-effort
`protocol_statement` authentication seam. Fixed SQL only, same request pool,
unnamed statement, deadline/cancellation behavior; callers supply verified
principal IDs. Threat rate counters and the scoped device reducer consume its
result. It grants no request-derived identity or success after query loss.
`protocol_statement_count` is the same seam returning the rows affected (the
command tag), used by the threat refusal budget to detect a suppressed row.

Revocation snapshot cancellation (#202): `active_session_revocations` owns its
PostgreSQL driver with a drop guard. A cancelled/timed-out snapshot sends a
bounded CancelRequest and aborts the driver, including during IMAP cold-start
retry/shutdown. Successful reads disarm cancellation before graceful close.
The gateway `imap_activation` held-lock test checks retry and shutdown leave no
blocked backends; worker credentials and cross-tenant read scope are unchanged.

Anonymous protocol publication (#339) uses `run_protocol_command` for one
fixed statement with empty user and mailbox GUCs, a code-owned credential
scope, operation lock and explicit COMMIT acknowledgement. It grants no
user authority. Cancellation or unknown COMMIT discards the lease and
withholds the result. OP uses this for an unbound authorization request.
`run_protocol_tx` (#473) is the receipt-free anonymous protocol transaction for
periodic heartbeats such as `POST /device/checkin`: `admit(sql)`, combined
`BEGIN; SET LOCAL statement_timeout`, transaction-local empty user/mailbox GUCs,
execute+decode, explicit bounded `COMMIT`, clean `ROLLBACK` + pool reuse on
SQL/decode errors, and lease discard on timeout, cancellation or non-`RolledBack`
`COMMIT` errors — with zero advisory locks and zero `rust_operation_receipts` writes.

## Capability handles, `RecyclingMethod::Fast`, and 1-RTT pipelining (#540)

Wave 1.2 introduces compile-time type-state capability handles over `AppPool`
(`DB_DSN` / `setjoin_app`, `NOBYPASSRLS`) and feature-gated `WorkerPool`
(`DB_WORKER_DSN` / `setjoin_worker`, `BYPASSRLS`), all under `#![forbid(unsafe_code)]`,
with private fields, sealed marker traits, `#[must_use]`, and zero
`Deref`/`DerefMut`/`AsRef`/`Borrow` to inner `Client`/`Object`/`Transaction`:

- `MailboxTx<ReadOnly>` / `MailboxTx<ReadWrite>`: `BEGIN READ ONLY` (zero
  mutating methods, PG `25006`) and `BEGIN READ WRITE`; installs
  `app.current_mailbox_id`, `app.current_user_id`, deployment audit keys, and
  optional `app.rust_operation_id` + `pg_advisory_xact_lock` via one merged
  static preamble statement (never folded into an RLS CTE).
- `UserTx<ReadOnly>` / `UserTx<ReadWrite>`: mailbox-less user scope
  (`app.current_mailbox_id = ''`, `app.current_user_id = actor`).
- `AdminReadTx<Standard>`: non-sensitive `BEGIN READ ONLY` admin reads (zero
  mutating methods, PG `25006`).
- `AdminSensitiveRead` (`AppPool::run_admin_sensitive_read[_with]`):
  audit-before-read single-call API. Tx 1 (`BEGIN READ WRITE`, no retry)
  durably commits `audit_write(verified_actor, ..., 'core')` (`p_actor` strictly
  from verified `VerifiedAdmin`, `p_tier` pinned to `'core'` so
  `audit_policy.level = 'lean'` never suppresses it); Tx 2 executes the
  sensitive `SELECT` under real PostgreSQL `BEGIN READ ONLY` (`25006` blocks
  `SELECT volatile_fn()`, `FOR UPDATE`, and `nextval()`).
- `AdminWriteTx<Unaudited>` → `AdminWriteTx<Audited>` (and 1-RTT
  `AppPool::run_admin_write_pipelined`): `.commit()` is unavailable until
  `record_audit(&AuditEvent)` runs `audit_write(..., 'core')` in the same tx.
- `WorkerTx`: constructible only from `WorkerPool` (`worker-pool` feature).

`MailboxTx<ReadOnly>` and `AdminSensitiveRead` expose
`cap_statement_timeout(Duration)`. This executor-owned operation can only
shorten the current transaction's statement timeout, with a one-millisecond
minimum. It preserves any stricter limit and does not change the pooled session.
Policy replay pairs it with the gateway wall-clock deadline.

### Typed `SqlContract` execution helpers (#541)

All capability transaction handles (`MailboxTx`, `UserTx`, `AdminReadTx`,
`AdminSensitiveRead`, `AdminWriteTx`, and `WorkerTx`) expose `query_contract`
(and read-write handles also expose `execute_contract`) accepting
`&'static SqlContract` from `setjoin-sql-catalog`. Read-only handles
(`MailboxTx<ReadOnly>`, `UserTx<ReadOnly>`, `AdminReadTx<Standard>`,
`AdminSensitiveRead`) expose no `execute_contract` method (proven by
`compile_fail` doctest). Every call validates contract `SqlScope` compatibility
and exact parameter arity locally before executing via unnamed
`query_typed_raw` (PgBouncer-safe, zero `TYPEINFO_QUERY`).

### Cargo feature gating & static isolation

`setjoin_pg::mint` (`mint` feature) is enabled only on `setjoin-authz` (plus
`setjoin-pg` `[dev-dependencies]`, `#677`); `WorkerPool` and `WorkerTx`
(`worker-pool` feature) are restricted to the composition roots and named worker crates.
The worker feature enables the contracts JSON parser directly so the SMTP
cutover version check also builds when testing the PostgreSQL crate alone.
Cargo unifies features across dependencies. The unpublished `setjoin-pg-mint`
witness is available only to authz and pg, so a normal caller cannot supply
the witness even when its dependency graph enables `mint`. `scripts/guards/check-rust-family-isolation.py`
enforces both `cargo metadata` feature rules (including renamed `setjoin-pg` dependency forwarding)
and hard bans across all `crates/domains/*/{src,tests}` on `setjoin_pg::mint`,
`capability::mint`, `::mint`, `AppPool`, `AdminWorkerPool`, `PreAuthReadTx`,
`WorkerPool`, `WorkerTx`, `WorkerDatabase`, `ScopedExecutor`,
`from_authenticated_session`, `from_authenticated_user`, and raw pool /
retired `deadpool_postgres` (`#758`) imports (`WAVE_1_8_LEGACY_ALLOWLIST == {}` as of Phase `546e`).

### 1-RTT vs 2-RTT decoder boundary & pipeline truth table

- **1-RTT pipelined writes (`run_*_write_pipelined`):** strictly for commands
  whose validation/rollback conditions raise SQL errors (`RAISE EXCEPTION`,
  constraints, RLS). All validation (`CommandEnvelope`, deadline, `statement::admit`
  including interior `\0` and all 7 session-level `pg_advisory_*` lock
  functions, `params.len() <= i16::MAX`, `ToSql::to_sql_checked` pre-encoding,
  and `OptIn` prepared statement resolution/eviction) runs strictly **before**
  `BEGIN` is enqueued. Wire execution uses `tokio::join!(biased; ...)` draining
  every step to `ReadyForQuery` (preventing `mpsc::channel(1)` multi-chunk
  deadlocks). Post-commit projections never report `RolledBack`.
- **2-RTT interactive writes (`run_mailbox_write`, `run_user_write`,
  `begin_admin_write`):** required whenever a command performs semantic Rust
  pre-commit decoding (`decode(&rows) -> Err`) or multi-step interactive
  queries before `COMMIT`.
- **Pipeline outcomes.** A `BEGIN` transport failure returns `Unknown` and
  quarantines the connection. A `BEGIN` server error always quarantines and
  allows `RolledBack(Unavailable)` only if both the business step and any
  audit step returned server errors. Otherwise the outcome is `Unknown`.
  From preamble through optional audit, retain the first server error
  (`RolledBack(Statement(first_db_error))`) even if later steps return
  `25P02`. Recycle only if `COMMIT` returned `Ok(())` and `!is_closed()`.
  Classify a server error at `COMMIT` with `commit_failure_observation(sqlstate)`.
  A timeout, drop or transport error without a prior server error leads
  to `Unknown`, quarantine and `CancelRequest`.

### `RecyclingMethod::Fast`, PgBouncer-safe `CancelRequest` drop, and `OptIn` prepared LRU

- Custom `deadpool::managed::Manager` (`SetjoinManager`) uses 0-RTT fast
  recycle (`!client.is_closed()`) with TCP keepalives (`30s` idle, `10s`
  interval, `3` retries; Linux `TCP_USER_TIMEOUT = 30s`). Stale-socket 1-retry
  applies strictly to pure `BEGIN READ ONLY` / autocommit reads and 2-RTT
  `BEGIN` pre-business-SQL transport errors (never post-flush 1-RTT writes or
  `AdminSensitiveRead` audit Tx 1).
- Dirty lease quarantine/drop (`ManagedLease`, `ReadLease`, `Lease`) calls
  `Object::take(object)` synchronously to free the pool slot, then spawns a
  bounded (`Semaphore(32)`) `timeout(2s, cancel_token.cancel_query(NoTls))`
  task that drops the connection wrapper **after** `cancel_query` finishes or
  times out (keeping PgBouncer's `client_list` mapping alive for the cancel
  handshake); outside a Tokio runtime or when saturated, it drops synchronously
  without panicking.
- `PreparedStatementMode::Unnamed` (default) creates zero named prepared
  statements (zero `TYPEINFO_QUERY` `s0`). `PreparedStatementMode::OptIn`
  requires both the `CVE-2026-14666` PG version floor
  (`(170011..180000).contains(&v) || v >= 180006`, rejecting `< 17.11` and
  `18.0–18.5`) and a validated `PgBouncerAttestation`
  (`max_prepared_statements >= 200`, `server_reset_query_always == false`, LRU
  cap `<= min(configured_cap, max_prepared_statements - 16)`). All prepare and
  LRU eviction runs strictly before `BEGIN`. `PlanCacheHint::ForceCustomPlan`
  appends `; SET LOCAL plan_cache_mode = force_custom_plan` to Step 1 at 0 RTT.


### `ListenHub` single-backend `DB_DIRECT_DSN` multiplexer (#543)

`listen_hub::ListenHub` runs one `DB_DIRECT_DSN` actor serializing ref-counted
`LISTEN`/`UNLISTEN` (`0 -> 1` / `1 -> 0`) across subscribers. On reconnect it
re-`LISTEN`s every active channel before broadcasting
`ListenEvent::ResyncRequired { epoch }`. Each subscriber pairs a bounded queue
with a coalesced `watch` dirty-epoch watermark so slow/overflowing subscribers
never block other channels, never lose `ResyncRequired`, and never surface stale
pre-watermark notifications; `UNLISTEN` errors transition cleanly to reconnect,
and root `CancellationToken` cancellation tears down cleanly without `Drop::abort`.

`ListenHub::connection_epochs` publishes the current connection epoch after active
channels have re-subscribed and clears it on disconnect. Cache consumers can
detect a reconnect even when they missed the intervening offline state.

### Wave 1.8 Phase `546a` foundation seams (#546)

- **Unforgeable `ReducerWritesCoreAudit` proof:** `audit_write.sql` sets transaction-local
  `app.core_audit_written = '1'` strictly after a successful `'core'` insert.
  `AdminWriteTx<Unaudited>::execute_audited_reducer_contract` binds `$1` (`p_actor`) from
  `self.principal.actor` (R2), resets `app.core_audit_written`, executes the
  `SqlAuditPosture::ReducerWritesCoreAudit` contract, and checks
  `current_setting('app.core_audit_written', true) = '1'`: returning
  `AdminReducerOutcome::Audited` (`AdminWriteTx<Audited>`, zero double-audit) iff `'1'`,
  or rollback-only `AdminReducerOutcome::NoOp` (`AdminRollbackOnlyTx`, no `.commit()`).
- **Encapsulated `AdminWorkerPool` & `PreAuthReadTx` (`mint | worker-pool` features):** minted from
  `WorkerPool::admin_pool()` (`worker-pool` feature) at binary composition roots without exposing
  `WorkerTx` or `worker-pool` to `setjoin-authz` or domain crates; serves cross-tenant `AdminReadTx`,
  `AdminSensitiveRead`, `AdminWriteTx`, `BEGIN READ ONLY` `SqlScope::AuthPreScope`
  pre-auth credential proofs, and contract-verified `SqlScope::WorkerBypass` queries/commands.
- **Effect and lock safety** `AppPool::run_{mailbox,user}_effect_write`
  enforces `SET LOCAL idle_in_transaction_session_timeout = 8000`, `<= 5s` peripheral body
  timeout, bounded concurrency semaphore and preamble advisory lock.
  `MailboxTx<ReadWrite>::prelock_mailbox_hierarchy`
  enforces `#481` `users FOR KEY SHARE -> mailboxes FOR UPDATE`. All `ReadOnly` handles
  propagate query failures, including errors after the first row.
  `WorkerPool::begin_read_write_bounded_with` adds transaction-local `idle_in_transaction_session_timeout`
  and `lock_timeout` bounds alongside `statement_timeout`. Receipt pruning uses
  `begin_read_committed_write_bounded` so the ownership check sees claims committed
  before the batch acquired its advisory lock, including on pools with a different default isolation.
  `begin_read_committed_write_bounded_with` combines fresh snapshots with the
  idle and lock limits. Blob cleanup uses it to recheck live roots after the
  advisory and row locks and to bound any S3 call inside that transaction.
- **Wave 1.8 Phase `546d` dual-pool `AuthDb` (`auth_db.rs`):** contract-gated facade for
  `setjoin-identity` routing `SqlScope::UserScoped` statements onto `AppPool` (`setjoin_app`,
  `NOBYPASSRLS`) with `SET LOCAL app.current_user_id`, `SqlScope::AuthPreScope` reads inside
  `BEGIN READ ONLY` on the private worker read seam (`setjoin_worker`, `BYPASSRLS`), and
  `SqlScope::WorkerBypass` statements onto `AdminWorkerPool` (`setjoin_worker`).
  The explicit `app_only` adapter uses the request credential for every contract, subject to its
  grants and RLS. Both constructors require `mint | worker-pool`.
- **Deepening A1.4 (`#677`):** `setjoin-pg/mint` is restricted strictly to `setjoin-authz` (plus
  `setjoin-pg` `[dev-dependencies]`); binaries (`bins/setjoind`, `bins/auth`, `bins/setjoind`)
  enable only `worker-pool`. Deleted `ScopedExecutor`, `ScopedTx`, `ScopedReadTx`, legacy
  `command.rs` helpers (`run_command`, `run_locked_tx`, `run_receipted_command*`,
  `run_receipted_effect`, `lookup_command`, `lookup_operation`), `WorkerDatabase`,
  `WorkerConnection`, `WorkerRows`, `SingletonLease`, `RecoveryChunk`,
  `WorkerPool::worker_database`, `AuthDb::from_executors`, and gateway `CronScheduler`.
  `DirectListener` handles `LISTEN/NOTIFY`. Only `mailctl` enables the `operator`
  feature for standalone DDL, preflight and workqueue administration. Boot uses the
  fixed optional owner operation `MonthlyPartitions::ensure` for partition maintenance. All runtime callers run on `AppPool`, `WorkerPool`,
  `AuthDb`, and `ScheduleRunner`.
  - `V289__wave18e_close_legacy_open_rls_policies.sql` drops all 4 legacy open `TO PUBLIC`
    (`USING (true)` / `WITH CHECK (true)`) policies on `devices`, `user_devices`, and
    `session_revocations` and enforces strict `app.current_user_id` `TO setjoin_app` scoping.
  - V017 adds an unbound full-access fixture, verifies mailbox state updates and denies grant, policy and scheduled-send writes. The owner retains grant authority across a swapped mailbox scope. The approval probe verifies a visible requester cannot forge worker evidence (42501).
  - `crates/pg/tests/rls_full_matrix.rs` reads `config/table-ownership-manifest.json`, asserts
    `0` pending RLS tables, `0` legacy cross-domain writes, and `open_pols.is_empty()` across all
    manifest-scoped tables (deriving `mailbox_scoped` and `user_scoped` counts directly from `PROBES`, including app SELECT-only `rule_applications`, SELECT/INSERT-only `blob_dedup_uploads`, SELECT/INSERT/DELETE-only `notes_page_email_refs`, and column-limited SELECT on `notes_notebook_members` and `notes_page_attachments` with hidden grant and digest checks) with exact 1:1 coverage, refuses
    non-test databases unless explicitly opted in, serializes concurrent runs via
    `pg_advisory_lock`, and proves under live `setjoin_app` (`NOSUPERUSER NOBYPASSRLS`) with
    strictly divergent tenant IDs (`user_id != mailbox_id`): cross-tenant
    `SELECT`/`INSERT`/`UPDATE`/`DELETE` denial (plus intentional V134:63 org-visible authenticated
    `SELECT` / owner-only writes on `meetings`), swapped-GUC enforcement, fresh-connection
    truly-unset (`NULL`) and empty (`''`) GUC fail-closed behavior, and 14 own-scope + 20
    cross-scope `INSERT ... ON CONFLICT DO NOTHING / DO UPDATE` anti-oracle probes (`ARCH-018:51`).
