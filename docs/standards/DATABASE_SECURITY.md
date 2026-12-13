# Database Query Security — Enforced Standards

> **Status:** Enforced for all new and modified database queries.  
> **Standards:** OWASP A01:2021, API1:2023 (BOLA), CWE-639/862/566, NIST 800-53 AC-16  
> **References:** `docs/ref/SECURITY.md` (email security), `docs/reducer-error-codes.md` (PL/pgSQL error contract)
> **Memory:** [[reference-owasp-security-standards]], [[reference-cwe-authorization]], [[reference-rls-best-practices]], [[reference-nist-database-security]]

## The Four Rules

Every database query **must** satisfy all four rules. No exceptions.

| Rule | Applies to | Test |
|------|-----------|------|
| **R1 — SELECT filter** | Every SELECT on user-data tables | Does the WHERE/JOIN constrain rows to the authenticated user? |
| **R2 — INSERT from auth** | Every INSERT into user-data tables | Is `user_id`/`mailbox_id` set from auth context, never the request body? |
| **R3 — Mutate with ownership** | Every UPDATE/DELETE on user-data tables | Does the WHERE clause include BOTH the resource ID AND the ownership column? |
| **R4 — Per-user isolation** | Every table containing per-user data | Does every access carry an ownership-scoping predicate, propagated from auth, AND pass unconditional fail-closed `FORCE ROW LEVEL SECURITY` under `setjoin_app`? (Both application-layer predicates/CI guards and native `FORCE RLS` are enforced — see Rule 4 and [ARCH-006](../adr/ARCH-006-app-level-isolation-posture.md).) |

## Rule 1: SELECT Must Filter by Ownership

### Rust request handlers

Bind the verified user or authorized mailbox to the SQL contract.
A request ID selects a target. For example, in the following queries
`$1` is the requested ID and `$2` comes from the verified user.

```sql
SELECT id, name FROM mailboxes WHERE id = $1 AND user_id = $2;

SELECT m.id, m.subject FROM messages m
JOIN mailboxes mb ON mb.id = m.mailbox_id
WHERE m.id = $1 AND mb.user_id = $2;
```

Read the [complete result](../../server/crates/pg/DOX.md#complete-query-results-760)
before returning data. A later failure invalidates the whole response.
Check required rows and decode errors even after earlier valid rows.

### PL/pgSQL reducers

```sql
-- CORRECT — p_mailbox_id in WHERE (the account slot is a mailbox_id; ARCH-003)
SELECT * INTO v_row FROM messages
WHERE id = p_message_id AND mailbox_id = p_mailbox_id;

-- WRONG — p_mailbox_id accepted but never used (Check H fails this)
SELECT * INTO v_row FROM messages WHERE id = p_message_id;
```

**Rule of thumb:** If a function receives `p_mailbox_id`, grep the function body — the parameter must appear in every SELECT FROM a user-data table. `check-account-scope.sh` Check H enforces the floor of this (param-is-used); the per-statement scoping is a review item (ARCH-006 §residual). Check B inspects function argument declarations and rejects the retired `p_account_id` name for every SQL type, including aliases and domains.

### Global and administration queries

Use the appropriate permission and scope for organization-wide resources
such as `system_config`, `domains` and `feature_toggles`. Follow the
[table ownership manifest](../../config/table-ownership-manifest.json)
for each table’s isolation and access class.

## Rule 2: INSERT Must Set Ownership from Auth

Bind owner columns to a sealed user or mailbox principal, a server-side
lookup validated against that principal, or the trusted internal delivery,
journal or retention context. Request fields cannot supply authority.
For a rule insert, the verified mailbox supplies `mailbox_id`. The client
can provide the rule name and other supported rule fields.

## Rule 3: UPDATE/DELETE Must Verify Ownership

Repeat ownership in the same SQL statement as the mutation. A separate
ownership check can go stale. For a rule deletion use both the requested
rule ID and the verified mailbox ID.

```sql
DELETE FROM rules WHERE id = $1 AND mailbox_id = $2;
```

### Defense-in-depth for reducers

Even when the SELECT verified ownership earlier in the function, the final DELETE/UPDATE should re-check:

```sql
-- GOOD (SELECT verified ownership)
SELECT id INTO v_id FROM messages WHERE id = p_id AND mailbox_id = p_mailbox_id;
DELETE FROM messages WHERE id = v_id;  -- id was verified, but no re-check

-- BETTER (defense in depth)
SELECT id INTO v_id FROM messages WHERE id = p_id AND mailbox_id = p_mailbox_id;
DELETE FROM messages WHERE id = v_id AND mailbox_id = p_mailbox_id;
```

## Rule 4: Per-User Isolation — Application Layer + Mandatory Fail-Closed Native `FORCE RLS`

> **Release N+1 (`#547`) mandatory baseline:** Per-user isolation is enforced
> **both** in application code (`p_mailbox_id` / `ScopedTx` / `PolicyGate`
> predicates guarded in CI) **and** by **unconditional fail-closed PostgreSQL
> `ENABLE` + `FORCE ROW LEVEL SECURITY`**. Starting in Release N+1 (`#547`),
> `setjoind` unconditionally refuses to start (exit `1`)
> if `DB_DSN` connects as a superuser, a `BYPASSRLS` role, or any role that owns
> (directly or via `pg_has_role(..., 'MEMBER')`) a `FORCE RLS` table; if
> `DB_WORKER_DSN` is omitted or shares a role with `DB_DSN`; if an explicitly
> configured `DB_OWNER_DSN` shares a role with `DB_DSN`; if any table with RLS
> policies lacks `ENABLE` or `FORCE ROW LEVEL SECURITY`; if PostgreSQL is
> vulnerable to `CVE-2026-14666` (`< 17.11` or `18.0–18.5`); or if canonical
> roles or ARCH-018 `SECURITY DEFINER` scope helpers have drifted.
>
> **The application-layer R1–R3 predicates and positive CI guards remain
> load-bearing** (cheaper, earlier CI-time feedback and defense-in-depth across
> every raw query and reducer). Native `FORCE RLS` is the mandatory runtime
> backstop; it does not retire the CI guards. See
> [ARCH-006](../adr/ARCH-006-app-level-isolation-posture.md) and
> `docs/guides/NATIVE_RLS_FLIP_RUNBOOK.md`.

Every user-data access must carry an ownership-scoping predicate derived from auth.
The seams and guards that make this enforceable, not just aspirational:

### 1. `p_mailbox_id` propagation (the reducer currency — ARCH-003)

The account slot every reducer receives is **always a `mailbox_id`** (the caller's
primary mailbox, from `parseAccountID`). Reducer ownership scopes by the mailbox —
`mailboxes.id = p_mailbox_id` or `mailbox_id = p_mailbox_id` — **never**
`user_id = <the mailbox arg>` (that type-confusion matches zero rows in production;
ARCH-003). Need the user/domain behind a mailbox? Resolve through the **one seam**
`account_scope(p_mailbox_id) → (mailbox_id, user_id, domain_id)`; provision through its
write-side inverse `provision_account(...)`. R1/R3 (above) are how each statement
inside a reducer carries that scope.

### 2. Gateway queries

R1–R3 apply to direct user-data reads and writes as well as reducers.
Require scope in a predicate for reads, updates and deletes. Merely
returning an ownership column in a projection leaves the rows unscoped.

### 3. CI checks

The following checks complement mandatory runtime RLS.

- **`scripts/guards/check-account-scope.sh`** — over the reducer layer. **Negative** checks
  A–G catch a *wrong* predicate (the `user_id`/`mailbox_id` confusion, a retired
  `p_account_id` param, a mailbox id matched against `users`, seam bypasses, user-keyed
  push channels, single-address calendar lookups). **Positive** check **H** catches the
  *accept-but-ignore* bug: a reducer that declares the account slot but never references
  it (scopes nothing). H's honest bound is **"param-is-used", not
  "every-statement-scoped"** — the finer per-statement gap stays on A/C + review (see
  ARCH-006 §residual). Reducer fixtures use **divergent `user_id != mailbox_id`** ids
  (`mk_account`/`mk_shared_mailbox`) so the confusion class is un-maskable; Check D
  fails on a coincident-id fixture.
- [Rust SQL contracts](../../scripts/guards/check-rust-sql-contracts.sh)
  checks the static catalog and rejects SQL interpolation. The database
  step verifies the registered statements against disposable PostgreSQL
  using application and worker credentials.

- **`scripts/guards/check-table-ownership-manifest.sh`** (`config/table-ownership-manifest.json`,
  Issue #539) — **positive** static guard over all logical base/parent tables in
  `sql/dbschema/V*.sql` and all Rust domain crates (`server/crates/domains/*`):
  1. Classifies every logical table with an owning domain crate (or `foundation`),
     security class (`mailbox_scoped`, `user_scoped`, `org_global`, `system_only`),
     RLS posture (`enforced` requires both `ENABLE`+`FORCE ROW LEVEL SECURITY` in
     replayed `V*.sql`; `pending_wave1_cutover` is ratcheted strictly to the frozen
     legacy baseline tracked by `#546` so no new table may omit `FORCE RLS`), and
     required `rls_scope_column` for scoped tables.
  2. Rejects uncontracted cross-domain SQL reads/writes in `server/crates/domains/*`
     and ratchets `legacy_write_migration_pending` contracts monotonically.
  3. Enforces R1–R3 ownership predicates in predicate context (`WHERE`/`JOIN ... ON`/
     `HAVING`/`USING`, never projection-only) for `SELECT`, and in `WHERE` for
     `UPDATE`/`DELETE`, respecting explicit `r1_r3_allowlist` entries.
  Ships with `scripts/guards/check-table-ownership-manifest-selftest.sh` (auto-discovered by
  `scripts/run-guards.sh`) proving all failure modes fire.

Review the ownership predicate in each statement. Check isolation under
the application role, including missing or foreign scope. See the
[PostgreSQL contract](../../server/crates/pg/DOX.md) for the credentials
and transaction boundaries.

### State vs transition invariants (when a rule is a `CHECK`)

A DB `CHECK` enforces a property of **one row's state** only (it fires on every row
unconditionally), never a property of a **transition**. Floors/enums/NOT-NULL-pairs are
state invariants → `CHECK` (free, un-bypassable). Ceilings and quotas (e.g.
`used_bytes ≤ quota_bytes`) are *transition* invariants an admin legitimately violates
by lowering a quota under current usage → they stay in the **reducer/trigger that owns
the transition**, never a `CHECK`. See CONTEXT.md → *State invariant vs transition
invariant*.

### Native RLS — MANDATORY FAIL-CLOSED RUNTIME BASELINE (Release N+1 `#547`)

Native PostgreSQL RLS (`ENABLE`+`FORCE ROW LEVEL SECURITY` + per-action `CREATE POLICY`
keyed on transaction-scoped `set_config` GUCs injected by `ScopedTx` / `PolicyGate`)
is the **mandatory fail-closed runtime control**. `scripts/provision-roles.sql` and
`mailctl schema provision-roles` provision the constrained `setjoin_app` (`NOSUPERUSER
NOBYPASSRLS`, owns nothing), `setjoin_worker` (`BYPASSRLS`, cross-tenant workers),
`setjoin_owner` (DDL/migrations), and `setjoin_updater` roles.

`setjoind`, `mailctl schema preflight`, `setjoin-updater`,
`install.sh`, and `upgrade.sh` all enforce Release N+1 (`FailClosedReleaseNPlus1`)
unconditionally with zero production bypass flags (guarded by
`scripts/guards/check-rls-fail-closed.sh`). Single-DSN permissive installs and
superuser-DSN rollbacks are retired. See `docs/guides/NATIVE_RLS_FLIP_RUNBOOK.md`
for operator preflight and provisioning steps.

---

## Query Builder Restrictions

Use typed SQL parameters (`$1`, `$2`) for every user-supplied value,
including JSON. Choose sort columns or other structural alternatives
from fixed code-owned statements. Avoid interpolation or concatenation
of request data into SQL.

---

## Review Checklist

Before merging any PR that touches database queries, verify:

- [ ] **SELECT:** Every SELECT on a user-data table has `user_id`/`mailbox_id` in WHERE or JOIN
- [ ] **INSERT:** `user_id`/`mailbox_id` comes from auth context, never `req.*`
- [ ] **UPDATE:** WHERE clause includes both `id` AND ownership column
- [ ] **DELETE:** WHERE clause includes both `id` AND ownership column
- [ ] User-data statements carry an ownership predicate. Verify the
      applicable `ENABLE` and `FORCE ROW LEVEL SECURITY` policies under `setjoin_app`.
- [ ] SQL uses parameters for user input.
- [ ] **TOCTOU:** No separate SELECT-then-mutate ownership patterns (must be in same SQL statement)
- [ ] Check that composite indexes support the ownership predicate on hot paths.
- [ ] **Reducers:** `p_mailbox_id` is referenced in the body and scopes the user-data statements (Check H is the floor; per-statement scoping on review)

---

## Audit Commands

Run the affected checks from the repository root.

```bash
bash scripts/guards/check-account-scope.sh
bash scripts/guards/check-table-ownership-manifest.sh
bash scripts/guards/check-rls-fail-closed.sh
```

Run `bash scripts/guards/check-rust-sql-contracts.sh` and the affected
pgTAP isolation cases with the [disposable database roles](../../server/DOX.md#database-verification-prerequisites).
Follow the [verification guide](../guides/VERIFICATION_COMMANDS.md) for
the relevant live tests.
