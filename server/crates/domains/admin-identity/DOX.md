# Admin identity (F01)

The HTTP adapters in [admin-adapters](../../admin-adapters/DOX.md) bind
requests to the domain. The domain holds the SQL contracts, command
projections and business validation. The unified host registers these
routes. A request cannot fall back to another server.

## Authority

Resolve governed permissions and domain restrictions from live
`admin_role_assignments` for signed administrator tokens. For other
tokens, use their signed claims. A global grant has no domain or
scope type. Use the stored target domain and include the restriction in
the mutating statement. The reachability checks return 404 for hidden
targets. Permission denials produce a 403 and a `console.denied` audit.

When the audit reason header is absent or empty, the role, scope set,
identity and upgrade handlers check the applicable area in
`audit_policy.reason_required_areas`. A required reason produces 400 only
after the `sensitive_action.reason_missing` audit commits. An unreadable
policy or failed audit produces 500. An unknown commit produces 503 without
an operation ID. These paths must leave the requested operation unapplied.

## Inputs and outcomes

Require one bounded object with exact field names. Reject duplicate keys,
malformed UTF-8, a second value, invalid numbers, unknown fields on closed
objects and nulls in required fields. Use the shared HTTP problem types for
refusals. Project a full database result before writing any response.
Keep successful writes distinct from conditional GET or HEAD responses.
An `If-None-Match` match on a write cannot produce 304.

Use the verified actor in commands. Ordinary F01 writes create no operation
receipt. Do not retry an uncertain commit as a new write.
Organization-wide actions require explicit global authority. Application
sessions cannot borrow the worker or owner credential.

## User administration (#277, #282)

User reads require one of `users.read`, `identity.write`,
`access.policy_read` or `access.policy_write`. Session reads accept these
within scope or global `audit.read`. The search filter escapes LIKE
wildcards. Alias, quota and app-access changes require `users.create`.
Resolve the primary mailbox and repeat ownership checks in the mutation.
Use `set_app_entitlement` for application access.

Return 500 when a required query or row decode fails, even after earlier
valid rows. This includes user flags, aliases, app access and passwords,
sessions, roles and their members, permission sources, departments and
email address policies. Each user on a page requires one flags row.
A missing primary mailbox and an unassigned department remain valid.

The lifecycle adapter uses `users.create` for creation, CSV import and
app-password revocation, `users.suspend` for updates, `users.delete` for
deletion and `users.password_reset` for password and secure-account
operations. Check guest restrictions and `admin_can_manage` before
mutation. Validate password policy before hashing.

- [Lifecycle reducers](../../../../sql/DOX.md#rust-admin-user-lifecycle-transactions-282)
  handle creation, updates and deletion. Publication through the outbox
  joins the transaction when enabled. Direct delivery and welcome mail
  run after a successful command.
- CSV import applies `provision_account` per row. The header determines
  the column count. Keep row errors separate from successful rows.
- Protection denials roll back the requested work and emit a separate
  `admin_protection.denied` record.

## Roles and access governance (#278–281)

Keep [known permissions and console access](src/roles.rs) aligned with the
[sensitive permission list](src/idv2_ops.rs). The retired mail ingestion
permission belongs to none of these lists. Operator backup and restore
retain their own permissions.

Role groups, memberships, effective permissions, access reviews and
activation policy changes require `roles.manage`. Restrict scoped reads
and writes to the assigned domain. Resolve effective permissions from
current assignments. A role reducer checks live scope, protection,
permission classes and separation of duties before it commits the
requested change and audit together. A bulk job can enqueue before the
worker evaluates individual targets. The worker records `out_of_scope`
on targets it cannot modify.

`GET /admin/roles/{id}` includes every member. The required `grantedBy`
field is the administrator ID for a manual grant and JSON `null` for an
SSO assignment (V021).

Scope sets require `scope_sets.manage`. Use
`rust_admin_scope_*` reducers for membership and set changes. Validate
the member type and label, including the quoting of names and backslashes.
Report duplicate names and refusals to delete an in-use set. Access review reducers handle
start, decisions and closure. Personal activation routes use the verified
user and `admin_role_activate` or `admin_role_deactivate`. Keep approval
columns intact when updating activation policy.

### Mixed-role global actions and emergency revocation

The [Stage B guard](src/admin_mixed_scope_guard.rs) checks a direct user
and the live admin principal against a complete assignment snapshot. Supply
the count independently and include each row once, with expiry and JIT
activation resolved by the store. Bind the snapshot to the tenant, owner
and current assignment generation. Advance that generation on permission,
scope or membership changes. Check the session generation separately.

Any active domain restriction or override vetoes global actions, even on
an unrelated role. The exact permission must be global on the principal
and present on an active assignment without object restrictions.

Emergency role revocation requires global `roles.manage`, the exact active
target assignment, tenant, owner and generation, and an explicit visible
single-line reason of at most 1,024 UTF-8 bytes. The guard returns audit
data bound to the verified actor and target. It performs no I/O. Recheck
under lock on every attempt and commit the revoke, generation change
and audit together.

## Identity sources and jobs (#369)

`idv2.rs` parses list options for sources, people, conflicts, events and
transitions. Reads require `users.read`. Events require global `audit.read`.
Check UTF-8, percent encoding, parameter names and repetitions, limit
1–500, filters, state and sort before the query. Reject semicolon
separators. Cursors are canonical unpadded base64url JSON bound to actor,
scope, filters and resource. Reject folded or duplicate fields. Expiry
after 15 minutes produces 410. A page is complete only when all requested
rows have decoded successfully. A missing or malformed provider mapping
query cannot produce a partial list.

`idv2_ops.rs`, `idv2_source.rs` and `idv2_writes.rs` implement detail,
inventory, lifecycle, configuration, conflicts and jobs. Apply the
audited permission check, then the resource's global and target checks.
The job permission alternatives are `audit.export` or both
`system.upgrade` and `identity.write`. Check job kind and owner inside
the cancellation command. A running job returns `Retry-After: 2`.
Keep a missing job distinct from a failed query or a malformed column.

Validate a typed source document including endpoint and metadata fields.
Use the deployment-scoped codec for `identity_source.<key>`. Seal the
document and secret values in one envelope. Apply the generation check
inside `identity_source_config_apply` or `identity_source_secret_set`.
Return 500 for unreadable configuration. Replacing an existing source
requires its current generation. AD and LDAP dry runs with configured
secrets use the directory transport probe. Distinguish an invalid runtime,
a refused bind, a failed connection and a successful probe. A missing
probe implementation returns 503.

## Identity transitions (#370)

The fourteen routes share the identity gates. Validate the transition
identifier, bounded body, reason, strong generation or digest tag and
idempotency key. Check reach before executing an `identity_transition_*`
reducer. The preview uses person reach. Commands have a 64 KiB body
limit. An approval request ID is a positive decimal string without leading
zeroes. Only canonical positive transition generations can become ETags.

Step-up completion checks fresh AAL2 and two verified factors. Bind the
session to the actor and issue time. Bind the proof to the specific
transition, challenge and preview. A protected request creates a linked
approval. Request, execution, rollback and retry return 202 on success.
Use the stable report projection for its ETag, excluding `generatedAt`.
No matching transition is 404. A malformed report row is a server error.

## Upgrades and diagnostics (#371)

Upgrade routes check `system.upgrade` then `identity.write`. Doctor needs
`identity.write`. Diagnostics need global `audit.export`. Canary and rollback
use the identity reason policy. Creating or deleting diagnostics uses
the audit policy. Preflight reads schema version and runtime readiness.
Shadow and doctor validate key availability. Diagnostic download checks
the job before invoking the auditing reducer. Keep bundle expiry, missing
jobs, current progress and database failure distinct.

## Departments and email address policy (#372)

Use `rust_admin_department_*` for department changes. Validate positive
parents, self or descendant moves, empty updates and sort order before
rewriting paths. Policy filters and additional templates are typed arrays.
On create and match count, an absent or empty filter is unrestricted. PUT
keeps omitted lists, replaces populated lists and clears `[]` to SQL NULL.
An empty PostgreSQL array would match no recipients. Policy reads omit
cleared lists. Verify the response and stored values in
`suite_admin::admin_org_policies::policy_update_*`.
`rust_admin_eap_reorder` swaps priorities in two phases within one
transaction. A collision with an unlisted priority is 409. Preview checks
positive IDs and maps BZ076 to 422 and BZ075 to 409. Match count validates
domain IDs and mailbox type.

## Security fixes: domain-scoped admin boundaries (#510)

- #373 alias: `add_alias` binds only an address of the mailbox's own domain for a scoped
  admin (`alias_domain_allowed` gives the route its 403; the INSERT repeats it).
- #384 scope sets: the restriction is derived in SQL from the caller's live `scope_sets.manage`
  grants (`admin_domain_restriction`: 0 org-wide, a domain, or -1 none, so a domain-less OU/set
  holder gets nothing) by the list/get reads and by every reducer itself; a foreign or
  domain-less set is 404, create with another domain or none is 403.
- #393 activation policy: `sod::role_in_scope` / the PUT statement use the same SQL restriction
  over `roles.manage` grants; a scoped holder reads and writes the policy of roles owned by its
  domain only (404 otherwise, nothing without a domain grant).
- #402 departments: reducers `rust_admin_department_create|update|delete` refuse an actor whose
  `users.create` grants reach a whole domain unless one is org-wide (403); `assign_user` uses
  `admin_can_reach_perm`. Email-address policy writes (create/update/delete/reorder/apply) need
  an org-wide `identity.write` grant (`org_policies::org_wide`, 403 + console.denied).

## Group mapping replacement (#760)

A provider replacement requires an unscoped identity administrator. The
1 MiB input must be a complete JSON list of objects with `idp_group` and
optional `distribution_group_id`, `admin_role` and `department_id`. Only `[]`
clears the list. Reject null, positional rows, duplicate keys, aliases and
extra fields before invoking the reducer. The existing role, department
and distribution-group checks still apply.

## Migration identity and disposition

H04 Stage A (#1047) runs [verify_cutover](src/migration_identity_disposition.rs)
in memory. Supply the authenticated tenant, immutable manifest ID, current
Unix seconds and complete source inventory independently of the decisions.
Change the manifest ID when the snapshot changes. The host authenticates
reviewers, verifies their authority and supplies fresh source probe results.
Recheck at cutover. This verifier grants no access and performs no I/O.

Require 1–10,000 identities and 1–100,000 items. Each source needs one
approved immutable ID pair with a unique target in the tenant. Display names
(up to 256 UTF-8 bytes) only flag collisions. After trimming and lowercasing,
every matching name needs explicit collision review. An expired guest needs
a review dated between expiry and the current time, inclusive.

Each item must have a mapped owner and exactly one decision. Choose
`MigratePreserve`, `Convert`, `Reissue`, `RetainReadOnlyAtSource` or `Block`.
An unrecognized protection requires explicit review of that item and
decision. Retention requires a tenant custodian, a future review expiry
and independent evidence of successful read and denied write for that
custodian, item and exact HTTPS endpoint. Use a DNS host and nonempty
resource path within 2,048 bytes, without credentials, queries or fragments.
Missing custody, `Block` or any failed check rejects the entire cutover.

## Team cutover recovery

H11 Stage A (#1196) runs [DeltaVerifier](src/team_cutover_delta.rs) in memory.
Supply the trusted tenant, team and nonzero cutover epoch independently of
the starting cursor. Keep one verifier for the recovery. Cursors, rows and
reads must match that scope. Check each contiguous batch against independent
source counts. Repeated member/version/status tuples or message IDs within
or across batches reject the batch without changing state or advancing the
cursor. Membership changes may arrive out of order. Revocation wins ties.
Verification grants no access and performs no durable writes.

## Exchange estate and delegate migration (EX13-15, #1563)

The [offline guard](src/estate_delegate_collector_guard.rs) collects complete
permission probes for one mapped user or shared mailbox. Resolve effective
individual trustees first. Bind the tenant, company, mailbox and generation
independently. Advance the generation on mapping, source, policy or revocation
changes. Full Access permits only read. Each send mode needs its own evidence.
Recheck every proposed grant against live decisions on a V025 target with
matching ownership, visibility and Sent-copy flags. The guard makes no writes.

## Verification

Run the `setjoind` targets `suite_admin` and `admin_identity_v2` through
the isolated database lane, plus the `setjoin-admin-identity` and
`setjoin-admin-adapters` library tests. Use [live identity cases](../../../bins/setjoind/tests/admin_identity_v2.rs)
for request bodies, HTTP status, complete headers and JSON, exact row
changes, absence of operation receipts, audit and notifications. Observe every repeat separately.
For transitions verify step-up digests, approvals, session revocation,
execution and rollback against the live fixture. The policy failure cases
change only a disposable database and restore its schema before returning.
