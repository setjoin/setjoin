# Administration HTTP adapters

The unified host registers [Edge routes](../edge-contract/src/route_catalog.rs).
This crate binds HTTP requests to domain operations. Use the verified actor
and live grants. Keep transactions, scope checks and audit effects in the
[admin identity domain](../domains/admin-identity/DOX.md) and its reducers.

[Platform updates](src/platform_updates.rs) binds client notifications,
offline bundles, the deployment wizard and upgrade evidence. The
[dispatch tests](../../bins/setjoind/tests/f16_dispatch.rs) ensure that
retired mail ingestion paths stay unregistered on the admin adapter.

The [IMAP connector](src/migration_runner/imap.rs) supplies per-message read
and flagged state for [initial imports](../domains/mailboxes/RUNNER_EXCHANGE.md).
The [EWS cutover adapter](src/migration_runner/ews_cutover.rs) verifies the
[Stage B freeze, restart and sign-off contract](../domains/mailboxes/RUNNER_EXCHANGE.md#ews-cutover-1563-1564-stage-b)
against a completed job and independently measured inventories.
[Restart after signed cutover](../domains/mailboxes/RUNNER_EXCHANGE.md#restart-after-signed-cutover)
allows confirmation of an observed MX switch using the original approval and
the latest protected journal. The caller supplies the retained evidence.

Before polling, the [PST export planner](src/migration_runner/pst_export_plan.rs)
checks selected item sizes, then IDs. A volume manifest identifies items
by ID alone, so each selected ID must occur exactly once in the entire
mailbox snapshot. Even a filtered copy triggers `DuplicateItemId`. Correct
the snapshot and rescan. IDs found only in excluded rows may repeat.

[ARCH-048 Journey 7](tests/exchange_ga_journey_7_e2e.rs) (#1531, refs #1526)
drives the migration engine and write fence with an in-memory mailbox and
simulated MX switch. It checks interruptions before and after the final
page commit, stale cursors and journal replay against independent body
and attachment digests before submitting
sanitized IDs to the [evidence verifier](../http-adapters/src/exchange_evidence_bundle.rs).
The EWS adapter tests restart the frozen target and require the latest journal
head and source reconciliation to finish rollback. The synthetic Ex2019Lab
cell runs without a database and cannot qualify a release.
The [durable worker case](tests/exchange_ga_journey_7_e2e/durable_worker.rs)
uses a disposable PostgreSQL 17+ clone to recheck the full journal and
Sent-copy settings at restart and MX confirmation.

For [T09 recovery](tests/migration_cutover_e2e.rs) (#20),
[`verify_recovery`](src/migration_cutover_verify.rs) checks one mailbox.
Apply source folder and tag mappings only when verifying baseline fidelity.
Record the switch, acceptance of a new delivery, failure and recovery in
that order. Replay or restore and reconcile. A DNS change alone fails.
Drain both queues, then reconcile authoritative deliveries across both
systems using target names. Match each original and the new delivery
exactly once by ID. Reject blank IDs and preserve whitespace in other IDs.

The originals must establish one exact owner for the accepted delivery.
An empty or mixed-owner baseline, an alias or a case change yields one
`Difference::Owner` on the accepted ID even if acceptance and recovery
agree. Preserve any loss, content or attachment differences alongside it.
This offline check grants no write authority. The controlled recovery
drill remains external.

Use [HTTP wire](../http-wire/DOX.md#input) for bounded requests. The
multipart reader verifies the boundary and reads the whole body before
field selection. Apply the existing caps of 10 MiB for user CSV, 50 MiB
for mailbox import, 64 MiB for migration, 2 MiB for recipient certificates
and 5 MiB for personal certificates. Keep field selection in each adapter.

## PST import batches (EX13-21 Stage B, #1569)

[PST import](src/pst_import.rs) supplies the batch entry point behind the
[optional setjoind mount](../../bins/setjoind/DOX.md#optional-http-services). Each batch
requires a direct signed admin, live `users.create` and mailbox reach.
The actor and mailbox domains must match the manifest tenant. Reach uses
the proof's enforced domain or zero for an unrestricted admin, preserving
the global grant check for ownerless shared mailboxes. Supply a fresh
[decoded inventory](../domains/mailboxes/src/pst_import_manifest.rs) with
independently measured archive identity on every call.

Provision `Checkpoint::initial` once per tenant, mailbox and job. Protect the
original SHA-256, BadItemLimit (default zero) and latest checkpoint head in
trusted storage. Apply the [16 MiB checkpoint budget](../domains/mailboxes/DOX.md#pst-checkpoints-ex13-21-1569)
at provisioning, restore and save. Insufficient capacity stops the batch
before receipt lookup, decoding or delivery. On restart, charge settled rows
at their actual size and reserve outcomes only for pending keys.
Reject empty items and items over 50 MiB before decoding. Bound
decoder output by the declared size and verify its length and digest
before delivery. Size errors stop the batch without consuming BadItemLimit.

Every backend call receives the batch's `AdminPermissionProof`. Serialize
writers, recheck live authority on mutation, deduplicate delivery by scoped
content digest and compare the head on save. The batch requests each digest
once and rejects repeated receipts. Return the lowest committed message ID
per digest, including deliveries whose reply was lost. Never recreate a
missing job on resume.

Dry-run is the default. It previews up to 50 pending keys without delivery
or checkpoint writes. Apply records confirmed deliveries, duplicate receipts
and corrupt keys with reasons. The first excess corrupt item is recorded
and stops the job, including on replay. The caller supplies decoding and
durable storage. The stock executable supplies neither and leaves the route OFF.

## Sidecar administration (#1536 Stage B)

[SidecarAdminRoute](src/sidecar_admin.rs) defaults OFF. The
[setjoind mount](../../bins/setjoind/DOX.md#optional-http-services) only exposes
the API-prefixed operations when explicitly bound.
While OFF it claims no requests or sessions. Direct calls return 404.
When enabled, it matches every positive canonical domain ID with or without
the `/api` prefix. Each control instance serves one configured domain.
Check signed administrator status, live `apps.manage` and domain reach
before reporting query or JSON errors. A global grant cannot widen an
enforced domain restriction. Object-confined grants alone are insufficient.
Permission and scope denials return 403 and attempt a `console.denied`
audit with the unprefixed path. Responses carry `X-Request-ID`.

GET `/admin/domains/{domain}/sidecars` returns a JSON array of all 20 entries
in catalog order. Appending `/{app}` returns one object with `app_id`, `repo`,
`license`, `tier`, `server_eligible`, `forbidden_dep_classes`,
`qualification_status`, `state`, `digest` and `revision`. Tiers are
`core_office_engine`, `third_party_sidecar` and `operator_desktop_only`.
Reads report `unqualified` unless the saved digest still matches approved
inventory and passes Stage A validation. A failed recheck leaves the saved
state intact. Desktop-only `boxcraft` always reads as disabled and ineligible.
PUT on its item path returns 422 even for a disable request.

PUT on an item rejects repeated Host, Origin, Referer or Sec-Fetch-Site
headers and applies the shared CSRF check before console admission (403).
Supply a nonblank `X-Audit-Reason` when the `apps` area requires one.
If the header is absent or blank, the [platform helper](../domains/platform/src/lib.rs)
checks the policy through the host's admin worker pool. Omitting a required
reason triggers a best-effort `sensitive_action.reason_missing` audit and
HTTP 400 `reason_required`. If the policy read fails, the helper allows
the write without a reason. The change event omits the reason text.

PUT accepts a closed JSON object of at most 1 KiB with `expected_revision`,
`state` and optional `digest`. Each server app starts `disabled` at revision
zero. For `shadow`, `canary` or `enabled`, supply `sha256:` and 64 lowercase
hex digits matching the host-approved image or binary. The host verifies
bytes and provides the independent release pin and inventory for
[Stage A validation](../domains/office/DOX.md#sidecar-admin-policy-1536-stage-a-refs-1526).
Disabling clears the digest and remains possible after release withdrawal.

A successful PUT increments the app revision and queues one
`sidecar.qualification_changed` event with actor, domain, catalog ID,
previous and new state, revision and digest. Revision conflicts return 409.
A full or closed audit channel returns 503 without changing state. The
host drains the channel. State and revisions live only in memory and reset
on restart. This adapter neither launches engines nor changes runtime flags.

The route tests cover matching and CSRF without a database. The
`sidecar_admin_http` conformance case uses signed sessions and a disposable
database to check live grants, denial audits, catalog reads and PUT effects.

Tracked follow-up #1536 P2-1 — once `Cargo.toml` unlocks, add the
`setjoin-office` dependency and replace both cross-crate `#[path]` includes
and the crate-root catalog import with Office exports.

## Approval routes

[Approval governance](../domains/approvals/DOX.md) owns the personal queue,
policy inputs, active grants and signed email contract. Keep policy audit
and generation changes in the same reducer. External mail can commit `apply_failed` on either the signed link or member path. Only an uncertain applied mail
release carries an operation lookup ID. A rolled-back group delivery failure
returns retryable HTTP 503 (`BZ333`) without a lookup ID. Suppress signed paths on errors.
For a signed email POST, use the verified actor and exclusive expiry.
Forward the deadline to both Drive consumers and both held-mail consumers
on the same decision transaction. A member request cannot supply it.

## MAM routes

[Devices](src/devices.rs) checks the live MAM grant and resolves registry
ids before calling [one device command](../domains/devices/DOX.md#slice-mam-311-default-on).
The reducer owns evidence and notification. Keep the 404 distinction
between missing devices and missing policy keys. A rejected notification
returns 500 with `policy-change notification failed`. Other database errors
return 500 with `database error`. On uncertain COMMIT return 503 with
`X-Request-ID`, omit `X-Operation-ID` and never retry the write.

[MAM requests](../../bins/setjoind/tests/mam.rs) and MDM policies and
wipes accept up to 16 MiB. Device transitions accept 64 KiB.
[Offline](src/offline.rs) policy writes and previews accept 16 KiB,
and [wipe acknowledgements](../../bins/setjoind/tests/offline.rs) accept
1 MiB. Unreadable or oversized bodies return 400 with `invalid JSON`,
or `device_id required` for wipe acknowledgements.

## Agent requests

The [Agent adapter](src/agent.rs) accepts one bounded body up to 1 MiB.
The human confirmation path keeps its sealed HTTP admission. Even for
local-recipient delivery on the separate worker pool, obtain and verify
the [execution snapshot](../domains/agent/DOX.md#confirmation-at-execution)
inside the transaction that claims the proposal.
Use the [Agent request and error contracts](../domains/agent/DOX.md) for
REST commands, OAuth parameters and MCP tools. Check duplicate decoded
names, repeated filters and malformed escapes before dispatch. Consent
accepts each parameter once across its camelCase and snake_case spellings.
Leave OAuth extensions and MCP metadata open. The Agent domain validates
each named MCP argument and its aliases before invoking the tool.

The [Agent admin adapter](src/admin_agent.rs) limits each body to 256 KiB.
Check permissions before parsing the route's filters and closed JSON command.
An absent grant-revocation body is valid. A supplied body must be an object.
For the two [Agent audit routes](../domains/agent/DOX.md#agent-audit-scope),
use the verified actor's query or export proof before reading filters.
Return 403 for a denied scope and 400 for a missing required export reason.
Keep the JSON and formula-escaped CSV downloads behind the same export check.

REST uses Problem Details. Preserve `required_factors` for step-up and
`X-Request-ID` for diagnostics. Only a lost commit reply for an accepted
human confirmation carries `X-Operation-ID`. Reconcile by reading the same
action with live authority. OAuth errors retain their own envelope, including
malformed queries on the matched `GET` or `HEAD` authorize preview. MCP
tool errors keep the JSON-RPC request ID without offering a receipt lookup.

## Identity routes

`identity_migration.rs` dispatches the exact opt-in GET for the
[latest migration receipt](../domains/identity/SELF_SERVICE.md#latest-migration-receipt).
The identity domain selects one owned job. Other status reads keep their existing response.

The paths below are relative to the `/api` mount.

| Slice | Routes | State |
| --- | --- | --- |
| `users` (#277, this crate) | 11: `GET /admin/users`, `GET /admin/users/{id}`, `GET\|POST /admin/users/{id}/aliases`, `DELETE /admin/users/{id}/aliases/{aliasId}`, `GET\|PUT /admin/users/{id}/quota`, `GET /admin/users/{id}/app-passwords`, `GET /admin/users/{id}/app-access`, `PUT /admin/users/{id}/app-access/{app}`, `GET /admin/users/{id}/sessions` | ON |
| `roles` (#278, this crate) | 11: `GET\|POST /admin/roles`, `GET\|PUT\|DELETE /admin/roles/{id}`, `POST /admin/roles/{id}/members`, `DELETE /admin/roles/{id}/members/{userId}`, `POST\|DELETE /admin/roles/{id}/members:bulk`, `GET /admin/permissions`, `GET /admin/users/{id}/effective-permissions` | ON |
| `scope-sets` (#279) | 7: `/admin/scope-sets*` | ON |
| `access-reviews` (#280) | 6: `/admin/access-reviews*` | ON |
| `sod` (#281) | 5: just-in-time role activation `/admin/me/roles*` and role activation policy `GET\|PUT /admin/roles/{id}/activation-policy` | ON |
| `user-lifecycle` (#282, this crate) | 8: `POST /admin/users`, `POST /admin/users/import`, `PUT\|DELETE /admin/users/{id}`, `PUT /admin/users/{id}/password`, `POST /admin/users/{id}/secure-account`, `GET /admin/users/{id}/sign-ins`, `DELETE /admin/users/{userId}/app-passwords/{apId}` | ON |
| `idv2-transitions` (#370) | 14: `/admin/identity/v2/transitions*` (list, read, report, preview, step-up challenge and complete, request, approve, deny, execute, cancel, rollback preview, rollback, effect retry) | ON |
| `idv2-upgrade` (#371) | 12: `GET /admin/identity/v2/upgrade/{status,shadow,retirement-check}`, `POST .../upgrade/{preflight,backfill,canary,rollback}`, `GET .../v2/doctor`, `POST .../v2/diagnostics`, `GET\|DELETE .../v2/diagnostics/{id}`, `GET .../diagnostics/{id}/download` | ON |
| `org-policies` (#372) | 16: departments (6), email-address policies (9), `GET /admin/distribution-groups` | ON |
| `idv2-sources` (#369) | Sources, jobs, conflicts, people, inventory, events and group mappings | ON |

## Authority and responses

The [Stage B request guard](src/admin_request_scope.rs) checks one route-selected
permission against a direct signed admin, fresh principals, a stored target and
an independent approval. Bind approval to the actor, session generation, tenant,
target, owner and target generation. Mixed roles require an unrestricted global
grant for that exact permission within the enforced tenant. Refusals share a
redacted 403. Writers still take `admin_authority_fence()` before row locks and
recheck authorization and ownership in the transaction.

Resolve permissions and domain scope from current governed assignments for
signed administrators. Other tokens keep their signed claims. A failed
authority lookup fails closed. Permission denials write `console.denied`.
Use the [shared problems](src/problems.rs) for refusals. Report an unknown
command outcome with 503 and `X-Operation-ID`.

Read a single bounded object with exact field names. Reject duplicate keys,
unknown properties on closed requests and nulls in required fields. Finish
[all query rows](../pg/DOX.md#complete-query-results-760) and decode required
columns before sending a successful page. Return 500 for a failed query,
missing flags row or invalid column, including failures after earlier rows.
An unassigned department or a missing primary mailbox can be valid.

User reads require `users.read`, `identity.write`, `access.policy_read` or
`access.policy_write`. Session reads also accept global `audit.read`.
Escape LIKE wildcards in the user search. A missing or out-of-scope mailbox
returns 404 on quota lookup. Alias, quota and app-access changes require
`users.create`. Repeat ownership and domain predicates in each statement.
Resolve the primary mailbox before inserting an alias. App access calls
`set_app_entitlement` and maps BZ033 to 404 and BZ226 to 409.

[User tests](../../bins/setjoind/tests/admin_identity.rs) run in `suite_admin`.
Check the full page, error response and stored state after each request.

## Slice `roles` (#278)

Role routes require `roles.manage`. If `roles` is a required reason area,
a missing `X-Audit-Reason` records `sensitive_action.reason_missing` and
returns 400. Domain-scoped administrators see roles in their own domain.
Effective permissions use current assignments. When no console is reachable,
`consoles` is null.

`GET /admin/roles/{id}` includes all members. Each member has a required
`grantedBy` field. A manual grant carries the administrator ID. An SSO
assignment carries JSON `null` (V021). Never omit that member or invent
an ID. [Role tests](../../bins/setjoind/tests/admin_identity_roles.rs)
exercise both cases and incomplete reads.

Role and membership reducers commit the change and audit together. Check
grantor permissions, scope, role protection and separation of duties. A
protection refusal rolls back and records `admin_protection.denied`
separately. Bulk enqueue uses the verified actor. A 202 acknowledges
the queued job. The worker can still report `out_of_scope` for a target.

## Slice `scope-sets` (#279)

List, get and membership routes require live `scope_sets.manage`.
For writes check the `scope_sets` reason policy. List and detail queries
and each reducer derive the domain restriction from current grants.
An inaccessible set returns 404. Check member reach when adding a member.

Each write uses a [scope set reducer](../../../sql/DOX.md#rust-admin-scope-set-transactions-279).
Mutation and audit commit together, refusals are statuses that roll the command back, 23505
is the 409 duplicate, P0001 (in use) is a 409 with the grant count. Unknown commit outcomes
answer 503 with `X-Operation-ID`. Validate the path ID, the complete JSON document and
required fields in order. Duplicate names and source diagnostics use JSON
quoting, including escaped quotes, backslashes and control characters.

[Scope-set integration tests](../../bins/setjoind/tests/admin_scope_sets.rs)
verify memberships, domain reach, duplicate and in-use conflicts, before and
after state, audit reasons and notifications on each call.

## Slice `access-reviews` (#280)

List, get, start, decide, bulk decide and close require `roles.manage`.
Bind the live domain restriction to reads and reducer calls. Order tied
items by ID. Detail returns reviewed and total counts. Missing names for
deleted users or roles render as empty strings.

Validate path IDs before reading the body. Commands use the
`access_review_{start,decide,decide_bulk,close}` reducers with the receipt
in the same transaction. Map BZ060 to 404, BZ061, BZ065, BZ066 and BZ069
to 403, and BZ062, BZ063 and BZ064 to 409. Verify the item state, membership
and audit in [access review tests](../../bins/setjoind/tests/admin_access_reviews.rs).

## Slice `sod` (#281)

The three self-service routes operate on the verified user's assignments.
`admin_role_activate` and `admin_role_deactivate` run in receipted commands.
A pending approval commits the `rbac.jit_activation` request and returns
202. The activation-policy routes require `roles.manage` and enforce the
stored role's domain. The PUT preserves the approval columns.

Check the role ID, parse one object up to 4096 bytes and validate positive
minutes before the database call. BZ104 and BZ105 return 400.
[Activation tests](../../bins/setjoind/tests/admin_sod.rs) exercise the
policy, approval and activation outcomes.

## Slice `idv2-sources` (#369, all 26 ON)

[Identity source and job operations](../domains/admin-identity/DOX.md#identity-sources-and-jobs-369)
cover source configuration, lifecycle, conflicts, jobs, inventory and group
mappings. Reads require `users.read`, with global `audit.read` for events.
Validate query encoding before filtering. Reject unknown or repeated options,
invalid UTF-8 and folded cursor fields. Bind the cursor to actor, scope and
filters. A cursor expires after 15 minutes (410). Validate positive person
IDs and [nonzero UUIDs](../contracts/DOX.md#uuid-identifiers-760) for conflicts.

`PUT /admin/identity/group-mappings/{type}/{id}` calls
`rust_admin_group_mappings_put` to check the actor and scope, refresh grant
authority and update the provider atomically. Unknown SAML providers return
404. The OIDC JSONB merge preserves integers above 2^53. See the
[reducer tests](../../../sql/tests/rust_admin_group_mappings_put.pg).

For a job, require `audit.export` or both `system.upgrade` and
`identity.write`. Check kind, ownership and reach inside the worker
statement. Lifecycle commands use `identity_source_lifecycle`. On a
nonterminal job send `Retry-After: 2`. Apply `If-None-Match` only to GET
and HEAD. Successful writes keep their body.

Seal `document` and `secrets` together under `identity_source.<key>`.
Check the expected generation in `identity_source_config_apply` and
`identity_source_secret_set`. An unreadable document returns 500.
A dry run checks the source key before lookup. With configured secrets,
probe AD or LDAP through `directory_sync::DirectoryProbe`. Distinguish
`runtime_configuration_invalid`, `credential_rejected`,
`directory_probe_failed` and successful validation. A missing probe
returns 503. Secret writes accept `X-Audit-Reason` on its own. When
`X-Identity-Reason` is present the reasons must match.

Run the separate [admin_identity_v2 target](../../bins/setjoind/tests/admin_identity_v2.rs)
against a disposable database. Check response fields, committed source and
job rows, audit events, receipts, notifications and the loopback directory.

### AD lifecycle replay

The [`ad_lifecycle_interop` target](tests/ad_lifecycle_interop.rs) rolls back
its reducer fixtures. `normalized_ad_export_replay` instead commits through
the normalized worker on PostgreSQL 17 or later. Supply a disposable lane,
an explicit matching `DB_WORKER_DSN` and a separate idle, schema-loaded
`LANE_TEMPLATE_DB`. The test creates and drops its own database clone and
uses independent `setjoin_worker` connections for writes and observations.

The [synthetic export](tests/ad_lifecycle_interop/ad_export.rs) tracks one
`objectGUID` through creation, an enabled profile edit, disable and renamed
reactivation. Check stable user, mailbox and link IDs and committed batch
events. Disabling the account revokes the session and advances the source
cursor to USN 105 while the profile retains USN 103. An immediate retry
preserves its receipt. A late retry leaves the reactivated account at USN 109.
Two empty polls under a new worker ID each commit a batch at the unchanged
cursor without replacing the last nonempty receipt.

A competing lease skips fetch, duplicate subjects leave no batch, and a
second source resumes the same blocked `BZ231` match without advancing its
cursor. This fixture exercises neither live AD/LDAP transport nor login,
Outlook or protocol revocation.

## Slice `user-lifecycle` (#282)

`lifecycle.rs` handles data access and validation. The HTTP adapter in
`admin_users_lifecycle.rs` uses the [shared CSV reader](../contracts/DOX.md#csv-records).
An unreadable header fails with 400. Invalid UTF-8, malformed quoting or a
field count mismatch rejects that entire record with its row number and an
empty email. Independently valid records can still commit. The
`suite_admin::admin_users_lifecycle` tests check imported accounts, audit
and notification effects.

All eight routes check live grants. Create, import and app-password
revocation require `users.create`. Update requires `users.suspend`, delete
requires `users.delete`, and reset or secure-account requires
`users.password_reset`. The sign-in grant set includes the global-only
`audit.read`. Domain-scoped sign-in requests receive an audited 403.

The [lifecycle reducers](../../../sql/DOX.md#rust-admin-user-lifecycle-transactions-282)
handle writes. Create, update and delete use the worker connection for
webhook publication and cross-tenant cascades. Each validated CSV row calls
`provision_account` in its own worker transaction after domain and optional
department scope checks. The import returns 200 with `created` and `failed`,
using null when no rows failed. Invalid optional `is_local_admin`,
`department_id` or `quota_bytes` cells count as absent. The HTTP import
accepts the first named file part called `file` in a valid multipart form
of at most 10 MiB.

Password reset calls `admin_reset_password`. App-password revocation and
its `app_password_revoke` audit commit together. A rejected lifecycle
mutation rolls back without a receipt. Protection denials write a separate
`admin_protection.denied` audit. Password validation checks the configured
policy, common passwords and Unicode categories and rejects NUL before
bcrypt hashing at cost 10 with the `$2a$` prefix.

After a committed create, update or delete the gateway dispatches the
corresponding user event to organization and self subscriptions unless the
reducer already queued it in the publication outbox. CSV import sends no
webhook. Welcome mail after creation and session revocation on suspension
run asynchronously.

Create and import resolve the local domain from the canonical email
address. Update ignores an empty display name and checks reach before
reporting no changes. Update checks for guests before JSON decoding.
Password reset checks for guests after the privacy-preserving 404s.
Direct deletion returns 409 when mailbox lifecycle policy requires a
retention workflow. Missing user or app-password rows return 404 for
deletions. App-password storage errors return 500. Sign-ins and secure
account requests return 404 if the scope lookup fails.

## Slice `idv2-transitions` (#370, all 14 ON)

[Transition commands](../domains/admin-identity/DOX.md#identity-transitions-370)
require `identity.write`. Reads need `users.read` and the report needs
global `audit.export`. Check the reason policy for writes except the two
step-up routes. Validate the path, bounded 64 KiB object, reason, digest or
generation fence, idempotency key and reach. Bind the verified actor in
each receipted worker statement. Preview checks person reach.

Step-up binds a fresh AAL2 session and two verified factors to the actor,
transition, challenge and preview. Use a positive decimal string without
leading zeroes for `approvalRequestId`. Request, execution, rollback and
retry return 202. The report rejects the nil UUID and hashes its stable
projection without `generatedAt` so unchanged reports can return 304.

## Slice `idv2-upgrade` (#371, all 12 ON)

[Upgrade and diagnostics](../domains/admin-identity/DOX.md#upgrades-and-diagnostics-371)
use worker reducers. Check `system.upgrade` then `identity.write` for upgrades,
`identity.write` for doctor, and global `audit.export` for diagnostics.
Apply the identity reason policy to canary and rollback and the audit policy
to creating and deleting diagnostics. The preflight checks schema and runtime
readiness. Doctor and shadow check key availability. Download checks the job
before the auditing reducer and sends `Digest`, `X-Setjoin-Manifest-Version`
and `Content-Disposition`. Deleting a missing or foreign job returns 204.

[Upgrade tests](../../bins/setjoind/tests/admin_identity_v2_upgrade.rs)
verify the current database facts and recompute the preflight digest,
excluding `sha256` and `generatedAt`. They reject altered reports.

## Slice `org-policies` (#372, all 16 ON)

The department and policy read routes check mail permissions. Department
writes require `users.create`. Policy writes require global `identity.write`.
The distribution group picker requires `scope_sets.manage`. Pass the actor's
domain restriction to the reducers. Return 500 for incomplete department,
tree or policy results.

Writes carry the foundation receipt (`F01`). Department create/update/delete/assign-user call
`rust_admin_department_*` in one transaction each (`{status,detail[,id]}`, any non-success refusal
rolls back completely). Post-parity fixes (#184): `create` and `update` validate `parentId <= 0` up
front (400 instead of FK 500); `update` also validates empty field sets, self/descendant parent
moves, and int4 `sortOrder` bounds before any subtree path rewrite so failed updates never leave
rewritten paths behind; `rust_admin_eap_reorder` performs a two-phase priority swap inside one
transaction so swapping two enabled policies succeeds with 204 instead of colliding on
`eap_priority_unique_idx` (and maps unlisted priority collisions to 409); `POST .../preview` validates
positive IDs (400) and maps `BZ076` to 422 / `BZ075` to 409 / `22*` to 400; `POST .../match-count`
validates `condDomainIds` and `condMailboxType` (400) and maps `22*` to 400. Policy
create, update, delete and apply are single statements under the receipt.

Policy create, update and match count accept typed filter arrays. Explicit
JSON null lists and null elements fail with 400. On create and match count,
omitted or empty lists mean unrestricted. On PUT, omitted filters and
`additionalTemplates` keep the saved values. Send `[]` to clear them to SQL
NULL. Policy responses omit cleared lists. Match count accepts `personal`,
`shared`, `room`, `equipment` and `distribution` mailbox types.

Deleting a missing department or assigning an unknown user the actor can
reach returns 204. A `duplicateResolution` other than `numeric_suffix`
(including `""`) fails the CHECK with 500. Preview of an unknown policy
returns `null`. Apply enqueues a job. `createdAt` is `created_at::text`.

`GET /admin/departments/tree` orders siblings by `(sort_order, name, id)`
and links descendants with cycle protection. [Organization policy tests](../../bins/setjoind/tests/admin_org_policies.rs)
exercise the HTTP routes and compare the entire tree, saved policy and job rows.

## Security fixes: domain-scoped admin boundaries (#510)

A domain-scoped admin
reads and changes only objects of its own domain; org-wide objects need an org-wide grant
(`Authority::global_any`, SQL `admin_org_wide_grant`); a target's domain always comes
from the stored row; the scope sits in the mutating statement's own WHERE (R3).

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

Verify refused foreign, allowed local and allowed global actions in
[secfix4](../../bins/setjoind/tests/secfix4.rs) in `suite_misc`.

## Conditional access

The [console routes](../domains/conditional-access/DOX.md#console-reports-and-risk-314-760)
use organization-wide policy grants for named locations and authentication
strengths. `POST /api/admin/conditional-access/simulate` requires
`access.policy_read` at dispatch and organization-wide policy access
with or without `from_signin`. Pass the verified administrator proof to
`console::simulation_signin` for the event lookup. The `simulate_` cases in
`suite_admin::ca_remaining` cover scope, revoked grants and user overrides.
The same suite checks list, write and export fields, including the retained
strength after a custom DELETE.

## Group mapping replacement (#760)

A provider replacement requires an unscoped identity administrator. The
1 MiB input must be a complete JSON list of objects with `idp_group` and
optional `distribution_group_id`, `admin_role` and `department_id`. Only `[]`
clears the list. Reject null, positional rows, duplicate keys, aliases and
extra fields before invoking the reducer. The existing role, department
and distribution-group checks still apply.
