# Conditional access (F03, #313/#314)

`setjoin-conditional-access` depends only on foundation crates (`http-wire`, `authz`, `contracts`, `db`,
`pg`) and no other family crate. The gateway adapter `crates/admin-adapters/src/conditional_access.rs`
translates HTTP (one `Intercept`, a method/pattern `action()` table, one `gate()`); business
authority stays in reducers. The actor comes from the sealed auth context; path ids, query
strings and bodies name targets and never grant authority.

## Assistant processing governance

[Consent and writeback](GOVERNANCE.DOX.md#assistant-processing-governance)

## Self-hosted extension approval

[Review scope and revocation](GOVERNANCE.DOX.md#self-hosted-extension-approval)

## Outlook Web add-in guard

[Commands and send review](GOVERNANCE.DOX.md#outlook-web-add-in-guard)

## Platform comparison

[J05 Stage A comparison criteria](GOVERNANCE.DOX.md#platform-comparison)

## Offline posture guard (J05 Stage B, EX13-04, #1055/#1552)

[`offline_posture_guard`](src/offline_posture_guard.rs) checks one operation
per call. The host serializes checks on one in-memory guard per verified
session, including retries and refreshes. It pins the original issue and
expiry times. Bind the direct, authenticated owner to the tenant, device,
enrollment, profile, platform and server-issued `session_id`. Match the
user, enrollment and profile generations. Resolve each binding independently
from trusted records.
The host owns Exchange transport and authentication checks, enrollment
lookup, attestation verification and durable revocation.

Call `evaluate` at each use, wake and heartbeat with nondecreasing trusted
Unix seconds. Even offline workloads require live authority checked in
the same second, current policy and a verified attestation. Only `Ok(())`
admits the operation. Keep denial reasons internal. `observe` alone never
grants access.

- A matching live record permanently revokes the session on explicit
  revocation, disabled account or profile, inactive enrollment, or a
  revocation watermark or password change at or after issue.
- A current, matching attestation reporting compromise also revokes the
  session. Every later `evaluate` returns `Denial::Revoked` before checking
  inputs or advancing the clock, even without live authority or with a
  newer clean proof. Require fresh sign-in with a new session ID and
  re-enrollment as needed. After state loss, require fresh sign-in.
- Proofs must date from session issue through the current second and be
  younger than the policy TTL (1–86,400 seconds). An OS below the floor,
  missing encryption or a disabled screen lock clears grace. Recovery
  requires a strictly newer compliant proof and successful online check.
- Only the host can select `Online` after fresh authentication. Success
  starts or renews grace. Offline use cannot extend it. Zero grace disables
  offline access. Both grace and session expiry exclude the end instant.
  Within a session the OS floor can only rise, and TTL and grace can only
  shrink. Grace is capped at 86,400 seconds.

[Unit tests](src/offline_posture_guard/tests.rs) use synthetic records.
Stage B adds no route, persistent store or rollout approval.

## First-round candidate audit

[J01 provenance and dispositions](GOVERNANCE.DOX.md#first-round-candidate-audit)

## Twelve-round candidate audit

[J02 coverage and approvals](GOVERNANCE.DOX.md#twelve-round-candidate-audit)

## Rolling candidate audit

[J03 sources and cutoffs](GOVERNANCE.DOX.md#rolling-candidate-audit)

## DM migration isolation

[Membership and mapping checks](GOVERNANCE.DOX.md#dm-migration-isolation)

## Collaboration authorization matrix

[G01 scenarios and isolation](GOVERNANCE.DOX.md#collaboration-authorization-matrix)

## Restricted collaboration pilot approval

[G02 grants and restrictions](GOVERNANCE.DOX.md#restricted-collaboration-pilot-approval)

## Collaboration acceptance evidence (G03 Stage 0, #1122)

[Receipt lifecycle and readiness](GOVERNANCE.DOX.md#collaboration-acceptance-evidence-g03-stage-0-1122)

## Admin applicability

[J04 report scope and evidence](GOVERNANCE.DOX.md#admin-applicability)

## Route ownership

| Slice | Routes | State |
| --- | --- | --- |
| `policies` (#313, `src/policies.rs`) | List and create at `/admin/conditional-access/policies`. Update, delete, restore and promote by ID. Restore from audit and reorder at the collection. | ON |
| `remaining` (#314) | Principal resolution, break-glass, sign-in and session logs, revocation, locations, strengths, templates, why-lookup, impact, simulation, coverage, doctor, export, import, comparison and user risk | ON |

Every route mounts at `/api`. Reads need `access.policy_read` and writes
need `access.policy_write`. Record denied requests in `console.denied` and
return 403. Always constrain the resource by the authenticated actor's
reach. Reject creation outside scope. Return 404 for unreachable policy
targets. Organization-wide grants retain the empty impact response for
missing policies.

## Policy model

`src/policy.rs` re-exports the shared schema and evaluator from `setjoin-authz`.
Keep the condition and grant vocabulary in sync with
`ca_validate_policy_document()`. Conditions use exact snake_case keys.
The public policy engine evaluates ordered snapshots with scope, exclusions,
grant combination, AAL and remediation.

## Web collaboration pilot (#1152, G04 Stage A)

[`WebCollabPilot`](src/web_collab_pilot.rs) is an in-memory policy with no route
or rollout changes. Admission requires an enabled tenant and an exact
`(tenant_id, user_id, feature_flag)` grant. Deny wins in either order. Clearing
a rule requires fresh enrollment. Use trusted tenant membership, the sealed
user and a server-selected feature alongside normal authorization.

Serialize each dispatch and its `is_active` check with policy updates.
Disabling a tenant invalidates its sessions. `kill_switch` disables all tenants
on this policy immediately. Re-enabling retains rules for new admissions only.
The host handles other processes, transport closure and already dispatched work.

## Policy operations (#313, #760)

- List by priority, applying reach before returning rows. Include tombstones
  only on `include_deleted=1`. Create and update require a nonempty name
  and accept one bounded JSON object. Reject unknown or repeated fields,
  non-integral priorities, null lists or list elements, and malformed policy
  documents before calling the reducer. Webmail's optional `action` summary
  must match the first grant in `actions`.
- New policies default to off. The V326 compatibility flag default leaves
  off inserts disabled. Existing rows retain their state. Enforce the
  organization-wide priority floor for scoped grants.
- `rust_ca_policy_save` upserts and optionally updates session control in
  one transaction. It returns the upsert snapshot. Session control has its
  own audit row and change notification. A failed session update rolls the
  transaction back. Soft deletion, restore, restore from audit, reordering
  and promotion also use reducers.
- Only the worker pool runs `ca_policy_impact`, `ca_policy_promote` and
  `ca_coverage_report` at runtime. Each rejects unprivileged callers with
  `42501` before accessing data.
- `ca_lockout_guard` requires an effective role with `BYPASSRLS` or
  superuser status before taking the lock. It checks each global
  policy in state `on` with a `block` or `step_up` action, including nested
  grants. BZ080 rejects a policy unless it exempts an enabled administrator
  with a permanent, non-JIT assignment. Direct user exclusions, excluded
  user groups and the break-glass set count. Different policies can exempt
  different administrators.
- Deferred triggers call the worker-owned `ca_revalidate_active_lockout_policies()`
  after changes to role assignments, break-glass settings, user group
  membership or account status. This private `SECURITY DEFINER` function sees
  administrators across domains even for a scoped caller. A transaction
  can replace an exemption before commit.
- Promotion requires policy write reach. A preview reads the seven-day
  summary and blocked list in one statement. Return a zero-impact 200 or
  a 409 `policy_impact` problem. `would_block_users` and `total` count distinct
  blocked user IDs. `shown` covers up to 200 sampled people. The uncapped
  `admin_users` list determines `would_block_admins`. Check both lists for
  the caller, including administrators beyond the sample. Incomplete or
  contradictory impact data cannot produce a clean preview.
- `rust_ca_policy_impact_reach` checks the current policy and every blocked
  person in the list window within that statement. This includes historical
  targets beyond the sample. Use policy read or write reach for the GET list
  and write reach for the preview. Return 404 for the entire list if any
  person is outside that reach. Aggregate-only requests need policy reach.
- The [impact report](../../../../sql/reducers/ca_policy_impact.sql) keeps
  `would_block` as a sign-in event count. `distinct_users` includes every
  decision. An org-wide writer can preview a missing target with zero
  impact. Confirming a missing or off target returns 404.
- Only explicit `confirm: true` reaches the write. The reducer recounts
  people and events after locking the policy. The response reports people,
  the audit field `would_block_snapshot` records events, and an already-on
  retry returns zero without a second audit or notification.
- Map recognized failures to public messages. A duplicate active priority
  gives 409. Keep SQL diagnostics and raw reducer hints internal.
- Test via `suite_admin` group `ca_policies::` and the `ca_*` pgTAP tests.
  Verify both requests of repeated actions, policy snapshots, the ordered
  audit rows and each `conditional_access` notification.

## Console, reports and risk (#314, #760)

`crates/admin-adapters/src/conditional_access_more.rs` serves the console.
Location, strength and break-glass operations require organization-wide
policy grants. The same scope applies to simulation, why-lookup, coverage,
templates, doctor and principal resolution. Locations, strengths,
break-glass accounts, revocations, templates and imports use reducer commands.

- `GET .../named-locations` returns `ip_ranges`, `countries` and `is_trusted`.
  With `include_deleted=1`, active and deleted rows can share names. Sort
  by name then ID. POST and PUT require `name`. Send `cidrs`, `countries`,
  `is_trusted` and `description`. PUT replaces the arrays, so send the
  existing countries and description when changing only the ranges.
  DELETE marks a location deleted. Use
  `POST .../named-locations/{id}/restore` to restore it. The export uses
  `cidrs` and `trusted`.
- `GET .../auth-strengths-list` returns method combinations in `requirement`.
  POST to `.../auth-strengths`. PUT and DELETE use `.../auth-strengths/{id}`.
  Write `combinations` as an array of method lists. Creation requires `slug`
  and `name` and defaults `min_acr` to `aal1`. On PUT, empty `slug`, `name`
  or `min_acr` values preserve the stored fields. Omitted or null
  `combinations` preserves the requirement and `[]` clears it. Export uses
  `combinations`.
  A built-in strength rejects PUT and DELETE with 400 (BZ094). For a custom
  strength, [the reducer](../../../../sql/reducers/ca_auth_strength_set.sql)
  records `ca_auth_strength_delete_noop` and notifies listeners. DELETE
  returns 204 and retains the row. Refresh the list before reporting removal.

Import and comparison require a list of policy objects. Empty lists are
valid. Do not include database diagnostics in rejection responses.

For `from_signin`, the simulator reads history through `AdminRead` on the
worker pool. The query checks the verified actor's current organization-wide
`access.policy_read` or `access.policy_write` grant in the same statement.
Loss of scope returns 403 even for a missing event. An authorized lookup
of a missing or invalid event returns 400. An explicit `user_id` overrides
the recorded user.

The simulator loads a fresh policy snapshot on the request pool and returns
the ordered trace without writing an audit entry or sign-in event.
Sign-in reports preserve null source IPs. Unknown accounts in
`why-lookup` return a 404 problem. Comparison orders removed policies by
name. See `suite_admin::ca_remaining` for HTTP, evaluation, database, audit
and notification checks.

Use the worker credential for the session log and user risk. Risk queries
bind the authenticated actor and check `admin_can_reach_perm` in SQL.
Listing requires `access.policy_read` on each user before sorting and
limiting. Reset requires `access.policy_write` in the update predicate.
Return 404 for a missing or unreachable row. A successful reset commits
the new score, remediation timestamp and `user_risk.reset` audit
together. Select the `user-risk` worker with `RUST_WORKERS_ON=user-risk`.
It reads `feature.user_risk` from the database each tick.

## Evaluation (#405)

`policy::eval::{Context, Snapshot, evaluate}` is the common evaluator for runtime and the
uncached simulator. It preserves first enforcing match, report-only continuation, scope and
exclusion precedence, condition order and `first_failed` diagnostics. Named locations use
parsed IP networks; time windows use IANA zones (unknown zones fall back to UTC). Grant
combination preserves `all`/`one`, unknown-grant denial, AAL/strength checks, device-bound
approval and typed terms/risk remediation. Run
`cargo test -p setjoin-conditional-access --test suite_misc -- evaluation`
for the evaluator and the [independent cases](../../../tests/conformance/authzgates/evaluation-cases.json).
In `setjoind` target `suite_misc`, [policy_store](../../../bins/setjoind/tests/policy_store.rs)
checks request-credential reads, invalidation and cold failures.

`policy::eval::Engine` owns raw policy/location/strength metadata (30 s), independent
membership snapshots (60 s), startup `ca_fail_mode` and break-glass IDs.
On a break-glass read error, `invalidate` retains the previous IDs and
`invalidate_auth` clears them.
The `conditional_access` listener invalidates metadata and reloads break-glass; decisions
are evaluated per request. Preserve the failure classification, including its omissions
for step-up-only actions and invalidated snapshots. `CONDITIONAL_ACCESS_FAIL_CLOSED` is
superseded by the startup `ca_fail_mode` default closed. `risk_score` combines geo/feed/VPN
signals; runtime supplies empty feed and VPN inputs.

The runtime and simulator read `public.ca_runtime_policies` in ascending
priority order. The request pool can read only the evaluation fields of
undeleted `on` and `report_only` policies through this view. Scope and geo
reads also use the request credential. Never use pooled `SET ROLE`.
Device-tier lookups use verified user scope and an explicit user predicate; terms and
cross-user revocations use the worker credential in the host. Verify runtime and simulator behavior in `suite_admin`.

The policy model/store/evaluator lives in `setjoin_authz::policy` (#420) and is
re-exported at the original `policy` namespace; consumers and tests are unchanged.

Security fixes 2026-11-05 (#499, SECFIX3): `bins/setjoind/tests/secfix3_policy.rs` covers the invalidate/reload,
legacy step_up and geo-error fixes implemented in `setjoin-authz` `policy/runtime.rs`.

## Security fix: policies are confined to the caller's reach (#510, #467)

A caller without an org-wide `access.policy_*` grant
(`admin_org_wide_grant`) lists and changes only policies scoped to one user it reaches
(`rust_ca_policy_scope_reach|row_reach|audit_reach`, reach through grants that carry
`access.policy_*` only: `admin_can_reach_perm`); global, group, role and guests
policies are org-wide. `policies::gate` picks 404 (stored policy out of reach, as missing)
or 403 (the scope being written) before a write, and each statement repeats the predicate
(R3). `impact` follows the same read rule; export, diff, import and template instantiate
need the org-wide grant (403). Named location, auth strength and break-glass
writes require organization-wide write access. Simulation, why-lookup,
coverage and break-glass reads require `access.policy_read` at dispatch
and organization-wide policy read or write access (403). The sign-in log requires
reach for a user ID and organization-wide access for a correlation ID.
The worker filters the sessions log by reach. See `bins/setjoind/tests/secfix4.rs` and
`bins/setjoind/tests/ca_policies.rs` for retargeted policies.

Priority floor (owner decision 2026-11-06, #467): a caller without an org-wide `access.policy_write`
grant may not place a policy ahead of any live policy outside its reach. `rust_ca_priority_floor`
is NULL for org-wide admins, else the highest priority among policies it does not reach (0 if none);
create/update with an explicit priority at or below it is refused (403, repeated in the statement),
restore-from-audit checks the snapshot's priority, and `rust_ca_policy_reorder` restacks a scoped
admin's policies from the floor in steps of ten (org-wide admins keep `ca_policy_reorder`
unchanged). See `scoped_policies_stay_behind_org_wide_policies`.

## Security fix: route-permission reach and org-wide list reads (#529, owner-approved 2026-11-06)
`console::can_reach` checks `access.policy_write` for session revocation.
Listing named locations, strengths or templates and running `doctor` or
`resolve-principals` require organization-wide permission, as do coverage and
break-glass account queries.
