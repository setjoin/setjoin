# Conditional access (F03, #313/#314)

`setjoin-conditional-access` depends only on foundation crates (`http-wire`, `authz`, `contracts`, `db`,
`pg`) and no other family crate. The gateway adapter `crates/admin-adapters/src/conditional_access.rs`
translates HTTP (one `Intercept`, a method/pattern `action()` table, one `gate()`); business
authority stays in reducers. The actor comes from the sealed auth context; path ids, query
strings and bodies name targets and never grant authority.

## Route ownership

| Slice | Routes | State |
| --- | --- | --- |
| `policies` (#313, `src/policies.rs`) | 8: `GET|POST /admin/conditional-access/policies`, `PUT|DELETE .../policies/{id}`, `POST .../policies/{id}/restore|promote`, `POST .../policies/restore-from-audit|reorder` | ON |
| `remaining` (#314; `locations`, `strengths`, `console`, `exchange`, `risk`, `cmd`) | 27: resolve-principals, break-glass, signin-log, sessions (revoke, log), named-locations (5), auth-strengths (4), templates (2), why-lookup, `policies/{id}/impact`, simulate, coverage, doctor, export/import/diff, `/admin/user-risk` (2); plus the user-risk cron | 27 ON |

Every route mounts at `/api`. Reads need `access.policy_read` and writes
need `access.policy_write`. Record denied requests in `console.denied` and
return 403. Always constrain the resource by the authenticated actor's
reach. Reject creation outside scope. Missing and unreachable policy
targets have the same 404 response.

## Policy model

`src/policy.rs` re-exports the shared schema and evaluator from `setjoin-authz`.
Keep the condition and grant vocabulary in sync with
`ca_validate_policy_document()`. Conditions use exact snake_case keys.
The public policy engine evaluates ordered snapshots with scope, exclusions,
grant combination, AAL and remediation.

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
- Promotion reads seven days of impact before deciding. Without confirmation
  the operation is read-only. Return a zero-impact 200 or a 409
  `policy_impact` problem carrying the typed counts, user lists, window and
  caller lockout flag at the top level for Webmail. Reject incomplete impact
  data. A missing target previews with zero impact, and confirming it returns
  404. Enforce only on explicit `confirm: true`.
- Map recognized failures to public messages. A duplicate active priority
  gives 409. Keep SQL diagnostics and raw reducer hints internal.
- Test via `suite_admin` group `ca_policies::` and the `ca_*` pgTAP tests.
  Verify both requests of repeated actions, policy snapshots, the ordered
  audit rows and each `conditional_access` notification.

## Slice `remaining` (#314)

- Adapter `crates/admin-adapters/src/conditional_access_more.rs` (`More` actions, one `serve`); the worker
  executor (`ConditionalAccessRoute.worker`, `DB_WORKER_DSN`) serves the two reads/writes Go does on
  its worker pool: `sessions/log` and `/admin/user-risk` list and reset. Every write is a receipted
  command calling Go's reducer (`ca_named_location_set|restore`, `ca_auth_strength_set`,
  `ca_break_glass_set`, `revoke_user_sessions`, `ca_template_instantiate`, `ca_policy_import`); user
  risk reset is one statement carrying Go's UPDATE plus its `user_risk.reset` audit row.
- `simulate` (#405) is ON: request-credential, fresh `Snapshot::load`, Go body decoding and
  optional sign-in-log context, no runtime cache and no audit writes. The shared evaluator
  renders Go's exact ordered trace bytes (`SimulateWithPolicies`).
- Mirrored Go facts and post-parity fixes (#253): raw-write handlers (`impact`, `coverage`, `doctor`,
  `import`, `templates instantiate`) carry no `Cache-Control`; `diff` answers `removed` in name order
  and canonicalizes JSON key order; `ca_named_location_set` coalesces NULL `cidrs`/`countries` to
  `[]` and rejects malformed CIDRs/bare IPs with 400; `resolve-principals?groups=` resolves active
  `directory_groups` and `user_group_members`; `ca_auth_strength_set` handles JSON null combinations
  and partial updates; `signin`/`why` emit `null` for NULL `source_ip`; `why-lookup` unknown user is
  404 `{"found":false}`; `impact` 22023 is 400 `request failed`.
- Select `user-risk` (`crates/worker-adapters/src/user_risk_worker.rs`) with
  `RUST_WORKERS_ON=user-risk`. It reads `feature.user_risk` from the database each tick. Oracle
  `tests/user_risk_worker.rs` (overlay `tests/conformance/conditional-access/user_risk_tick_test.go.txt`).
- Oracle `tests/ca_remaining_oracle/mod.rs`, target `ca_remaining`; batch driver `GOFREE_CA2_CASES`
  runs many cases against one Go process.

## Evaluation (#405)

`policy::eval::{Context, Snapshot, evaluate}` is the common evaluator for runtime and the
uncached simulator. It preserves first enforcing match, report-only continuation, scope and
exclusion precedence, Go condition order and `first_failed` diagnostics. Named locations use
parsed IP networks; time windows use IANA zones (unknown zones fall back to UTC). Grant
combination preserves `all`/`one`, unknown-grant denial, AAL/strength checks, device-bound
approval and typed terms/risk remediation. Verification: `cargo test -p
setjoin-conditional-access --test evaluation`. `evaluation_vectors` replays 63 independently recorded Go cases; `bins/setjoind/tests/policy_store.rs` (`setjoind`) checks
real request-credential reads, invalidation and cold failure modes.

`policy::eval::Engine` owns raw policy/location/strength metadata (30 s), independent
membership snapshots (60 s), startup `ca_fail_mode` and last successful break-glass IDs.
The `conditional_access` listener invalidates metadata and reloads break-glass; decisions
are evaluated per request. Preserve Go's failure classification, including its omissions
for step-up-only actions and invalidated snapshots. `CONDITIONAL_ACCESS_FAIL_CLOSED` is
superseded by Go's startup `ca_fail_mode` default closed. `risk_score` combines geo/feed/VPN
signals; runtime supplies the same empty feed/VPN inputs as Go.

Policy, scope and geo reads use the request credential, never pooled `SET ROLE`.
Device-tier lookups use verified user scope and an explicit user predicate; terms and
cross-user revocations use the worker credential in the gateway. Runtime and simulator
HTTP evidence: [shared corpus](../../../tests/conformance/authzgates/README.md).

The policy model/store/evaluator lives in `setjoin_authz::policy` (#420) and is
re-exported at the original `policy` namespace; consumers and tests are unchanged.

Security fixes 2026-11-05 (#499, SECFIX3): `bins/setjoind/tests/secfix3_policy.rs` covers the invalidate/reload,
legacy step_up and geo-error fixes implemented in `setjoin-authz` `policy/runtime.rs`.

## Security fix: policies are confined to the caller's reach (#510, #467)

Owner-approved security fix 2026-11-05, divergence from frozen Go (record:
`tests/conformance/conditional-access/divergences.json`). Go had no tenant filter on the
policy routes. Now a caller without an org-wide `access.policy_*` grant (SQL
`admin_org_wide_grant`) lists and changes only policies scoped to one user it reaches
(`rust_ca_policy_scope_reach|row_reach|audit_reach`, reach through grants that carry
`access.policy_*` only: `admin_can_reach_perm`); global, group, role and guests
policies are org-wide. `policies::gate` picks 404 (stored policy out of reach, as missing)
or 403 (the scope being written) before a write, and each statement repeats the predicate
(R3). `impact` follows the same read rule; export, diff, import and template instantiate
need the org-wide grant (403). Named location, auth strength and break-glass writes need the org-wide write grant, and
simulate, why-lookup, coverage and the break-glass read the org-wide read grant (403); the
sign-in log by user needs reach (by correlation id: org-wide); the sessions log is filtered by
reach on the worker credential; a missing policy id is a plain 404 like a foreign one. Tests: `bins/setjoind/tests/secfix4.rs`; mutant
`ca-policy-foreign` in `scripts/dev/test-secfix4-mutants.py`.

Priority floor (owner decision 2026-11-06, #467): a caller without an org-wide `access.policy_write`
grant may not place a policy ahead of any live policy outside its reach. `rust_ca_priority_floor`
is NULL for org-wide admins, else the highest priority among policies it does not reach (0 if none);
create/update with an explicit priority at or below it is refused (403, repeated in the statement),
restore-from-audit checks the snapshot's priority, and `rust_ca_policy_reorder` restacks a scoped
admin's policies from the floor in steps of ten (org-wide admins keep `ca_policy_reorder`
unchanged). Mutant `ca-priority-ahead`; test `scoped_policies_stay_behind_org_wide_policies`.

## Security fix: route-permission reach and org-wide list reads (#529, owner-approved 2026-11-06)
`console::can_reach` (session revoke) uses `admin_can_reach_perm(.., '{access.policy_write}')`, not any grant. The named-location, auth-strength and template lists, `doctor` and `resolve-principals` need an organization-wide `access.policy_read|write` grant (`conditional_access_more::serve`, like coverage and break-glass). Goldens `loc-list`, `strength-list`, `templates-list`, `doctor`, `principals` `-foreign` re-baselined. Mutants `ca-revoke-any-grant`, `ca-list-reads-any-grant` (`scripts/dev/test-secfix8-mutants.py`).
