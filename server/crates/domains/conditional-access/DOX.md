# Conditional access (F03, #313/#314)

`setjoin-conditional-access` depends only on foundation crates (`http-wire`, `authz`, `contracts`, `db`,
`pg`) and no other family crate. The gateway adapter `crates/admin-adapters/src/conditional_access.rs`
translates HTTP (one `Intercept`, a method/pattern `action()` table, one `gate()`); business
authority stays in reducers. The actor comes from the sealed auth context; path ids, query
strings and bodies name targets and never grant authority.

## Assistant processing governance

[`ai_assist`](src/ai_assist.rs) (#1008, I16 Stage A) previews one versioned
object or byte selection (up to 512 KiB) for rewrite, translation, summary or
analysis. Show the approved scope, location, retention and exit method before
consent. External processing requires explicit provider and region keys.
Offline, revoked, expired, mismatched or unconfirmed requests yield no plan.

The host supplies authenticated live access, current consent, unique operation
IDs and verified digests. Recheck at dispatch and writeback. Only an editor
confirming the exact result can plan replacement of the original scope.
Synthetic provider tests cover denial and result binding. This metadata-only
module leaves [existing routes](../static/DOX.md#assist-and-translation)
unchanged. Live enforcement, durable audit and product acceptance remain pending.
## Self-hosted extension approval

[`extension_approval`](src/extension_approval.rs) (#1050, I06 Stage A) models
one review per direct owner session and mailbox. A same-tenant administrator
with global `access.policy_write` can approve a subset of the requested
document reads, edits and account sends. Review shows the local source,
extension ID, version, host, package digest and permissions. Labels allow
128 ASCII bytes and each permission set allows 1–64 distinct actions.

The host supplies verified snapshots and advances the revision on changes,
including rollback. Check current organization and user rights before each
action. Rejection, revocation, sign-out or observed snapshot changes close
the review. Synthetic unit cases only. No marketplace, runtime dispatch,
persistence or rollout is enabled. Product acceptance remains unverified.
## Outlook Web add-in guard

[`outlook_addin_guard`](src/outlook_addin_guard.rs) (#1156, I09 Stage A)
checks read and compose commands against the approved original's manifest,
live grant and mailbox service. Listing attachments and using a shared
mailbox each require an additional capability. Send review requires an
`OnMessageSend` event and approval for the exact draft, sender and scope.
Missing services or events return denials.

The host supplies trusted snapshots to `plan` and `Plan::recheck`. Rotate
the scope revision on session, sender, item, grant or review changes, even
when restoring earlier values. Serialize rechecks with those changes.
This in-memory guard produces no Office.js reply or delivery. Comparison
with Outlook Classic, an isolated mailbox and an approved original remains
unverified.
## Platform comparison

[`platform_comparison::verify`](src/platform_comparison.rs) (J05 Stage A,
#1055) plans Web, Windows, Mac, mobile, virtual desktop and isolated network
checks. The host supplies trusted synthetic scope, provenance and decisions.
Each device needs distinct copies of the same sample and matching procedures.
The verifier keeps installation, workload and user denials distinct. An
intentional difference requires an exact decision for both runs and values.

Local results leave server, second-device, peripheral and license checks
pending. Missing prerequisites, simulations and unknown platforms cannot
qualify. Limits are 64 targets, 14 observations and 14 approvals per target,
and 128 bytes per label. Original comparisons remain untested. No rollout.
## First-round candidate audit

[`first_round_candidate_audit::verify_roster`](src/first_round_candidate_audit.rs)
(J01 Stage A, #1010) checks exactly 68 distinct original IDs across apps in
one tenant. The host supplies the authenticated tenant, audit day, existing
Classic dates and owner attestations independently of the supplement. IDs,
app names and versions allow 128 bytes each. Other text and HTTPS citations
allow 2,048 bytes each. Source dates use `YYYY-MM-DD` through the audit day.
Malformed provenance, repeated IDs and foreign records reject the whole batch.

As in the [Stage 0 review](../../../../webmail/DOX.md#first-round-candidate-review-j01-1010),
unsigned or changed proposals, pending device checks, unverified evidence and
Classic lifecycle conflicts stay at `NeedsDecision`. Disputed dates remain
in the recorded difference. The audit returns the original retirement and
deprecation dates unchanged. A matching owner review can recommend `Merge`
with a distinct target, `KeepAsEvidence` or `ProposeNew`. No disposition
adopts a requirement or authorizes an implementation ticket. Unit tests use
synthetic records. The verifier performs no I/O or rollout.
## Twelve-round candidate audit

[`j02_candidate_audit::verify`](src/j02_candidate_audit.rs) (J02 Stage A, #1011)
checks the [Stage 0 dossier](../../../../webmail/src/lib/governance/twelveRoundFamilyAdjudication.ts)
in memory. The host supplies authenticated tenant and owner IDs, trusted
originals and checklists, and verified approvals. Each of 65 distinct IDs
from rounds 1–12 must occur in the baseline or Round 1. Both lists must be
nonempty. They may overlap. Each of 17 original downgrade proposals must
match a candidate. `pending_downgrades` returns the intersection with the
pending checklist. IDs retain leading zeroes. Each list allows 4,096 IDs,
each ID 128 bytes and each text field 4,096 UTF-8 bytes.

Version and license footnotes, duplicates and Round-1 matches add no
standalone features. The audit retains evidence and disagreements verbatim.
Open disputes, missing comparisons, hardware holds and listed pending items
stay `PendingVerification`. Only an owner receipt for the exact current
approval target can admit original or reduced scope. Coverage and adoption
grant no product pass or rollout. J02 stays OFF. [Unit tests](src/j02_candidate_audit/tests.rs)
use synthetic records.
## Rolling candidate audit

[`rolling_candidate_audit::verify_roster`](src/rolling_candidate_audit.rs)
(J03 Stage A, #1012) checks slots 1 through 68 in memory. The host supplies
the authenticated tenant, final round, UTC cutoff and a separately verified
record for each slot. Each submission must match its record exactly. The
host verifies source authenticity and applicability before calling. Publication
must precede or equal verification, which cannot exceed the cutoff. All three
dates use `YYYY-MM-DD`.

Product, scope, change and version IDs allow 1–128 ASCII bytes. Each starts
with a letter or digit and permits `._+-` thereafter. Versions must differ.
Within a source class, repeated product, scope and change IDs with the same
version pair fail the whole audit, even across rounds. Duplicate checks fold
ASCII case for those three IDs and preserve version case. Each canonical
source reference identifies a notice or section in 1–512 visible ASCII bytes,
includes a letter or digit and can have only one class.

Preview, retired and inapplicable entries stay excluded. Tenant announcements
remain observations in every round. Applicable official public documents
can yield leads for owner review only before the final two observation rounds.
No result creates a requirement, commits a lead or enables a route. Unit tests
use synthetic records. The original roster and owner sign-off remain unverified.

## DM migration isolation

`dm_migration_boundary::verify_migration` (#1192, H12 Stage A) checks complete
before/after snapshots in memory. The host supplies stable local IDs and trusted
external organization and identity mappings separately from the import. Both
maps default to empty and must be one-to-one, even for unchanged external IDs.
Private DMs have two local members or a group of at least three. Federated
threads need both local and external members. Each thread retains its kind,
exact mapped membership and message count. Public channels, shared destinations
and overflowing batch totals fail verification. No route or write is enabled.

## Collaboration authorization matrix

[`collab_authz_matrix::Checklist`](src/collab_authz_matrix.rs) (#1005, G01
Stage A) models the [Stage 0 design](../../../../docs/design/2026-12-23-internal-collaboration-permission-isolation-acceptance.md).
`plan` takes positive synthetic tenant and fixture IDs and one reference
product. `rows` pairs 19 scenarios with one operation from each of 62 entry
groups. `Entry::details` identifies the authority, intended effect and open
finding. Re-entry excludes earlier history even when a separate grant survives.

`verify` requires all 1,178 distinct rows in the same scope with unchanged
targets. Unknowns stay pending. Isolation, evidence, licenses, thresholds
and stop lines await sign-off. Teams and Skype for Business comparisons
remain untested. This module performs no I/O and grants no pilot approval.

## Restricted collaboration pilot approval

[`collab_pilot_gate::verify`](src/collab_pilot_gate.rs) (G02 Stage A, #1043)
checks one operation against the current organization decision. SP-0 covers
evidence submission, review, withdrawal and expiry. SP-A separately covers
synthetic internal Web text reads and posts. Neither permits sharing files,
attachments, real phone numbers or emergency routing takeover. Both phone
and emergency operations must appear on the explicit forbidden list.

The host verifies the signers and computes the manifest digest over the pilot,
tenant, stage, site, version, flag snapshot, grants, prohibitions, handling
plan, positive retention period in days and licensing inventory. Supply one
current decision each for organization approval, data handling, retention,
licensing and independent review. The reviewer must be outside the pilot
accounts and other signers. Supply missing, stale or unverifiable decisions
as absent. Never fall back to an older approval.

Use the authenticated tenant, account, role and server-selected operation.
The gate accepts up to 256 distinct grants and 10 distinct prohibitions.
Site, version and role are case-sensitive ASCII identifiers of 1–128 bytes
starting with a letter or digit and allowing `.`, `_`, `-` and `+`.
Missing evidence, denial, invalid scope or inability to enforce the limits
returns `RetainExistingSystem`. Desktop visibility confers no authority.
This in-memory check leaves G03 evidence, G04 enrollment, live ACLs and
rollout decisions separate. It adds no route, storage or feature switch.

## Collaboration acceptance evidence (G03 Stage 0, #1122)

[`collab_evidence_ledger`](src/collab_evidence_ledger.rs) evaluates a pilot in
memory. The host supplies authenticated actors, verified receipt digests,
nondecreasing Unix seconds, the live tenant build and flag snapshot, and the
full list of required scenario and role pairs. Only the latest submission
for each pair counts. Every pair needs an unexpired, independently approved
pass. Empty lists, missing evidence and exceptions cannot qualify a pilot.

The ledger retains up to 4,096 receipts including closed ones. Checklists
allow up to 256 pairs. Build, flag, scenario and role labels each allow
up to 128 UTF-8 bytes. Receipts expire within 365 days of submission. The
ledger rejects times after Unix second 253402300799. Invalid tenant IDs and
missing receipts leave the clock unchanged on review or withdrawal.

Each digest identifies one immutable submission across tenants and outcomes.
Withdrawal, expiry and configuration mismatch preserve the review history.
Run `pilot_readiness` on every build or flag change. It marks mismatched
receipts for that tenant as needing re-verification, even after rollback.
The module's unit tests cover lifecycle, isolation and readiness. Stage 0
adds no routes, storage or rollout approval.

## Admin applicability

[`admin_applicability::report`](src/admin_applicability.rs) (J04 Stage A, #1013)
requires an unrestricted admin and a live tenant-wide report grant matching
the actor and generation. The host supplies current receipt metadata and Unix
seconds for up to 128 app, platform, version and workflow scopes. Keys use
1–64 ASCII letters, digits, dots, hyphens or underscores and start with a
letter or digit. Each column accepts at most one receipt per scope.

Business outcome, file round-trip, legacy client, permissions and history
are independent. Only a current, independently approved matching run can
show availability. Differences and active exceptions restrict it. Missing,
expired, withdrawn, wrong-version or unapproved evidence and expired exceptions
require review. Evidence details are limited to opaque IDs and typed results.
Synthetic fixtures cover the in-memory rules. No route, raw material access,
product qualification or rollout is enabled.

## Route ownership

| Slice | Routes | State |
| --- | --- | --- |
| `policies` (#313, `src/policies.rs`) | List and create at `/admin/conditional-access/policies`. Update, delete, restore and promote by ID. Restore from audit and reorder at the collection. | ON |
| `remaining` (#314) | Principal resolution, break-glass, sign-in and session logs, revocation, locations, strengths, templates, why-lookup, impact, simulation, coverage, doctor, export, import, comparison and user risk | ON |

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

The simulator loads a fresh request-scoped snapshot, optionally with a
sign-in event. It returns the ordered evaluation trace without writing an
audit entry. Sign-in reports preserve null source IPs. Unknown accounts in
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
membership snapshots (60 s), startup `ca_fail_mode` and last successful break-glass IDs.
The `conditional_access` listener invalidates metadata and reloads break-glass; decisions
are evaluated per request. Preserve the failure classification, including its omissions
for step-up-only actions and invalidated snapshots. `CONDITIONAL_ACCESS_FAIL_CLOSED` is
superseded by the startup `ca_fail_mode` default closed. `risk_score` combines geo/feed/VPN
signals; runtime supplies empty feed and VPN inputs.

Policy, scope and geo reads use the request credential, never pooled `SET ROLE`.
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
need the org-wide grant (403). Named location, auth strength and break-glass writes need the org-wide write grant, and
simulate, why-lookup, coverage and the break-glass read the org-wide read grant (403); the
sign-in log by user needs reach (by correlation id: org-wide); the sessions log is filtered by
reach on the worker credential; a missing and an unreachable policy both
return 404. See `bins/setjoind/tests/secfix4.rs`.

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
