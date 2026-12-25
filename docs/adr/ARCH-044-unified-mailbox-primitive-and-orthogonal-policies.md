# ADR: ARCH-044 — Unified Mailbox Primitive and Orthogonal Policies

- **Status:** Accepted product architecture direction (pre-GA cleanup ahead of `V001` baseline re-collapse, [`#756`](https://github.com/setjoin/setjoin/issues/756) / [`#803`](https://github.com/setjoin/setjoin/issues/803))
- **Date:** 2026-12-25
- **Authority:** Domain-modeling grill session (`Refs #948`); builds on [ARCH-021](ARCH-021-mailbox-lifecycle-retention-boundary.md), [ARCH-022](ARCH-022-shared-mail-collaboration-authority.md), [ARCH-041](ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md), and [ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md); aligned with the native Office engine ownership direction (`ARCH-043`, tracked outside this baseline commit — see [`server/DOX.md`](../../server/DOX.md))

## Context

`public.mailboxes` in [`sql/dbschema/V001__baseline.sql`](../../sql/dbschema/V001__baseline.sql) carries remnants of multiple overlapping Exchange-inspired mailbox concepts: a constant `type` column constrained to `'personal'`, four unused resource-booking columns (`resource_capacity`, `auto_accept_meetings`, `max_meeting_hours`, `booking_window_days`), and a duplicate `resource_type` column even though `public.calendars` already owns `resource_type`, `capacity`, and `booking_policy` (used by [`sql/reducers/calendar_freebusy.sql`](../../sql/reducers/calendar_freebusy.sql)). Meanwhile, `mailbox_lifecycle.binding_state` uses the literal `'shared'` for non-retained mailboxes with `user_id IS NULL`, conflating lifecycle binding state with collaboration semantics, and [`sql/reducers/mailbox_delegate_grant.sql`](../../sql/reducers/mailbox_delegate_grant.sql) gates delegate grants on `mailboxes.user_id = p_actor_user_id`, blocking administrators from granting delegates on unbound mailboxes (`user_id IS NULL`).

Ahead of the pre-GA `V001__baseline.sql` re-collapse, several dead tables, toggles, sidecar metadata errors, and an in-DB Collabora container orchestrator remain in the schema and registry even though [ARCH-041](ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md) and [ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md) eliminated pre-GA legacy shims and custom dependency/container managers.

## Decision

1. **Unify on a single `Mailbox` primitive.**
   - Remove constant `mailboxes.type` (`CHECK (type = 'personal')`).
   - Remove the four dead resource-booking columns from `public.mailboxes` (`resource_capacity`, `auto_accept_meetings`, `max_meeting_hours`, `booking_window_days`) and duplicate `mailboxes.resource_type`. `public.calendars` is the sole authority for `booking_policy`, room/equipment `resource_type`, and `capacity`.
   - Rename `mailbox_lifecycle.binding_state` value `'shared'` to `'unbound'`, keeping lifecycle binding state (`bound | unbound | retained`) orthogonal to collaboration role.
   - Express shared-mailbox collaboration through `mailbox_delegates` plus optional labels rather than a separate mailbox type.
   - Fix [`sql/reducers/mailbox_delegate_grant.sql`](../../sql/reducers/mailbox_delegate_grant.sql) so authorized administrators can grant delegates on unbound mailboxes (`user_id IS NULL`), preserving owner self-grant rules for bound mailboxes.

2. **Default delegated Sent-copy policy to dual-copy.**
   - When a delegate sends from a delegated mailbox, default to **dual-copy**: store a Sent item reference in both the shared mailbox `Sent` and the delegate's personal `Sent`. Content-addressed SeaweedFS SHA-256 deduplication avoids duplicating raw MIME and attachment bytes.
   - Expose per-mailbox policy configuration selecting `both` (default), `shared_only`, or `delegate_only`. This supersedes any implicit single-location Sent assumption; future work (`U03`) may layer an optional per-message override on top of the mailbox policy.

3. **Execute pre-GA dead-surface cleanup ahead of `V001` re-collapse.**
   - Remove the `public.folders` shadow table (`public.tags` is the sole folder/label authority).
   - Remove dead `public.signatures` (`public.user_signatures` is the active table).
   - Remove retired `approval.hr_leave` and `approval.hr_expense` toggle remnants from baseline seeds and historical expectations ([ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)).
   - Fix `feature.office_local_open` in [`server/crates/schema/src/feature_registry.rs`](../../server/crates/schema/src/feature_registry.rs), which erroneously declares `requires_sidecar: Some("Collabora")` / `sidecars: &[Sidecar::Collabora]`.
   - Move policy-detail toggles out of the global deployment switch registry (`feature_registry.rs`, currently 98 `SwitchMetadata` entries) into their owning policy tables, targeting roughly 25–30 deployment-level switches.
   - Retire and remove the historical `V224` in-DB Collabora container orchestrator (`public.office_app_revisions` and `public.office_app_operations`), aligning with [ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)'s rejection of custom container/dependency managers. Transitional Collabora deployments use standard Docker Compose and an external URL.

## Non-negotiable invariants preserved

The single `Mailbox` primitive MUST NOT flatten or merge the following boundaries:

- `user_id IS NULL` as the authentication, seat-count, primary-mailbox (`mailboxes_shared_not_primary`), and lifecycle boundary.
- `Send-As` versus `Send-on-Behalf` header and audit attribution.
- `public.distribution_groups` SMTP fan-out, sender moderation, external-sender controls, and SCIM pairing.
- [DES-009](DES-009-chat-bound-drive-space-governance.md) chat- and meeting-bound Drive space governance.
- [ARCH-021](ARCH-021-mailbox-lifecycle-retention-boundary.md) retention custody and dual-controlled permanent purge blockers.
- [ARCH-022](ARCH-022-shared-mail-collaboration-authority.md) private thread comments (`public.mail_thread_comments`) isolated from MIME and standard mail protocols.
- Per-domain tamper-evident audit chains and unconditional `FORCE RLS`.
- Outlook Classic, EWS, and ActiveSync protocol projections where implemented.

## Relationship to prior ADRs

- **[ARCH-021](ARCH-021-mailbox-lifecycle-retention-boundary.md):** Fully consistent. Note the terminology precision: `ARCH-021` itself stated that shared/resource/room/equipment/Guest authorities remain outside v1 without naming the `'shared'` string literal; `'shared'` lives in `V001__baseline.sql`'s `mailbox_lifecycle.binding_state` check constraint and trigger logic. This ADR evolves that schema literal to `'unbound'` without altering `ARCH-021` historically.
- **[ARCH-022](ARCH-022-shared-mail-collaboration-authority.md):** Preserved intact; shared-mail work state and private comments attach to `mailbox_id + thread` regardless of whether the mailbox is bound or unbound.
- **[ARCH-041](ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md) / [ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md):** Extends zero-legacy cleanup and retires the remaining Collabora container orchestrator tables (`V224`) and dead HR approval toggle seeds.
- **`ARCH-043` direction (native Office engine ownership):** Consistent; removing the erroneous Collabora dependency from `feature.office_local_open` and retiring `office_app_*` orchestration supports decoupled native Office progress. (`ARCH-043` is not yet merged into this repository baseline.)

## Consequences

- Mailbox lifecycle, calendar resource booking, and delegation policies each have one unambiguous owner before `V001` baseline re-collapse.
- Shared mailbox onboarding no longer stalls on `mailbox_delegate_grant`'s owner-only predicate.
- Dual-copy Sent storage increases row metadata linearly with delegated sends while blob storage stays deduplicated by SHA-256.
- Implementation lands in scoped pre-GA PRs; this ADR records accepted architecture direction only and does not claim those schema changes are already merged at this commit.
