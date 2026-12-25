# ADR: ARCH-044 — Unified Mailbox Primitive and Orthogonal Policies

- **Status:** Accepted product architecture direction (pre-GA cleanup ahead of the subsequent `V001` baseline re-collapse, [`#756`](https://github.com/setjoin/setjoin/issues/756) / [`#803`](https://github.com/setjoin/setjoin/issues/803))
- **Date:** 2026-12-25
- **Authority:** Domain-modeling grill session (`Refs #948`); canonical vocabulary in [`CONTEXT.md`](../../CONTEXT.md); builds on [ARCH-021](ARCH-021-mailbox-lifecycle-retention-boundary.md), [ARCH-022](ARCH-022-shared-mail-collaboration-authority.md), [ARCH-041](ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md) (amending §2 solely for `office_app_*` removal), and [ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md); aligned with the native Office engine ownership direction (`ARCH-043`, tracked outside this baseline commit — see [`server/DOX.md`](../../server/DOX.md))

## Context

`public.mailboxes` in [`sql/dbschema/V001__baseline.sql`](../../sql/dbschema/V001__baseline.sql) carries remnants of multiple overlapping Exchange-inspired mailbox concepts: a constant `type` column constrained to `'personal'`, four unused resource-booking columns (`resource_capacity`, `auto_accept_meetings`, `max_meeting_hours`, `booking_window_days`), and a duplicate `resource_type` column even though `public.calendars` already owns `resource_type`, `capacity`, and `booking_policy` (used by [`sql/reducers/calendar_freebusy.sql`](../../sql/reducers/calendar_freebusy.sql)). Meanwhile, `mailbox_lifecycle.binding_state` uses the literal `'shared'` for non-retained mailboxes with `user_id IS NULL`, conflating lifecycle binding state with collaboration semantics, and both [`sql/reducers/mailbox_delegate_grant.sql`](../../sql/reducers/mailbox_delegate_grant.sql) and [`sql/reducers/mailbox_delegate_revoke.sql`](../../sql/reducers/mailbox_delegate_revoke.sql) gate delegate mutations on `mailboxes.user_id = p_actor_user_id` (`BZ114`), blocking administrators from granting or revoking delegates on unbound mailboxes (`user_id IS NULL`).

`V001__baseline.sql` was already cut once under [`#771`](https://github.com/setjoin/setjoin/issues/771) / [`#862`](https://github.com/setjoin/setjoin/pull/862) and currently has live forward migrations `V002`–`V011`. Ahead of a *subsequent* pre-GA `V001__baseline.sql` re-collapse, several dead tables, retired approval-record remnants, sidecar metadata errors, and an in-DB Collabora container orchestrator remain in the schema and registry even though [ARCH-041](ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md) and [ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md) eliminated pre-GA legacy shims and custom dependency/container managers.

## Decision

1. **Unify on a single `Mailbox` primitive.**
   - Remove constant `mailboxes.type` (`CHECK (type = 'personal')`), updating its live SQL dependencies: the `identity_primary_mailbox_authority_init` trigger condition in `V001__baseline.sql`, [`sql/reducers/calendar_query_availability.sql`](../../sql/reducers/calendar_query_availability.sql), and [`sql/reducers/mailbox_effective_type.sql`](../../sql/reducers/mailbox_effective_type.sql).
   - Remove the four dead resource-booking columns from `public.mailboxes` (`resource_capacity`, `auto_accept_meetings`, `max_meeting_hours`, `booking_window_days`) and duplicate `mailboxes.resource_type`. `public.calendars` is the sole authority for `booking_policy`, room/equipment `resource_type`, and `capacity`.
   - Rename `mailbox_lifecycle.binding_state` value `'shared'` to `'unbound'`, keeping lifecycle binding state (`bound | unbound | retained`) orthogonal to collaboration role.
   - Express shared-mailbox collaboration through `mailbox_delegates` plus optional mailbox categorization labels (distinct from message `tags`) rather than a separate mailbox type.
   - Fix **both** [`sql/reducers/mailbox_delegate_grant.sql`](../../sql/reducers/mailbox_delegate_grant.sql) **and** [`sql/reducers/mailbox_delegate_revoke.sql`](../../sql/reducers/mailbox_delegate_revoke.sql) (both currently enforce owner-only `user_id = p_actor_user_id` → `BZ114`) so authorized administrators can both grant and revoke delegation on unbound mailboxes (`user_id IS NULL`), preserving owner self-management rules for bound mailboxes.

2. **Default delegated Sent-copy policy to dual-copy.**
   - When a delegate sends from a delegated mailbox, default to **dual-copy**: store a Sent item reference in both the shared mailbox `Sent` and the delegate's personal `Sent`. Content-addressed SeaweedFS SHA-256 deduplication avoids duplicating raw MIME and attachment bytes.
   - Expose per-mailbox policy configuration selecting `both` (default), `shared_only`, or `delegate_only`. This supersedes any implicit single-location Sent assumption; future work (`U03`) may layer an optional per-message override on top of the mailbox policy.
   - **Cross-mailbox write seam & policy contract:** Writing Sent rows into two mailboxes cannot execute inside a single-mailbox `MailboxTx` under `messages_tenant_isolation` `FORCE RLS`; implementation must use a dedicated scoped/worker seam and explicitly pin quota, audit, and notification semantics on both mailboxes, post-revocation retention of personal Sent copies, and `delegate_only` interaction with [ARCH-022](ARCH-022-shared-mail-collaboration-authority.md) shared-mailbox thread history, SLA `first_response_at`, and shared-mailbox litigation hold.

3. **Execute pre-GA dead-surface cleanup ahead of the subsequent `V001` re-collapse (amending [ARCH-041](ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md) §2 for `office_app_*`).**
   - Remove the `public.folders` shadow table (`public.tags` is the sole folder/label authority), updating live SQL dependencies: the `mailbox_create_folders` trigger (`trg_mailbox_after_insert`), [`sql/reducers/rust_admin_folder_create.sql`](../../sql/reducers/rust_admin_folder_create.sql), [`sql/reducers/rust_admin_folder_update.sql`](../../sql/reducers/rust_admin_folder_update.sql), [`sql/reducers/rust_admin_folder_delete.sql`](../../sql/reducers/rust_admin_folder_delete.sql), and [`sql/reducers/rust_admin_mailbox_delete.sql`](../../sql/reducers/rust_admin_mailbox_delete.sql), while preserving `messages.folder_id` storing `tags.id`.
   - Remove dead `public.signatures` (`public.user_signatures` is the active table).
   - Confirm `approval.hr_leave` and `approval.hr_expense` are **already absent** from [`server/crates/schema/src/feature_registry.rs`](../../server/crates/schema/src/feature_registry.rs) and `V001__baseline.sql` `feature_toggles` (enforced by [`sql/tests/retired_approval_records.pg`](../../sql/tests/retired_approval_records.pg)). The subsequent pre-GA `V001` re-collapse strips only the remaining pre-cut `V334` archive rows in `public.retired_approval_records` and retired keys `approval.hr_expense_tier_cents` / `approval.hr_long_leave_days` in `public.restore_config_policy_catalog` (if approved for a clean `V001` cut).
   - Fix `feature.office_local_open` in [`server/crates/schema/src/feature_registry.rs`](../../server/crates/schema/src/feature_registry.rs), which erroneously declares `requires_sidecar: Some("Collabora")` / `sidecars: &[Sidecar::Collabora]`.
   - Move policy-detail toggles out of the global deployment switch registry (`feature_registry.rs`, currently **97** `SwitchMetadata` entries as `[SwitchMetadata; 97]`, matching 97 `feature_toggles` seeds in `V001__baseline.sql`; `98` exists only on unmerged PR `#1224`) into their owning policy tables, targeting roughly 25–30 deployment-level switches.
   - **Amend [ARCH-041](ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md) §2** solely to retire and remove the `office_app_*` managed Collabora container-orchestration substrate (preserving `ARCH-041` §2's retention of `directory_group_authority`, `meeting_semantic_*`, and `exchange_assessment_*`). The coupled removal scope covers:
     - `public.office_app_revisions` and `public.office_app_operations`
     - Coupled FKs: `office_provider_qualifications.app_revision_id` (`office_provider_qualifications_app_revision_id_fkey`, `ON DELETE RESTRICT`) and `office_provider_health_observations.app_revision_id` (`office_provider_health_app_revision_fk`, `ON DELETE SET NULL`)
     - `feature.office_managed_delivery` switch and `apps.view` / `apps.manage` permissions
     - All seven `office_app_*` reducers (`office_app_admin_list.sql`, `office_app_install_commit.sql`, `office_app_operation_advance.sql`, `office_app_operation_claim_next.sql`, `office_app_operation_heartbeat.sql`, `office_app_operation_recover_request.sql`, `office_app_operation_request.sql`)
     - [`sql/tests/office_delivery_control.pg`](../../sql/tests/office_delivery_control.pg)
     Transitional Collabora deployments use standard Docker Compose and an external URL, aligned with [ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md).

## Non-negotiable invariants preserved

The single `Mailbox` primitive MUST NOT flatten or merge the following boundaries:

- `user_id IS NULL` as the authentication, seat-count, primary-mailbox (`mailboxes_shared_not_primary`), and lifecycle boundary.
- `Send-As` versus `Send-on-Behalf` header and audit attribution.
- `public.distribution_groups` SMTP fan-out, sender moderation, external-sender controls, and SCIM pairing.
- [DES-009](DES-009-chat-bound-drive-space-governance.md) chat- and meeting-bound Drive space governance.
- [ARCH-021](ARCH-021-mailbox-lifecycle-retention-boundary.md) retention custody and dual-controlled permanent purge blockers.
- [ARCH-022](ARCH-022-shared-mail-collaboration-authority.md) private thread comments (`public.mail_thread_comments`) isolated from MIME and standard mail protocols.
- Per-domain tamper-evident audit chains and unconditional `FORCE RLS`.
- Outlook Classic and any explicitly qualified protocol projections (without implying unbuilt EWS or ActiveSync server endpoints; see [`release-maturity-and-first-ga-boundary.md`](../design/release-maturity-and-first-ga-boundary.md)).

## Relationship to prior ADRs

- **[ARCH-021](ARCH-021-mailbox-lifecycle-retention-boundary.md):** Fully consistent. Note the terminology precision: `ARCH-021` itself stated that shared/resource/room/equipment/Guest authorities remain outside v1 without naming the `'shared'` string literal; `'shared'` lives in `V001__baseline.sql`'s `mailbox_lifecycle.binding_state` check constraint and trigger logic. This ADR evolves that schema literal to `'unbound'` without altering `ARCH-021` historically.
- **[ARCH-022](ARCH-022-shared-mail-collaboration-authority.md):** Preserved intact; shared-mail work state and private comments attach to `mailbox_id + thread` regardless of whether the mailbox is bound or unbound.
- **[ARCH-041](ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md) / [ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md):** Explicitly amends `ARCH-041` §2 solely to retire and remove the `office_app_*` managed Collabora container-orchestration substrate (retaining `directory_group_authority`, `meeting_semantic_*`, and `exchange_assessment_*`). Extends zero-legacy cleanup and specifies the remaining `retired_approval_records` / `restore_config_policy_catalog` archive remnants ahead of the subsequent `V001` re-collapse.
- **`ARCH-043` direction (native Office engine ownership):** Consistent; removing the erroneous Collabora dependency from `feature.office_local_open` and retiring `office_app_*` orchestration supports decoupled native Office progress. (`ARCH-043` is not yet merged into this repository baseline.)

## Consequences

- Mailbox lifecycle, calendar resource booking, and delegation policies each have one unambiguous owner before the subsequent `V001` baseline re-collapse.
- Shared mailbox onboarding and offboarding no longer stall on `mailbox_delegate_grant` or `mailbox_delegate_revoke`'s owner-only predicate.
- Dual-copy Sent storage increases row metadata linearly with delegated sends while blob storage stays deduplicated by SHA-256.
- Implementation lands in scoped pre-GA PRs; this ADR records accepted architecture direction only and does not claim those schema changes are already merged at this commit.
