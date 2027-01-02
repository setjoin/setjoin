# sql — DOX child AGENTS.md

Owns reducer authority, schema/forward migrations, partitions, RLS and pgTAP. Reducers commit authorization/data/state/audit/notify atomically. Preserve authenticated identity currency and same-statement ownership. Reducer bodies use CREATE OR REPLACE, p_/v_, registered BZ errors and no NOT NULL function parameters; schema, seed, and upgraded reducer changes require sequential V002+ migrations (mailctl schema apply embeds only sql/dbschema/V*.sql). Keep the generated V001 immutable. Use its verified SQL tree for script-relative dependencies. An integer version alone cannot identify the baseline. Loader is deterministic fixed-point, failing loudly. Preserve Mark-and-Sweep blob GC live-root manifest (`config/blob-reference-manifest.json`, V292/V293) and domain-specific RLS. Query work requires docs/standards/DATABASE_SECURITY.md; RLS helpers require ARCH-018-force-rls-scope-helper-recipe.md. Read owning reducers/README.md + local contract, then pgTAP/consumer proofs.

## DOX sections

- [Exchange authority invalidation V039](DOX.md#exchange-authority-invalidation-v039) adds 13 narrow `SECURITY INVOKER` `AFTER` triggers emitting `exchange_authority_changed` via `public.app_notify` with full V038 role-isolation preflight checks. Verify with [pgTAP](tests/v039_exchange_trial_revocation_notify.pg) and [v039_upgrade.py](../server/bins/mailctl/tests/v039_upgrade.py).
- [IMAP internal dates V037](DOX.md#imap-internal-dates-v037) keeps the APPEND civil time and offset on the message. Preserve the receipt in partition keys, expiry and COPY locators.
- [Conditional access promotion](REFERENCE.md#rust-conditional-access-transactions-313) counts blocked people for the receipt and sign-ins for the audit. Keep policy and log tables private. Verify the runtime view, worker-only invokers and deferred lockout checks under app and worker roles.
- [Mail integrity and upgrade V036](DOX.md#mail-integrity-and-upgrade-v036) covers SMTP reservation, recipient case and sender copies, vacation replies, WAL-backed staging, worker-only delivery checkpoints, DMARC snapshots, TLS-RPT policy evidence, journal transport uniqueness, IMAP APPEND metadata, COPY and STORE, approval MIME, JMAP hierarchy, contact paging and calendar queries, scoped Seen updates, Chat replay, mixed Drive retention and restore, ActiveSync enrollment and wipe evidence, Webcal repairs, [ERP allocation and migration](erp.DOX.md#v036-allocation-and-migration), queue ID checks and transactional role provisioning. Rehearse a populated upgrade before reducer reload and run the [integrity guard](../scripts/guards/check-v036-mail-integrity.sh) with `--self-test`. Check [concurrent decisions and UTC partition creation](reducers/CONTRACTS.md#v036-concurrency-and-signed-decisions) on both fresh and upgraded databases.
- [ERP migration and consolidation V034](erp.DOX.md#erp-migration-and-consolidation-v034) covers cutover, mappings, group reporting, eliminations, assets, payroll, helpdesk and custom fields. Run [pgTAP](tests/erp_phase2_migration_consolidation.pg) after provisioning and [the guard](../scripts/guards/check-erp-phase2-sql.sh) with `--self-test`.
- [ERP operations and CN governance V033](erp.DOX.md#erp-operations-and-cn-governance-v033) covers BOMs, claims, time, packs, bank imports, subscriptions, fapiao and seals. Run [pgTAP](tests/erp_m4_w4_ops_cn_governance.pg) after provisioning and [the guard](../scripts/guards/check-erp-m4-w4-sql.sh) with `--self-test`.
- [ERP trade and inventory V032](erp.DOX.md#erp-trade-and-inventory-v032) covers orders, invoice links, lots, stock posting and three-way matching. Run [pgTAP](tests/erp_m1_m3_trade_inventory.pg) after provisioning and [the guard](../scripts/guards/check-erp-m1-m3-sql.sh) with `--self-test`.
- [ERP accounting V031](erp.DOX.md#erp-accounting-v031) covers posting, reversal, fiscal periods, parties and numbering. Run [pgTAP](tests/erp_m0_accounting_fiscal_parties.pg) after provisioning and [the guard](../scripts/guards/check-erp-m0-accounting-sql.sh) with `--self-test`.
- [ERP CompanyTx V030](DOX.md#erp-companytx-v030) covers default-OFF tenant settings, company isolation and revocation. Run [pgTAP](tests/erp_m0_company_tx_rls.pg) after provisioning and [the guard](../scripts/guards/check-erp-company-tx-sql.sh) with `--self-test`.
- [Exchange retention, quotas and PST import V029](DOX.md#exchange-retention-quotas-and-pst-import-v029) covers holds, mailbox quotas and import checkpoints.
- [Exchange policies V028](DOX.md#exchange-routing-address-books-and-journaling-v028) covers accepted domains, address book assignments and journal failure evidence.
- [V017 delegated send](DOX.md#delegated-send-v017) covers grant identity, delivery, approval, scheduled handoff, cancellation, RLS and PG17 checks.

- [Purpose](DOX.md#purpose) — schema ownership, baseline collapse (ARCH-007), and transactional authority and recovery (V229/V232, V333–V336).
- [Ownership](DOX.md#ownership) — PostgreSQL role privileges, RLS enforcement, and table ownership (`config/table-ownership-manifest.json`).
- [Local Contracts](DOX.md#local-contracts) — [Reducer conventions](DOX.md#reducer-conventions-non-negotiable), [Schema conventions](DOX.md#schema-conventions), [Queue failure contract (F1)](DOX.md#queue-failure-contract-f1--enforced-by-scriptsguardscheck-queue-contractsh), [ARCH-007 baseline rules](DOX.md#schema-truth-rule-post-collapse--arch-007), [Migration numbering](DOX.md#migration-numbering), [Test load recipe](DOX.md#schema-load-recipe-test-environment), [Key files](DOX.md#key-files).
- [Features / Capabilities](DOX.md#features--capabilities) — domain schemas, reducers, RLS, blob GC, notify, and partitioning contracts in [DOX.md](DOX.md).
- [App entitlements](DOX.md#app-entitlements-b8) — scoped mailbox capabilities, user authority and V003 upgrade checks.
- [Notes sharing (E04 / V018)](DOX.md#notes-sharing-v018) covers membership, scoped revocation, attachment roots, grant-bound replay and [pgTAP](tests/notes_sharing.pg).
- [Notes (E03 / V012)](DOX.md#notes-e03--v012-999) — notebooks, sections, pages, conflict copies, search, FORCE RLS, receipts, audit and quick-notes protection.
- [Outlook imports (V021)](DOX.md#outlook-imports) cover staging, deduplication, recovery, purge and retention.
- [Exchange assessment V022](DOX.md#exchange-assessment-v022) covers CU1 registry binding, mapping limits and waiver expiry at publication.
- [All Mail (V010)](DOX.md#all-mail-v010) covers mailbox-scoped query filters, upgrade admission and rollback.
- [Shared scheduling (V019)](DOX.md#shared-scheduling-v019) covers ACLs, DST, occurrence delivery, cancellation and rooms.
- [Mail tasks and reminders](DOX.md#mail-tasks-and-reminders-v020) covers upgrade roles, helper paths, dispatch grants, mail links and mailbox-scoped wakeup replacement.
- [Scheduling windows (V008)](DOX.md#scheduling-windows) cover legacy slot ranking and midnight. [Verified calendar availability (V009)](DOX.md#verified-calendar-availability) covers personal scope, bounded recurrence and unknown participants.
- [Compliance holds](DOX.md#rust-compliance-ediscovery-289) cover partition-aware references and V004 retirement.
- [V006 identity entry points](DOX.md#v006-identity-entry-points) cover source-bound SCIM and historical address reports.
- [V007 deleted-items retention](DOX.md#deleted-items-retention-v007) covers the shared days resolver, elapsed-time boundary, protected rows and worker-only sweep.
- [V005 retired entry points](DOX.md#v005-retired-entry-points) cover migration checkpoints, device preferences and timer history.
- [Live RLS coverage](DOX.md#live-rls-coverage) — ordered DDL, denial and legitimate writer tests.
- [Authentication and threat reducers](DOX.md#authentication-and-threat-reducers) — lockout, recovery, device and sign-in authority, worker grants, and pgTAP coverage.
- [MAM policy transactions](DOX.md#rust-mam-data-transactions-311) cover scoped commands, evidence and commit-time notifications.
- [Drive history and checkouts](DOX.md#drive-version-checkouts) cover V016 actor labels, read access and save replay, plus V023 delete protection and partial cleanup.
- [Operation receipts](DOX.md#rust-operation-receipts-v276) — single-row webhook replay evidence and federation acknowledgements.
- [Approval governance](DOX.md#approval-governance) — policy commands, delegation, request revisions, protected workflows, retention and expiry.
- [Upgrade and application recovery](DOX.md#upgrade-and-application-recovery) — catalog generation checks, durable installation identity, owner evidence and operator [backup reducers](reducers/README.md#backup-recovery).
- [Guest invitation expiry](DOX.md#guest-invitation-expiry) — bound lifetimes and preserve pending invitations on error.
- [Policy replay and protection](DOX.md#policy-replay-and-protection) — read-only personal previews, live protection exclusions, scope conversion, worker-only org previews, submission eligibility and scoped sender checks.
- [Retroactive rule sweeps](DOX.md#retroactive-rule-sweeps) — caller-bound enqueue, message eligibility, bounded progress, chunk fencing, settlement, and legacy handles.
- [Work Guidance](DOX.md#work-guidance)
- [Verification](DOX.md#verification)
- [Domain names](DOX.md#schema-conventions) — encoded suffixes and DNS label limits.
- [Rule attribution and rescue](DOX.md#rule-attribution-and-rescue) — admitted actions, owner Inbox returns, draft and approval identity, mailbox-scoped replay and expiry.
- [Child DOX Index](DOX.md#child-dox-index)
