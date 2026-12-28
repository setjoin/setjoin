# ARCH-049: Single-DB Native Setjoin ERP, `CompanyTx` & Pluggable Jurisdiction Packs

- **Status:** Accepted
- **Date:** 2026-12-28
- **Related:** [ARCH-037](ARCH-037-setjoind-modular-monolith-topology.md), [ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md), [ARCH-048](ARCH-048-ten-app-suite-sidecar-engines-and-exchange-clean-room.md), [DATABASE_SECURITY.md](../standards/DATABASE_SECURITY.md)

## Context

Setjoin needs enterprise ERP capabilities (accounting, CRM, sales, purchasing, inventory/WMS, manufacturing, HR/expenses, and statutory tax reporting) without compromising its single-database, modular-monolith, row-level-security, and licensing invariants.

Two rejected alternatives informed this decision:

1. **Embedded external ERP runtime with a separate database (e.g., Odoo Python + separate PG DB):** introduces a second authoritative datastore, breaks atomic cross-app revocation and unified backup/restore, duplicates identity/collaboration primitives, and couples `setjoind` operations to an external runtime.
2. **Direct linking, vendoring, or translating `LGPL-3.0-only` ERP code/data (including Odoo `l10n_*` modules):** conflicts with Setjoin's licensing policy (`server/deny.toml` excludes LGPL and Setjoin ships under `PolyForm Noncommercial 1.0.0`).

## Decisions

### 1. Single PostgreSQL Database & Native Execution (Option 3)

- ERP lives natively inside `setjoind` and PL/pgSQL reducers in the **single authoritative Setjoin PostgreSQL database**.
- Runtime requests execute solely as `setjoin_app` (`NOSUPERUSER NOBYPASSRLS`) via PgBouncer. Production runtime units never load `DB_OWNER_DSN`.
- **Zero Odoo Python runtime, zero separate ERP database, and zero LGPL linking or copying.** Only permissively licensed (`MIT`/`Apache-2.0`) pure-compute libraries may be evaluated if needed.
- External products (including Odoo 20.0 and future domestic enterprise suites) serve strictly as **offline clean-room black-box behavioral oracles** — never as copied code, schema, or localization XML/CSV assets.

### 2. Multi-Company Isolation (`CompanyTx` + `FORCE RLS`)

- Within a single tenant database, every ERP user-data table enforces `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` scoped by **`(tenant_id, company_id)`**.
- Each mutating and reading transaction enters an explicit active-company context (`CompanyTx`) derived from authenticated session state and verified per-company role bindings — never from client-supplied identity fields.
- A single user identity can hold distinct roles in different companies (e.g., CFO in Company A, Sales representative in Company B).
- Cross-company read-only aggregation (consolidated financial statements and intercompany eliminations) is permitted **exclusively** for explicitly authorized Group Consolidation roles via audited read-only reducers.

### 3. Mandatory Native Suite Reuse

ERP reuses Setjoin's authoritative native applications instead of rebuilding siloed collaboration subsystems:

- **MailSet:** invoice/PO/approval notifications and outbound dispatch.
- **DriveSet:** voucher, contract, receipt, and audit attachments stored by SHA-256 and registered in `config/blob-reference-manifest.json`.
- **Calendar:** ERP schedules, CRM follow-ups, leave/time-off, and field-service dispatch write directly into the unified calendar.
- **PdfSet:** customer/vendor receipts, contracts, electronic signatures (`Sign`), and zero-faux-redaction exports.
- **Approvals:** quotation discounts, purchase budgets, expense claims, and seal/contract governance route through Setjoin's native approval engine.
- **Chat & NoteSet:** operational context links and knowledge/project documentation.

Revocation propagates synchronously across ERP records and linked native suite references; revoked items render opaque tombstones without leaking protected metadata.

### 4. Pluggable Clean-Room `JurisdictionPack` Engine

- The core ledger is a jurisdiction-neutral double-entry engine supporting multi-currency FX, fiscal period closing/re-opening with audit logs, credit notes, and red-storno reversals.
- Country-specific charts of accounts, tax codes, invoicing workflows, and statutory reports are delivered as pluggable, clean-room **`JurisdictionPack`** modules implemented from public accounting standards and tax law — **never copied from LGPL Odoo `l10n_*` files**.
- Built-in baseline packs:
  - **US & EU clean-room standard baseline packs** (VAT/Peppol/Sales Tax/1099 semantics), validated offline against Odoo 20.0 built-in packs as a black-box oracle.
  - **CN enhanced pack (default out-of-the-box):** CAS enterprise chart of accounts, 13%/9%/6%/0% VAT, red-storno vouchers, and extension slots for digital e-invoicing (数电票 / red-letter info), corporate tax reconciliation, and social insurance / IIT deductions.

### 5. Tiered Full-Enterprise Roadmap & Decoupled Migration

Scope is organized explicitly across GitHub issues (parent spec [#1934](https://github.com/setjoin/setjoin/issues/1934), decoupled migration epic [#1992](https://github.com/setjoin/setjoin/issues/1992)) rather than truncated:

- **Wave 1 — Core ERP (36 tickets, `M0`–`M6`):** `CompanyTx`/RLS foundation, native suite bridge, GL/fiscal/party core, CRM/sales, purchasing/3-way match, inventory/WMS core, MRP lite + HR/expenses/timesheets, `JurisdictionPack` (US/EU + default CN), statutory & consolidated reports, bank reconciliation, default-OFF SvelteKit shell, PG17 RLS matrix, zero-LGPL guard, and offline Odoo 20.0 oracle scorecard.
- **Wave 2 — Odoo Enterprise Core (8 tickets):** Studio custom fields/views/automations, enterprise accounting (deferred rev/exp, fixed assets, analytic budgets, tax closing), subscriptions, helpdesk SLA/field service, resource planning, PdfSet-native Sign, bank feeds, and DriveSet OCR automation.
- **Wave 3 — Operations & Industry Enterprise (7 tickets):** Full MRP (PLM/Quality/Maintenance/Shop Floor), advanced WMS (barcode/wave picking/putaway), deep Project/NoteSet knowledge, Payroll & CN social insurance/IIT, recruitment/appraisal, fleet/rental, and deep Approvals policy integration.
- **Wave 4 — Commerce & Domestic CN Enterprise Parity (6 tickets):** eCommerce/POS/omnichannel, marketing/events, CN expense/travel control, CN corporate seal & electronic contract governance, CN digital e-invoice & bank-enterprise direct connect, and CN org/attendance/shift & batch-expiry distribution parity.
- **Phase 2 — Customer Legacy DB Migration & Multi-Entity Consolidation (38 workstreams):** tracked as a separate decoupled program outside Wave 1 launch scope.

### 6. Execution Priority & Default-OFF Rollout Gate

- Engineering priority order is strictly: **Exchange Core > 10-App Suite > ERP Wave 1 (36) > ERP Wave 2–4 (21)**.
- All ERP routes, APIs, and reducers remain behind a **default-OFF** feature gate until explicit rollout approval.
- Once the GitHub issue plan is published, idle builder slots may begin `M0` foundations without preempting higher-priority Exchange or 10-App work.

## Consequences

- Preserves single-database atomicity, `setjoin_app` least privilege, `FORCE RLS`, unified backups, and zero-LGPL compliance.
- Eliminates dual-system drift by forcing ERP to reuse MailSet, DriveSet, Calendar, PdfSet, Approvals, and Chat.
- Keeps launch scope executable (36 core tickets) while recording the complete enterprise and CN-parity backlog transparently in GitHub.
- Requires ongoing clean-room discipline: every `JurisdictionPack` and domestic enterprise parity ticket must cite public standards or black-box behavioral specs, never proprietary or LGPL source files.
