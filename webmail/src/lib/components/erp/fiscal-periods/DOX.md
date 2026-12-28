# Fiscal periods · ERP-04 (#1938)

[FiscalPeriods.svelte](FiscalPeriods.svelte) is a local preview, disabled by
default. The caller supplies `enabled`, `activeCompanyId`, `actorId`, the current
session's `membership` and the company's `canReopen` permission using the
[validator types](validator.ts). The server owns authorization and durable
audit storage. The preview makes no requests and persists nothing.

- Viewing, posting and transitions require explicit enablement and a membership
  with matching actor and company IDs and `revoked: false`. The `period` and
  any supplied `fx` snapshot must each carry the active `companyId`. Missing,
  mismatched or revoked access yields only a generic unavailable status, even
  when the period or quotes are malformed.
- Period dates include both UTC calendar days. `canPost(period, postedAt, enabled, scope)`
  requires the same `CompanyScope` as the preview, an open period and an instant
  before midnight following the end date.
- The only transitions are open → closing → closed → open. Final close requires
  valid rates. Reopening requires explicit permission and a nonblank reason.
  Every successful transition returns a company-scoped audit entry with the new period.
- Quote one unit of each required foreign currency in the base currency.
  Codes use three uppercase letters. Rates must be positive finite numbers or
  unsigned decimal strings. A base-only snapshot can have an empty rate list.
  Quote age at `fx.asOf` must be between zero and `fx.maxAgeMs`, inclusive.
  All instants use UTC with a trailing Z and at most three fractional digits.
- Changing company, actor, membership or period, disabling the preview or
  unmounting it clears local history and the draft reason. Changing reopening
  permission clears the draft. Language changes and same-company quote updates
  preserve the workflow.

[Unit cases](validator.test.ts) exercise the pure rules. [DOM cases](FiscalPeriods.test.ts)
cover the feature gate, company switches, revocation and restoration, live
feedback, local audit history, language changes and zero network calls.
[Local copy](copy.ts) follows the application locale.
