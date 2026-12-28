# Fiscal periods · ERP-04 (#1938)

[FiscalPeriods.svelte](FiscalPeriods.svelte) is a local preview. Only `enabled={true}`
exposes period data and actions. Supply a `period`, an `actorId` and an `fx` snapshot
using the [validator types](validator.ts). The caller supplies the actor and
`canReopen` permission. Real authorization and durable audit storage belong to
the server. The preview makes no requests and persists nothing.

- Period dates include both UTC calendar days. `canPost` requires explicit
  enablement, an open period and an instant before midnight following the end date.
- The only transitions are open → closing → closed → open. Final close requires
  valid rates. Reopening requires explicit permission and a nonblank reason.
  Every successful transition returns its audit entry with the new period.
- Quote one unit of each required foreign currency in the base currency.
  Codes use three uppercase letters. Rates must be positive finite numbers or
  unsigned decimal strings. A base-only snapshot can have an empty rate list.
  Quote age at `fx.asOf` must be between zero and `fx.maxAgeMs`, inclusive.
  All instants use UTC with a trailing Z and at most three fractional digits.
- Replacing the period or actor, disabling the preview or unmounting it clears
  local history. Language changes and quote updates preserve it. Revoking
  reopening permission clears the draft reason.

[Unit cases](validator.test.ts) exercise the pure rules. [DOM cases](FiscalPeriods.test.ts)
cover the feature gate, live feedback, local audit history, language changes and
zero network calls. [Local copy](copy.ts) follows the application locale.
