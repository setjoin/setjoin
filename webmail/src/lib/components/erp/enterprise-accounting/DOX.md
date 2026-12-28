# Enterprise accounting preview (#1972)

Mount `EnterpriseAccountingPreview.svelte` only in an authorized host. Set
`enabled` from effective capabilities. It defaults to false. The host must pass
`contextRevision` as either `null` for unavailable or revoked access or an object
with four nonnegative safe integer revisions. Advance `company` on an active
company switch, `identity` on identity or session changes, `capability` on changes
to effective capabilities and `scope` on access scope changes, even if the
preview remains enabled. Use opaque counters without identifying data.

Disabled, missing, revoked or malformed context unmounts the worksheet and
renders nothing. A change to any revision resets all draft fields and currency
in `$effect.pre` before the next DOM update. Equivalent revisions and locale
changes preserve edits. No route or feature registration is included.

This local calculator uses synthetic examples and has no network, storage, or
posting interface. Neither prop establishes identity or access. Under ARCH-049
the single authoritative database and session-derived CompanyTx remain the
server's responsibility.

`validateAccounting` accepts an `AccountingDraft` and returns either the first
invalid field or a preview with `bigint` amounts in hundredths of the chosen unit.
Rates use `bigint` basis points. Currency formatting keeps the cents exact.
Changing currency changes the display unit without converting amounts.

- Monthly revenue and expense recognition distributes spare cents to the earliest
  months. The schedule covers 1 to 600 whole months.
- Annual asset charges cover 1 to 100 full years. Declining balance rounds half
  cents up on opening book value, uses straight-line when higher, and never
  reduces the book value below the residual.
- A budget covers one analytic account over the selected months. Actual spend and
  open commitments are separate inputs. A negative remaining amount is an overrun.

The adjacent unit and DOM suites cover the calculations, gate lifecycle,
localization, live feedback and absence of network calls.
