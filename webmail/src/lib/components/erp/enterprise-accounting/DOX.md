# Enterprise accounting preview (#1972)

Mount `EnterpriseAccountingPreview.svelte` only in an authorized host. The optional
`enabled` prop defaults to false. Set it from effective capabilities and change
`contextRevision` on session or active-company changes if the host stays mounted.
Revocation or a revision change destroys the internal worksheet. A locale change
keeps the draft. No route or feature registration is included.

This local calculator uses synthetic examples and has no network, storage, or
posting interface. Neither prop establishes identity or access. Under ARCH-049
the single authoritative database and session-derived CompanyTx remain the
server's responsibility.

`validateAccounting` accepts an `AccountingDraft` and returns either the first
invalid field or a preview with integer amounts in hundredths of the chosen unit.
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
