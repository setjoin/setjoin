# Helpdesk and field service preview (#1974)

[HelpdeskFieldService.svelte](HelpdeskFieldService.svelte) renders only when the
host passes `enabled={true}`. There is no route, network transport or persistent
state. [ARCH-049](../../../../../../docs/adr/ARCH-049-single-db-native-erp-companytx-and-jurisdiction-packs.md)
keeps authorization and native Calendar writes in the single Setjoin database.

Pass an immutable [DispatchBoard](dispatch.ts) as `snapshot` and the current
session and company generation as an opaque `scopeKey`. The host supplies
only tickets and Calendar slots visible under the active CompanyTx. Change
the key immediately on access changes and withdraw stale data. Missing or
mismatched keys hide the rows. Replacing the snapshot clears local previews
and invalidates outstanding callbacks. The key only protects presentation
against stale data and never grants access.

Deadlines and slot endpoints use UTC timestamps with seconds, an optional
one to three fractional digits and a final `Z`. The clock shows elapsed or
remaining time against the supplied SLA deadline. Selecting a ticket and
a free slot proposes a visit. Intervals for the same technician may touch
at their endpoints. A busy slot can omit the ticket reference. If the host
withdraws a linked ticket, the Calendar keeps the slot busy and hides the ID.

The optional `onPreview` callback receives a [DispatchPreview](dispatch.ts).
Keep it side-effect free. The slot must still be available and strictly in
the future at selection and when the callback resolves. Expiry or rejection
leaves the ticket selected for retry. A proposed visit leaves the SLA clock
running and does not book a Calendar event.

[Unit tests](dispatch.test.ts) cover time and assignment checks.
[DOM tests](HelpdeskFieldService.test.ts) cover the gate, live feedback,
locale changes, callback lifecycle, scope changes and network isolation.
