# Three-way match · ERP-13 (#1947)

`ThreeWayMatch.svelte` renders only when `enabled` is explicitly true. The host
supplies `activeCompanyId` from the authenticated session separately from the
immutable `match` snapshot. A live snapshot requires `revoked: false` and a
`companyId` identical to the nonblank, unpadded active ID. On revocation the
host replaces the snapshot with `{ revoked: true }`. Missing, revoked and
out-of-scope snapshots all show the same localized unavailable message in
the card, without document metadata or a release action.

The view has no route, storage, or network access. It follows the live
Webmail locale and treats the vendor bill date as a UTC calendar day.

`validateThreeWayMatch(match, activeCompanyId)` checks scope before reading
any document and pairs lines by PO line ID. Supply one consolidated
line per document and ID, with quantities in a common base unit and prices
in the currency's minor unit. Both must be positive safe integers. Missing,
duplicate, or unrelated lines block the entire bill. Each received and billed
quantity must equal the ordered quantity. Each billed unit price must fall
within the inclusive PO price tolerance. The caller supplies a whole number
of basis points from 0 through 10,000. No rounding or netting applies.

Without `onRequestRelease`, the view is read-only. After a match, the action
can pass the bill ID once per assessment to this synchronous host callback.
Changing the snapshot, active company, feature gate or callback clears the
request state before rendering. Changing the locale preserves it.
Only the server may authorize or execute payment. It must independently
recheck the current documents, company scope, permissions and tolerance.

The unit suite covers the validator and its boundaries. The DOM suite covers
company isolation, opaque tombstones, card accessibility, request resets,
status updates, release intent, locale changes and network isolation.
