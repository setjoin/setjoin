# Vendor directory and RFQ review (#1945)

`VendorRfq.svelte` renders only when the host passes `enabled={true}`.
The host supplies `scope` from the active session and an authorized `snapshot`
for one RFQ line. See [the input types and validator](vendorRfq.ts).
Under [ARCH-049](../../../../../../docs/adr/ARCH-049-single-db-native-erp-companytx-and-jurisdiction-packs.md),
the server remains responsible for access control and company isolation.

The session, RFQ and each vendor must share nonblank `tenantId`, `companyId`,
`identityId` and `capabilityId` values, with `canReview: true` and
`revoked: false`. The host changes `capabilityId` when review grants change.
Missing or mismatched access hides the affected data. For revocation, the
host can send just the scope fields with `revoked: true`. The localized Card
shows an opaque tombstone for a revoked session or RFQ. Revoked vendors
share one generic notice and contribute no data to either table, search or
counts. Duplicate in-scope vendor IDs invalidate the snapshot, including
when a revoked entry still carries an ID. The filter resets before render
on access or visible vendor list changes and survives locale changes.

Each directory entry contains the vendor's catalog price for this line and
its current response, if available. The host must refresh `asOf` when the
UTC day changes and replace the snapshot on revision or permission changes.
Dates use `YYYY-MM-DD` with both validity endpoints inclusive. Quantities are
positive safe integers. Prices, totals and differences use `bigint` currency
minor units. The host must preserve price precision when decoding input.

The bid total is quantity times quoted unit price. The difference per unit
is the quote minus the catalog price. Each price must match the requested
SKU, unit and currency. An unusable catalog price suppresses the difference
but does not invalidate a complete, current bid. The view preserves vendor
order and has no award, approval or network action.

[Unit cases](vendorRfq.test.ts) cover the comparison rules.
[DOM cases](VendorRfq.svelte.test.ts) cover the localized Card, gating,
scope changes, revocation, large amounts, live updates, language changes
and absence of network requests.
