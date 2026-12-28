# Vendor directory and RFQ review (#1945)

`VendorRfq.svelte` renders only when the host passes `enabled={true}`.
The host supplies `scope` from the active session and an authorized `snapshot`
for one RFQ line. See [the input types and validator](vendorRfq.ts).
Under [ARCH-049](../../../../../../docs/adr/ARCH-049-single-db-native-erp-companytx-and-jurisdiction-packs.md),
the server remains responsible for access control and company isolation.

Each directory entry contains the vendor's catalog price for this line and
its current response, if available. The host must refresh `asOf` when the
UTC day changes and replace the snapshot on revision or permission changes.
Dates use `YYYY-MM-DD` with both validity endpoints inclusive. Quantities
are positive whole units. Monetary values use integer currency minor units.

The bid total is quantity times quoted unit price. The difference per unit
is the quote minus the catalog price. Each price must match the requested
SKU, unit and currency. An unusable catalog price suppresses the difference
but does not invalidate a complete, current bid. The view preserves vendor
order and has no award, approval or network action.

[Unit cases](vendorRfq.test.ts) cover the comparison rules.
[DOM cases](VendorRfq.svelte.test.ts) cover gating, scope changes, live
updates, language changes and absence of network requests.
