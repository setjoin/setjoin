# CN attendance and batch preview (#1991)

`CnAttendanceBatchPanel.svelte` has no route, storage or transport. The host
must explicitly pass `enabled={true}`, the current authenticated `context`
and a matching immutable `snapshot`. The two capabilities control visibility.
The single-database CompanyTx and its server-side role checks remain authoritative
under [ARCH-049](../../../../../../docs/adr/ARCH-049-single-db-native-erp-companytx-and-jurisdiction-packs.md).

Replace the snapshot on updates. When access to the projection or a linked
record is revoked, replace it immediately with `{ state: 'revoked' }`. The
panel drops drafts and shows only a generic status. An optional `onPreview`
receives a local review or allocation draft without tenant, company or actor
fields. It must not commit a decision or reserve stock.

## Preview conventions

- Each exception describes one employee, organisation path, scheduled UTC
  interval and proposed correction. A decision requires a reason of up to
  300 characters. The host owns Calendar and Approvals references.
- Each order represents one product, destination and source warehouse.
  Dates use ISO 8601 calendar days. Batch identification and expiry follow
  the concepts of GS1 Application Identifiers [10](https://ref.gs1.org/ai/10)
  and [17](https://ref.gs1.org/ai/17). No barcode parsing is performed.
- The preview excludes held stock, empty batches and expiry on or before
  dispatch. Remaining shelf life must meet the order minimum. Whole units
  are allocated by earliest expiry first, with input order breaking ties.
  A shortage yields no allocation. These are preview assumptions for #1991.

`validator.test.ts` covers projection and allocation rules.
`CnAttendanceBatchPanel.test.ts` covers local interactions, locale changes,
access transitions and late callbacks. Fixtures are synthetic.
