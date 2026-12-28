# Journal voucher preview (#1937, ERP-03)

To display a voucher, `JournalVoucher.svelte` requires `enabled={true}`
and an active `company` with nonblank `companyId` and `identityId`. The host
supplies the current identity's [CompanyAccess](voucher.ts) and authorized immutable
`Voucher`. Its `companyId` must match the active company exactly. A disabled
feature, missing scope or mismatched snapshot renders nothing. With the
feature enabled, `{ status: 'revoked' }` displays only a localized access
notice, even if the host retains the previous snapshot.

The snapshot includes a reference, a UTC calendar day (`YYYY-MM-DD`), one
currency, a status and ordered lines. The component has no route, transport,
storage or posting operation.

Company, identity, capability and snapshot changes discard local edits,
preview mode and reversal selections before the DOM updates. Switching
languages preserves edits. Each line needs an account and one positive
amount. Use decimal digit strings in minor units. An empty field or zero
denotes the unused side.
`validateVoucher` checks the lines and sums them with `bigint`. Malformed
amounts suppress totals. A positive, balanced draft can enter preview.

Posted vouchers have no editing controls. For a valid posting,
`previewReversal` returns a separate preview with the source reference.
Red storno negates the original columns. A credit note swaps the columns.
The language setting never chooses the accounting method.

[Unit tests](voucher.test.ts) cover exact arithmetic and reversal rules.
[DOM tests](JournalVoucher.test.ts) cover scope changes with a retained
snapshot, opaque revocation, capability withdrawal, editing, posted lock,
preview, language changes, live feedback and network silence.
