# Journal voucher preview (#1937, ERP-03)

`JournalVoucher.svelte` renders only with `enabled={true}`. The host supplies
an immutable `Voucher` from [voucher.ts](voucher.ts) with a reference,
a UTC calendar day (`YYYY-MM-DD`), one currency, a status and ordered lines.
The component has no route, transport, storage or posting operation.

A draft keeps edits locally until the snapshot changes, the host disables
the component or it unmounts. Switching languages preserves edits. Each
line needs an account and one positive amount. Use decimal digit strings
in minor units. An empty field or zero denotes the unused side.
`validateVoucher` checks the lines and sums them with `bigint`. Malformed
amounts suppress totals. A positive, balanced draft can enter preview.

Posted vouchers have no editing controls. For a valid posting,
`previewReversal` returns a separate preview with the source reference.
Red storno negates the original columns. A credit note swaps the columns.
The language setting never chooses the accounting method.

[Unit tests](voucher.test.ts) cover exact arithmetic and reversal rules.
[DOM tests](JournalVoucher.test.ts) cover access withdrawal, editing,
posted lock, preview, local language changes, live feedback and network silence.
