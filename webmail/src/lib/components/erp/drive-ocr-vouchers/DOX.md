# DriveSet voucher review (#1978)

`DriveOcrVouchers.svelte` is an unregistered preview. The host must explicitly set
`enabled` and supply previously authorized OCR extractions. It performs no OCR,
network requests, persistence or ledger writes.

Under [ARCH-049](../../../../../../docs/adr/ARCH-049-single-db-native-erp-companytx-and-jurisdiction-packs.md),
the server owns Drive access and derives CompanyTx from the authenticated
session in the single Setjoin database. The host supplies an opaque
`activeScope` that changes with session or company, and updates the extraction
list on revocation. Matching `scopeKey` prevents stale display. It grants no
permissions and is excluded from the optional `onDraft` callback.

`voucher.ts` accepts ISO calendar dates, three uppercase currency letters and
positive decimal totals as text. Each field must meet `minimumBps` (default
9,000 of 10,000 for this preview). Changing the source, threshold or scope
requires fresh confirmation. Low scores require a replacement extraction.
A confirmed reviewer can preview a draft locally. The callback receives
the reviewed fields, extraction ID and Drive SHA-256, with no posting action.

`voucher.test.ts` covers the pure gate. `DriveOcrVouchers.test.ts` covers the
DOM, locale changes, revocation, async handoff and absence of network calls.
The fixture is synthetic and used only by the tests.
