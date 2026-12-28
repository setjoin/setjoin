# DriveSet voucher review (#1978)

`DriveOcrVouchers.svelte` is an unregistered preview. The host must explicitly set
`enabled` and supply previously authorized OCR extractions. It performs no OCR,
network requests, persistence or ledger writes.

Under [ARCH-049](../../../../../../docs/adr/ARCH-049-single-db-native-erp-companytx-and-jurisdiction-packs.md),
the server owns Drive access and derives CompanyTx from the authenticated
session in the single Setjoin database. The host rotates the opaque
`activeScope` on session, identity, company or capability changes. Matching
`scopeKey` prevents stale display. It grants no permissions and is excluded
from the optional `onDraft` callback.

The host can revoke an extraction with just `scopeKey`, `extractionId` and
`access: 'revoked'`. Within a snapshot, a revocation suppresses all copies of
that ID in that scope regardless of order. Duplicate readable IDs are also
unavailable. The filter retains only a null tombstone for a blocked ID.
Disabling the preview, changing scope or losing access clears the selection
and decision before rendering. Restoring access requires a fresh selection.

`voucher.ts` accepts ISO calendar dates and positive decimal text for the
listed ISO 4217 currencies. It rejects unknown codes and excess fractional
digits, including trailing zeros. It converts totals to BigInt minor units
and sends fixed-scale decimal text in the preview. The OCR text stays intact.
Each field must meet `minimumBps` (default 9,000 of 10,000 for this preview).
Changing the source or threshold requires fresh confirmation. Low scores
require a replacement extraction.
A confirmed reviewer can preview a draft locally. The callback receives
the reviewed fields, extraction ID and Drive SHA-256, with no posting action.

`voucher.test.ts` covers the pure gate. `DriveOcrVouchers.test.ts` covers the
DOM, locale changes, revocation, async handoff and absence of network calls.
The fixture is synthetic and used only by the tests.
