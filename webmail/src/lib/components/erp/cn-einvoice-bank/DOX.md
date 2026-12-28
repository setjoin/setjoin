# CN digital e-invoice and bank preview · #1990

`CnEinvoiceBank.svelte` is an unmounted, default-OFF preview. The host must
supply `enabled`, the effective `canPreview` capability, the current authenticated
`scope` and a matching `snapshot`. The scope contains the tenant, active company
and identity. The host must derive both scope and data from the single-database
CompanyTx boundary described in [ARCH-049](../../../../../../docs/adr/ARCH-049-single-db-native-erp-companytx-and-jurisdiction-packs.md).
The component compares them for display only. Server authorization stays with
CompanyTx and RLS.

Supply one atomic projection with the permitted original invoices and bank
connection status. On revocation of the projection or a linked record, replace
it with `{ kind: 'revoked' }`. The component renders the same generic message
for absent, mismatched and revoked data. Changes to access, scope or the original
invoices clear the draft and invalidate pending preview results. A bank refresh
or language change preserves the draft.

The CN pack offers 13%, 9%, 6% and 0% VAT. A red-letter information preview
requires one eligible 20-digit original, its VAT rate and a correction reason.
The source of eligibility is the host. The public reference is the State
Taxation Administration’s 国家税务总局关于推广应用全面数字化电子发票的公告
(2024年第11号). All test examples are synthetic.

`onPreview` is an optional local observer. It receives only the validated
document details. It must not issue an invoice, submit a correction, contact
a bank or persist the draft. Bank status is read-only and timestamps use UTC.
The component provides no route, transport, storage or credentials.
