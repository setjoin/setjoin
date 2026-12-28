# CRM lead pipeline preview

ERP-06 (#1940) follows [ARCH-049](../../../../../../docs/adr/ARCH-049-single-db-native-erp-companytx-and-jurisdiction-packs.md).
`CrmLeadPipeline.svelte` renders only when the host explicitly supplies
`enabled={true}`. It has no route, transport, persistence or Calendar write.
The host supplies the active session scope separately from the CRM record
and optional Calendar event. Server-side CompanyTx and Calendar permissions
remain authoritative.

`validatePipeline` requires active access and exact tenant and company matches.
An unavailable record hides the whole preview. A linked event must also match
the CRM record ID, have Calendar and event IDs, and supply a UTC start ending
in `Z` with seconds and optional three-digit milliseconds. An inaccessible or
invalid event yields only an unavailable message. Omit the event when there
is no binding.

The local preview assumes that qualifying a new lead converts it to an
opportunity. A qualified opportunity can advance to proposal and then to won.
Any open stage can move to lost. Won and lost are final. These rules live in
`pipeline.ts` and are provisional pending confirmation against #1940.

`pipeline.test.ts` exercises the transition matrix and data boundaries.
`CrmLeadPipeline.test.ts` covers the default gate, live feedback, EN/ZH/DE
switching, UTC display, revocation and zero network calls.
