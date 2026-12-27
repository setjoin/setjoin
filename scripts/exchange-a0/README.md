# Exchange A0 concierge collector

This G3 tool produces local, non-importable evidence for two approved design
partners. Run it in Exchange Management Shell under approved handling and
retention terms. Restrict the output directory's NTFS ACL before collection.
The collector creates a new UTF-8 file and refuses to replace existing output.

Use a non-identifying organization alias. It appears verbatim in reports and
must start with a letter or digit. The maximum is 64 characters including
letters, digits, spaces, underscores and hyphens. Use an account approved for
the read scope. A hybrid run covers the connected Exchange Server environment
only. The collector never requests credentials or opens another session.

```powershell
.\mailctl.exe exchange-a0 registry --output .\a0-registry.json
.\Collect-SetjoinExchangeA0.ps1 `
  -RegistryPath .\a0-registry.json `
  -OutputPath .\collector.json `
  -OrganizationLabel 'Design Partner A' `
  -Topology hybrid
.\mailctl.exe exchange-a0 validate --input .\collector.json
.\mailctl.exe exchange-a0 report --input .\collector.json --output .\report --pdf
```

Without Microsoft Edge, omit `--pdf`. The print-ready `report.html` remains the
canonical human-readable artifact. `report.json`, `report.html`, optional
`report.pdf`, and `manifest.json` bind the input, registry, and row-set digests.

## Exchange Server SE CU1 inventory

The collector checks the exact SHA-256 of the v0 registry exported by
`mailctl`. The four original A0 rows and `a0-v0` envelope stay intact.
Read `facts.inventory` on `EX-A0-TOPOLOGY` for the nested
`setjoin.exchange.a0.inventory/v1` object. Its seven `roots` and 31 aggregate
`probes` follow the IDs, order and root assignments in the
[discovery catalog](../../config/exchange-replacement/discovery-catalog-v1.json).
All Exchange calls are literal, read-only `Get-*` calls in the script. The
catalog is used only by the offline test. Collection grants no support-cell
admission and produces no V1A import.

- `source.builds` normalizes dotted versions and Exchange display strings such
  as `Version 15.2 (Build 2956.4)`. Only `15.2.2956.*` with a numeric revision
  counts toward `counters.exchangeSeCu1ServerCount`. Compare with `serverCount`
  to identify mixed estates. Unparseable input yields `unknown` and a null CU1 count.
- Each root has an `id`, `status`, `count` and optional evidence in `zeroProof`.
  Empty mailbox and room-list populations are checked with `Get-Recipient`.
  Empty public folders are checked with `Get-PublicFolderStatistics`. Only a
  second successful zero gives `complete_zero`. A conflict, missing proof or
  failed check yields `unverified_zero` and a null count. Empty transport-rule
  and retention-policy roots have no independent check. Organization and
  infrastructure reads require one organization and at least one server.
- Probe rows carry `id`, `rootId`, `status` and `count`. Named `counters` carry
  `status` and `count`. An `observed` zero means the scoped read succeeded and
  found zero matching items. `unreadable`, `permission_denied` and
  `cmdlet_missing` carry null counts. Warnings and failures partway through
  a read discard its totals. A failed root blocks
  reads that need its rows. Independent reads still run. Incomplete inventory
  blocks the topology row even when the server build is known.
- `totalItemSizeBytes` sums exact primary mailbox `TotalItemSize` bytes.
  Rounded sizes alone cannot establish a total. `itemCount` counts primary
  items. An invalid field discards only its own total and blocks the sizing
  probe. Archives and public folders are counted separately. The public folder
  count excludes the hierarchy root. The default `-MaxMailboxes` is 10000.
  Exceeding it blocks mailbox traversal without sampling.
- Dependency counts cover shared mailboxes, inbox rules including hidden
  rules, explicit FullAccess and Send-As grants, transport rules, and send and
  receive connectors. Exchange Server Send-As uses `Get-ADPermission`.
  The shared-mailbox probe counts explicit FullAccess grants on that subset.
  Auto-reply counts include enabled and scheduled replies. No names of
  servers, mailboxes, principals, folders or rules, message text, credentials,
  or exception strings enter the artifact.

Run the offline test from the repository root in a fresh PowerShell process.
It checks command syntax and the read allowlist before using local fixtures.

```powershell
powershell.exe -NoProfile -File scripts/exchange-a0/Collect-SetjoinExchangeA0.test.ps1
```

## Attestation

After an authorized human actually accepts handling terms or uses the report in a
real decision, record that event. The v0 receipt is deliberately marked
`unsigned_customer_attestation` and `importable:false`. A0 does not sign receipts.

```powershell
.\mailctl.exe exchange-a0 attest `
  --kind handling `
  --report .\report\report.json `
  --organization 'Design Partner A' `
  --actor 'Named customer owner' `
  --decision accepted `
  --purpose 'Approved A0 discovery handling terms' `
  --retention-days 30 `
  --issued-at '2026-08-23T12:00:00Z' `
  --output .\handling-receipt.json
.\mailctl.exe exchange-a0 verify-receipt `
  --receipt .\handling-receipt.json `
  --report .\report\report.json
```

Never create a receipt for an event that did not happen. Two comparable reports,
one real decision-use receipt, accepted handling terms, named partners, and a
product-owner promotion decision are all required before V1A implementation.
