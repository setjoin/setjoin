# Account and administration adapters

[setjoind](../../bins/setjoind/DOX.md) installs these [HTTP handlers](../http-adapters/DOX.md) for account management, Agent Access, policies, directory synchronization, migration, mail security and platform administration. The host owns routing and cancellation. Domain services own authorization and persistence contracts.

An administrative route still needs a verified actor and current scope. Keep the shared group resolver, scoped reader and audit requirements. Bind the worker pool only for an explicit worker operation. Never substitute it for a failed mailbox query. Return the existing operation receipt when an outcome is uncertain.

Run `suite_admin`, `suite_serial_platform` and the `setjoind` Agent Access and policy tests. The database-backed platform library case must use the lane's isolated clone.

## Input and replies (#760)

Use the [shared HTTP readers](../http-wire/DOX.md#input) and declare the
accepted names of a closed mutation. Reject malformed text, unknown names,
duplicates and trailing values before database work. A positional array
cannot stand in for a named object. Email address policy conditions, additional
templates and reorder lists require typed elements. Empty condition arrays
clear filters. A null element rejects the entire request before mutation. `src/problems.rs` adapts resource and
reducer errors to the shared HTTP responses without database diagnostics.
[SSO group mappings](../domains/admin-identity/DOX.md#group-mapping-replacement-760)
and [DLP rules](../domains/mail-security/slices/dlp.md) require explicit lists.

[Approval mutations](../domains/approvals/DOX.md#inputs-and-links) use
separate request types for submission, decisions and policy operations.

[Device management](../domains/devices/DOX.md) accepts an omitted body for
enrollment transitions. Supplied bodies follow the same strict object rules.
Policy validation and wipe conflicts use the shared problem response with
`invalid-params`. A failed device query returns 500.

[Conditional access](../domains/conditional-access/DOX.md) checks Webmail's
grant summary against the grant document and preserves the promotion
preview in the HTTP 409 problem. Reject malformed impact summaries and
require typed lists for policy comparison and import. Risk reports and
resets pass the admin proof to the domain for per-user SQL checks. Return
the same 404 problem for an absent or unreachable risk record.
