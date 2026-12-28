# Guest accounts (F11)

The HTTP adapter derives the actor and mailbox from verified credentials. The feature gate runs before permission checks. A target ID identifies a record and grants no access. The worker pool serves guest profile, directory and sponsor reads through static contracts in `src/sql.rs`. The database checks the live permission and domain, OU or set scope on the same assignment. Out-of-scope collections are empty and inaccessible details return 404.

## Profiles and lifecycle

Profile saves run the write and authorized read in `rust_guest_profile_save` before committing. A failed read rolls back both rows and audit. The HTTP adapter requires named JSON fields and an array of application names. `defaultExpiryDays` and `profileId` distinguish omission from explicit null. Assignment updates the seven application entitlements. An unchanged assignment emits no new profile audit entry.

`rust_guest_status` checks authority and locks the scoped guest in the lifecycle transaction. A missing target rolls back and returns 404. Disable revokes sessions on every call. Enabling an active account returns BZ162 (422). Extend validates the required timestamp before parsing the target ID. The [timestamp parser](../../http-wire/DOX.md#input) validates the input and stores whole microseconds.

The allowlist is global and records the authenticated actor. Revocation checks reach and the exact pending invitation ID in one transaction. An unreachable target returns 403. Member invitations require both feature toggles. The database policy selects the host and approver. Submission creates an approval request without issuing guest credentials.

## External guest preflight (G02 Stage B, #1043)

[`LiveAccount::authorize`](src/guest_account_profile_guard.rs) checks one operation for a
direct, active guest. Resolve the account, assigned profile, accepted invitation and outgoing
presentation independently for the same host tenant, sponsor, guest, generation, profile and
invitation. Supply the recorded archival acceptance time and exact current notice version.
Displaying a notice alone cannot satisfy this check. Both deadlines are mandatory here.
Access ends at the earlier of invite or account expiry, even after acceptance.

Both effective roles must be guest-only and the outgoing badge must be `External`. Each action
requires the principal's app entitlement and the corresponding live profile permissions. Check
every action in a compound operation. Never reuse a result across requests. This preflight
leaves pilot admission, resource permissions, history floors and reducer enforcement in place.
The module's unit tests cover scope substitution, expiry boundaries, disclosure, roles, badge
classification and profile limits.

## Invitations and delivery

Provisioning, optional profile assignment, and invitation creation commit together. Reinvitation and approved requests share the preparation step. SQL receives only the SHA-256 digest of a fresh 256-bit token. The command decoder validates the sender and public URL before commit. Expiry uses fixed 24-hour periods across daylight-saving transitions. The guest expiry caps the invitation lifetime. An unrepresentable duration aborts the transaction.

The service stores the MIME object before queueing mail. Transient object writes have a ten-attempt limit. An unconfirmed direct delivery returns 503 with the committed invite ID and no token. Applied approvals retain their successful decision when delivery fails. Denial issues no credentials. [Identity](../identity/DOX.md) owns acceptance.

## Workers and verification

`RUST_WORKERS_ON=guest-lifecycle` enables expiry at startup and hourly, and eviction processing at startup and every five seconds, independent of admission. Each drain uses 30-second leases and processes at most 100 intents. The LiveKit room administrator grant permits participant removal. Success or absence keeps the retry horizon. Persistent failure reaches the dead letter state at 60 attempts. Disable and reinvite retain their immediate bounded drain. Shutdown cancels and joins scheduled work.

Run `suite_admin` (`guests`), `suite_misc` (`guests_startup`) and the guest pgTAP suites. The tests compare scoped database rows, mailbox state, audits, notifications, LiveKit calls, object checksums, email bytes and delivery queue references. Independent approval and invite sequences may issue the same numeric ID. Check each audit target's type as well as its ID.
