# Account and administration adapters

[setjoind](../../bins/setjoind/DOX.md) installs these [HTTP handlers](../http-adapters/DOX.md) for account management, Agent Access, policies, directory synchronization, migration, mail security and platform administration. The host owns routing and cancellation. Domain services own authorization and persistence contracts.

An administrative route still needs a verified actor and current scope. Keep the shared group resolver, scoped reader and audit requirements. Bind the worker pool only for an explicit worker operation. Never substitute it for a failed mailbox query. Return the existing operation receipt when an outcome is uncertain.

Run `suite_admin`, `suite_serial_platform` and the `setjoind` Agent Access and policy tests. The database-backed platform library case must use the lane's isolated clone.
