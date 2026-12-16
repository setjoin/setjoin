# Identity login, session rotation and key custody (#331, #332)

`keys.json` contains the synthetic signing envelope and algorithm vectors used by the auth fixture, the standalone binary and the identity crate. It has no deployment authority. Keep signing-key setup and restoration under the shared fixture lock.

Run these tests with the designated disposable PostgreSQL fixture.

- `setjoin-auth` target `suite_auth_catalog`, module `oracle`, runs auth and gateway routes against independent seed data. It checks status, headers including repeated cookies, complete JSON and problem details, public key material, signed credential lifetimes and claim sets, and their session and refresh rows. Password login, forced changes and guest scope (#353) are separate cases.
- `suite_serial_auth_2` exercises direct TLS and forwarded host handling and real connection cuts around COMMIT. The before and after cuts distinguish rollback from lost acknowledgment. They check committed outcomes using actor-bound receipts without releasing credentials after an uncertain result.
- `setjoind` target `auth_process`, module `reload_process`, exercises readiness, SIGHUP, graceful restart, session continuity and refresh rotation through the standalone listener.

## Database checks

The tests observe both owners after each HTTP exchange, including initial sign-in, repeated requests and sign-in with old and new passwords. They bind refresh hashes to their previous hash and family, check active and retired rows, grace intervals, revocation state and notices, and preserve unrelated account and mailbox rows. Credential changes check password history, reset-token use, audit, sessions and token revocation.

AD-marked password cases (#337, #338) use the registered local connector. See the identity crate’s [connector census](../../../crates/domains/identity/CONNECTORS.md) for the supported registration and call paths. The credential commit tests cover this same transaction boundary.
