# Push MFA, factor management and recovery

Run `cargo nextest run -p setjoin-auth --test suite_auth_catalog -E 'test(push_oracle::)'` through the documented isolated PostgreSQL lane. The tests start loopback HTTP listeners. Login and registration use fresh account pairs on both the auth and public registrations.

`push_oracle/action.rs` checks approval, grant, enrollment, backup code and challenge lifecycles. `management.rs` exercises user-verifying passkeys using the shared WebAuthn vectors. `recovery.rs` checks the recovery window, independent push lockouts and reset credential. Each request compares the full reply and both accounts’ durable state, including notification and audit effects. The commit-cut cases distinguish rollback and commit by querying the operation and checking the resulting rows. No response snapshots are required.
