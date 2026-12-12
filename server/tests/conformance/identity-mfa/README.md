# Authenticator enrollment and verification (#334)

Run `mfa_oracle::` in `setjoin-auth` target `suite_auth_catalog` with the assigned PostgreSQL fixture. Each test starts real listeners, seeds two users and checks the HTTP exchange and durable rows after every call. The seven authenticator routes, the public subtree, and the two login challenges cover setup, resumption, confirmation, removal and subsequent sign-in. The login DTO rejects unknown owners. Factor projections select the verified principal even when an unrelated owner appears in a request.

`totp-vectors.json` and `totp-secret-vectors.json` are fixed-time algorithm inputs for the identity crate. They cover time windows, base32 padding, unused bits, whitespace, case and malformed Unicode. Keep these independent of the HTTP tests.

## Durable behavior

- Enrollment binds a proof to one pending target for 15 minutes. Resuming returns the same target and secret with unchanged ciphertext and expiration. Confirmation consumes the proof and pending row, increments the factor generation and activates the staged secret.
- The V278 `totp_counter_claims` row binds a verified counter to the decoded factor. A code already accepted stays spent after the rolling window, including the legacy timestamp case (#498). Revoking a pending challenge prevents issuance even if the code was consumed.
- A failed proof updates the applicable failure budget. Tests distinguish lockout at the enrollment threshold from an already locked account. Statement failures preserve the documented transaction boundaries.
- Successful sign-in requires signed claims, the correct guest scope, a matching session and refresh anchor, operation receipts, and the login and authentication events. The tests also check unaffected users, mailbox rows, audit and notification channels.
- Guest completion tests (#353) verify `is_guest_account` before use and restore the exact original definition after dependency faults. Use disposable databases only.
