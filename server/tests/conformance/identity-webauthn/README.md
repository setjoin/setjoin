# WebAuthn registration and login (#335)

Run `webauthn_oracle::` in `setjoin-auth` target `suite_auth_catalog`. The seven auth routes and the public gateway subtree use isolated loopback listeners and two PostgreSQL accounts. Inputs are synthetic registrations, signed assertions, cookies and algorithm vectors. Retain `vectors.json`, `extra-vectors.json`, `packed-vectors.json`, `backup-vectors.json`, `safetynet-vectors.json` and `cookies.json` for auth and identity tests.

## Browser and storage contracts

- Registration and login options bind a fresh challenge to the authenticated, short-lived browser cookie. Login uses two ordered cookies. The existing account keeps its opaque handle and a missing account gets decoy options. Registration consumes the live possession grant and ceremony, checks generation, records backup eligibility and advances the user's factor generation.
- Naming and revocation cover escaped and noncanonical identifiers, ownership and repeated requests. The tests check the signed audit chain. Statement failures at user-handle creation and revocation return a stable 500 problem and leave credential state intact.
- Accepted assertions advance the stored counter and create a single-use challenge record. An identical assertion, counter regression or invalid challenge cannot publish a session. The suite checks anonymous refusal events separately from account events.
- Successful sign-in verifies credential signatures, claim sets, session and refresh hashes and both receipt keys. Passkey-first MFA binds any push challenge to its pending token and tests the TOTP fallback and challenge limit. Proof-of-possession tests also exercise the configured binding behavior and dependency failures.

The [identity profile](../../../crates/domains/identity/WEBAUTHN.md) owns the algorithms and supported attestation formats.
