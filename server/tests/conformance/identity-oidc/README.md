# OpenID provider integration

Run `oidc_oracle::` in `setjoin-auth` target `suite_auth_catalog` on the isolated PostgreSQL lane. The normal provider, auth listener, public gateway and local namespace interceptor all participate. Each gateway alias and auth route runs with a fresh client and two independent accounts. The `suite_misc` target also owns startup, key continuity and before/after COMMIT checks.

The provider and its relying party have separate credentials. Keep the synthetic `op-private.pem` and `op-public.pem` pair, both legacy RSA profiles and the signed interop inputs in `interop-go-tokens.json`. The tests derive the JWKS and verify signatures from the SPKI bytes. `identity-login/keys.json` supplies the distinct first-party fixture.

Discovery checks both metadata documents, preflight, CORS, media types, byte lengths and methods. The browser lifecycle checks the ten-minute pending request, interactive consent, synchronizer, subject binding, one-time encrypted authorization code and its digest. Token tests verify signed claims against fixture ownership, stored credentials, scope, expiry and the absolute refresh family deadline.

The store comparison runs before and after every step, including setup, retries and negative cases. It includes both accounts and clients, auth attempts, receipts, audits and notifications. A failed fresh refresh-hash attachment leaves the committed access row. A failure during rotation rolls back the successor and preserves the previous credential.
