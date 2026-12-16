# Token and client HTTP contracts

Exercise `token_oracle::` in `setjoin-auth`, target `suite_serial_auth_1`, against the assigned isolated database. The tests provision two independent accounts and synthetic signing keys. They own and restore a temporary client-version table, operator key file, process environment and policy settings where required. Use the assigned test lane to isolate database and process state.

The public endpoints check update classification with and without a publication and pin response bytes, escaping and caching. Introspection and revocation distinguish client proof, the internal caller and an anonymous form. SCIM revocation and bootstrap validate account ownership, changed and untouched rows, persistence after repeats, notifications and rollback.

Terms, impersonation and push registration execute through fresh auth and gateway instances. Cases distinguish the outer route registration, the default front door and supported `/api` aliases. They check state for both accounts, consent versions, effective grants with the JIT feature on and off, signed claims, audits and delivered notifications. Bootstrap verifies fingerprint binding. Push registration matches the persisted opaque subscription and encrypted fields. Operator reload checks key rotation with a running issuer, including failed loads and recovery.

Response assertions live in `server/bins/auth/tests/token_oracle` beside the lifecycle fixtures. They use the real HTTP reply and PostgreSQL rows for each call, including repeated calls. The shared signing inputs are in `identity-login/keys.json`.
