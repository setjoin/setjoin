# OIDC relying-party HTTP tests

The `rp_oracle` tests exercise login, callback, authenticated linking and the
provider listener. Each alias runs against the outer gateway as well as the auth
routes. The TLS fixture binds `idp.idfed2.test` to an owned loopback listener.
It verifies discovery, JWKS and token traffic, including the original PKCE
verifier. The peer uses `ca-cert.pem`, `idp-cert.pem` and `idp-key.pem` with the
test provider key in `identity-oidc`.

The expected redirect, cookie flags, state, nonce, first-party claims and
entitlements come from the fixture and the operation. The tests independently
read the committed profile, local and foreign sessions, links, provenance,
audit, notification and operation receipts. The listener test commits changes
and observes the new provider snapshot through HTTP. The private discovery
cases count loopback accepts before TLS.

`rp_faults` cuts the PostgreSQL COMMIT exchange before and after profile, mint
and link publication. `rp_secrets` verifies that an unsealed provider secret
fails closed and leaves the configuration unchanged. `rp_swap` uses the signed
inputs in `interop-go-tokens.json` at their issuance time and checks a live
first-party profile after login.

Use the assigned database lane and run `suite_serial_auth_3` with one test
thread for the fixed loopback peer. `rp_secrets` belongs to `suite_misc`.
