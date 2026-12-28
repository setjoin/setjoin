# OIDC relying party (#340)

The RP switch (`OIDC_ENABLED` / `oidc.enabled`) is independent of the OP.
`rp::Registry` loads only deployment-owned `system_config` provider rows and
atomically replaces the complete healthy subset on every reload. A bad provider
never preserves its previous configuration or disables unrelated healthy rows.
Secrets open through the existing EK01 codec under the raw JWT master, never an
already-derived key. No request supplies a master key or provider configuration.

The RP client and ID-token verifier live directly in `rp.rs` (`http`, `url`,
`form_urlencoded`, `ring`, `p521`, `sha2`, `base64`, `subtle`), removing
`openidconnect` and its transitive `rsa0.9` / `chrono` graph (#449). `rp.rs`
owns authorization-code/S256 PKCE URLs and public-key JWS verification only
(never private-key signing or decryption); first-party signing remains in shared
key custody.

`rp::Http` is an embedding boundary for external discovery/JWKS/token HTTPS I/O,
with no database or identity authority. Production `SafeHttp` has a ten-second
request bound, no ambient proxy or redirects, a post-DNS public-address resolver,
and a literal-IP check using the shared SSRF policy. The [RP fixture](../../../tests/conformance/identity-rp/README.md)
pins its own synthetic HTTPS IdP and CA. Requests cannot choose that
transport. Discovery is eager and JWKS loading is lazy.

Login uses 16-byte padded-base64 state and nonce, a 32-byte PKCE verifier
and four ordered HttpOnly, SameSite=Lax cookies with a ten-minute lifetime
and no explicit Path. Verify the redirect query and HTML before returning
from the synthetic IdP. This stage creates no login session or key.

Callback verification uses `rp.rs`'s asymmetric public-key JWS verifier,
with Go issuer/audience/azp, exp/iat, lazy JWKS and at_hash semantics. The
provider caches the OAuth Basic/form authentication style after the first
accepted token response. State/verifier rejection precedes all IdP I/O; nonce
and verified-email checks follow signature verification, with Go cookie-clear
ordering. VerifiedClaims is sealed; it does not itself authorize user writes.

Account resolution accepts only a sealed nonce-bound, verified-email assertion.
The exact normalized source/link generations or frozen legacy issuer/subject
select the user; address/alias/UPN matches require explicit linking. The committed
profile/entitlement settlement precedes the separate fenced refresh anchor.
Independent auth-event/sign-in/session tails retain Go's ordering and pwd method.

`Registry::listen` owns one abort-on-drop task and direct LISTEN connection. It
subscribes before every authoritative reconciliation, filters Go's config keys,
and reconciles after reconnect. A failed subscription, detected disconnect, or
reload error clears cached providers until a fully successful reload. The
driver observes connection loss and clears providers under the same lock used
to publish them. A reload captures its generation when requested, before queuing.
After loss, only a reload requested after the next confirmed LISTEN can publish.
Auth starts the listener whenever the RP registry is loaded, independently of
worker transfer flags (#394). Library embeddings with their own HTTP serving
loop start and retain it explicitly. `rp_oracle` checks that deleting a provider produces
the expected refusal while auth is running.

Explicit linking retains the fresh AAL2, exact live cookie/JTI/hash and one-use
V171 elevation. The encrypted root-path flow uses the existing CookieCipher;
request targets never choose the linked user. Verified callback identity,
strict mappings and normalized grants commit together; failure rolls back the
link, elevation consumption, events and NOTIFY. POST redirects have no HTML
representation, matching net/http. Go's normalized SSO success buffer replaced
prior Set-Cookie headers, dropping the four flow clears (fixed below, #530). Source/link fences cover normalized signing and its independent
pre-COMMIT login tail; local tails run after the separate anchor commit.

The process startup migration runs `reseal` even with RP disabled. It locks the Go
provider-row snapshot on DB_DSN through shared EK01 validation/sealing, then
calls one snapshot-checked apply reducer and waits for COMMIT. Any type/key
failure aborts all changes; main logs it and continues with healthy sealed
providers. Plaintext and corrupt providers stay unavailable. Library
embeddings provision their own startup boundary and load sealed rows.
No active signing key changes at swap.

Run `setjoin-auth` target `suite_serial_auth_3`. `rp_oracle` checks the
Auth and gateway aliases, redirects and provider traffic. Check both
accounts, links, provenance, audit, notifications and receipts. `rp_swap`
covers continuity and `suite_misc` group `rp_secrets` checks startup
sealing. GET on the POST-only link alias returns 405.

Uncertain profile/mint/link COMMITs publish neither success nor a credential.
The actor-hashed opaque receipt can be inspected only under a fresh verified
IdP assertion for SSO, or a live, non-revoked verified session for linking.
Disabled/foreign authority is refused. Normalized mint keeps Go's independent
login/session tail before COMMIT; legacy mint runs that tail after its anchor
commit. `rp_faults` cuts the actual PG wire before/after every publishing command.

## Owner-approved security fixes (SECFIX8, #530, 2026-11-06)

Run `suite_serial_auth_3` group [rp_secfix8](../../../bins/auth/tests/rp_secfix8.rs)
for these cases.

- The first IdP group grant records provider provenance (`rust_identity_rp_map`
  inserts the membership and the provenance in two statements; Go's single CTE could
  not see its own insert), so a later IdP-driven removal attributes and revokes it.
- Every successful callback clears the four flow cookies (normalized or not).
- The discovered `token_endpoint` and `jwks_uri` must be https, or the provider is
  refused at load (Go forced https for the issuer only).
- IdP responses (discovery, JWKS, token) are capped at `MAX_IDP_BODY` (1 MiB): the
  production client streams with a cap and the transport wrapper enforces it for any
  `Http`.
- Only a verified `email` claim is an email (JIT and the per-login update);
  `preferred_username`/`upn` are never used.
- The ID-token algorithm is pinned to discovery's `id_token_signing_alg_values_supported`
  (RS256 when absent), asymmetric only: `HS*` and `none` are dropped, and a provider
  with nothing left is refused.
- An empty or missing nonce never matches (cookie or claim).

## Wave 5B fixes (#315, #331, 2026-11-29)

- Stored `rp::Mapping` configuration accepts mixed-case keys via
  `saml.rs::GoConfig` (#315). [HTTP mapping replacement](../../admin-adapters/DOX.md#group-mapping-replacement-760)
  requires the exact field names.
- `GET/HEAD /auth/oidc/providers` lists enabled OIDC providers (`no-store`);
  `GET /auth/oidc/login` without `?provider=` defaults to the sole configured
  provider when exactly one exists (#331).
- `GET /auth/oidc/callback` redirects browser logins with `303 See Other` to
  `/apps` (or an allowlisted same-origin `return_to` cookie validated by
  `safe_return_to`), setting the `HttpOnly` `access_token` cookie and returning
  an empty body with no raw tokens (#331). Webmail renders one provider-qualified
  SSO button per configured provider.

## Follow-ups (#547, owner-approved security fixes 2026-11-05)

- Settlement never rewrites the account address to the IdP-asserted one
  (`rust_identity_rp_settle`); the SAML ACS already kept the current email.
- `feature.identity_model_v2` on: JIT creates user and authentication link together
  (`identity_auth_jit`) whatever the source's read mode, so settlement's normalized
  reconciliation finds its link; a serving source additionally keeps the mint fence. A blocked
  address collision is `409 explicit account linking is required`.
- Link completion is same-site: `Lax` flow cookies on `POST /auth/oidc/link`, a held assertion
  (`LinkFlow::hold`, `oidc_link_completions`, V282) and `GET /auth/oidc/link/complete`
  (`AuthorizedLink::take_held`). Owner of the pattern: [ACS.md](ACS.md).
- Login flow cookies use `SameSite=Lax` (#548) for cross-site IdP
  redirects. State, nonce and PKCE bind the callback. Flow-cookie clears
  also use Lax. The session `access_token` stays Strict. Check `rp_oidclax`
  and `rp_secfix13` in `suite_serial_auth_3`.

## Stage B directory access and revocation (#1552, #1530)

At the verified callback, [`oidc_revocation_guard`](src/rp/oidc_revocation_guard.rs)
pins the existing link's exact `(iss, sub)`, tenant, owner, audience and
authorization generation for the session. The binding is immutable.

For each directory use, including after wake, the host must call
`check_directory` with fresh authority data under the identity fence.
The direct user must match the binding and be an enabled, directory-visible
formal member. A primary mailbox is optional. The check grants no mailbox access.
An advance in the owner's generation or a `revoked_through` cutoff at or above
the bound generation permanently revokes that guard.
