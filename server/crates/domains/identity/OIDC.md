# OIDC Provider (#339)

The OP uses a separate signing key from Setjoin first-party sessions.
Its issuer is startup-bound `https://HOSTNAME`; discovery ignores request Host
and identity fields. The two public metadata documents use separate
projections. First-party signing keys and session formats are unchanged.

`OIDC_PROVIDER_ENABLED` or `oidc_provider.enabled` controls the optional
mount. The private and public files default to `/opt/setjoin/oidc_key.pem`
and `oidc_pub.pem`. Paths must be nonempty and distinct. Reuse a valid
PKCS#8 RSA key for RS256 or a P-384 key for ES384. Discovery and `/keys`
report the loaded ID token signing key. The client authentication profile
stays separate. Private permissions become 0600 and SPKI output
becomes 0644. Generate a 2048-bit RSA key only if the private file is missing.
The kid is base64url SHA-256 of the SPKI. These files are distinct from
first-party `signing_keys` in PostgreSQL.

HTTP transport and startup configuration live in `bins/auth`. The profile
and key codec live in `src/oidc`. Run `suite_auth_catalog` group
`oidc_oracle` in `setjoin-auth` with the [provider fixtures](../../../tests/conformance/identity-oidc/README.md).
Check both listeners with two accounts, signed token claims, registered
clients, stored credentials, attempts, audit and notifications after each
step. `suite_misc` covers startup, key continuity and COMMIT faults.

Discovery serves the canonical document for GET, HEAD, and POST without
unsupported implicit/jwt-bearer/device capabilities (#306). RFC8414 metadata
stays public even when the OP is disabled, advertises only supported
`client_secret_basic` introspection auth (#306), and has no-store. OP CORS allows
only the configured exact origins plus `https://HOSTNAME`, GET/HEAD/POST and the
six Go headers; credentials are never exposed. `OIDC_PROVIDER_ALLOWED_ORIGINS`
reads `oidc_provider.allowed_origins` and keeps the HTTPS/loopback config gate.

Authorization inserts a ten-minute unbound request. A registered public
client’s metadata authorizes only its redirect and scopes. The HTTP threat
tail writes its anonymous attempt independently.
No OP session, mailbox state, device registration or audit is invented here.

Completion takes only a sealed first-party session, including Go's revocation
snapshot and DPoP handoff, and performs its one guarded UPDATE under that user's
transaction GUC. `done=false AND user_id IS NULL` prevents same/foreign takeover.
It retains exact auth_time/ACR/AMR and publishes no success after an unknown COMMIT.
The actor-bound `oidc-complete` receipt is infrastructure metadata, not a secret.

Callback reads a live completed request capability, rechecks the registered
client, encrypts its ID with Go's compact A256GCMKW/A256GCM profile and binds only
the SHA-256 code digest. The one UPDATE repeats the stored user and write-once
condition under user scope; `oidc-code` receipts withhold the code on uncertainty.
All AEAD, HKDF and randomness operations use ring. RS256 uses ring for the
normal profile and OpenSSL for valid pre-existing Go keys ring cannot load. Request IDs and codes
remain distinct; callbacks cannot issue from an uncompleted/expired request.

Code exchange consumes the exact live hash under its credential-derived user
scope through `rust_identity_oidc_consume` (SELECT FOR UPDATE + DELETE) and
verifies stored `code_challenge_method == "S256"` (rejecting `plain` or other
methods with `invalid_grant`, #306). `/authorize` enforces `prompt=none` without
interactive handoff (`login_required` / `consent_required`) and persists
`prompt` and `max_age` (V302), enforced on `GET`/`POST /auth/oidc/op/complete`
(#306). Completion rejects future `auth_time` and checks the fresh sign-in
against the challenge before consent. Refresh rotation locks the
hash-derived owned anchor and preserves
`auth_time`, `acr`, and `amr` (V302) across rotated tokens (#306).

Fresh access insertion and refresh-hash attachment commit separately.
A failed attachment leaves the access row. Publish tokens only after all
required writes commit. Code exchange and refresh issue an `id_token`
only when the effective grant includes the exact `openid` scope. The
signed access token and any ID token carry the same positive decimal
`sub` from the credential owner. Empty and OAuth-only grants omit the
ID token and skip its profile lookup. Verify signatures, approved scope,
expiry and the ID token's `at_hash` and code exchange `c_hash` links.
[OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html#CodeIDToken)
uses the left half of the signing hash for those links. Keep 16 bytes of
SHA-256 with RS256 and 24 bytes of SHA-384 with ES384.

A fresh grant needs `offline_access` and a registered refresh grant to
receive a refresh token. Store only its SHA-256 hash.
Every successful refresh, including one narrowed
without `offline_access`, spends its predecessor. `rust_identity_oidc_rotate`
locks the family, creates the successor with the effective scopes, attaches
its refresh hash and revokes the old row in one acknowledged transaction.
The successor inherits the family deadline and authentication context.
A later refresh cannot restore removed scopes. Reuse revokes the family.

Userinfo and introspection verify the configured key, algorithm, key ID, issuer and expiry,
then consult the durable revocation record under the credential-derived user.
Revocation scopes its guarded UPDATE by verified credential user and authenticated
client; unknown/foreign tokens return idempotent success. Logout validates the
ID hint (expired hints remain usable), client/azp and registered logout redirect
policy, then revokes the owned client anchors. Introspection checks the
calling client against the issued credential.

Operation lookup re-verifies a current first-party access session, enabled user,
credential fence and durable revocations before taking the original user/operation
lock and reading the actor-bound receipt. Anonymous authorization lookup re-reads
the enabled registered client and uses its protocol scope/lock. Receipt observations
return only committed/absent; they never reconstruct or reissue a lost secret.

Marvin advisory re-evaluation: rsa0.10rc19 performs startup key generation,
PKCS#8/SPKI encoding/decoding and key validation only. No attacker-selected
request invokes an RSA private-key operation in that crate. OP signatures use ring, with OpenSSL compatibility for existing Go key profiles;
no RSA decryption exists. This does not expose the chosen-input timing
oracle of RUSTSEC-2023-0071. The existing advisory rationale is updated to cover
this additional consumer; request-driven RSA signing/decryption needs a new review.
RS256 remains the default. Use ring AEAD for codes. Reject CFB tokens.
Startup refuses keys below 2048 bits or exponents below 65537. The
OpenSSL compatibility signer supports other valid keys that ring cannot
load. New RSA2048/e65537 keys use ring. `legacy-rsa1024.pem` and
`legacy-rsa-e3.pem` exercise the refused profiles.

## Security fixes (#523, owner-approved 2026-11-05)

Check `setjoin-auth` target `suite_misc` groups [oidc_secfix7](../../../bins/auth/tests/oidc_secfix7.rs)
and [oidc_config](../../../bins/auth/tests/oidc_config.rs).

- Opaque/JWT access tokens are bound to the stored row: subject must equal the
  row's `user_id`, the row must be unrevoked and `expires_at>now()`. CFB tokens are rejected.
- `/oauth/introspect` answers only the client the token was issued to and reports
  that client's id; any other caller gets `{"active":false}`.
- `/oauth/token` responses (errors too) carry `Cache-Control: no-store`, `Pragma: no-cache`.
- Startup fails closed (operator rotate message, nothing written) for RSA keys under
  2048 bits or e<65537.
- `GET /auth/oidc/op/complete` renders a no-store, frame-denied consent
  page without changing state. Its HMAC token uses a key separated from
  the code key and binds user, session family or JTI, and request ID.
  POST verifies the token and Origin or Referer before binding. The
  `/authorize/callback` session must match the bound user. Otherwise
  return 401 or 400 without minting a code.
- Refresh tokens form families (V279 `refresh_family`, `refresh_family_expires_at`):
  reuse of a rotated/revoked token revokes the whole family
  (`rust_identity_oidc_reuse`) and rotation can never extend past a 90-day absolute
  lifetime from the original grant (each token still gets 30 days, capped).
  Pre-V279 rows are a family of one capped at `created_at+90 days`.

## oidc_tokens credential reducers (#525, owner-approved 2026-11-05)

Every credential-keyed read of `oidc_tokens` is a worker-owned DEFINER reducer in
`rust_identity_oidc_lookup.sql` that derives the user from the presented credential, after which the
caller repeats that user as its transaction scope: `rust_identity_oidc_refresh_anchor(hash)` (refresh
grant), `rust_identity_oidc_token_owner(id)` (UserInfo, introspection) and
`rust_identity_oidc_revoke_target(hash,id,client)` (revocation). The revocation pre-lookup of an active
refresh token by hash only found the row the revoke statement matches by that hash anyway, so it is gone.
Check `suite_misc` group [oidc_secfix10](../../../bins/auth/tests/oidc_secfix10.rs)
and `sql/tests/rust_identity_oidc_lookup.pg`. A denied reducer call must
fail the flow. [V288](../../../../sql/dbschema/V288__wave18c_root_auth_force_rls.sql)
enables and forces row-level security on `oidc_tokens`.
