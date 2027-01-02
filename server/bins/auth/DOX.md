# Identity HTTP library (#331, #759)

Run `setjoind --subsystems=auth` for a dedicated listener. It runs the [boot notification drain](../../crates/boot/DOX.md#notification-intent-drain) with an immediate first poll and cancellation-aware worker transaction. A combined host serves public identity paths on the shared HTTP listener.

## Commit outcomes

Ordinary F21 writes follow [ARCH-042](../../../docs/adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)
and #779. They keep the internal operation lock and deployment audit context.
They leave historical `rust_operation_receipts` rows untouched and add none.
Only an acknowledged COMMIT can release new credentials, cookies, grants or success.
If the reply is lost, preserve the route's failure status and body format and
omit `X-Operation-ID`. Do not retry a write based on an absent receipt.

The fault tests cut the connection on either side of the targeted COMMIT.
Use a fresh connection and current authority to check the actual resource.
For login, `login::lookup_mint` checks the durable refresh family against
password proof and rejects stale proof after a password change. For OIDC,
check authorization ownership, code consumption, token anchors and revocation.
For linking, check each authenticated principal's links, elevations and events.

## Runtime

HTTP handlers use the F21 `setjoin-identity` crate and shared authz key
custody. `Config::from_env` reads operator settings through the
[boot configuration loader](../../crates/boot/DOX.md#host-configuration).
DB_DSN is the request pool; no worker/direct credentials are substituted.
The separate DB_WORKER_DSN (YAML db.worker_dsn) backs cross-tenant
revocation reconciliation and the Threat Gate's bounded worker pools
(`WorkerPools::from_dsns`, `check` = 8 / `record` = 2); startup refuses to
boot if the worker credential lacks lockout/spray privileges. Startup
checks the embedded schema version and loads the existing encrypted signing key
snapshot. A new EC store defaults to ES256. The `standard` and `hybrid`
profiles accept explicit `JWT_SIGNING_ALG=ES384` or `ES256`. Omission
preserves the active EC algorithm. With an SM2 key, `hybrid` defaults
to SM2 for sessions unless an EC algorithm is explicit. The `smx` profile
requires SM2 sessions and a separate ES256 agent signer. It rejects
explicit EC selection. HS256 user sessions remain unavailable.

`Config::signing_alg` uses `SigningSelection`. A decoded automatic EC
selection displays the ES256 bootstrap default while
`selected_ec_algorithm()` returns `None` to preserve an existing store.
Assigning `"ES256".into()` or `"ES384".into()` explicitly selects that
algorithm. Use `.into()` for an owned Rust string as well. An empty value
restores automatic selection. After opening the store, report the active
algorithm with `AuthServer::signing_alg()`.

Native routes: POST /auth/login, GET /auth/password-policy (HEAD returns 405),
GET/HEAD /.well-known/jwks.json, /.well-known/setjoin, /api/v1/version, /health and /ready; GET/HEAD /auth/me and
/auth/session/token, POST /auth/logout and /auth/refresh, PUT /auth/password,
and POST /auth/forgot-password/reset. TLS_CERT/TLS_KEY support
HTTP/1.1 and HTTP/2; plaintext is loopback-only. LISTEN_ADDR then explicit YAML
listen.addr then AUTHSERVER_URL then 127.0.0.1:8443 determine the listener.
SIGINT and SIGTERM drain owned connections with a 30-second bound.

A combined host routes identity requests in-process through `AuthAuthority`.
A split HTTP node uses `AUTHSERVER_URL` and public verification keys. The
[host](../setjoind/DOX.md) rejects private auth paths on public listeners.

Login accepts one complete UTF-8 JSON object. Require `email` and `password`,
match option names exactly, and reject duplicates, unknown fields, invalid
types and trailing bytes. A supplied `uid` returns 400. Refresh accepts only
`refresh_token`, with the same decoder for request admission and rotation.
Supplying `email`, `user_id` or a duplicate `refresh_token` returns 400 and
leaves the refresh family intact.
OIDC browser, callback and token requests reject duplicate decoded parameter
names and malformed percent-encoded UTF-8. The provider's authorization and
OAuth handlers match `application/x-www-form-urlencoded` without regard to
ASCII case or whitespace around the media type before any parameters.
They limit form bodies to 1 MiB and reject names repeated across the query
and body. Preserve OAuth error, cache and challenge headers.
WebAuthn and OIDC failures omit PostgreSQL diagnostics. Credential proof
alone supplies identity. Force-password-change returns a five-minute restricted
JWT and no session. Ordinary login commits the refresh family before
best-effort logs and session recording. Password policy and JWKS are
public. Problem bodies use the [HTTP wire encoder](../../crates/http-wire/DOX.md).
A CSRF failure returns 403 with `csrf_failed`.

## Listener and token checks

For a first-party session pair, sign the refresh JWT first. The access `jti`
is the first 32 lowercase hex digits of SHA-256 over the stored refresh hash.
Every login, MFA completion and rotation uses a fresh random refresh JTI.
This binds the [Exchange report](../setjoind/DOX.md#exchange-http) to one
generation without comparing issuer and database clocks.

Use the [login fixture](../../tests/conformance/identity-login/README.md)
with disposable PostgreSQL. `setjoin-auth` target `suite_auth_catalog`
group `oracle` checks login, forced changes and guest scope. `suite_misc`
includes `http_recorded` for the handlers. Send direct listener cases to
Auth to exercise its own middleware. Check gateway aliases separately.
`cargo test -p setjoind --test auth_process -- --test-threads=1` exercises
startup, readiness, refusal and SIGHUP. Key-format tests live in authz.

Client IP attribution checks `TRUSTED_PROXY_IP` against the immediate peer
through the shared authz parser. Cookie Secure trust is separate.
`POST /auth/login` resolves `X-Device-*` proof natively via `DeviceResolver::resolve_for_user`
after password verification and guest CA scope lookup when CA/device-trust flags are OFF. Ordinary
login resolves guest CA context before force-password or MFA even when
policies are disabled. Guest login and MFA, WebAuthn and push completion
put `acct: guest` only in the access token. Guest-scope lookup failure
returns 503 `conditional access context unavailable`. A mint-time
account-type failure returns 500. SSO completion refuses guest rows
(`GuestMint::Refuse`). The fixture installs synthetic signing keys under
the shared lock before listeners start, including on a fresh schema.
Login rejects repeated `dpop_jwk` members and repeated keys inside the object.
OIDC test loaders use a private temporary copy for each load. Their public
output cannot overwrite the independent public fixture used for assertions.

Run [token cases](../../tests/conformance/identity-token/README.md)
with `cargo test -p setjoin-auth --test suite_serial_auth_1 -- token_oracle::`.
Check discovery against the request Host and expected cache policy.
Validate signed credentials, persisted state for both accounts, audit
and delivered notifications across initial and repeated calls.

`POST /auth/introspect` (#333) is native for JSON/internal-key and RFC7662
form calls. INTERNAL_API_KEY reads `internal.api_key` from YAML with env override.
OAuth clients use Basic before client_secret_post, enabled-client lookup and
bcrypt with Go's dummy comparison for unknown clients. JSON accepts only the
internal gate and caps request bodies at 10 MiB (returning 413 Payload Too Large
when exceeded, #273). The endpoint reads the presented token's hash without validating
it as a JWT (including app passwords), and Go deliberately permits one
authenticated OAuth client to introspect another client's presented token.
Errors/unknown/revoked/expired/disabled tokens collapse to inactive.

`POST /auth/revoke` (#333) is native RFC7009. Internal callers can revoke only
NULL-client tokens; OAuth clients can revoke their own or NULL-client tokens.
Unknown/mismatched/already revoked tokens are empty 200 no-ops. JSON carries
no form token here and is not the introspection legacy contract. COMMIT wire
loss returns 503. `token_faults` checks introspection against durable revocation.

Direct Auth serves `GET/HEAD /terms/pending` and `POST /terms/accept`.
Use signature, access, revocation and DPoP checks. The gateway serves both
`/terms/*` and `/api/terms/*`. Its outer CSRF, `authLimit` and guest
admission run before identity dispatch. The supervisor passes its request and
worker pools and shared listener to `AuthServer::load_shared_with_hub`. The policy runtime
subscribes to revocations, device and Conditional Access changes, and group membership updates.
Pre-authentication reads in `ca.rs` and `saml.rs` use the worker pool through
`setjoin_authz::policy_runtime::pre_auth_read`.
Mutations retain CSRF and authenticated source IP. HEAD preserves the
pending representation length. Terms acceptance ignores request identity,
returns 409 on BZ102 and never reports success after an unknown COMMIT.

`POST /auth/scim/disable` (#333) and `POST /auth/agent/token` (#720) are internal-key-only (`INTERNAL_API_KEY`, blocked with 404 on the public unified listener). They never accept an ordinary user JWT or OAuth client as service authority. `POST /auth/agent/token` (and `InProcessAuthAuthority::mint_agent_token`) mints 15-minute `ES256` or `ES384` agent access JWTs via `KeySet::sign` (`typ = "agent_access"`, `aud`, RFC 8693 `act`). User ID precedence,
external lookup misses, malformed values and reducer errors are covered
by the SCIM cases. Check rollback and notification effects on OAuth write
failure.

`POST /admin/reload` on direct auth uses the same internal-key gate. On the
public listener the gateway owns the [reload alias](../setjoind/DOX.md#gateway-configuration-414).
Direct auth reload and SIGHUP share atomic publication of the live internal
API key. All four gates observe that generation. Signing keys, pools, threat
settings and SSO options remain startup-bound; the HTTP report names them as
restart-required. `reload_process` starts the actual binary, rotates the key
with SIGHUP and proves existing signing material is unchanged. Token tests
rotate the operator file and check old and new authority on all four gates.
Auth reads the first Bearer header or first valid `access_token` cookie,
including quoted cookies. The gateway has a separate extractor. Pending
terms tests check precedence. `reload_restoration_failure_does_not_poison_next_case`
forces a restoration error and then exercises a fresh reload.

`POST /auth/admin/users/{id}/impersonate` and its `/api` alias check
the session, CSRF, live permission and descending tiers. Cookie Secure
uses the login handler's transport and proxy trust. Verify the signature,
random JTI, uid/sub/act, 15-minute lifetime and absence of admin authority.
Check the full cookie and owned audit rows.

`POST /device/register` (#333) is the authenticated device bootstrap. It keeps
an explicit Bearer guard (no cookie), CSRF, a single JSON value up to 1 MiB,
required fields and fingerprint byte bounds. An invoker reducer commits the
owned device upsert and event together. Unknown COMMIT returns 503.
Only first creation returns the secret. The oracle opens complete row envelopes
and checks them against the returned secret before masking random ciphertext.

`GET /device/policy` and `POST /device/checkin` (#341) require a device
proof and take no JWT. Read the positive `device_id` from the query or
a complete JSON object within 64 KiB. Missing IDs return 400. Check
headers, then a body that is
read and, when empty, provably empty, then `DeviceResolver::verify_request`
(HMAC over id:ts:method:URI:body-SHA256:nonce, ±5 min, revoked rows excluded,
JWT-secret EK01 codec, nonce committed in its own statement) else 401 with
one `device proof refused route= device_id= reason=` warn line (never proof
material); then the handler (valid-proof HEAD → Go's JSON 405; decode error →
400 after the nonce). Check-in events are named JSON objects. Positional
arrays cannot substitute for event records. More than 100 valid events → 400
before any proof work. Policy reads `mdm_effective_policy`; check-in runs
`rust_device_checkin` in one acknowledged receipt-free protocol transaction
(`run_protocol_tx`, #473: no late commit, no `rust_operation_receipts` row,
failure returns Go's 500 `internal error` with no `x-operation-id`). ETag is Go's FNV policy version; equal
If-None-Match → bare 304 after effects; 200s `private, max-age=300`, errors
`no-store`. Tests: `device_oracle`, `device_faults`
([corpus](../../tests/conformance/identity-device/README.md)).
Owner-approved security fix (#341): Rust refuses empty plaintext and decrypted
device secrets before re-sealing or verifying the HMAC, while Go uses them as keys.

WebPush-only `POST /auth/device/register` (#333) keeps outer 64KiB buffering,
full session/CSRF, provider/subscription bounds and shared Go URL admission.
It ignores `X-Device-*` headers without forwarding or consuming nonces (#350;
threat admission is native, #349b); native push providers
use #336’s possession-gated transaction below. DB_ENCRYPTION_KEY and AUDIT_HMAC_KEY are startup-bound
pool configuration and use the executor's protected transaction-local context.
Configured DB encryption keys keep Go's profile-specific strength floor before
serving; `startup::weak_database_encryption_key_is_rejected_before_listening`
exercises the actual binary. Empty keys remain legal and WebPush fails closed.

Reload retains the prior key on validation failure. SCIM and reload
mounts are fixed at boot. An empty boot internal key omits them even
after SIGHUP rearms other gates.

CSRF uses a single sanitized `http` or `https` forwarded token, then
direct connection TLS. A malformed or over-255-byte forwarded host falls
back to Host. `suite_serial_auth_2` group [csrf](tests/csrf.rs) exercises
direct TLS, malformed hosts, failed checks and successful login. Verify
both issued signatures and their principal and family.

Established-session admission reads a worker-credential revocation snapshot
at startup and reconciles every 30 seconds. A failed refresh retains the
last snapshot. Shutdown stops the owned task. Immediate repeated logout
before reconciliation returns 204.

Forgot-password reset reads `feature.forgot_password` at startup. It uses
bounded JSON, CSRF and the threat interceptor. Reset-token signature,
type and email checks precede single-use consumption. That consumption
commits even when later policy validation fails. Password change reads a
bounded object. A malformed body returns 400 `invalid JSON`.

Read the first nonempty case-sensitive Bearer credential before the first
valid `access_token` cookie. An empty first cookie blocks later duplicates.
Test quoting, whitespace, duplicates, unmatched quotes and bearer priority.
Session-token recovery never mints a replacement.

The established session routes cover me, token, logout, refresh, local
password change and reset. The obsolete gateway change-password alias
returns 404. `suite_serial_auth_2` group [session_faults](tests/session_faults.rs)
cuts the PostgreSQL connection at COMMIT. Compare credential, revocation,
audit and reset-proof consumption. An unknown result withholds credentials.
Reset proof consumption precedes its separate
write transaction.

Merge compatibility (#333/#332): string-only login/session decodes retain
`ingress::fields`; token route structs with integer fields use `typed_fields`.
User commands set the trusted actor and deployment crypto context before
the reducer runs. Token-route
cookie selection uses the established-session parser from #332, including the
first empty/bare cookie and whitespace handling.

Token-route admission (#333/#332) shares the established-session signature proof
and process-local revocation snapshot. It does not query revocations per request.
`token_recorded::token_and_session_routes_share_the_process_revocation_snapshot`
proves both routes retain admission before reconciliation and reject after a
fresh startup snapshot, matching Go's shared bearerAuth registration. The sealed
identity `SessionProof` retains access-type and positive-user checks, while
`src/dpop.rs` enforces transport DPoP verification once per bound request (`ath`
required everywhere except `GET/HEAD /auth/session/token`, #281).

The Stage B [token fence](src/token_fence.rs) has no HTTP wiring. Compare the
issuance record with fresh authority and retain revocations and version advances
even on denial. Share one retry budget per tenant, owner, generation and policy
window. Charge login and MFA separately before verification. The host owns
window renewal, serialization and durable state.

## Exchange revocation and qualification (#1552, #1530)

[ExchangeRevocationGuard](src/exchange_revocation_wiring.rs) combines the
[identity guard](../../crates/domains/identity/DOX.md#outlook-and-mobile-qualification-ex13-04-1552)
with a local adapter for the [conditional access contract](../../crates/domains/conditional-access/src/exchange_auth_revocation.rs).
It has no HTTP wiring. Bind once at verified issuance. For each operation,
wake or heartbeat, supply current policy, one joined authority read and
trusted UTC Unix seconds. Both feeds must cover issuance and be younger
than the policy limit. Account cutoffs include the issue second.
Keep only the returned guard. Denial or loss requires fresh sign-in.
The host serializes each check and use with revocation, bounds waits at
the original expiry and checks device grants separately.

## Factor routes

The seven [TOTP registrations](../../crates/domains/identity/TOTP.md)
serve GET/HEAD setup and POST confirm, verify, enroll/setup, enroll/confirm,
remove/begin and remove. Pending endpoints verify the signed `mfa_pending`
type. Authenticated management checks the revocation snapshot, CSRF and
impersonation. Reject repeated `dpop_jwk` members and nested duplicates.
`suite_auth_catalog` group [mfa_oracle](tests/mfa_oracle.rs) checks HTTP
results, cookies, audited factor state and signed anchor links.

Password-login MFA branches are native for push preference, TOTP fallback and
mandatory enrollment. A bootstrap token and its C2/C3 password grant publish
atomically under the original password proof. C1 UV holders use the native TOTP
possession issuer. WebAuthn possession uses its management ceremony.

Test the TOTP subtree for 404 and 405 with the applicable Allow header.
Factor-management fault tests cover proof tuple, binding, staging and audit
rollback and bootstrap credential/identity fences. After commit loss, check
factor state with a fresh session and compare the grant, audit and generation.

Push discovery (#336): GET /auth/push/vapid-key exposes the public half of
startup `VAPID_PRIVATE_KEY` (`vapid.private_key` in YAML). Absence
returns 404. Key derivation stays in the identity domain. See the
[push cases](../../tests/conformance/identity-push/README.md).

POST /auth/mfa/reauth (#336) keeps outer threat/body bounds, verified session,
CSRF and strict JSON media type before the password possession proof. The domain
holds fences through password verification and the grant reducer; HTTP publishes
only after acknowledged COMMIT. A body user_id never selects the owner.

POST /auth/mfa/possession/totp (#336) uses the same session/CSRF/media-type
admission and the existing TOTP cycle, atomically with its owned grant. C2/C3
accounts are directed to password reauthentication; replay counts as a failure.

POST /auth/backup-codes/generate (#336) shares threat/body bounds, session, CSRF
and impersonation refusal. X-MFA-Reauth takes priority over the exact JSON body
member. The complete proof gates generation; plaintext codes publish only after
COMMIT. A missing/mismatched proof keeps Go's typed reauth remediation and audit.

POST /auth/backup-codes/verify (#336) accepts a signed mfa_pending proof and code,
then uses the shared TOTP completion/mint transport in `src/totp.rs`. A claimed
code stays spent if later token minting fails. Access/refresh signatures, store
hashes, family links, claims and cookie bytes are checked by the push oracle.

Native apns/fcm/hms shapes of POST /auth/device/register (#336) now reuse its
existing64KiB bound, shared session proof, CSRF and typed decoder. Public-key
validation precedes impersonation/proof refusal. X-MFA-Reauth wins over the body.
The native reducer commits device, proof, generation and audit before204; WebPush
keeps its existing ungated delivery-subscription transaction.

POST /auth/push/verify (#336) preserves C10: after bounded JSON and signed
mfa_pending validation it always returns410, including a correct in-band answer.
It never reads/consumes a challenge or issues credentials. Approval is exclusively
out of band. The oracle compares the entire challenge row before/after refusal.

`/auth/push/status` uses the pending signature and exact stored token binding,
not a client-supplied identity. Harvest commits before the shared MFA mint tail;
a later fence/mint failure leaves it consumed. Its false poll replies preserve
Go's no-store header; token success retains the existing session cookie bytes.

`/auth/mfa/approve` retains Go's closed assertion body and threat ingress. Device
signature authority covers the locked database user/session; there is no browser
answer bypass. Stale/bad signatures do not increment counters; correctly signed
wrong codes do, burning at three. Only approved_at authorizes the separate poll.

Push send returns only a nonce/TTL bound to the exact verified pending token.
The local IP budget runs in both runtimes during migration; it has no shared
worker effect. Only committed creation queues native delivery. Native providers
are built from the same shared environment only when VAPID enables Go's provider;
invalid public VAPID derivation does not disable native MFA. Auth runtime drop
aborts owned delivery jobs. `with_native_push` is the embedding boundary for a
native provider transport, without transferring authentication authority.

Password login (#336) tries push before TOTP when the provider is configured,
using a pending credential tied to the exact proved password version. Ordinary
creation failure or rate refusal falls back to a fresh TOTP pending token; a
push-only account without an available method gets 500. Unknown COMMIT
returns 503 without trying the fallback. No sign-in or
session tail runs until the second factor completes.
WebAuthn (#335) lives in `src/webauthn.rs` and the Identity domain's
[profile contract](../../crates/domains/identity/WEBAUTHN.md). Listing and naming
share established-session signature/revocation admission and naming retains
CSRF. The single naming UPDATE repeats verified user ownership; missing,
foreign and revoked targets return an empty 200 without a change. Unknown COMMIT
returns 503. The `webauthn_oracle` tests check HTTP responses and committed effects.
A failed user-handle write at registration or credential update during
revocation returns a 500 problem with the
stable detail `database error`. Keep PostgreSQL diagnostics inside the authority.
Login completion validates JSON before the assertion. A malformed document
or duplicate binding field returns 400 without consuming the challenge,
changing the credential counter or recording a login event.

The seven WebAuthn registrations and the gateway subtree are enabled by
default. Public login reads a MAC-authenticated cookie
principal and verifies the owned stored credential before counter/token writes;
registration and revocation consume the complete possession tuple under the
person/users fence. On a lost commit reply, check owned credential changes and
revocation under a newly verified session.
Owner-approved security fix 2026-11-05 rejects counter regression and repeated
login challenges through the atomic live-key claim reducer (including zero counters).
Check the [WebAuthn cases](../../tests/conformance/identity-webauthn/README.md)
for challenge reuse, counters and backup flags. Completion applies the
shared conditional-access and device policies and DPoP admission.

Public recovery begin (#336) snapshots the same startup feature mount as reset.
Its process-local enumeration budget is separate from push-send's budget.
Account attempts use the worker credential. Generic decoys and real TOTP
replies share the 100 ms floor. Check budget, factor, token and audit
isolation.

Recovery verification (#336) shares begin's enumeration/account budget. Its TOTP
branch reuses the committed replay/lockout cycle and issues the existing
five-minute password_reset profile from a sealed successful factor proof. It
creates no login session or refresh anchor. Refused proofs use Go's uniform
JSON and delay. Bookkeeping errors issue no token. Unknown COMMIT returns 503
without a reset credential.

WebAuthn possession (#336) uses `src/possession.rs`: threat ingress, CSRF, strict
JSON media type, then bearer/cookie/pending admission. Invalid earlier session
modes fall through to the next; valid access admission wins over the JSON pending
member. Pending scope authorizes only bootstrap.totp.enroll. The management
begin response has no ceremony cookie; its server row is authority. These paths
reuse the integrated #335 relying party rather than forwarding ordinary proofs.

Management finish retains Go's distinct check order: strict whole-body decode,
dual-token admission, live ceremony, operation/target equality, impersonation,
then fenced proof verification. Parse errors are 400 without a counter; evaluated
proof failures are 403 with durable accounting; a locked budget is 429 before
proof evaluation. Session grants retain the existing reauth_token/300s wire
profile. Pending grants return granted:true without a new secret. COMMIT loss
returns 503 without a grant.

Push and backup namespaces (#336) are native, including Go's method405/Allow,
unknown404, and HEAD representation lengths. VAPID HEAD shares GET's public
representation without a body; absent configuration uses Go's typed not-found
problem. Public foreign/invalid bearer input does not select any principal or
change these mux/discovery replies. Both gateway namespace mounts are ON.

WebAuthn first-factor push now completes natively through the sealed assertion
proof, preserving hwk AMR, push-first selection, TOTP fallback and push-only
failure. Bind the push challenge to the pending token so status checks
match the initiating session. An uncertain challenge creation publishes
no pending token or nonce.

#336's commit qualification covers twelve publishing commands, including public
recovery's separate worker pool. Actual before/after PG COMMIT cuts withhold all
secrets and success. Check both accounts, the challenge, factors and grants
through fresh reads. Refuse disabled and revoked sessions. Recovery's earlier fixed-window budget
remains independently committed. The corpus also pins pending bootstrap grants,
access-over-body precedence, cookie/CSRF/media checks, malformed/evaluated UV
failures, lock horizon, target revocation and statement rollback.
#420 factors the process-local denylist snapshot into `setjoin-threat`.
The composed auth `PolicyRuntime` loads it at boot using its worker credential
and refreshes it every 30 seconds. JWT admission fails closed until a snapshot
has loaded. The runtime owns and stops its refresh task. Tests check
positive matches, foreign principals, failed-refresh retention and
authoritative removal.

## Auth background process ownership (#420)

`setjoind` initializes the shared threat, GeoIP and configuration runtime after
schema verification. Select `RUST_WORKERS_ON=auth-runtime` to run shared effects.
`AuthServer::load` leaves feed and retention work to the host so HTTP fixtures
do not make network calls or compete for global tasks.

The task runs the feed at boot and every 30 minutes. Independent rotated-key
and OIDC cleanup runs each minute. Each host keeps its own feature and CA
listeners and 30-second session cache. Request, worker and direct credentials
remain separate. GeoIP opens only an explicitly configured MMDB.
SIGHUP is armed before DB startup, retains the previous key on failed validation,
and reports rearmed versus restart-required settings. Signing material stays
unchanged. Every owned task is aborted on process shutdown/error.

Remove `auth-runtime` from `RUST_WORKERS_ON` and restart to suspend
feed refresh and retention. Recovery reinstalls the previous complete
release. With a disposable database, run `setjoin-threat` target
`suite_misc` group `tasks`, Auth groups `suite_misc::startup` and
`suite_serial_auth_1::config`, and `setjoind` target `auth_process`
group `reload_process`.

Directory connector slice A (#337, extended in #301): `PUT /auth/password` is ON as
`connectors-a`; admission, CSRF, the existing password reducer and Unknown-COMMIT handling
are shared with #332. When `AD_SYNC_ENABLED=true` (YAML `ad.sync_enabled`, default `false`),
`AuthServer::load_inner` (covering both direct and combined auth through
`load_shared`) attaches `setjoin_directory_sync::ad::AdWriteback` using the worker DB,
`AD_SYNC_*` env/YAML fallback (`ad.sync_*`), and `EK01` `ConfigSecretCodec` (reloading
`ad_sync_%` from `system_config` on demand). After local commit, `PUT /auth/password` queries
`password::ad_writeback_target` and, for `sync_source = 'ad'` users with a non-empty
`ad_object_guid`, invokes `AdPasswordWriteback::change_password` (verified LDAPS `objectGUID`
lookup -> old-password proof bind -> RFC 3062 `PasswordModify`) under a 30 s bound; failures
are logged and `204 No Content` is still returned. Password changes invalidate
sessions issued at or before the revocation cutoff. Further changes require
a fresh sign-in issued after that cutoff. See the [writeback cases](tests/fail_closed.rs).
Slice B #338 has no additional reachable
HTTP registration; see the Identity
[census](../../crates/domains/identity/DOX.md#directory-connector-census-337-338).

## Owner-approved security fixes (SECFIX3, #509, 2026-11-05)

Unknown-email login uses a dummy hash for the active profile (#487).
Refresh grace refuses a revoked or expired parent. Password change keys
on the signed uid (#490). Revocation checks fail closed until first load.
JSON bodies have a 1 MiB cap (#491). Impersonation respects assignment
domains. `/device/register` refuses revoked tokens and requires a DPoP
proof (ath, htm, htu) for a cnf-bound token (#495). Run the [regression
tests](tests/secfix3.rs) with `cargo test -p setjoin-auth --test suite_misc -- secfix3::`.

OIDC Provider startup and profile (#339): [domain contract](../../crates/domains/identity/OIDC.md).
`OIDC_PROVIDER_ENABLED`, `HOSTNAME`, `OIDC_PROVIDER_PRIVATE_KEY_FILE` and
`OIDC_PROVIDER_PUBLIC_KEY_FILE` have matching YAML settings under `oidc_provider`
(except `hostname`). Existing OP keys are loaded before serving; malformed keys
refuse startup. The [OP profile](../../crates/domains/identity/OIDC.md)
defines authorization, authenticated completion, callback capabilities,
one-shot digest binding and commit publication.

The [code flow](src/oidc.rs) accepts an omitted, empty or `query` response mode.
Other modes return `invalid_request` with any nonempty state, in the fragment only for
`fragment`. Like `prompt=login`, `max_age=0` requires fresh login. Silent
requests then return `login_required`. Both consent steps use a positive
`auth_time`, falling back to `iat`. Login in the request creation second
qualifies as fresh. Positive age limits still expire during consent.

OIDC RP startup (#340) uses `OIDC_ENABLED` (YAML `oidc.enabled`, default
false), independent of the OP switch. GET and HEAD on the gateway link
alias return 405 because link registration accepts POST only. Apply
the login-time policies and device trust checks before issuance.
`GET /auth/oidc/providers` lists public provider names with `no-store`.
Login, callback, link and link completion parse the entire query before
issuing a redirect or spending a link grant. A malformed query returns 400.
The [RP contract](../../crates/domains/identity/RP.md) owns the guarded HTTPS,
sealed assertion, profile/JIT/mapping, normalized fence and link semantics.

RP callback account/JIT/group settlement is native (#340). The
[RP contract](../../crates/domains/identity/RP.md) owns the sealed assertion,
normalized fence and explicit link transaction details. Normalized reducers use
DB_WORKER_DSN.

An RP secret migration failure logs a warning and preserves the healthy
sealed-provider subset. Loading refuses plaintext and damaged envelopes.
Check process availability and the reseal transaction with `rp_secrets`.

SAML startup and login bindings (#341): `SAML_ENABLED` / `saml.enabled` (false),
`SAML_CERT_FILE` / `saml.cert_file` and `SAML_KEY_FILE` / `saml.key_file` select
existing SP material. Invalid material warns and disables the registry, as Go;
invalid registrations fail closed independently. `DB_ENCRYPTION_KEY` is bound
as a pgcrypto parameter for this deployment-configuration read; an unscoped
read cannot rely on a transaction-local GUC. The external IdP transport passed
to `load_with_rp_http` also supplies SAML metadata HTTPS I/O. The registry
loads metadata at startup and reconciles it after subscribing to changes.
The `saml_acs` tests verify both fetches and refused destinations separately.
Signed Redirect and POST login use the [SAML profile](../../crates/domains/identity/SAML.md).

`GET/HEAD /auth/identity-links` and `POST /auth/saml/{idp}/link` (#341) are
native. List ownership comes from the verified session; query/body user IDs are
ignored. Linking retains full-session + CSRF admission and fresh AAL2, then
commits the exact live-session elevation before returning
the encrypted flow and signed request. List no-store, link cookie order,
90-second tracking and 600-second elevation/flow expiry remain in force. The
HTTP corpus validates ciphertext contents against the committed row before
normalizing randomness. `rust_identity_saml.pg` covers the SQL transaction.

Shared unlink (#341): `DELETE /auth/identity-links/{id}` uses fresh token-owned
authority and accepts one complete JSON object with a nonempty `reason`
string and no other fields. The 16 KiB limit includes trailing whitespace.
The canonical reducer detaches the link and commits its revocation and
notification together. An ambiguous commit publishes no success.

SSO revocation (#394, following #359): auth starts the SAML and OIDC RP
`config_changed` listeners for their loaded registries before serving requests,
independent of `RUST_WORKERS_ON`. These process-local caches
subscribe over DB_DIRECT_DSN, reload on change and reconcile after reconnect.
A failed subscription, detected disconnect, or reload error clears cached trust
until a fully successful reload. Both registries use the cache lock to serialize
detection of connection loss with snapshot publication. A reload captures the
subscription generation when requested, before queuing. After loss, only a reload
requested after the next confirmed LISTEN can restore trust. Library embeddings
with their own HTTP serving loop start and retain the corresponding listener.
`saml_worker` deletes an IdP while the real binary runs with empty worker flags.
`rp_oracle` checks live provider deletion through the gateway.

Verified ACS (#546, owner-approved feature 2026-11-08, decision on #534):
`POST /auth/saml/{idp}/acs` verifies a SAMLResponse against the registration's pinned
certificate and answers `303` (login, with the `access_token` cookie) or the link result;
any refusal is a generic 401/400/413/503 problem, an audit row `saml.acs.<class>`, and a
cleared single-use tracking cookie. A link-purpose answer is held and completed by the same-site
`GET /auth/saml/{idp}/link/complete` (never a login). Contract, checks, replay cache and limits:
[ACS.md](../../crates/domains/identity/ACS.md). Run target `saml_acs` for
HTTP and database tests and `suite_misc` group `saml_interop` for IdP checks. The interop
fixture uses one synthetic source address for the entire link, login and
replay sequence. Only its loopback listener trusts the fixture proxy.
The ordinary threat gate still records attempts for that source.

OIDC RP follow-ups (#547, owner-approved security fixes 2026-11-05): the per-login address
update is gone (`rust_identity_rp_settle` never rewrites `users.email`); with
`feature.identity_model_v2` on, a JIT user is created with its link through `identity_auth_jit`
even in shadow/legacy read mode (no orphan; only a serving source keeps the mint fence); its soft
address collision is a 409 `explicit account linking is required`, in the OIDC callback and the
SAML ACS. `POST /auth/oidc/link` sets the flow cookies and `identity_link_flow` `SameSite=Lax`
so the IdP's cross-site redirect carries them; a link callback without the Strict
`access_token` cookie holds the verified assertion (`rust_identity_rp_link_hold`, 2 minutes, one
per flow) and answers a `200` refresh page to `GET /auth/oidc/link/complete?provider=..&token=..`,
the same-site request that proves the live session and releases the assertion once
(`rust_identity_rp_link_take`) into `rust_identity_rp_link_finish` (same pattern as the SAML ACS).
A callback carrying the session completes directly. Check `rp_secfix13`
in `suite_serial_auth_3`.

OIDC login flow cookies (#548, owner-approved functional fix 2026-11-09): `GET /auth/oidc/login`
sets `oidc_state/nonce/provider/verifier` to `SameSite=Lax` so the browser
can return them on the IdP redirect. The callback clears them with Lax.
The session `access_token` cookie stays Strict. See [RP.md](../../crates/domains/identity/RP.md)
and `suite_serial_auth_3` group `rp_oidclax`.


### Continuation compatibility

Auth and Webmail maintainers verify the [POST binding](../../crates/domains/identity/SAML.md#post-continuation-policy)
at the exact release candidate, including server-only changes. In an isolated
PostgreSQL lane run the `setjoin-auth` integration target `suite_auth_catalog`
with all `saml_oracle` cases. Verify GET, HEAD and permitted link start on
the direct listener, combined gateway and remote authority. The existing
upstream proxy and Redirect cases remain required. Each continuation
must carry the exact two policy fields once, including HEAD. HEAD returns
no body, Content-Length or transfer encoding on all three paths. Keep
the cookie order, verified form, destination and owned link effects.

Run the [browser checks](../../../webmail/e2e/DOX.md#continuation-document)
on the same source. Record the revision, command, runner, browser,
synthetic origin, source digests, first-attempt counts and evidence links.
Missing, retried, skipped, failed or mismatched checks or failed cleanup
keep the affected release on hold. An unsupported client needs its own
compatibility decision. Never use a live provider in this matrix.


## Sign-in documents

Consent and continuation responses are standalone English documents.
Keep a descriptive title, device viewport, main region and heading.
Consent retains the existing choices. Both linking continuations keep
the same refresh target and visible keyboard link. The [SAML POST
document](../../crates/domains/identity/SAML.md) explains the manual
Submit action without changing the form fields or automatic script.
Keep the response policy and the independent HTML oracles intact.

## Fail-closed identity reads (#454, #455)

A failed MFA-factor, risk or `feature.user_risk` read, or a failed common-password lookup, refuses
before any token is signed or stored: WebAuthn finish 500 `internal error` (factors), password
login, WebAuthn, SSO and MFA completions 500 `token issue failed`, refresh 503 with
`Retry-After: 5` once the reducer has decided to mint (a revoked, expired or replayed token keeps its 401 and reuse revocation), password change 500 `internal error`. A required `feature.conditional_access` / `feature.device_trust_enforcement` / `feature.token_binding` lookup error refuses locally (`500 internal error` on login, TOTP verify, enroll confirm, backup-codes verify, push status, WebAuthn finish, OIDC callback; preserved `503 SAML authentication unavailable` on SAML ACS) without minting or consuming factors (`feature.rate_limit` and `feature.token_binding` are handled natively via `http_threat` and `src/dpop.rs`, malformed `dpop_jwk` degrades to unbound when `feature.token_binding` is ON, `webpush` is governed by session admission + DPoP only (#458), and `X-Device-*` proof (#350) runs natively after principal/factor verification). Missing/failing `is_guest_account($1)` returns `503 conditional access context unavailable`. Stored risk `signals` must be an array of strings. TOTP, backup-code,
push-status and bootstrap completions read the risk from the pending token before consuming
the factor, so the factor stays unspent. Push status reads the risk on every poll, so under a
fault even an unapproved poll answers 500.
An empty TOTP key never verifies (`code`, `validate`, and `counter_proof` all refuse it, #458); push approval with an unreadable or negative failure count, or another unreadable reducer value, answers the uniform 400.
Wave 8B (#458) also fails closed on `feature.forgot_password` at boot (`AuthServer::load` returns an error instead of defaulting to off), returns `503 identity model unavailable` on `feature.identity_model_v2` lookup errors across all 8 OIDC/SAML link & unlink routes, fails closed on `Session::me` delegate/alias queries, and excludes `5xx` server errors from `threat_tail` failed-attempt counters.
Tests: `tests/fail_closed.rs`, `guest_scope.rs` and `rp_faults.rs` `failclosed_454_*` (privilege
faults on the request role through `tests/common/revoke.rs`, undone on every path including panics).

## Guest invitation acceptance (#342)

`src/guest_invite.rs` serves GET, HEAD and POST `/auth/guest-invite/accept`.
The gateway alias adds its global CSRF gate and authLimit; the handler has no CSRF
(the single-use token authorizes). Both methods share recovery's enumeration
budget. POST enforces a 1 MiB cap and runs unconditional `http_threat`
(`src/http_threat.rs`, `Route::Anonymous`: empty `""` username, GeoIP country, `ip_rules`,
rate limit, captcha, tarpit and `auth_attempts` tail; lookup failures reject closed,
`ip_rules_unavailable`, divergence `threat-username-handler-decode`), strict closed JSON,
and sleeps Go's fixed 100 ms on terminal rejects after the transaction settles; a 429
`recovery_ip` limit sets `threat_no_outcome` so no attempt row is written
(divergences `guest-invite-no-row-on-rate-limit`, `attempt-username-bounded`). Own two-connection worker pool; startup logs a degraded posture (no BYPASSRLS,
missing reducers) and logs GeoIP MMDB load failures once at startup (#383).
Internal 500s log `StatementFailure` sqlstate/message without parameters or
secrets (#383). Residual: no username lockout key exists for guest-invite, so only
ip rules, rate limit and captcha apply (#346).

Use `suite_auth_catalog` group [guest_invite_oracle](tests/guest_invite_oracle.rs)
for Auth and gateway requests. `guest_post_fault_*` requires 500, unchanged
rows, audit and receipts, and no new failure attempt for a server error.

## Native HTTP threat admission (#349a, #349b)

The Conditional Access listener also consumes `group_membership_changed` on its
existing connection. Login policy checks see committed membership changes after
outbox delivery, and resubscription clears the membership cache.


Mounted HTTP routes pass through `src/http_threat.rs`. Only OPTIONS
preflight skips admission. Login and refresh retain IP rules, lockout
checks and attempt recording even when optional controls are off. A
supplied invalid CAPTCHA still requires a 403 challenge when the other
checks allow the request. See the [route matrix](tests/delete_gate.rs)
and the [independent oracle](tests/threat_oracle.rs).

- `threat_stage` checks the mount, method and body limit, then derives
  the username. The default cap is 1 MiB. SAML ACS keeps its 4 MiB limit.
- `threat_admit` runs `Gate::decide_with` and records bounded refusals.
- `threat_tail` records the handler result using `ThreatOutcome`.

Password recovery uses `Begin`, `Verify` and `Reset`. `Route::Anonymous`
uses an empty threat username. The #349b handler inventory includes

- `guest_invite_post`, `webpush` and `password_grant`
- `totp_setup`, `totp_confirm`, `totp_bootstrap_setup`, `totp_verify` and
  `totp_bootstrap_confirm`, including the enroll/setup and enroll/confirm routes
- `generate_backups`, `backup_verify`, `push_verify`, `push_approve` and `push_send`
- `webauthn_register_begin`, `webauthn_register_finish`, `possession_totp`,
  `possession_webauthn_begin` and `possession_webauthn_finish`
- `oidc_authorize`, `oidc_callback` and `oidc_oauth_with_admission`, covering
  `/authorize`, `/authorize/callback`, `/oauth/`, `/userinfo`, `/revoke` and
  `/end_session` after CORS preflight

`guarded_login` also uses the anonymous route for WebAuthn login begin and
finish and the relying-party callback. SAML ACS uses the dedicated size limit.
CA, device trust, rate limits, device proof and DPoP run on the host.
`AuthServer::mux_fallback` handles unknown paths and wrong methods,
including `Allow` and HEAD behavior. `WithUserID` device recording runs
on login success and `totp_verify`, `totp_bootstrap_confirm` and
`backup_verify` completions. It excludes `push_status`.

## Native DPoP admission and token binding at issuance (#352)

`src/dpop.rs` owns client-facing URI reconstruction (`AuthServer::dpop_client_facing_uri`: TLS vs HTTP scheme overridden only by single `http`/`https` `X-Forwarded-Proto`, sanitized single `X-Forwarded-Host` with `Host` fallback matching Go's port/IPv6/whitespace/delimiter checks, raw escaped path defaulting to `/`, no query string; shared with bootstrap `/device/register`), once-per-request proof admission (`AuthServer::verify_presented_access`: `setjoin_authz::dpop::verify` with `ath` required everywhere except `GET/HEAD /auth/session/token`, which uses `verify_without_ath` #281 and omits `WWW-Authenticate` and `dpop_admission` on 401; all other bound-session DPoP rejections return 401 `dpop_admission` + `WWW-Authenticate: Bearer realm="authserver"`, while `possession_token` disqualifies failed Bearer/cookie DPoP and falls through to `mfa_token` before returning `dpop_admission` "invalid MFA token"), and `AuthServer::resolve_dpop_cnf` (reads `feature.token_binding` once before minting or factor consumption across all 6 mint paths: `login`, `totp_verify`, `totp_bootstrap_confirm`, `backup_verify`, `push_status`, `webauthn_login_finish`, embedding `cnf.jkt` in both access and refresh JWTs; `/auth/refresh` already preserves `cnf`).
A server with no gate answers 503: main.rs attaches the watcher-fed gate, tests use
`with_threat_gate`. Check the [threat cases](tests/threat_oracle.rs)
in `suite_serial_auth_1`.
- The username is the route handler's own decode, and HTTP checks the `ip:` lock without one.
- Refresh keys only the verified token's identity.
- Captcha tokens (`src/captcha.rs`) are bound to IP, route and username and single-use per
  process. Order: verify, claim atomically, run the pipeline, release the claim if the pipeline
  refuses, so a rate-limited request consumes no used-set slot. A verified, claimed token runs
  `CaptchaStep::Skip` (Go); a failed token, a replay, a full set or a claim-race loser (the atomic
  claim picks one winner among concurrent requests) runs `TarpitOnly` and is rate limited. The used set is in
  memory (65 536 entries, full refuses): a restart forgets it, so a token accepted before a
  restart is accepted once more within its 120 s life (still bound to IP, route and username),
  and with several auth processes a token is accepted once per process; production runs one.
- The begin decoy 200 never clears lockout.
- Refusal rows (divergence `http-refusal-rows-bounded`, #433): Go writes one row per refused request;
  Rust writes a refusal row only within `refusal_budget` per source and outcome (telemetry outcomes one
  per 60 s; `captcha_needed` max(tarpit threshold, 29)+1 per tarpit window, replenished one row per
  window/(2*budget) seconds under sustained traffic, under fully concurrent bursts at most S + P*(2S+1) per window (P = request-pool size; sequential traffic at most 3S+1). Clustered-expiry protection holds only after continuous traffic of at least threshold × gap (crates/threat/DOX.md). Login, refresh,
  forgot-password and guest-invite share the `captcha_needed` budget (`http_refusal`). A budget-suppressed row is counted into one process-wide stderr summary line per 60 s (`setjoin_threat::note_suppressed_refusal`). Responses are unchanged.
CAPTCHA_SECRET defaults to Go's HKDF of a non-empty JWT_SECRET. Peers are canonicalized before
the TRUSTED_PROXY_IP match. Fail-closed reasons come from `setjoin-threat` (#367).

## Native device-proof admission (#350)

`AuthServer::device_resolver` (`setjoin_authz::device::DeviceResolver`, built from `config.secret`
and `config.profile` in both `AuthServer::load_with_rp_http` and `AuthServer::new`, with an empty
key failing closed) resolves `X-Device-*` proofs natively via `AuthServer::resolve_device`
(`DeviceResolver::resolve_for_user`, enforcing `#499` user-ownership check before nonce claim and
requiring sealed `hmac_secret_enc`; `#758` retired lazy plaintext re-seal). It runs once per
authenticated principal on all eight auth and completion paths (`POST /auth/login`,
`POST /auth/totp/verify`, `POST /auth/totp/enroll/confirm`, `POST /auth/backup-codes/verify`,
`POST /auth/push/status` after approval harvest, `POST /auth/webauthn/login/finish` after
assertion and guest-scope check, `GET /auth/oidc/callback`, and `POST /auth/saml/{idp}/acs`)
using the staged method, `path_and_query`, headers, and exact body bytes (`X-Device-Nonce` is
consumed once and fed directly into native CA context). `POST /auth/device/register` (`webpush`)
ignores `X-Device-*` headers without forwarding or burning nonces (#458). Tests:
`tests/device_proof_oracle.rs`, `tests/handoff.rs`.

## Conditional Access, Device Trust Claims, and Session Controls (#351)

`src/ca.rs` implements native CA policy evaluation, device-trust JWT claims, and session controls
across all seven sign-in families (`POST /auth/login`, `POST /auth/totp/verify`,
`POST /auth/totp/enroll/confirm`, `POST /auth/backup-codes/verify`, `POST /auth/push/status`,
`POST /auth/webauthn/login/finish`, `GET /auth/oidc/callback`, `POST /auth/saml/{idp}/acs`):

- **Engine & listener:** borrows `ThreatGate::engine()` when attached, or uses `AuthServer::ca_engine`
  (loaded with the same policy store/refresh semantics plus `DirectListener` on `conditional_access`
  in `serve_until`) when `gate` is absent. Calls `invalidate_user_scope` after SSO settlement before
  evaluation.
- When conditional access is enabled, `evaluate_ca` evaluates once.
  `record_ca_signin` attempts one `ca_signin_log_append` through the explicit
  or shared worker pool. In standalone auth, a blank configured worker
  connection falls back to a nonblank `DB_WORKER_DSN`. The same choice
  supplies revocations and policy settings. Ignore surrounding whitespace
  when comparing the worker and request settings. Leave connection strings
  unchanged when opening a pool. Without a distinct worker setting or a
  shared worker pool, auth skips the append. A failed append leaves the
  decision unchanged. Auth never uses the request pool
  or pre-auth fallback for telemetry.
  Hard blocks (`remediation.is_empty()`) return `403` + `X-CA-Correlation-Id`, including during step-up
  completion; remediable blocks (`require_terms` / `require_risk_remediation`) allow issuance for
  runtime remediation. Fresh step-up returns `202` `{mfa_required, mfa_token, step_up_reason,
  step_up_methods, correlation_id}` + `X-CA-Correlation-Id` and stamps ThreatGate `verified_no_outcome`;
  repeated step-up challenges are suppressed only on verified `mfa_pending` completion. WebAuthn
  enforces CA before either second-factor MFA challenge or final issuance.
- **Device trust & session controls:** gated on `feature.device_trust_enforcement`, queries
  `managed_devices WHERE device_hash=$1 AND user_id=$2` via `read_user_scoped` across all 7
  families (missing/unknown/lookup fault omits `device` claim while flag-read errors fail closed);
  reads `policy_session_view($1)` through `pre_auth_pool` (`sif` in seconds + original `auth_time` on both access and
  refresh JWTs on password login and MFA/WebAuthn completions, retained across `/auth/refresh`;
  fail-closed `sif=3600` + `persist="never"` on matched-policy read errors; cookie writer honors
  `persistent_session` + `stay_signed_in` on password login — setting `Max-Age` for `"always"` or
  `"user_choice"` with `stay_signed_in=true`, omitting `Max-Age` otherwise and never emitting
  `Max-Age=0` — while preserving the full-TTL cookie on MFA/WebAuthn and legacy `sif=None`/
  full-TTL cookie on SSO). Tests: `tests/ca_351.rs`.

## Changing the first-party EC signer

The database has one active signer. Each process loads a snapshot and
gateways cache JWKS. An explicit EC selection at startup can change that
active row. Use a coordinated maintenance window for either direction.

1. Install readers that support both EC algorithms on all issuers and gateways.
2. Drain issuance and traffic. Stop old issuers before starting one instance
   with the selected algorithm. Confirm the selected algorithm is active.
3. Start the remaining issuers with the same setting. Restart each gateway
   that caches JWKS. Refresh any intermediary caches. The published JWKS can be cached for 300 seconds.
4. Check both active and retiring keys through each issuer and gateway before
   reopening traffic. Include agent tokens and a session from before rotation.
5. Retain retiring keys through the latest expiry of every token signed with
   them. Access, agent, pending or recovery tokens can outlive a short refresh
   lifetime. Reload readers after a controlled retirement.

For reversal, select the prior algorithm explicitly and repeat the procedure.
Keep compatible binaries while any P-384 key is active or retiring. Unsetting
the option does not switch the active row. See [key custody](../../crates/authz/DOX.md#first-party-key-custody-sm2-and-drive-native-jwts-331-758).
