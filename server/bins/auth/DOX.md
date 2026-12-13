# Identity HTTP library (#331, #759)

Run `setjoind --subsystems=auth` for a dedicated listener. It runs the [boot notification drain](../../crates/boot/DOX.md#notification-intent-drain) with an immediate first poll and cancellation-aware worker transaction. A combined host serves public identity paths on the shared HTTP listener.

HTTP handlers use the F21 `setjoin-identity` crate and shared authz key
custody. `Config::from_env` reads operator settings through the
[boot configuration loader](../../crates/boot/DOX.md#host-configuration).
DB_DSN is the request pool; no worker/direct credentials are substituted.
The separate DB_WORKER_DSN (YAML db.worker_dsn) backs cross-tenant
revocation reconciliation and the Threat Gate's bounded worker pools
(`WorkerPools::from_dsns`, `check` = 8 / `record` = 2); startup refuses to
boot if the worker credential lacks lockout/spray privileges. Startup
checks the embedded schema version and loads the existing encrypted signing key
snapshot. JWT_SIGNING_ALG selects ES256 (default for `standard` and for `hybrid`
without an SM2 key) or SM2 (default for `smx` and `hybrid` with an SM2 key);
`HS256` is rejected fail-closed (`#758`), and `hybrid` with an SM2 key signs
with SM2 (#268). No key rotation. JWT issuer/audience and access/refresh
lifetimes remain compatible.

Native routes: POST /auth/login, GET /auth/password-policy (HEAD returns 405),
GET/HEAD /.well-known/jwks.json, /.well-known/setjoin, /api/v1/version, /health and /ready; GET/HEAD /auth/me and
/auth/session/token, POST /auth/logout and /auth/refresh, PUT /auth/password,
and POST /auth/forgot-password/reset. TLS_CERT/TLS_KEY support
HTTP/1.1 and HTTP/2; plaintext is loopback-only. LISTEN_ADDR then explicit YAML
listen.addr then AUTHSERVER_URL then 127.0.0.1:8443 determine the listener.
SIGINT/SIGTERM drain owned connections with Go's 30-second bound.

A combined host routes identity requests in-process through `AuthAuthority`.
A split HTTP node uses `AUTHSERVER_URL` and public verification keys. The
[host](../setjoind/DOX.md) rejects private auth paths on public listeners.

Login accepts one complete UTF-8 JSON object. Require `email` and `password`,
match option names exactly, and reject duplicates, unknown fields, invalid
types and trailing bytes. A supplied `uid` returns 400. Refresh accepts only
`refresh_token`, with the same decoder for request admission and rotation.
A supplied `email` returns 400 and leaves the refresh family intact.
OIDC browser, callback and token requests reject duplicate decoded parameter
names and malformed percent-encoded UTF-8. Preserve OAuth error, cache and
challenge headers.
WebAuthn and OIDC failures omit PostgreSQL diagnostics. Credential proof
alone supplies identity. Force-password-change returns a five-minute restricted
JWT and no session. Ordinary login commits the refresh family first, then Go's
independent best-effort logs/session row, cookie and response. Password-policy
and JWKS endpoints are public; their cross-tenant corpus cases prove that caller
identity does not alter public data. Problem bodies use the shared
[HTTP wire encoder](../../crates/http-wire/DOX.md). CSRF uses its distinct frozen middleware map projection.

Run `cargo test -p setjoin-auth --test suite_misc -- http_recorded:: --test-threads=1`
for handler replay. Run `cargo test -p setjoind --test auth_process -- --test-threads=1`
for actual startup, readiness, refusal and SIGHUP behavior with strict disposable
database credentials. Key format and interchangeability tests live in authz.
The F21 frozen-Go HTTP corpus and recorder are in `tests/conformance/identity-login`.
Direct-auth login recordings/replays use only auth-listener inventory rows (#516),
so the gateway's outer CSRF layer cannot preempt authserver's route middleware.
The gateway-only change-password alias remains covered by bundled-inventory cases.
Client IP attribution uses Go's separate TRUSTED_PROXY_IP exact peer setting,
through the shared authz clientip parser. Cookie Secure trust is unchanged;
these two Go trust settings must not be conflated.
`POST /auth/login` resolves `X-Device-*` proof natively via `DeviceResolver::resolve_for_user`
after password verification and guest CA scope lookup when CA/device-trust flags are OFF. Ordinary
login still resolves guest CA context before force-password/MFA, mirroring Go's
fail-closed 503 even when conditional-access policies are disabled. Guest login and
MFA/WebAuthn/push completion are native (#353). Only the access token carries `acct: guest`.
A guest-scope lookup failure (error, no row or NULL) is Go's 503 `conditional access context
unavailable`; a mint-time account-type failure is Go's 500. SSO completion keeps refusing guest
rows (`GuestMint::Refuse`; a recorded divergence from Go, see identity-rp/divergences.json). With CA or device trust not explicitly off, or on a flag read
error, the whole request forwards before effects.
The DB test common fixture installs the recorded synthetic Go key under the
family advisory lock before listeners load, including fresh-schema runs. It
never changes runtime key custody or the immutable recorded public key.
Login rejects repeated `dpop_jwk` members and repeated keys inside the object.
OIDC test loaders use a private temporary copy for each load. Their public
output cannot overwrite the independent public fixture used for assertions.

#333 token-slice wire recordings start in `tests/conformance/identity-token`;
`token_oracle` exercises the front door and checks the observed identity requests.
Public discovery preserves the request Host, map key
order, HTML escaping and no-store headers. Its planted status mutant is
served on the HTTP wire before comparison.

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
loss returns 503 with x-operation-id; `token_faults` proves before/after outcomes.

`GET/HEAD /terms/pending` and `POST /terms/accept` (#333, gateway aliases ON in #363) are native. They use
Go authserver's signature/access/revocation guard and native DPoP admission (#352), without gateway mailbox or
guest gates.
On the gateway listener (#363), `PINNED_AND_MOUNTED` serves both `/terms/*` and `/api/terms/*`
(stripping `/api` before forwarding to `rust-auth`), so gateway outer CSRF, `authLimit`,
and guest admission run before identity dispatch. The supervisor passes its request and
worker pools and shared listener to `AuthServer::load_shared_with_hub`. The policy runtime
subscribes to revocations, device and Conditional Access changes, and group membership updates.
Pre-authentication reads in `ca.rs` and `saml.rs` use the worker pool through
`setjoin_authz::policy_runtime::pre_auth_read`.
Mutations retain CSRF and authenticated source IP. Pending JSON preserves struct
order and no added cache policy; HEAD preserves representation length. Terms
acceptance ignores request identity, maps stale/missing/disabled documents to
Go's reducer hint, and never reports success after an unknown COMMIT.

`POST /auth/scim/disable` (#333) and `POST /auth/agent/token` (#720) are internal-key-only (`INTERNAL_API_KEY`, blocked with 404 on the public unified listener). They never accept an ordinary user JWT or OAuth client as service authority. `POST /auth/agent/token` (and `InProcessAuthAuthority::mint_agent_token`) mints 15-minute asymmetric `ES256` agent access JWTs via `KeySet::sign` (`typ = "agent_access"`, `aud`, RFC 8693 `act`). User ID precedence,
external lookup misses, malformed values and reducer errors mirror Go. The
complete store/audit/notify oracle also injects an OAuth write failure and
suppresses app_notify as a live planted mutant, restoring fixtures before
reporting any comparison error.

`POST /admin/reload` on direct auth uses the same internal-key gate. On the
public listener the gateway owns the [reload alias](../setjoind/DOX.md#gateway-configuration-414).
Direct auth reload and SIGHUP share atomic publication of the live internal
API key. All four gates observe that generation. Signing keys, pools, threat
settings and SSO options remain startup-bound; the HTTP report names them as
restart-required. `reload_process` starts the actual binary, rotates the key
with SIGHUP and proves existing signing material is unchanged. The wire corpus
rotates an operator YAML file and checks old/new authority on all four gates.
Authserver session extraction takes Go's first Bearer header or first valid
access_token cookie, including quoted cookies. The conservative gateway
extractor remains separate. Cookie precedence is recorded through pending terms.

Token-oracle operator-key restoration failures remain errors after server,
environment and fixture teardown (#516). The wire status-mutant regression
`reload_restoration_failure_does_not_poison_next_case` forces restoration failure
then runs a normal reload replay, guarding against duplicate-client cascades.

`POST /auth/admin/users/{id}/impersonate` (#333; `/api/auth/admin/users/{id}/impersonate` also mounted in `inventory.rs` with `/api` stripped before forwarding to `rust-auth`, #363) preserves full session + CSRF,
live permission and strict descending tier checks. Cookie Secure uses login's
transport/proxy trust. The oracle validates signature, random JTI, uid/sub/act,
15-minute lifetime and absent admin before masking randomness, then byte-checks
the response/cookie and complete owned audit rows. Setup/cleanup uses an owner
connection; append-only audit and last-super-admin triggers are disabled only
inside cleanup transactions for exact fixture rows. Runtime guards stay active.

`POST /device/register` (#333) is the authenticated device bootstrap. It keeps
Go's explicit Bearer guard (no cookie), CSRF, exact one-JSON-value 1MiB limit,
required fields and fingerprint byte bounds. An invoker reducer commits the
owned device upsert and event together; unknown COMMIT returns 503/operation ID.
Only first creation returns the secret. The oracle opens complete row envelopes
and checks them against the returned secret before masking random ciphertext.

`GET /device/policy` and `POST /device/checkin` (#341) are ON through the
`rust-auth` upstream and take no JWT. Frozen `RequireDeviceHMAC` order: device_id
(query `%d` scan, or one complete JSON object within 64 KiB) else 400; proof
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

Reload (#333) retains the prior key when validation fails and preserves Go's
specific JWT expiry errors. SCIM/reload mounts are fixed at boot: an empty boot
internal key omits them permanently, even after SIGHUP rearms other gates.
`reload_process` checks frozen-Go before/after wire observations in addition to
real SIGHUP rearming and unchanged signing keys.

CSRF expected-scheme uses a sanitized single http/https forwarded token (trimmed,
case-insensitive), then direct connection TLS. A malformed or >255-byte forwarded
host falls back to Host, matching frozen shared middleware. The `csrf` HTTP test
replays the real Go direct-TLS/malformed-host login decoder recordings in
`identity-login/security/csrf.json`; its recorder refuses overwrites.

Established-session admission mirrors Go's positive-match revocation cache: a
startup worker-credential snapshot, then independent 30-second reconciliation.
A failed reconcile retains the prior snapshot. The owned task is aborted when
the server drops. The mirror is process-local. The recorded repeat pins a 204
response for immediate repeated logout before reconciliation.

Forgot-password reset mounting snapshots feature.forgot_password at startup, as
in Go. It uses bounded JSON, CSRF and the named threat interception boundary.
Go's JSON error/message responses retain no-store; password change uses Go's
problem projections and unbounded authenticated decoder. Reset-token signature,
type and email checks precede its single-use consumption; that consumption is
committed even when later policy validation fails.

Established-session credentials use Go's nonempty, case-sensitive Bearer prefix
first, then the first valid access_token cookie (an empty first cookie blocks
later duplicates). The maintained cookie parser supplies field/quote parsing;
the adapter applies Go's cookie-value byte policy and bare-name extension.
Recorded quoted/whitespace, empty-duplicate, unmatched-quote and bearer-priority
cases protect this seam. Session-token recovery never mints a replacement.

The #332 bundled inventory enables established me/token/logout/refresh, local
password change and reset; the obsolete gateway change-password alias returns
Go's 404. Recovery begin/verify and the MFA routes below are native #336.
Actual bundled-inventory
replays pin default dispatch without a completed-shape rollback switch.
Password/reset wire-COMMIT cases compare real Go error bytes plus credential,
revocation, audit and reset-proof consumption; native unknown outcomes expose
only X-Operation-ID. Reset proof consumption precedes its separate write txn.
Successful credential-login CSRF supplements live in security/csrf-success.json;
the csrf target records them only with GOFREE_RECORD_CSRF_SUCCESS=1 and the two
explicit loopback Go HTTP/TLS recorders. Ordinary runs verify both issued token
signatures and their fixture principal/family without Go.

Merge compatibility (#333/#332): string-only login/session decodes retain
`ingress::fields`; token route structs with integer fields use `typed_fields`.
User-command execution retains both opaque operation receipts and deployment
crypto context before the reducer; neither is request-controlled. Token-route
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

TOTP MFA slice (#334): [domain contract](../../crates/domains/identity/TOTP.md).
The native removal adapter uses the same verified Session and process revocation
snapshot as existing session routes, then CSRF and the unconditional impersonation
refusal. It validates a complete bounded JSON object with exact field names.


All seven TOTP registrations (#334) are native: GET/HEAD setup; POST confirm,
verify, enroll/setup, enroll/confirm, remove/begin and remove. Pending endpoints
validate the signed mfa_pending type directly; authenticated management shares
the existing revocation snapshot, CSRF and impersonation rejection. Go's verify
endpoint has its distinct admission, preserved by the oracle. Completion bodies
retain Go duplicate-map merging and null reset for `dpop_jwk`. Only unported
CA/device-trust shapes forward to their named owners before effects (device proof,
DPoP, and guest are native, #350/#352/#353). The MFA corpus checks the real front door with
Go unset, raw JSON/cookie bytes, audited factor state and signed anchor links.

Password-login MFA branches are native for push preference, TOTP fallback and
mandatory enrollment. A bootstrap token and its C2/C3 password grant publish
atomically under the original password proof. C1 UV holders use the native TOTP
possession issuer; WebAuthn possession uses the native #336 management ceremony. Completed push shapes have
no forwarding switch; the obsolete push handoff test has been removed.

TOTP namespace dispatch (#334) retains Go mux404/405 bytes and Allow headers.
The seven registrations and subtree are ON, alongside the native #335
WebAuthn and #336 push, possession and recovery registrations.
Factor-management fault recordings cover proof tuple, binding/staging/audit
rollback and bootstrap credential/identity fences. Operation recovery uses the
actor-bound foundation receipt with fresh authority, never a blind retry.

Push discovery (#336): GET /auth/push/vapid-key exposes the public half of
startup VAPID_PRIVATE_KEY (`vapid.private_key` in YAML); absence returns Go's
404. Key derivation stays in the identity domain. The frozen-Go front-door
corpus is [identity-push](../../tests/conformance/identity-push/README.md).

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
push-only account without an available method gets Go's500. Unknown COMMIT
returns an operation ID and never retries through the fallback. No sign-in or
session tail runs until the second factor completes.
WebAuthn (#335) lives in `src/webauthn.rs` and the Identity domain's
[profile contract](../../crates/domains/identity/WEBAUTHN.md). Listing and naming
share established-session signature/revocation admission and naming retains
CSRF. The single naming UPDATE repeats verified user ownership; missing,
foreign and revoked targets return an empty 200 without a change. Unknown COMMIT returns
an operation ID and never success. The `webauthn_oracle` tests check HTTP responses and committed effects.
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
person/users fence. Unknown commits return an actor-bound opaque operation ID.
Owner-approved security fix 2026-11-05 rejects counter regression and repeated
login challenges through the atomic live-key claim reducer (including zero counters).
Immutable Go captures and reviewed security expectations retain the divergence trail.
CA completion (#405) shapes retain their named upstream owner before writes;
DPoP admission and `cnf.jkt` binding at issuance are native (#352).

Public recovery begin (#336) snapshots the same startup feature mount as reset.
Its process-local enumeration budget is separate from push-send's budget;
account attempts use only DB_WORKER_DSN (DB_DSN fallback), never SET ROLE or the
request pool. Generic decoys and real TOTP replies share the 100ms floor. The
HTTP/effect corpus checks budget, factor, token and audit isolation.

Recovery verification (#336) shares begin's enumeration/account budget. Its TOTP
branch reuses the committed replay/lockout cycle and issues the existing
five-minute password_reset profile from a sealed successful factor proof. It
creates no login session or refresh anchor. Refused proofs use Go's uniform
JSON/delay; bookkeeping errors issue no token. Unknown COMMIT exposes an opaque
operation ID and no reset credential.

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
profile; pending grants return granted:true without a new secret. COMMIT loss
returns an operation ID and no grant.

Push and backup namespaces (#336) are native, including Go's method405/Allow,
unknown404, and HEAD representation lengths. VAPID HEAD shares GET's public
representation without a body; absent configuration uses Go's typed not-found
problem. Public foreign/invalid bearer input does not select any principal or
change these mux/discovery replies. Both gateway namespace mounts are ON.

WebAuthn first-factor push now completes natively through the sealed assertion
proof, preserving hwk AMR, push-first selection, TOTP fallback and push-only
failure. The frozen Go challenge has an empty session binding; the oracle pins
this functional bug. Unknown creation publishes no pending token or nonce.

#336's commit qualification covers twelve publishing commands, including public
recovery's separate worker pool. Actual before/after PG COMMIT cuts withhold all
secrets and success; fresh actor-bound lookup observes the receipt while foreign,
disabled and revoked authority is refused. Recovery's earlier fixed-window budget
remains independently committed. The corpus also pins pending bootstrap grants,
access-over-body precedence, cookie/CSRF/media checks, malformed/evaluated UV
failures, lock horizon, target revocation and statement rollback.
#420 factors the process-local denylist snapshot into `setjoin-threat`.
The composed auth `PolicyRuntime` loads it at boot using its worker credential
and refreshes it every 30 seconds. JWT admission fails closed until a snapshot
has loaded. The runtime owns and stops its refresh task. The shared task oracle
checks positive matches, foreign principals, failed-refresh retention, and
authoritative removal against the frozen Go behavior.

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

Operational stop: remove auth-runtime from RUST_WORKERS_ON and restart the native
process to suspend shared feed/retention. Go remains retired. Recovery reinstalls
the previous complete release; there is no route-level return-to-Go path.
Verification: shared `setjoin-threat --test tasks`, auth `startup`, `config`,
`reload_process` and established-session/token targets, all with strict DB DSNs.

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
are logged and `204 No Content` is still returned. Slice B #338 has no additional reachable
HTTP registration; see the Identity
[census](../../crates/domains/identity/DOX.md#directory-connector-census-337-338).
Completed shapes have no return-to-Go switch (owner decision 2026-11-04).

## Owner-approved security fixes (SECFIX3, #509, 2026-11-05)

Fixed in Rust, not in frozen Go: unknown-email login hashes a dummy bcrypt (#487); the refresh
rotation grace refuses a revoked/expired parent and the password change keys on the signed uid
(#490, SQL in `rust_identity_refresh`/`rust_identity_password_write`); the revocation list refuses
every token until its first successful load, JSON bodies cap at 1 MiB (#491); impersonation is
limited to the granting assignments' domains, `/device/register` refuses a revoked token and
requires a DPoP proof (ath, htm, htu) for a cnf-bound one (#495). Tests: `tests/secfix3.rs`;
reviewed expectations under `tests/conformance/identity-{login,token,webauthn}/security` (the
`SECFIX3_WRITE_SECURITY=1` switch writes an expectation for review, never in CI). Mutants:
`scripts/dev/test-secfix3-mutants.py` (feature `oracle-mutants`, `SETJOIN_SECFIX3_MUTANT`).

OIDC Provider startup and profile (#339): [domain contract](../../crates/domains/identity/OIDC.md).
`OIDC_PROVIDER_ENABLED`, `HOSTNAME`, `OIDC_PROVIDER_PRIVATE_KEY_FILE` and
`OIDC_PROVIDER_PUBLIC_KEY_FILE` have matching YAML settings under `oidc_provider`
(except `hostname`). Existing OP keys are loaded before serving; malformed keys
refuse startup. The OP's optional mount is separate from route transfer.

Native OP handoff (#339) owns authorization, authenticated completion and callback
transport; the detailed [profile](../../crates/domains/identity/OIDC.md) defines
its sealed capabilities, one-shot digest binding and commit publication. These
qualified mounts have no completed-shape return-to-Go switch. Shared HTTP threat
and DPoP admission are native (#349b/#352).

OIDC RP startup (#340): `OIDC_ENABLED` (YAML `oidc.enabled`, default false)
is independent of the OP switch. Login, callback, authenticated link and the
mixed gateway namespace are ON in the bundled inventory. GET/HEAD gateway link
aliases retain Go's 405 because auth registers POST only. Completed RP shapes
have no return-to-Go switch. Login-time CA/device-trust prerequisites retain their
existing #405/#351 owners before token exchange or any write (device proof is native, #350).
`GET /auth/oidc/providers` lists public provider names with `no-store`.
Login, callback, link and link completion parse the entire query before
issuing a redirect or spending a link grant. A malformed query returns 400.
The [RP contract](../../crates/domains/identity/RP.md) owns the guarded HTTPS,
sealed assertion, profile/JIT/mapping, normalized fence and link semantics.

RP callback account/JIT/group settlement is native (#340). The
[RP contract](../../crates/domains/identity/RP.md) owns the sealed assertion,
normalized fence and explicit link transaction details. Normalized reducers use
DB_WORKER_DSN.

RP secret migration failure warns and retains the healthy sealed-provider subset;
it does not stop the process, matching frozen authserver main.go:693. Provider
loading still refuses plaintext/corrupt envelopes. The actual disabled-RP process
availability test lives beside the immutable reseal transaction oracle in `rp_secrets`.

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
commits the exact live-session elevation and opaque receipt before returning
the encrypted flow and signed request. List no-store, link cookie order,
90-second tracking and 600-second elevation/flow expiry match frozen Go. The
HTTP corpus validates ciphertext contents against the committed row before
normalizing randomness. `rust_identity_saml.pg` covers the SQL transaction.

Shared unlink (#341): `DELETE /auth/identity-links/{id}` uses fresh token-owned
authority and accepts one complete JSON object with a nonempty `reason`
string and no other fields. The 16 KiB limit includes trailing whitespace.
Only the canonical reducer and its receipt transaction can detach a link.
An ambiguous commit publishes no success.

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
[ACS.md](../../crates/domains/identity/ACS.md). Tests: `saml_acs` (HTTP/database),
`saml_interop` (real IdP container), mutants `scripts/dev/test-samlacs-mutants.py`.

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
A callback that does carry the session still completes directly. Tests `rp_secfix13`; mutants
`scripts/dev/test-secfix13-mutants.py`.

OIDC login flow cookies (#548, owner-approved functional fix 2026-11-09): `GET /auth/oidc/login`
sets `oidc_state/nonce/provider/verifier` `SameSite=Lax` (Go: Strict, so the IdP's cross-site redirect
never carried them) and the callback's flow-cookie clears are Lax too; the session `access_token`
cookie stays Strict. Detail: [RP.md](../../crates/domains/identity/RP.md). Test `rp_oidclax`
(callback with Lax-eligible cookies only); mutants `scripts/dev/test-oidclax-mutants.py`.


## Fail-closed identity reads (#454, #455)

A failed MFA-factor, risk or `feature.user_risk` read, or a failed common-password lookup, refuses
before any token is signed or stored: WebAuthn finish 500 `internal error` (factors), password
login, WebAuthn, SSO and MFA completions 500 `token issue failed`, refresh 503 with
`Retry-After: 5` once the reducer has decided to mint (a revoked, expired or replayed token keeps its 401 and reuse revocation), password change 500 `internal error`. A required `feature.conditional_access` / `feature.device_trust_enforcement` / `feature.token_binding` lookup error refuses locally (`500 internal error` on login, TOTP verify, enroll confirm, backup-codes verify, push status, WebAuthn finish, OIDC callback; preserved `503 SAML authentication unavailable` on SAML ACS) without minting or consuming factors (`feature.rate_limit` and `feature.token_binding` are handled natively via `http_threat` and `src/dpop.rs`, malformed `dpop_jwk` degrades to unbound when `feature.token_binding` is ON, `webpush` is governed by session admission + DPoP only (#458), and `X-Device-*` proof (#350) runs natively after principal/factor verification). Missing/failing `is_guest_account($1)` returns `503 conditional access context unavailable`. Stored risk `signals` must be an array of strings. TOTP, backup-code,
push-status and bootstrap completions read the risk from the pending token before consuming
the factor, so the factor stays unspent. Push status reads the risk on every poll, so under a
fault a poll that is not yet approved answers 500 instead of `{"approved":false}`. Frozen Go fails
open on all of these; the divergences are in `tests/conformance/identity-{login,mfa,webauthn,rp}/divergences.json`.
An empty TOTP key never verifies (`code`, `validate`, and `counter_proof` all refuse it, #458); push approval with an unreadable or negative failure count, or another unreadable reducer value, answers the uniform 400.
Wave 8B (#458) also fails closed on `feature.forgot_password` at boot (`AuthServer::load` returns an error instead of defaulting to off), returns `503 identity model unavailable` on `feature.identity_model_v2` lookup errors across all 8 OIDC/SAML link & unlink routes, fails closed on `Session::me` delegate/alias queries, and excludes `5xx` server errors from `threat_tail` failed-attempt counters (`identity-threat/divergences.json`).
Tests: `tests/fail_closed.rs`, `guest_scope.rs` and `rp_faults.rs` `failclosed_454_*` (privilege
faults on the request role through `tests/common/revoke.rs`, undone on every path including panics).

## Guest invitation acceptance (#342)

`src/guest_invite.rs` mirrors frozen Go GET/HEAD/POST `/auth/guest-invite/accept`.
The gateway alias adds its global CSRF gate and authLimit; the handler has no CSRF
(the single-use token authorizes). Both methods share recovery's enumeration
budget. POST keeps Go's outer 1 MiB cap and runs native unconditional `http_threat`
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

Rollout (#342): all four guest-invite registrations (auth and gateway listener, GET and
POST) are ON/`rust-auth` in the bundled inventory (`guest_invite_oracle`). Fault cases
(`guest_post_fault_*`) are native rollback tests (strict 500, unchanged rows, audit and
receipts, and zero added failure attempts after `#458` 5xx exclusion); the Go recorder skips `fault` cases, so they have no goldens. A missing golden stays fatal for every other case.

## Native HTTP threat admission (#349a, #349b)

The Conditional Access listener also consumes `group_membership_changed` on its
existing connection. Login policy checks see committed membership changes after
outbox delivery, and resubscription clears the membership cache.


`src/http_threat.rs` is Go's `threat.Middleware`. It runs in three stages:
- `threat_stage`: mount check, OPTIONS, the 1 MiB / 15 s body read, and the username.
- `threat_admit`: `Gate::decide_with`, Go's response bytes and the bounded refusal row (`Gate::refusal`).
- `threat_tail`: `Gate::record` and `ThreatOutcome`.
Login and refresh are dynamic (`dynamic() == true`, admitted while one of the six gate
toggles is on); forgot-password (`{begin,verify,reset}`) and all 21 `#349b` routes
(`Route::Anonymous`, empty `""` username: `guest_invite_post`, `webpush`, `totp_{setup,confirm,enroll/setup,verify,enroll/confirm}`, `generate_backups`, `backup_verify`, `webauthn_register_{begin,finish}`, `push_{verify,approve,send}`, `password_grant`, `possession_{totp,webauthn_begin,webauthn_finish}`, and OIDC OP `/authorize`, `/authorize/callback`, `/oauth/`, `/userinfo`, `/revoke`, `/end_session` after CORS preflight) are always admitted (`dynamic() == false`).
CA, device trust (#351), `feature.rate_limit`, `X-Device-*` proof (#350), and DPoP (#352) all run natively with zero auth forwards across all routes and fallbacks (`0` `.forward(` sites in `bins/auth/src`; unmatched and wrong-method requests answer natively via `AuthServer::mux_fallback` with Go `http.ServeMux` 404/405 + `Allow` + `HEAD` parity, #357 Part B). `WithUserID` device recording runs only on login success and the 3 Go-parity MFA completions (`totp_verify`, `totp_bootstrap_confirm`, `backup_verify`; not `push_status`).

## Native DPoP admission and token binding at issuance (#352)

`src/dpop.rs` owns client-facing URI reconstruction (`AuthServer::dpop_client_facing_uri`: TLS vs HTTP scheme overridden only by single `http`/`https` `X-Forwarded-Proto`, sanitized single `X-Forwarded-Host` with `Host` fallback matching Go's port/IPv6/whitespace/delimiter checks, raw escaped path defaulting to `/`, no query string; shared with bootstrap `/device/register`), once-per-request proof admission (`AuthServer::verify_presented_access`: `setjoin_authz::dpop::verify` with `ath` required everywhere except `GET/HEAD /auth/session/token`, which uses `verify_without_ath` #281 and omits `WWW-Authenticate` and `dpop_admission` on 401; all other bound-session DPoP rejections return 401 `dpop_admission` + `WWW-Authenticate: Bearer realm="authserver"`, while `possession_token` disqualifies failed Bearer/cookie DPoP and falls through to `mfa_token` before returning `dpop_admission` "invalid MFA token"), and `AuthServer::resolve_dpop_cnf` (reads `feature.token_binding` once before minting or factor consumption across all 6 mint paths: `login`, `totp_verify`, `totp_bootstrap_confirm`, `backup_verify`, `push_status`, `webauthn_login_finish`, embedding `cnf.jkt` in both access and refresh JWTs; `/auth/refresh` already preserves `cnf`).
A server with no gate answers 503: main.rs attaches the watcher-fed gate, tests use
`with_threat_gate`. Security divergences
([identity-threat](../../tests/conformance/identity-threat/divergences.json)):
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
the TRUSTED_PROXY_IP match. Fail-closed reasons come from `setjoin-threat` (#367). Oracle:
`tests/threat_oracle.rs`.

## Native device-proof admission (#350)

`AuthServer::device_resolver` (`setjoin_authz::device::DeviceResolver`, built from `config.secret`
and `config.profile` in both `AuthServer::load_with_rp_http` and `AuthServer::new`, with an empty
key failing closed) resolves `X-Device-*` proofs natively via `AuthServer::resolve_device`
(`DeviceResolver::resolve_for_user`, enforcing `#499` user-ownership check before nonce claim and
requiring sealed `hmac_secret_enc`; `#758` retired lazy plaintext re-seal). It runs once per
authenticated principal on all eight Go-parity auth/completion paths (`POST /auth/login`,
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
- **Decisions & telemetry:** evaluates once and appends one `ca_signin_log_append` row best-effort.
  Hard blocks (`remediation.is_empty()`) return `403` + `X-CA-Correlation-Id`, including during step-up
  completion; remediable blocks (`require_terms` / `require_risk_remediation`) allow issuance for
  runtime remediation. Fresh step-up returns `202` `{mfa_required, mfa_token, step_up_reason,
  step_up_methods, correlation_id}` + `X-CA-Correlation-Id` and stamps ThreatGate `verified_no_outcome`;
  repeated step-up challenges are suppressed only on verified `mfa_pending` completion. WebAuthn
  enforces CA before either second-factor MFA challenge or final issuance.
- **Device trust & session controls:** gated on `feature.device_trust_enforcement`, queries
  `managed_devices WHERE device_hash=$1 AND user_id=$2` via `read_user_scoped` across all 7
  families (missing/unknown/lookup fault omits `device` claim while flag-read errors fail closed);
  reads `policy_session_view($1)` (`sif` in seconds + original `auth_time` on both access and
  refresh JWTs on password login and MFA/WebAuthn completions, retained across `/auth/refresh`;
  fail-closed `sif=3600` + `persist="never"` on matched-policy read errors; cookie writer honors
  `persistent_session` + `stay_signed_in` on password login — setting `Max-Age` for `"always"` or
  `"user_choice"` with `stay_signed_in=true`, omitting `Max-Age` otherwise and never emitting
  `Max-Age=0` — while preserving frozen Go's full-TTL cookie on MFA/WebAuthn and legacy `sif=None`/
  full-TTL cookie on SSO). Tests: `tests/ca_351.rs`.
