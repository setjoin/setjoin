# Shared request admission

`push::authenticate` (#318) is the separate WS/SSE out-of-band first-party access-token
seam. It returns a sealed `PushIdentity`, checks access type/scope/iat and the
live guest satellite, and does not add HTTP CSRF or mailbox-lifecycle gates to
the push handshake. `push::revoked` reads only that identity’s durable all/JTI/
family revocations. The transport resolves its primary mailbox separately and
enforces the outer guest program gate. Live socket tests cover this boundary.
`authenticate_detailed` distinguishes invalid credentials, inactive guests and
unavailable guest lookup for the HTTP response. `command_authorization`
resolves the verified user's primary mailbox, pre-batch state and live admin roles
for the same command executor used by HTTP. Guest presence uses user scope and
requires no primary mailbox.

`authorize` also requires the caller's feature flag. `authorize_request`
covers routes without one, including `/blobs/{sha256}`. Both check the
configured signature, guest and session state, primary mailbox and
lifecycle. Both resolve active governed roles for signed admins. Use only
the sealed context for actor and mailbox IDs. A failed check grants no
authority.

Blob download tests exercise the unflagged path. Existing
authorization and JMAP tests protect the flagged path. Neither function
supplies permission for a target resource; family queries retain their own
authenticated ownership predicates.

`authorize_attachment` verifies only the dedicated HS256 attachment kid,
with HKDF-SHA256 domain separation and current/retiring gateway secrets. It
returns a sealed identity plus signed binding after the same guest, revocation,
primary-mailbox and lifecycle checks. It cannot authorize ordinary routes.
`admit_attachment` (#201) exposes the same narrow verifier as `Result<AuthorizedAttachment, Refusal>`
using `admit`'s exact credential extraction, clock read, token verification, and
bounded `admission_allowed`/`caller` evaluation order, without weakening `admit`
or allowing `mail-attachment` tokens on ordinary routes.
The F16 adapter must repeat origin-session, device, policy-generation and
blob-ownership checks; signature verification alone grants no object access.

`Arc<K: KeySource>` shares the same JWKS cache between JMAP, F12 and F16. The narrow
attachment verifier still accepts only its dedicated kid/scope, including the
retiring attachment secret; that support does not widen normal session auth.

`AuthContext::email()` carries verified-token display metadata for Go-compatible
console audit and denial envelopes (#266/#269). It grants no permission and supplies no database
ownership key. Normal and narrow attachment verification retain the claim only
after signature/type checks. Authority still comes from the sealed user/mailbox
and each family's live grants and target predicates.

## EC verification on ring (#388)

`es256::VerifyingKey` binds each uncompressed public point to ES256 on
P-256 or ES384 on P-384. Ring checks points during JWK parsing. The curve
determines the required coordinate and signature widths. A declared JWK
algorithm must agree with the curve. A token or DPoP proof must declare
that exact algorithm. Reject a wrong signature length before looking up
the key. Reject duplicate key IDs and private or ambiguous JWK material.

The [RFC 7518 signature format](https://www.rfc-editor.org/rfc/rfc7518#section-3.4)
uses fixed-width `r || s`, 64 bytes for ES256 and 96 for ES384.
[DPoP](https://www.rfc-editor.org/rfc/rfc9449#section-4.2) keeps SHA-256
for both `ath` and `jkt` on either curve. Access and proof keys may differ.
Independent P-256 and P-384 signers exercise both ring verifiers, including
wrong-curve, malformed, replayed and mixed-key cases.

Advisory analysis, RUSTSEC-2026-0387 (`crypto-bigint` 0.5.5, secret-dependent
branches in subtraction, zero counting, division and Montgomery
multiplication): this crate only verified signatures. ECDSA verification has
no secret input (public key, signature, signing input), so a timing leak
could reveal nothing secret. `UintRef` and `BoxedMontyForm` do not exist in
0.5.x. The use was not exploitable. It was removed anyway, so
`cargo deny check advisories` passes with no ignore. The EC verification seam never signs or holds a private EC key; first-party
key custody is described below. Known divergence (pre-existing, kept): go-jose
fails the whole JWKS document on an off-curve key, while Rust skips only that key.

## Shared authorize chain (moved verbatim from server-rust/AGENTS.md, #385)

Shared `authorize` chain: ES256 or ES384 via JWKS or configured legacy keys,
guest belt, denylist and primary-mailbox/
lifecycle checks. `None` grants no authority.
Sealed `AuthContext` takes user from the verified token, mailbox from that
user's primary lookup; `Authorized` exposes the verified token's issue time,
JTI and family for the worker denylist. `roles()` reads active, unexpired
governed role-group IDs per request for signed admins. A read failure or
timeout prevents authorization. `precheck_timeout()` defaults to 1 s and
accepts `SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS` from 1 through 60000.
Signed scope, administrator and permission claims are distinct from live
grants. Mailbox is the mailstore isolation unit. Domains are not
tenants. Per-target domain/OU/set guards remain with each family. JMAP
state keeps its DB round trip. `AuthContext::auth_time()` is the signed `auth_time`
claim (Go's `SessionAuthTime`, #292), `None` when unsigned. `Authorized::device_id()` is the signed
`device.id` fingerprint (Go's `Claims.Device.ID`, #307), empty without a device claim.

For the unmounted [ActiveSync Provision command](../../bins/setjoind/src/exchange_backend/eas_provision.rs),
`GateAdmission::bind_eas_device` requires an HTTP bearer admission for the
same actor, generation and primary mailbox as the write transaction. It
refuses guests, blocked or limited sessions, impersonation and agent grants.
Only authz can pass the mint witness and signed fingerprint to the
[transaction binding](../pg/DOX.md#authenticated-user-scope). The host still
checks the current session and independent enrollment before commit and delivery.

## Stored password formats (#342)

`password::verify` dispatches stored bcrypt and `$sm3$` formats.
Bcrypt uses the maintained bcrypt crate; SM3 uses RustCrypto `pbkdf2`/`sm3`
and `subtle` comparison. Empty/invalid salt, digest and zero rounds fail closed.
The helper has no protocol, database or threat-policy authority. LDAP
socket tests exercise stored hashes and the shared admission interceptor.

`standard_upgrade` reproduces the default standard-profile legacy-hash upgrade:
bcrypt cost 10, Go's `$2a$` version, and the 72-byte generation limit. It runs
only after verification; nonstandard profile selection belongs to production
shared protocol admission. The LDAP corpus compares repeated login and committed
upgrade effects. `tests/password_formats.rs` checks both current formats, malformed records and upgrades.

## Shared protocol password check (#355-0, #542, #393)

`basic::verify` / `basic::verify_with_dummy` ports `pwhash.CheckAppPassword` and `auth.CheckPassword` once
for every protocol, upgraded in `#542` and `#393` with constant-time dummy-hash
verification (`PasswordCache::spend_dummy_hash` / `dummy_verifications()`) on
unknown, disabled, hash-less, and TOTP-refused accounts (SECFIX3 / `#393` F7/N3). Each caller passes an
explicit `Policy` (derived from `ProtocolSurface::basic_policy()`): IMAP,
SMTP submission, and LDAP use `Accept::AppPasswordThenAccountPassword` with
`GuestAppPasswords::Refuse` and `TotpAccountPassword::Refuse`; DAV/Drive Basic
uses `DAV_POLICY` (`Accept::AppPassword`, `GuestAppPasswords::Refuse`,
`TotpAccountPassword::Refuse`).

## Wave 1.4: Shared `GroupResolver`, Sealed Principals, and Unified `PolicyGate` (#542)

Live mailbox minting checks enablement and lifecycle for the selected mailbox. Submit and general mutation remain separate capabilities.

- **`groups::GroupResolver` (`crates/authz/src/groups.rs`)** resolves all three
  strictly disjoint group namespaces (`CaGroupId`, `DirectoryGroupId`,
  `DistributionGroupId` + `admin_scope_groups`) inside an `AppPool` user read
  transaction (`app.current_user_id = user_id`), satisfying `FORCE RLS`
  on `user_group_members`, `directory_groups`, and `directory_group_members`
  (fixing `policy/store.rs:64`'s zero-row bug under `setjoin_app`). Uses a
  bounded LRU cache (4096 users, 60s TTL) with a short sync mutex never held
  across `.await`, fails closed (`GroupResolveError::Unavailable`), and
  subscribes to `V285`'s `group_membership_changed` channel (`user_id` or
  `all:true` -> `invalidate_all()`, subscribe-before-refresh on reconnect).
- Gateway requests and IMAP/SMTP admission share the composition root's `TxFactory`.
  `PolicyGate::from_tx_factory` uses its subscribed resolver and request pool.
  Each request mints a fresh principal. A membership notification expires the cached
  user, and reconnecting to the shared `ListenHub` clears all cached memberships.
  Without a listener, auth, gateway and standalone IMAP/SMTP use
  `TxFactory::without_listener` to read memberships on every admission.
- **`policy::store::resolve_scope`** routes CA groups through `GroupResolver`
  and filters `admin_role_assignments` by `admin_assignment_active(eligible, activated_until)`
  (fixing `policy/store.rs:71`'s dormant JIT bug).
- **`principals` (`crates/authz/src/principals.rs`)** defines sealed
  `MailboxPrincipal`, `UserPrincipal`, `AdminPrincipal`, and `TxFactory`
  (privately wrapping `#540`'s `AppPool`). `MailboxPrincipal` enforces the
  `Gate`-aligned `MailboxAuthority` lattice (`Owner | Delegated`). Under V025,
  `require_submit()` issues a `SubmitCapability` to owners and delegates with
  `send_as` or `send_on_behalf`. Only owners and `send_as` delegates can obtain
  a `SendAsCapability` from `require_send_as()`. `FullAccess` alone grants
  read, mutation and calendar access without either send proof.
  General `ReadCapability` requires ownership, `read` or `full_access`.
  `require_set_seen()` mints a separate `SetSeenCapability` for the same
  principals. Only `TxFactory::run_mailbox_set_seen` accepts it. The factory
  takes a typed map of message IDs to booleans and an optional state token,
  binds the actor, mailbox and operation from the verified command, and runs
  the [fixed Seen reducer](../../../sql/reducers/jmap_email_set_seen.sql).
  This proof cannot open a transaction or run caller-selected SQL.
  `SubmitCapability::metadata_read` admits only the exact registered SQL
  for Mailbox/get and EmailSubmission/get or query. The factory rejects raw
  SQL, interactive transactions, audited Email reads and decrypt audit with
  this restricted capability.
  `require_collaborate()` issues a distinct `CollaborateCapability` to owners
  and delegates with `full_access`, `send_as` or `send_on_behalf` for shared
  drafts and `mail_work`. Neither collaboration nor submission satisfies
  `Gate::Mutate` (`TxFactory::run_mailbox_write`).
  `AdminPrincipal` rejects guests and `act` impersonation, keeps narrowest non-NULL
  `enforced_domain_scope` (never widened by `broadest_scope`), enforces JIT and
  `dengbao.sod_mode`, and never falls back to JWT claims on DB error.
- **`policy_gate::PolicyGate` (`crates/authz/src/policy_gate.rs`)** enforces a
  zero-DB-first 10-stage pipeline across the exhaustive 11-variant
  `ProtocolSurface` (`Http`, `Jmap`, `CalDav`, `CardDav`, `DriveNativeToken`,
  `AttachmentTransfer`, `WebSocket`, `Sse`, `Imap`, `SmtpSubmission`, `Ldap`),
  wired into gateway admission, DAV/Negotiate (two-phase ThreatGate), WS/SSE
  (live `mailbox_lifecycle_access_allowed` + revalidation), IMAP, SMTP
  submission (fixing the `std::mem::forget` `ConnTracker` re-AUTH leak), and
  LDAP. Legacy `admit`/`authorize_*` shims remain intact until Wave 1.8 (`#546`).

The CalDAV and CardDAV Basic-auth paths check their org switch after
credential verification and before device or conditional-access evaluation.
The switch is read from the request database, and an unavailable read refuses
the request.

## First-party key custody, SM2, and Drive-native JWTs (#331, #758)

`profile_jwt::ProfileKeys` verifies the fixed `authserver-sm2-1` SM2 kid (for
`smx`/`hybrid` profiles) with RustCrypto `sm2`'s prehash API and the Drive-native
`mailserver-drive-native-1` HS256 kid strictly when `allow_drive_native == true`
AND `scp == "drive"` (`#758` retired `authserver-hmac-1` and `HS256` user session
JWTs). Go signs SM3(JWS input) directly, without ZA; its SM2 signature is ASN.1
DER. SEC1 and PKCS#8 PEMs are accepted. `Jwks::with_profile_keys` adds these
deployment-owned keys to the existing signature seam; the gateway wires
optional `SM2_PRIVATE_KEY_FILE` and `DRIVE_NATIVE_TOKEN_SECRET` (falling back
to `JWT_SECRET` when co-located with private-key access). ES256 and ES384 use the
first-party JWKS key ID, and every
existing claim, session, ownership and guest gate remains at admission. Guest
credential verification/admission completion is owned by #406.

`signing_keys::KeySet` opens EK01-protected PKCS#8 material at startup,
checks the stored public key and retains the active private signer.
JWKS includes public keys with status `active` or `retiring`. A `retired`
row cannot verify after reload. Each key ID has an algorithm prefix and
the first eight bytes of the SPKI SHA-256 digest in hex. An empty store
defaults to ES256. A concurrent bootstrap reads back the winning key.

Explicitly selecting a different EC algorithm retires the observed active
row and inserts the new key in one SQL statement. A failed replacement
rolls back the status update. A concurrent issuer must see the selected
algorithm when it reads back the active row. Follow the [key switch
procedure](../../bins/auth/DOX.md#changing-the-first-party-ec-signer)
before changing issuance. Omission reuses the current EC key.

Verification: `tests/legacy_jwt.rs` tests SM2, Drive-native (`mailserver-drive-native-1`), and negative `HS256` rejection vectors; `tests/signing_keys.rs` uses the assigned disposable DB and the fixture keys in `tests/conformance/identity-login/keys.json`. These are
synthetic fixture keys, never production material.

`clientip` (#331) is the gateway's trusted-proxy resolver moved verbatim into
this foundation. `crates/http-adapters::forwarded` re-exports it, preserving its API and
rightmost-hop semantics. Auth uses the same parser. `TRUSTED_PROXY_IP`
checks the exact socket peer for auth-event and sign-in IPs. Request
headers cannot supply a peer. Cookie forwarding uses `AUTH_TRUST_PROXY`,
`AUTH_TRUSTED_PROXY_CIDRS` and the loopback rule. Delegated requests
replace `X-Forwarded-For` with the resolved address.

## PdfSet envelope keys

[`PdfEnvelopeKey`](src/pdf_envelope_key.rs) requires a positive tenant ID, a
nonblank key ID of at most 255 UTF-8 bytes and a dedicated nonzero 32-byte KEK.
The key manager separates keys by tenant and purpose. If it derives keys from
a master, apply HKDF upstream with tenant and PdfSet-specific context and
independently provision the resulting KEK's SHA-256 pin. The handle compares
the pin in constant time and zeroizes the computed digest. It checks tenant
and key ID and passes the raw KEK unchanged to the [Stage A codec](../config-secret/DOX.md#pdfset-envelope-encryption-1532).
Supply only active keys and serialize revocation with use. Revocation drops
the zeroizing buffer and denies both sealing and opening.
[Drive tests](../domains/drive/src/pdf_envelope.rs) cover missing, revoked and wrong keys.

## Authserver first-party verification (#333)

`token::validate_first_party` exposes the configured signature, existing claim
shape and registered-claim checks without gateway mailbox/guest/scope admission.
It alone grants no endpoint authority: identity's sealed SessionProof applies
access type and the #405 DPoP boundary after the auth process's shared
positive revocation-cache admission (#332). Auth
loads the current EC snapshot and any configured profile keys on startup.

## Shared URL admission (#333)

`go_url` is the existing gateway link-protect net/url authority parser moved
verbatim into the shared foundation; the gateway re-exports its public API.
`ssrf::blocked` holds the literal-IP policy and `ssrf::valid_url` the
HTTP and HTTPS URL checks. The gateway re-exports both. Authserver WebPush registration
uses the Go parser plus this policy. The shared `ssrf::safe_http_client`
uses the canonical TLS provider, filters DNS answers to public addresses and
disables proxies and redirects. Webhook delivery, JMAP one-click unsubscribe,
chat previews and mail policy requests retain their caller-specific timeouts.
Callers check literal IP addresses before sending. Registration preserves
Go's ValidateURL behavior for HTTP, HTTPS and nonstandard numeric hostnames.

## Agent audit authority

Only the Agent audit query and export routes can use the
[dedicated proof](src/principals/agent_audit.rs). It binds the verified
administrator, action and eligible organization units (OUs) for each
permission. It cannot open a general read or write transaction.
General audit permissions remain global-only.

The [fixed read](src/principals/agent_audit.sql) checks current assignments
and the reason policy in the same snapshot as the page and its total. A
domain restriction denies the operation. Each OU assignment must resolve
to a department. A permission shared with a scope set cannot supply OU
reach. An independent eligible key can still authorize a query. An
unrestricted proof requires a live global grant for an admitted key.

[JMAP discovery](../domains/jmap/DOX.md#scoped-agent-audit-discovery)
checks for an eligible OU assignment separately from the reach of the
action proof. A global export grant can cover both actions without
removing a separate OU assignment. The assignment check supplies no proof.

See [Agent audit scope](../domains/agent/DOX.md#agent-audit-scope) and
[the live role and policy tests](tests/policy_gate_db.rs).

## Go NumericDate and scoped-path admission (#354)

`numeric_date` reproduces jwt/v5 v5.3.1 `NumericDate` on Go 1.26 linux/amd64
bit for bit: the raw JSON text (a number, or a string holding a valid JSON
number) is parsed like `strconv.ParseFloat`, split with `math.Modf`, converted
with amd64 `int64()` semantics (out of range is `i64::MIN`), normalised by
`time.Unix` and truncated to seconds; `expired`/`not_yet_valid` compare the
wrapped internal seconds as the validator does. Reject repeated claim names and alternate spellings of `exp`, `nbf` and `iat` before projecting the signed dates.
`normalize_token_claims` is the one public entry for every first-party verifier
(including push, #356a).
`go_url::mailserver_handler_path(method, raw)` derives the `r.URL.Path` a
mailserverd handler sees for chain.go:434 `pathWithinScope`, following Go 1.26
ServeMux and buildRootDispatch: `None` for a 400 escape, an unclean path or bare
`/api` (redirect), `/api%2F…` and unpinned bare paths (SPA/308); `/api` stripped
except the GET/HEAD literal `/api` routes. `admit` takes method and raw path;
`None` refuses a scoped token and is off the Drive surface.

## Drive-scoped credentials (#333)

`push::authenticate_drive` accepts unscoped or drive-scoped first-party access
proofs with the existing guest belt and no mailbox requirement. It is used only
by the native Drive issuer. Ordinary push and ordinary HTTP proof paths retain
scope rejection. `authorize_drive_request` additionally checks the actual
Drive path before allowing a mirror; admin/sharing paths use ordinary admission.
Concrete Drive handlers supply their actual path. Intercept's member check is
bucket-only and does not grant endpoint authority. `token::presented` is Go's
first-header/first-cookie final selection moved verbatim from auth ingress;
the conservative staging extractor remains available for other adapters.
Arc<KeySource> delegates both EC lookup and configured legacy keys; wrapping a
source must not erase HS256/SM2 support. The #333 Drive usage wire case covers the
legacy-key path through the actual concrete adapter, not just a direct verifier.
The Drive-only source proof accepts absent iat as Go does (the mirror receives a
fresh iat); the ordinary push proof still requires it. Runtime revocation uses
Go's distinct middleware map projection, rather than the credential-error body.

## Chain configuration listener (#333)

`auth_chain::Chain` publishes Basic and Kerberos admission generations from
`auth_methods` (`slug='kerberos'`) and `feature.disable_basic_auth`. Missing
toggle/read failure or initial `LISTEN` failure disables both Basic and Kerberos
admission; signed-token verification remains installed independently. Success
publishes atomically. A dedicated `DB_DIRECT_DSN` listener subscribes before each
refresh and refreshes after reconnect to repair missed changes. Socket loss
retains the last snapshot as Go does; a failed query removes password and
Kerberos authority. The gateway starts this process-local task by default with
request and direct DSNs and joins it on shutdown. This cache is process-local. Native
DAV and Drive routes consume the cache (`#355a` Basic app-passwords, `#355b`
Kerberos/SPNEGO via `kerberos::GssapiVerifier` dynamic `libgssapi` MIT krb5 FFI,
`gss_acquire_cred_from` with `FILE:` keytab store, `desired_mechs = {SPNEGO, KRB5}`,
`actual_mech == KRB5`, `Proof::kerberos`, fail-closed guest & TOTP refusal).
`chain_worker` exercises the live chain through durable
notifications, missing config, connection termination/reconnect and read failure.
Password writes (#332) use a 72-byte maximum, bcrypt 2a at cost 10 for standard
profiles and PBKDF2-HMAC-SM3 with 100,000 rounds, a 16-byte salt and a 32-byte key
for SMx and hybrid. HTTP tests check subsequent login. `tests/password_formats.rs`
exercises both supported formats independently, including rehash behavior.

Identity address matching (#332): `address::canonical` returns a sealed
CanonicalAddress after trim, ASCII fold and a single parsed RFC5322 address
(display name stripped). It never adds Unicode normalization or IDNA. The
separate `lower`/`equal_fold` helpers use ICU simple mappings for the Go callers
that explicitly use strings.ToLower/EqualFold. They must not replace the ASCII
canonicalizer. HTTP tests exercise signed email and Kelvin-sign reset inputs.
ICU casemap follows the workspace licence guard.

#272 fixes portless IPv6 CSRF origin normalization: `csrf::split_host_port`
strips brackets from both explicit-port `[::1]:443` and portless `[::1]` so
equivalent default-port IPv6 origins match. `bins/auth/tests/csrf.rs` checks acceptance.

## Runtime gates (#405)

The gateway installs the central [runtime chain](../../bins/setjoind/runtime-access.DOX.md)
before concrete authenticated adapters. `runtime::Proof` seals configured-key
member access claims. Malformed nested device, risk or cnf claims fail
verification. The same pipeline enforces guest admission.

`device::DeviceResolver` checks ownership for a verified user before
consuming a nonce. Verification binds the timestamp, request URI and body
hash to the device HMAC. Runtime requests use the external URI. Public
[telemetry](../domains/static/DOX.md#device-telemetry-417) signs the inner
URI after stripping `/api` and grants only device attribution. Runtime DPoP
requires the access token hash, verifies ES256 or ES384 and the JWK thumbprint,
and uses a bounded 300 s replay cache.

`geoip::CountryDb` validates a MaxMind MMDB and optional SHA-256 pin. Default download-cache
files require the pin; operator files may omit it. This reader never downloads or replaces
operator files. Invalid or unavailable files leave country resolution
unarmed. Use the [country fixture](../../tests/conformance/authzgates/us.mmdb)
and [policy evaluation cases](../../tests/conformance/authzgates/evaluation-cases.json).
Check `setjoin-authz` target `suite_misc` groups `runtime_gates`,
`device_credential` and `policy_gate_db` and the
[gateway checks](../../bins/setjoind/runtime-access.DOX.md).

Runtime attachment proofs (#405) reuse the dedicated `token::attachment` verifier and
retain its signed device/JTI/family claims. `Proof::attachment` grants no endpoint
or mailbox authority; the gateway restricts it to attachment GET/HEAD paths. Ordinary
proof verification continues to reject attachment scope.

## Mailbox-less HTTP guest proof (#406)

`authorize_user_request` uses the existing configured first-party verifier and
live guest satellite; ordinary members retain the original mailbox/lifecycle
chain. An active guest returns sealed user authority with no mailbox (the legacy
`mailbox_id()` accessor is zero). Never construct a MailboxId from that absence.
The HTTP front door must apply the unconditional guest program/route belt; proof
verification alone grants no endpoint or target membership. The dedicated JMAP
discovery branch returns Go's minimal guest capabilities before mailbox lookup.

`AuthContext::is_guest` is derived from the live satellite, including stripped or
member-claiming tokens. `database_scope` preserves a member's real mailbox and
returns user-only scope for a mailbox-less proof. Chat, Meet, Drive and RTC use
`authorize_user_request` / `authorize_drive_user_request`; Drive retains its exact
scoped-token path containment. These helpers grant no target membership. The
front-door belt runs before route budgets; an installed shared admission hook
replaces the old JWT-bearing-request deferral rule.

`AuthContext::has_permission` (#406) resolves current active governed grants for
signed admins. Other principals retain signed permissions. The full
OpenAPI routes check these permissions before serving the document.
Per-target family policy remains outside this helper.

`authorize_console_request` and `admit_console` check the same
identity/session/mailbox gates but leave live console permission resolution to
the caller, avoiding an unused role-ID read so console `system.config` denials
own their 403/audit path. Full-spec routes fail closed with an audited 403 on
live authority error or timeout (`authority-error.json`); a successful empty live
grant set still replaces stale signed permissions.

HTTP CSRF belongs to the gateway before dispatch, after its core budget and
before route budgets. It also runs for injected local adapters without a limiter;
the recorder's empty proxy-only table remains a transparent transport.
Authorization proof builders do not recheck Origin without an HTTP method;
GET/HEAD/OPTIONS retain Go's bypass. The shared net/url parser admits Go's
userinfo URL forms and normalizes bracketed IPv6 origins with or without
default ports (#272).


Trusted proxy prefixes (#414): mapped IPv6 addresses normalize both address
and width (`::ffff:127.0.0.1/128` → `127.0.0.1/32`); shorter-than-mapping
prefixes remain IPv6. This preserves Go IPNet membership and prevents an IPv4
mask-width underflow. Gateway configuration's recorded HTTP rate-budget cases
exercise mapped CIDRs plus strict per-member database-list parsing.

## Shared policy evaluator (#420)

`policy` is the existing F03 model, simulator, store and runtime Engine promoted
verbatim into the foundation so password protocols and auth runtime can share it
without a family dependency. F03 re-exports its original public namespace.
`policy::store` reads `public.ca_runtime_policies` on the request pool in
ascending priority order. This read-only security barrier view exposes
only evaluator fields for undeleted `on` and `report_only` policies.
`setjoin_app` has no direct access to `conditional_access_policies`,
`ca_signin_log` or their sequences. Verify with `evaluation`,
`evaluation_vectors` and `policy_store`.

On a break-glass read error, the standalone auth listener's
`Engine::invalidate_auth` clears stale exclusions. The gateway's
`Engine::invalidate` retains the last successful set.


## Mailbox mail-read grants (#419)

`mailbox::can_read` accepts a verified `MailboxAuthContext` and a target mailbox
selector. The primary account passes directly; other accounts require a live
read or full_access grant. Submission and calendar permissions alone deny content.
Its one SELECT carries authenticated user ownership and uses `read_user_scoped`
for FORCE-RLS `mailbox_delegates`, with no pooled role change or cached grant.
F16 uses this gate before its worker verifies the selected attachment.
JMAP download uses the same live grant and exact mailbox through
`mail_attachment_readable`. An identical attachment in a personal mailbox
cannot restore a revoked delegated read. No write, audit, state bump or
notification occurs.
The attachment HTTP tests check all grant levels, cross-user/selector denial,
revocation between reads, range and 304, using the app request credential.

## Device-only HTTP authority (#417)

`DeviceResolver::verify_request` mirrors `shared/device.VerifyDeviceRequest` for
public telemetry: the body claim becomes a `VerifiedDevice` only after body hash,
freshness, HMAC and the committed nonce claim succeed. No JWT or X-Device-ID is
required for this seam. Its private constructor prevents ingest from trusting a
raw body ID. It grants only device attribution, never a user/session grant.
`resolve` and `resolve_for_user` also check the device owner. A foreign
device refusal leaves the nonce unused.

## Owner-approved security fixes (SECFIX3, #509, 2026-11-05)

`dpop::verify` requires `ath` (#499). The replay cache keeps entries for
the full proof window and refuses new proofs when full. Invalidation
clears `loaded` so failed policy reloads fail closed. Legacy `step_up` is
enforcing. Geo-tier read failures propagate through `store::resolve_geo`.
`PushIdentity::act()` carries impersonation provenance. Check the
[Auth regressions](../../bins/auth/tests/secfix3.rs) in `suite_misc`.

## Mailserver identity without a mailbox (#494)

`authorize_mailserver_identity_request` retains the same token verification,
security admission, guest exclusion, durable revocations and live admin roles.
Its sole additional case is an existing non-guest user with zero owned mailboxes:
it supplies user-only scope (mailbox id 0) for the exact native migration
registrations. Start returns 400 without a mailbox. Status, history, control,
upload and connection tests require user authority only. A suspended/detached or
non-primary owned mailbox cannot use this case. Other authorization APIs are
unchanged.
Check migration requests with missing mailboxes and revoked credentials.

## Refusal classes for native admission (#354)

`admit` (with `Scope` Member, User, Drive or DriveUser) returns `Authorized` or a
`Refusal`. `credential` reads the first Authorization value case-sensitively.
A nonempty `Bearer ` value is final, including invalid UTF-8.
Otherwise it checks the first valid `access_token` cookie (`token::presented_cookie`).
Check the credential, then the token (`verify_detailed`), then live state.
Only `InvalidToken` is remapped to `AlternativeCredential`, and only when the
first Authorization value is `Basic ` or `Negotiate `. Positive `act`
impersonation tokens carry `AuthContext::actor_id` provenance. Reject
non-positive or non-integer `act` as `InvalidToken` before guest return.
Attachment tokens still reject `act`. Member admission allows non-guest
users without a primary mailbox (`mailbox_id == 0`) and suspended mailboxes
(`AuthContext::mailbox_blocked() == true`).
`authorize_attachment` and `admit_attachment` still require `mailbox > 0`
and `!mailbox_blocked`. `deny::native` returns 404 for `Guest` (401 on
`deny::native_or_unauthorized`), and non-DAV `AlternativeCredential` is answered 401
(owner-approved divergence `non-dav-alternative-credential-401`). A
verify timeout is `Unavailable` (503); an unknown kid, including inside the JWKS
refresh cooldown, is `InvalidToken` (401). The flagged `authorize_*` helpers are
unchanged for the callers that still use them.

## Auth-issuance seams (#350, #351, #352)

`dpop::verify_without_ath` shares the `dpop::verify` checks (`htm`, `htu`, `jti`
replay, `iat`, `exp`/`nbf`, EC signature and `jwk` thumbprint) while omitting
`ath` for `GET/HEAD /auth/session/token` admission recovery (#352/#281);
`dpop::verify` retains strict `ath` enforcement. `DeviceResolver::resolve_for_user`
shares `DeviceResolver::resolve`'s `#499`-ordered ownership-before-nonce check for
verified login/MFA user IDs without a minted `Proof` (#350). `policy::eval::Result`
carries `correlation_id` (`CA-<8hex>`, minted by `Engine::evaluate` on enforcing
`block`/`step_up`), `step_up_methods` (`actions.methods` / `actions.step_up_methods`
or `require_strength` cheapest missing factors, default `["totp","webauthn"]`),
`report_only`, and `would_decision` for `ca_signin_log_append` (#351).

## `AuthAuthority` seam & public-only SM2 (#543)

`auth_authority::AuthAuthority` (zero domain dependencies) abstracts in-process
vs remote (`RemoteAuthAuthority`) auth HTTP dispatch, EC key lookup, legacy
verifier access, JWKS JSON, SCIM session disable, token introspection/revocation,
Drive native-token minting, and reload; `AuthKeySource(Arc<dyn AuthAuthority>)`
adapts it to `token::KeySource`. `jwks::Jwks::new` and `RemoteAuthAuthority::new`
accept `https://` for any host and refuse plaintext `http://` outside loopback.
`profile_jwt::ProfileKeys` supports Drive-native HMAC (`with_drive_native` /
`drive_native`, strictly requiring `mailserver-drive-native-1` + `scp == "drive"`,
never verifying HS256 with an empty secret) and `from_sm2_public_pem` for
public-only SM2 verification without `JWT_SECRET` or an SM2 private key.

## Wave 1.8 Phase `546a` `TxFactory`, `AdminPermissionProof`, & `ListenHub` seams (#546)

- `TxFactory::with_admin_pool(AppPool, AdminWorkerPool, Arc<GroupResolver>)` routes
  `MailboxTx` / `UserTx` exclusively over `AppPool` (`setjoin_app`, `NOBYPASSRLS`) and
  routes `AdminReadTx` / `AdminSensitiveRead` / `AdminWriteTx` strictly through sealed
  `AdminPermissionProof` (`AdminPrincipal::require_{permission,any_permission,global_permission}`)
  over the encapsulated `AdminWorkerPool` (`setjoin_worker`, `BYPASSRLS`), keeping
  `setjoin-authz` out of `WORKER_POOL_FEATURE_ALLOWLIST`.
- `TxFactory` exposes distinct capability-typed helpers (`run_mailbox_effect_write(&MutateCapability)`,
  `run_mailbox_submit_effect_write(&SubmitCapability)`, `run_calendar_locked_tx(&CalendarCapability)`,
  `run_mailbox_locked_tx(&MutateCapability)`, `run_user_effect_write(&UserPrincipal)`,
  `lookup_submission(&SubmitCapability, OperationId)`). JMAP `Gate::Collaborate`
  uses `run_mailbox_collaborate_pipelined` and `run_mailbox_collaborate_effect_write`
  with a `CollaborateCapability`. Agent draft edits use the same proof with
  `run_mailbox_collaborate_contract_pipelined`. All `run_mailbox_submit*` methods and
  `lookup_submission` require a `SubmitCapability`. Ordinary mutations retain principal
  validation, operation locks and audit requirements without a receipt input.
- A `pub(crate)` pre-auth credential-proof seam
  (`begin_pre_auth_read` / `run_pre_auth_read_contract`) is exposed strictly on `PolicyGate`
  via `PolicyGate::with_tx_factory` and banned in `crates/domains/*`.
- `GroupResolver::subscribe_listen_hub` subscribes to `group_membership_changed` over
  `#543a`'s single-backend `ListenHub`. It caches only while the membership listener
  and its PostgreSQL connection are live. Disconnects, reconnects and listener shutdown
  invalidate entries and fence in-flight cache fills. Offline reads use the request pool.

## Agent Access Door `ProtocolSurface::Agent` & `AgentPrincipal` (#719)

- `ProtocolSurface` spans 12 exhaustive variants (`ProtocolSurface::ALL`), adding
  `ProtocolSurface::Agent` (`allows_guest() == false`, `allows_step_up() == false`,
  `allows_device_bound_session() == false`, `enforces_http_csrf_or_origin() == true`).
- `GateCredential::AgentToken(&str)` (`sja_...` SHA-256 hashed) and
  `GateCredential::AgentOAuthJwt { token, expected_resource }` (strict `ES256` or `ES384`, `typ = "agent_access"`,
  RFC 8707 `aud`, RFC 8693 `act: { grant_id, client_id }`, max 900s lifetime, live `oauth_client` grant)
  authenticate exclusively on `ProtocolSurface::Agent`, enforcing Stage-0 strict `Origin` /
  `Sec-Fetch-Site: cross-site` checks before DB work, failing closed on `feature.agent_access = FALSE`,
  rejecting disabled or guest users and revoked/expired/14d-idle grants, and intersecting live
  `user_permissions ∩ grant_scopes ∩ org_policy` (plus token `scope`).
- `sja_...` tokens and `agent_access` EC JWTs are refused on all 11 non-Agent surfaces; first-party
  JWTs are refused on `ProtocolSurface::Agent`; `GateAdmission::mint_admin` is unreachable on `ProtocolSurface::Agent`.
- `AuthAuthority::mint_agent_token` signs 15-minute EC agent access JWTs via `KeySet::sign`;
  `TxFactory::resolve_agent_oauth_code_user` / `resolve_agent_oauth_refresh_user` map OAuth credentials
  to owning `(user_id, email)` via private `AdminWorkerPool` `PreAuthReadTx`.

### Human approval evidence

For a human JWT POST to the agent confirmation route, `PolicyGate` captures
the actor, action, signed ACR, completed factors and request context in
[sealed approval evidence](src/policy_gate/agent_approval.rs). The HTTP
client classifier matches threat admission for web and mobile requests.
Recognize `pwd` as password, `hwk` as WebAuthn and `swk` with `user` as
push. Keep explicit `totp`. The first-party issuer uses `otp` for both
TOTP and backup codes, so it alone cannot establish a TOTP-specific
factor. An ACR or `mfa` marker alone supplies no completed factor.

Capture the proven numeric device binding once. Never replay the proof
or use a token's session identifier in its place. Worker denylist checks
remain at admission. If device trust is active at claim, require an
admission that checked it, then deny a current actor-specific wipe or
revocation. [Execution](../domains/agent/DOX.md#confirmation-at-execution)
uses fresh scoped facts even if the request's policy cache is stale.

Normalize the confirmation country to uppercase before either evaluation.
The SQL lookup also normalizes the supplied country. A session device ID
remains text, even when it looks like a hex digest. Native registration,
the worker denylist and the current actor check hash its UTF-8 bytes once.
This differs from the numeric device ID established by request proof.

When both conditional access and `feature.user_risk` are enabled, use
the higher of the signed level and the locked current actor's level for
risk remediation. A missing or lowered row cannot clear an elevated signed
level. Disabling the risk feature leaves stored rows inert. Malformed
live evidence for an active level aborts the confirmation.

## Shared policy runtime (#678)

`policy_runtime::PolicyRuntime` composes `PolicyGate` and `TxFactory` with one group resolver. The session denylist reconciles against the worker database every 30 seconds for the lifetime of the policy runtime. A connected listener also applies revocations as they arrive. Durable revocations continue to take effect if the listener stops. The request pool reads shared policy metadata and resolves membership for the user. The worker pool loads cross-tenant session and device revocations. `ListenHub` delivers session, device, group, conditional-access and managed authentication-chain updates. A runtime with a direct DSN creates a hub. Startup requires an initial session revocation snapshot. A failed device snapshot refresh denies access to the device.

`PolicyGate::admit` verifies device HMACs over the full external path and query and projects conditional-access grants onto `GateAdmission::limited_web()`. The gate checks the authenticated user's current terms acceptance. Attachment GET and HEAD requests additionally accept a narrow proof signed with the current or retiring attachment key and enforce DPoP and sign-in frequency. Ordinary first-party tokens use the configured session verifier. Agent credentials and scoped Drive-native tokens retain their existing surfaces. DAV Negotiate uses the transport's protocol name, and the caller applies any returned tarpit delay.

`revalidate_push_session` checks token lifetime, revocation, live guest status or member mailbox lifecycle, and subscribed application entitlements. Password-protocol registries consume account-wide revocation through `session_denylist::ProtocolSessionSink`. The `policy_gate_db` suite exercises all twelve surfaces.

## Transport admission (#679)

`PolicyRuntime::build_with_pools` accepts the process request and worker pools and an optional shared listener. A runtime with no invalidation listener resolves groups from the database on each read. `PolicyGate::check_optional_guest_belt` enforces live guest restrictions before HTTP rate limiting. `admit_with_denied_user` can return the authenticated principal for a DAV entitlement-denial audit.

A WebSocket guest needs an active primary mailbox. An EventSource guest may connect without one. Push revalidation checks the session, device, mailbox and subscribed applications. Incoming frames and scope attachments check revocation before dispatch. The periodic recheck also enforces token expiry.

WebSocket and EventSource admission have no default app. Only JMAP batch POSTs
(`/jmap` and `/api/jmap`) defer the HTTP mail check to [method dispatch](../domains/jmap/DOX.md#http-push-and-synchronization-685).
Explicit app requirements and other JMAP routes retain their checks. Mail tag
subscriptions require `mail` at attachment and periodic revalidation (#1527).
