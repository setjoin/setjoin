# Runtime request gates (#405, #679, #680)

`setjoin_authz::policy_runtime::PolicyRuntime` + `PolicyGate` + `http_gate::PolicyGateHttpAdapter`
are installed once by `runtime/routes.rs` (via `RouteTable::with_policy_gate`) and
checked before every locally dispatched frozen-Go `requireAuth` route (`http_gate::protected`).
The route middleware inventory defines coverage; public SPA and auth routes stay outside.
Adapters still own credential/resource authorization. Terminal authentication and guest admission are
enforced in the same `PolicyGate` pipeline (`#406`, `#679`). On `/caldav/`, `/carddav/`, and
`POST /api/drive/native-token`, `owns_policy_gate() == true` and `dav_auth::DavBasicAuth` admits
JWT, `Negotiate` (`#355b`), and `Basic` (`#355a`) natively through
`PolicyGate::admit_with_denied_user` (covering device trust/lockdown, `SessionDenylist` `scope='all'`,
CAE, and `auth_method="basic_auth"|"kerberos"` policies). Other protocol listeners (`Imap`,
`SmtpSubmission`, `Ldap`) call `PolicyGate::check_protocol_post_auth`.

The gateway HTTP boundary handles CSRF before runtime admission. GET, HEAD and OPTIONS
are exempt from CSRF and still run the runtime gates on protected routes, including
when fetch metadata identifies a cross-site request (#413). `runtime_access_failures`
covers cross-site GET refusals for lockdown and device trust.

Order matches Go: signed device compliance, device revocation, conditional-access lockdown,
positive session revocation (even CAE OFF), then CAE cold-cache refusal, DPoP, sign-in frequency
and policy re-evaluation. Break-glass bypasses policy and lockdown only in their respective
places. Lockdown is active only with conditional_access and a nonempty break-glass exclusion.
Bound-device state resolved during lockdown (or via `X-Device-Id` headers when lockdown is off)
is preserved into Conditional Access evaluation (`ctx.device_bound`, `ctx.enroll_state`), and
`limited_web` grants invoke `limited_web_hook` (default inserting `http_gate::LimitedWeb(true)` into
request extensions, `#281`).

`DB_DSN` request credential (`AppPool`, `setjoin_app`, `NOBYPASSRLS`) reads flags, org policy,
membership (`GroupResolver`), and device proof reducers. `DB_WORKER_DSN` (`AdminWorkerPool`,
`setjoin_worker`, `BYPASSRLS`) supplies explicit cross-user session/device revocations and pending
terms. `DB_DIRECT_DSN` (`ListenHub` with `DirectListener` fallback) only LISTENs. No pooled
`SET ROLE`. `PolicyRuntime` shares `SessionDenylist` and `DeviceCache` across HTTP, DAV,
attachment transfers, and JMAP WS/SSE.

Subscribed `conditional_access`, `group_membership_changed`, `device_policy`, and `session_revoke`
listeners are acquired before initialization, invalidate on NOTIFY and again after reconnect
(subscribe first to close event gaps). Cache errors preserve Go's startup fail mode and
last-good break-glass. Raw metadata has a 30 s TTL; user memberships 60 s. Shutdown signals and
joins `PolicyRuntime` tasks cleanly.

All runtime problem/map bodies are built in `setjoin_http_wire::problem`, including Go's machine titles,
sorted map keys, empty remediation and newline. Device denial maps keep Go's JSON media type.
DPoP uses the external path without query; device HMAC verifies the external request URI
path+query without stripping `/api` (`#281`).

Verification and recorded effects: [AUTHZGATES corpus](../../tests/conformance/authzgates/README.md).
`ca_remaining` proves 28 ON-gate cases (including NOTIFY), seven simulator cases and two
mutants, zero upstream metrics, exact headers/bodies/audit/rows. Transition oracles now use
the real CAE flag and request credential; their old private toggle view is removed.
`jmap_db` checks the native central chain independently of pilot route toggles.

Attachment runtime proofs use `ProtocolSurface::AttachmentTransfer` (`token::attachment`
HS256 kid/scope and HKDF verification) on `GET`/`HEAD` `/mail-attachment/*` (including `/api/`).
`PolicyRuntimeConfig` supplies `MAIL_ATTACHMENT_TOKEN_SECRET` / `JWT_MAIL_ATTACHMENT_SECRET`
(fallback `JWT_SECRET`) and previous secret, matching F16; device-HMAC secrets remain separate.
Signed device, derived JTI, family and issue time pass through the same gate order.
The adapter still owns origin-session, device, policy-generation and blob ownership checks.

Flag lookup precedes proof selection. A presented credential that cannot produce a
runtime proof is refused locally with 401 when any runtime gate flag is enabled;
unsupported credentials cannot silently bypass a gate. Guest-status and flag read
errors refuse locally with 503, using the shared `Problem` struct encoder.
These refusals never dispatch the adapter or add a Go fallback. HTTP fault/control
coverage is `runtime_access_failures`; gated attachment recordings and the skipped-gate
mutant live in `attachment_transfer` and are described in the corpus README above.

The enabled device branch calls `DeviceCache::revoked_enabled` using the flag already
read for this request. It must not query the toggle again: a later read failure could
otherwise erase the authoritative ON decision. The shared cache still uses `AdminWorkerPool`
and Go's cold/stale behavior. `runtime_access_failures` injects a flag source
that succeeds once then errors, seeds a real revoked fingerprint, and checks the HTTP
refusal. Existing callers that need to resolve their own toggle retain `revoked`.
