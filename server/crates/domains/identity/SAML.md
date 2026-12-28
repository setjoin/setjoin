# SAML SP (#341)

`saml::Registry` is deployment configuration, with no authenticated-user
authority. It reads enabled registrations through DB_DSN, binds the trusted
startup encryption key to pgcrypto, validates the complete Go row shape, and
publishes the healthy subset atomically. Query, decryption or row-type failure
clears the whole snapshot. A watched registry also clears the snapshot on
metadata retrieval, parsing or group mapping errors. No HTTP input selects
configuration or keys.

The SP certificate/private key are startup-bound existing files. Certificate
and RSA private key must match. They are neither generated nor rotated by the
server. AuthnRequest and tracking-JWT private operations use `ring` RSA-SHA256
for its supported key profile. Existing Go RSA keys outside that profile retain
the OP port's audited OpenSSL PKCS#1/SHA-256 fallback (Go's 1024-bit minimum);
no replacement key or private cryptographic primitive is implemented here.
Tracking claims retain Go's 90-second lifetime, root-URL issuer/audience,
request-ID and original-URI binding. Public login does not mint a first-party
credential or write user data; only a verified ACS response does (ACS.md).

Metadata may be inline XML or fetched from an HTTPS URL through the shared
`rp::Http` external-I/O seam. Production transport retains the shared literal
and post-DNS SSRF guard, ten-second bound, and disabled proxy/redirect behavior.
Metadata must declare HTTP-Redirect or HTTP-POST. Prefer the first Redirect
service, then the first POST service if Redirect has no destination. A nonempty
stored `idp_sso_url` supplies the destination for a declared binding, even if
its metadata location is empty. With no metadata, an explicit URL uses Redirect.
The final destination must be an absolute HTTP(S) URL with a host. An invalid
override never falls back to metadata. At startup and on reload, a missing
binding or unusable destination excludes only that registration. The
`saml_oracle` reload test checks withdrawal, sibling availability and recovery.
A nonempty validated `sp_acs_url` overrides the default ACS URL (#315).

The verified [ACS](ACS.md) accepts signed assertions (#546).
`GET/HEAD /auth/saml/{idp}/metadata` serves SAML 2.0 `SPSSODescriptor`
XML with `application/samlmetadata+xml` and `Cache-Control: no-store` (#315).
The [SAML tests](../../../tests/conformance/identity-saml/README.md) check
both endpoints through the Auth and gateway listeners.

XML canonicalization and DOM parsing use pinned `bergshamra-c14n` and
`bergshamra-xml` 0.11.1 (`bergshamra-dsig`, `bergshamra-keys`, and `kryptering`
were removed in `#449`). The complete dependency graph passes the repository's
cargo-deny policy.

Outgoing POST `AuthnRequest` signing is implemented directly in
`saml.rs::Registration::sign_post`: one new random `ID`, one same-document
`Reference`, DTD-forbidden `bergshamra_xml::uppsala` parsing, exclusive C14N
without comments (`bergshamra_c14n`), enveloped-signature exclusion of
`<ds:Signature>`, SHA-256 digest (`sha2`), and in-situ exclusive C14N signing of
`<ds:SignedInfo>` through the startup-bound signer (`ring` RSA-PKCS1v1.5/SHA-256
for supported keys, audited OpenSSL fallback for existing out-of-profile Go
keys). The public certificate is copied from the already matched startup pair,
and all variable XML text/attributes are escaped before parsing. Metadata parsing
is separate from signing; inbound assertion XML has its own parser gate,
canonicalization, and pinned-key verification (ACS.md).

The immutable Go POST capture remains historical evidence. The active POST
oracle verifies the signed request with the trusted fixture key and one
locally verified root reference, compares the normalized XML and checks the
full current HTML and CSP independently. The accessible continuation document
intentionally differs from the captured HTML. It retains the POST destination,
submitted fields, automatic script bytes and explicit Submit button. Redirect captures
independently check the original signed query and the tracked-request JWT with
the SP public key before masking random values.

## POST continuation policy

The 200 HTML response uses `Referrer-Policy: no-referrer`. Its complete
`Content-Security-Policy` is `default-src 'none'; script-src 'sha256-AjPdJSbZmeWHnEc5ykvJFay8FTWeTeRbs9dutfZ0HqE=';`.
The sole script source is the exact existing automatic submission script.
The form still sends `SAMLRequest` and `RelayState` to the registered action.
With scripting off, Submit continues the same form.

Modern Chromium reports the former `reflected-xss block` and
`referrer no-referrer` directives as unsupported. The separate response
field expresses the referral policy directly. The explicit `'none'`
keeps the default source list empty. Preserve the historical captures
and the other response branches. Check [each affected release](../../../bins/auth/DOX.md#continuation-compatibility)
against the isolated form and the compiled listeners.

Public adapter parity: percent-decoded IdP path segments select the registration;
Go's method table runs before registration lookup, retaining 405/Allow for the
GET link alias and wrong-method requests. A valid existing RS256 SP `token`
cookie can redirect login to `/`; issuer, scalar audience, session marker,
registered claim types/times and the SP signature are checked. It never supplies
a user principal. Malformed signatures, foreign audiences and ordinary
first-party cookies instead initiate SSO. Login, metadata and ACS return 404
for an omitted registration. The AuthnRequest advertises the registered ACS
URL (default `{root}/auth/saml/{idp}/acs`) and the tracking cookie uses its path.
NameIDPolicy permits a stable NameID for linking. Issuer and the other request
fields are unchanged.

Shared link management: `identity_links::list` retains the verified session's
`user_id` predicate, Go's authenticate-purpose filter/order/limit and timestamp
encoding. It uses the explicit worker credential, as Go does, without accepting
an HTTP-owned user. Any scan or row-iteration failure fails closed with 503 (#315).
Responses retain no-store and Go's map ordering.

SAML link begin reuses the RP's sealed `LinkFlow` with a separate `saml` kind
and registration-derived provider key. Fresh AAL2, the exact access cookie,
JTI/hash and the worker-owned live-session elevation remain required. The
existing elevation reducer and opaque receipt commit together; only a positive
COMMIT acknowledgement allows publication of the encrypted root-path flow and
signed AuthnRequest. An unknown outcome returns 503/operation ID with neither
cookie nor redirect. The OIDC callback still rejects a SAML-kind flow; the ACS completes it with
`open_saml` and `rust_identity_saml_link_finish`.
The same-site `GET /auth/saml/{idp}/link/complete` rejects repeated
query names and malformed UTF-8 before consuming a held assertion.

Shared unlink requires fresh AAL2 and CSRF admission before decoding the target
and a complete JSON object with exactly one nonempty `reason` string.
The 16 KiB limit covers every byte. Unknown fields, duplicate keys, extra
values and oversized requests return 400 before the reducer runs.
`identity_links::unlink` uses the verified session owner on the user-scoped
app credential; the `SECURITY DEFINER` canonical reducer requires the verified
actor and owns all effects. Its private receipt commits
with the detach/revocations/audit/notifications. Only acknowledged COMMIT returns
the unchanged PostgreSQL JSON body; UNKNOWN returns 503 and an operation ID.

Commit-cut conformance tests place a real PostgreSQL-wire proxy immediately
before/after COMMIT for both SAML elevation and shared unlink. Both cuts return
503 without cookies/redirect/success; actor-scoped receipt inspection requires
a freshly verified live session. Foreign, revoked and disabled authority cannot
inspect an outcome. Unlink requires a newly established session after its own
revocation boundary. Notifications and reducer effects share the receipt fence.

Auth startup retains the `saml_sp` cache listener whenever the SAML registry is
loaded, independently of worker transfer flags (#394). Library embeddings with
their own HTTP serving loop start and retain it explicitly. The task subscribes
through DB_DIRECT_DSN before authoritative reload, handles `saml_sp`/`auth_methods`,
reconciles missed notifications after reconnect, and aborts on handle drop. A
failed subscription, detected disconnect, or reload error clears cached
registrations until a fully successful reload. The driver observes connection
loss and clears registrations under the same lock used to publish them. A reload
captures its generation when requested, before queuing. After loss, only a reload
requested after the next confirmed LISTEN can publish. `suite_misc` group
`saml_worker` checks disabling a registration. The auth process test
deletes a registration with empty worker flags and checks that login is refused
after reload. Private-literal and private-DNS metadata tests observe zero TCP
connections and verify that a healthy sibling becomes available after the failing
entry is removed.

SAML configuration JSON retains Go field folding (including Unicode folds into
ASCII), exact known-field types, unknown-field skipping and duplicate-null
no-op behavior. It uses serde visitors, never a separate JSON tokenizer. This
applies to the config-change `key` and group-mapping structs. The
worker JSON case suppresses only its fixture update's notification trigger,
then sends the mixed-case key explicitly, so a table trigger cannot hide an
ignored notification. Mixed-case group fields remain valid after reload.

In `setjoin-auth`, `suite_misc` group `saml_legacy` exercises an existing
RSA1024 service-provider key. `suite_auth_catalog` group `saml_oracle`
checks signed Redirect and POST requests, cookies and XML signatures.
Certificates and keys are synthetic fixtures. Runtime code never generates
or rewrites service-provider credentials.

Shared unlink requires a positive owner. Check refusal without command,
receipt or changes for either account. Management uses common session
and DPoP admission. Never take a user principal from a request field or
an unverified assertion.
