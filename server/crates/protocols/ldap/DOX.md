# LDAP listener

`setjoin-ldap` owns the inbound read-only Global Address List (GAL) listener.
The F02 directory sync client is separate. Setjoin handles transport, admission,
authentication and directory authorization. `ldap3_proto` 0.9 and
`ldap3_lber` provide the unmodified BER codec. This crate accepts an
already-bound listener. It does not enable any production socket by default.

## Protocol and directory

Implicit TLS uses `setjoin-tls` with `aws-lc-rs`, X25519MLKEM768 preference,
classical fallback and a bounded handshake. Plaintext Bind is refused.
The server refuses STARTTLS even when a TLS identity is configured for that
mode. It does not upgrade the connection or accept credentials after refusal.

Every LDAPMessage carries the request ID and an LDAP application tag. Write
requests return their own Add, Delete, Modify or ModifyDN response with
`UnwillingToPerform`. Unsupported extensions receive ExtendedResponse.
RFC 3909 Cancel requires a single minimally encoded positive MessageID.
Malformed request values produce ProtocolError. An absent target yields
NoSuchOperation. Cancel on a live directory operation drops the query future.

Bind accepts a simple address or a leading CN attribute, whose type is
ASCII case-insensitive. Successful Bind mints a sealed UserPrincipal and
optional primary MailboxPrincipal via `authorize_basic_member` and TxFactory.

- People search and Compare use the bound primary mailbox's read capability.
  `directory_visible_users` owns visibility. The directory spans local domains
  under ADR-004 and excludes hidden mailboxes and guests. Mail lookups include
  canonical aliases and UPNs.
- Groups and Resources use the optional GAL worker pool for organization-wide
  read-only queries. Without that pool, they use the bound user's read
  transaction. Contacts always use the bound user's read transaction.
- The empty DN supports Base and OneLevel discovery. The configured domain
  supports Base, OneLevel and Subtree. Its subtree includes the domain,
  the four OU containers and visible rows in People, Groups, Resources
  and Contacts order. A missing naming context returns NoSuchObject.
  Search results leave the matched DN empty.
- An empty attribute list or `*` selects available user attributes. Named
  lists apply to photos too. Types-only searches omit values. Unknown
  attributes and unsupported matching rules evaluate to Undefined, including
  under NOT. Compare rejects invalid UTF-8 in textual assertions.
- Both [generated entries](src/directory.rs) and [SQL rows](src/filter.rs)
  apply the filter before projection, including for a Base lookup.
  `objectClass` supports presence and equality against the classes of
  each entry. Substring and approximate assertions on that attribute
  evaluate to Undefined, as does an all-empty substring on any attribute.
  Ordinary text equality matches the entire literal without regard to case,
  including an empty value. People ANR uses prefix matching. Empty ANR,
  proxyAddresses and legacyExchangeDN assertions evaluate to Undefined.
  Text substrings preserve order and anchors, treat `%`,
  `_` and `\` literally and must match one address for People mail.
- Containers and rows share one search limit of at most 1,000. A positive
  size limit or page size may lower it. An exact fill succeeds. One further
  match in any view causes SizeLimitExceeded with no paging response control.
  The listener does not implement continuation cookies.

## Address book policies (EX13-18 Stage B, #1566)

[`LdapAbpGalGuard`](src/ldap_abp_gal_guard.rs) confines queued GAL searches
and base-object probes using the in-memory [`AbpFilter`](src/abp_filter.rs).
The listener does not invoke these adapters yet. For each operation the host
must resolve the bound user's current
[Stage A segment](../../domains/directory-sync/DOX.md#address-book-segmentation)
and supply its three list references, authorized directory rows and read
grants from one snapshot. Stop on missing assignment or resolution failure.
Populate `Membership` only from successful `filter_gal`, `filter_room_list`
and `can_view_oab` decisions. Preserve each row's own tenant and ABP.
Supply a canonical CN or UID leaf DN under a public OU for every `Recipient`,
including referenced groups. Domain and OU containers can serve as search
bases only.

Capture the trusted tenant, reader ID, unique bind ID, authentication and
directory generations, ABP and GAL IDs at enqueue. At dispatch, supply the
current direct member principal, independently resolved active binding and
policy, configured domain and authorized root (domain or public OU). Hold the
snapshot through dispatch. Rotate the directory generation when the root,
policy, membership, visibility or grants change. Preserve the original binding
on every authorized entry and group link. A changed binding denies the search.
Stale or hidden rows and links cannot contribute to matching or projection.
Group links must stay under the authorized root even outside the search window.
Pass the decoded LDAP filter unchanged. The guard evaluates assertions as
data within the authorized set and never builds a textual filter.

For [batched GAL searches](src/ldap_abp_gal_filter_guard.rs), call
`LdapAbpGalFilterGuard::begin_bind` once per Bind before verification.
Use a fresh Bind ID, trusted peer and principal scope, actual TLS state and
one shared [`BindThrottleGuard`](src/bind_throttle_guard.rs). Sample monotonic
seconds under its lock. Release the lock during verification, then call
`PendingBind::finish` with the verified member or `None` on failure.
Pending attempts and failures share rate limits across Simple and SASL.
Any refusal, including a late completion, denies the Bind. Discard the old
snapshot on rebind. Each search requires a successful `BindThrottleSnapshot`
matching the tenant, Bind ID, reader and authentication generation at enqueue.
Searches and batches consume no further Bind slots.

Pin the room list and offline book IDs along with the GAL. At dispatch,
a changed assignment returns `AclError::InvalidScope` before filter validation.
Supply trusted substring indexes for the current scope. The guard checks depth
and wildcard budgets before reading disjoint batches in directory order.
Visible matches share one result limit. A failed read or mismatched batch
binding discards all buffered matches.

Search and base-DN lookup share the public GAL scope guard and attribute ACL.
Validate the filter, size and time limits and attribute bounds before checking
the base DN. Violations return `AclError::InvalidRequest` for any base.
Every result requires the current GAL. Room lists also require a room in the
assigned list. Offline searches check the publication tenant, policy and book.
Only groups visible in the selected view contribute to `memberOf` matching
or projection. Room lists exclude distribution groups, so rooms have no
`memberOf` in that view. Never fall back to the GAL to resolve those links.
Apply paging after filtering. The caller and LDAP size limits can lower the
1,000-entry cap. Treat an invisible DN like an absent DN, with no matched DN,
referral, diagnostic or unscoped retry.

## Exchange proxy attributes (#1554)

The Stage B [adapter](src/proxy_address_attr.rs) exposes
`setjoin_ldap::ldap_proxy_attributes!(&viewer, &row)` for hosts that link
[directory-sync](../../domains/directory-sync/DOX.md#exchange-proxy-addresses).
Use a bound non-guest `UserPrincipal` and an authorized `Recipient` in the same
positive tenant. Guests receive `InvalidTenant` even with a matching domain.
Apply directory visibility, ABP and attribute grants before use.
This helper does not change the listener's public GAL redaction policy.

The adapter requires a positive recipient ID and accepts up to 128 proxies,
including opaque ones. Canonical parts use `SMTP` for at most one primary,
`smtp` for aliases, `X500` for DNs and `SIP` for SIP addresses. It rejects
duplicates within each namespace, ignoring ASCII case. Primary and alias
SMTP share one namespace. SMTP and SIP require ASCII mailboxes
with dotted domains. Directory-sync must decode IMCEAEX aliases to X500
before projection. Noncanonical known prefixes and raw IMCEAEX mailboxes
in either SMTP role return `InvalidEntry`.

`matches` supports presence and ASCII case-insensitive equality on the two
attributes. Evaluate it before `project`, which honors named selectors, the
empty list, `*`, `1.1` and types-only requests. The selector `1.1` suppresses
attributes only when used alone. Values sort by primary SMTP,
SMTP alias, X500 and SIP, then by spelling within each group. Opaque proxies
are excluded. Decoded IMCEAEX aliases appear as X500 values. Only the current
DN supplies `legacyExchangeDN`.

## Admission and cleanup

`ThreatPolicy::Disabled` is the unwired default and `serve` refuses it before
accepting a connection. Install the shared `setjoin-threat` provider via
`with_threat_gate` or `ThreatPolicy::Enforced`. The socket supplies a canonical
peer IP. Bind applies feed, IP, country, lockout, rate and conditional access
checks. It records the credential result, evaluates user policy before binding
and stores login or login_failed events for provider ldap with an INET peer IP.

LDAP uses `setjoin_authz::basic` with the LDAP surface policy. App passwords
are checked first. Guest app passwords and account passwords for TOTP users
are refused. The latter spend one dummy verification. The standard profile
upgrades below-floor bcrypt and PBKDF2-SM3 hashes through a bounded
identity-and-old-hash compare-and-swap. The policy gate enforces durable
revocations, device lockdown, mailbox lifecycle and GAL availability.
`with_session_registry` enables live eviction.

A Bind clears the old principal as soon as it is decoded, including on a Busy
result. It drains previous operations and completes before later operations.
The reader continues polling for disconnect and Unbind. Abandon sends no
reply and releases its admission permit immediately.

Connection capacity defaults to 100 with 0 meaning unlimited. Operation
capacity is 16 per connection and 128 globally. One more message may wait
for dispatch. Admission permits last through the bounded response write.
Oversized BER declarations are rejected before reading their payloads.
Writes expire after 30 seconds. Disconnect cancels pending SQL. Shutdown
joins or aborts only this listener's connection tasks.

## Verification

Run `cargo nextest run --profile lane --locked -p setjoin-ldap` from
`server/` with the assigned disposable PostgreSQL lane, app, worker and
direct DSNs and `REQUIRE_DB=1`. The listener tests use loopback TCP and
verified TLS. The client decodes whole messages and checks result types,
diagnostics, membership, projections, ordering, controls, database effects
and connection reuse. Each authenticated directory script has a separate
selector. The suite checks complete, unique input membership.

`listener::people_boolean_filter` also checks Base and domain subtree
filters, alias matching, class selection and overflow across views.
`listener::totp_user_refuses_account_password_with_dummy_hash_and_accepts_app_password`
checks guest and hidden-user exclusion on the bound connection.

The [proxy macro tests](../../../bins/setjoind/tests/proxy_address_macros.rs)
in `setjoind` `suite_misc` use the same database lane to mint a sealed viewer
and check projection of decoded X500 history.

`oracle/` contains request-only BER stimuli, synthetic credential inputs,
seed and cleanup SQL. Keep the deliberately different user and mailbox
IDs. The test owner prepares and observes state. Runtime pools use the
application and worker roles. Test-only gates isolate credential and query
tests. The admission scenarios use the real shared provider.

`tests/interop.rs` runs OpenLDAP ldapsearch with CA verification for alias
lookup, hidden-user exclusion and failed Bind. Use the preloaded
`setjoin-interop-ldap:local` image from
[`scripts/build-interop-images.sh`](../../../../scripts/build-interop-images.sh)
and [the image lock](../../../../.github/ci/images.lock). Clients use scoped
names, a 15-second deadline and `--rm`. Tests do not manage image lifecycle.
