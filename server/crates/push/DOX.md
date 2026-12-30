# Shared push transports (#354)

This crate has no domain or database dependency. Providers run in webpush,
apns, fcm, hms order. Absence is distinct from invalid configuration. Never
expose device capabilities or credentials in diagnostics.

`build` reads VAPID/APNs/FCM/HMS settings. `doctor` also checks FCM/HMS OAuth.
APNs requires a SHA-1 PKCS#12 MAC, strict booleans, HTTP/2 and certificate
authentication. FCM signs RS256 OAuth assertions and caches access tokens until
expiry. HMS fetches OAuth on each send. [CLI tests](../../bins/mailctl/tests/direct_db.py)
check provider errors, counts and revoked, foreign and unreadable device exclusions.
[Worker tests](../../bins/setjoind/tests/push_drain_recorded.rs) exercise fanout,
per-device pruning, retries and the exact encoded notification payload.

Web Push implements aes128gcm RFC 8291 and signed VAPID. It resolves and pins
allowed addresses, rejects private/reserved destinations, disables proxies and
redirects, and scrubs capability paths and queries from transport failures.
RFC 8292 `Authorization: vapid t=<JWT>, k=<key>` advertises the 65-byte
uncompressed P-256 signing point derived from `VAPID_PRIVATE_KEY`, encoded as
unpadded base64url. The RFC 8291 record uses a separate ephemeral key.
`VAPID_SUBJECT` defaults to `mailto:admin@localhost`. A bare mailbox gets one
`mailto:` prefix. Explicit mailto and HTTPS contacts need no added prefix.
Unsupported schemes and duplicate prefixes invalidate Web Push configuration.
The [loopback fixture](tests/push_delivery_policy_e2e.rs) matches the advertised
key to the configured signer and uses it to verify the ES256 JWT and its claims.

The nondefault `test-loopback` feature allows explicit literal-loopback APNs
dial substitution and Web Push peer injection while keeping TLS, SNI, mTLS
and protocol checks active. Only mailctl, setjoind and worker-adapter dev
dependencies enable it. Normal builds ignore `MAILCTL_TEST_APNS_ADDR` and
`MAILCTL_TEST_WEBPUSH_LOOPBACK`. Tests require OpenSSL plus system libcrypto
and libnghttp2 and use synthetic credentials only.

## EAS Ping and Direct Push (#1561, Stage B)

Serialize one [guard](src/eas_ping.rs) per verified tenant, owner and mailbox
independently of the partnership lock. The host supplies fresh committed
authority, authorized folder subscriptions and monotonic server time. Resolve
omitted Ping fields first. Pass 1–100 raw entries. Each must match the live
device, enrollment and authorization generation, including duplicates. Watch
the returned unique folder IDs in order. The
[wire limits](../http-wire/DOX.md#activesync-mail-search-and-ping)
are 60–3540 seconds inclusive. Invalid intervals yield the nearest retry
value for status 5. A second live wait for a device cannot extend the first.

Use the waiter's deadline and pass its revocation receiver to the
[Ping adapter](../http-adapters/DOX.md#activesync-mail-ping-and-search-1561).
Feed committed changes to `refresh`, `revoke` or `refresh_binding` immediately.
Reject nonpositive device IDs and zero enrollment generations before applying
owner authority. Reject stale owner revocations. A revocation at the current
or a newer generation closes all wait channels synchronously and blocks access
through the revoked generation. A missing or zero authorization generation
revokes the current generation. A refresh with a newer generation also closes
all prior waits. Device revocation or reenrollment closes only that
device's wait. Only a newer enrollment can clear a device revocation.
Call `finish` with fresh evidence before delivery. Discard denied results
and report only timeout at or after the deadline. Drop all receivers on
disconnect. Each guard retains up to 4096 device records to reject stale
events. Refuse further devices at capacity. Rebuild from committed state
after restart or replacement. This module mounts no route.
