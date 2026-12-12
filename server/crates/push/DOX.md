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
The current wire contract includes an empty advertised VAPID public key and doubled
default mailto prefix. Tests verify the signature with the known fixture key.

The nondefault `test-loopback` feature allows explicit literal-loopback APNs
dial substitution and Web Push peer injection while keeping TLS, SNI, mTLS
and protocol checks active. Only mailctl, setjoind and worker-adapter dev
dependencies enable it. Normal builds ignore `MAILCTL_TEST_APNS_ADDR` and
`MAILCTL_TEST_WEBPUSH_LOOPBACK`. Tests require OpenSSL plus system libcrypto
and libnghttp2 and use synthetic credentials only.
