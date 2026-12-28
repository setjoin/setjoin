# Shared certificate profile and trust (#526)

Foundation extracted from F06 without changing certificate/PEM admission or its
public compatibility re-exports. `certificate` uses RustCrypto DER and curve
decoders plus x509-parser; parsing grants no trust. `parse_chain` retains Go's
PEM scanner, all-block validation and canonical encoding. SMTP CMS signature and
chain verification use the unmodified audited OpenSSL crate separately.

`trust::TrustCache` caches only deployment-wide and recipient-domain anchors,
authorized by each stored DER fingerprint. It retains F06's generation fence,
uncached behavior while LISTEN is down and invalidation/reconnect semantics.
`pool_for` serves the scoped worker adapter; `pool_for_session` serves the inbound
worker connection. Neither accepts request-owned authority. Both expose identical
fingerprints and canonical authorized PEM to the verifier. The gateway supplies
one cache to SMTP and the process-local `smime_trust_changed` listener.

Use the disposable PostgreSQL fixture. Gateway group `mailsec_smime`
in `suite_serial_mailsec_jmap` checks imports. `smime_trust_recorded` in
`suite_serial_drain` and `smime_trust_reconnect` in `suite_misc` check
cache invalidation and reconnects. From `server/` run
`cargo test -p setjoin-smtp --test suite_misc -- session::imip::smime_mutations_require_valid_content_and_trust_for_each_domain`.
F06 and SMTP both depend on this foundation and remain independent.

F21 (#494) also composes the first-block metadata/key-byte helpers through F06
compatibility re-exports. These grant no trust. Identity self-service HTTP tests
cover their use. SMTP framing and preamble refusal remain in its inbound verifier.

## S/MIME and TLS chain pinning (Stage B #1022/#982)

[`SmimeTlsChainPinGuard`](src/smime_tls_chain_pin_guard.rs) checks one direct
owner and one purpose per issuance. Require a unique current registration for
the leaf DER SHA-256 across tenants. The trusted lookup must report conflicts
or deny access before calling the guard. Match the session generation separately
from the certificate generation. Provision the leaf and anchor DER fingerprints
and each issuer's SHA-256 SPKI pin independently of the presented chain.

Supply a leaf-first path of 2–16 certificates. Only the pinned anchor may be
self-issued. The leaf needs explicit BasicConstraints, critical KeyUsage and
one matching EKU for S/MIME signing, encryption, TLS server or TLS client use.
Every CA must permit that purpose, certificate signing and direct CRL signing.
The trusted `Verifier` authenticates this exact path, identity, signatures and
CRL coverage. A missing verdict denies use. Bound inputs before buffering.

Supply one complete direct DER CRL per non-anchor in path order. The guard
checks the signer pin, issuer name, serial, list number and signed update times.
Certificate and CRL windows include the start and exclude the end in Unix
seconds. CRLs must be at most 30 days old. Serialize checks, retain the clock
and each issuer's latest list across uses, and replay trusted history and
terminal events after restart. Rotate generation on reissue or policy change.

[Unit tests](src/smime_tls_chain_pin_guard/tests.rs) use synthetic DER and a
test verifier. This offline guard has no runtime wiring or persistence.

## Self-signed certificates and CSRs

`self_signed::generate` takes `CertificateParams::new(not_before, not_after)`
with explicit positive Unix seconds, ordered strictly within 3,650 days and
encodable through year 9999. It generates one fresh ECDSA key (P-256/SHA-256
by default or P-384/SHA-384) for a self-signed v3 certificate and a PKCS#10
request. The request carries the same subject, public key and requested
extensions. Validity belongs to the certificate. The 16-byte serial comes from
the OS CSPRNG or the caller. Clearing its high bit must leave a nonzero value.

Supply a CN (1–64 characters) or SANs (up to 256 ASCII DNS names and IP
literals combined). A DNS wildcard must occupy the entire leftmost label and
be followed by at least two labels. For example, `*.example.com` is valid
and `*.com` is rejected.
Without a CN the issuer and subject use the serialNumber attribute and the
SAN is critical. Leaf keys have digitalSignature and server/client authentication.
RFC 5480 excludes keyEncipherment for EC keys. Explicit CA mode uses keyCertSign
and a subject key identifier without leaf EKUs.

All output stays in memory as DER and PEM. The PKCS#8 key is unencrypted.
The result redacts it in Debug and clears its private buffers on drop. Callers
protect any exported copies. Generation never installs trust or persists keys.
From `server/` run `cargo test --locked --offline -p setjoin-certificates --lib self_signed`.
