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
