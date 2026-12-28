# TLS configuration and certificate handling

## Slice `tls`

- Reads require `requireMailPerm` and writes require `security.write`.
  Both accept domain-scoped grants. `system_config` is global. A failed
  database read returns a 500 problem on status, config and policy routes.
- `GET /admin/tls/config` returns literal `tls_` keys. Values use string
  contents, empty text for JSON null and PostgreSQL text otherwise.
  Encrypted values and `_enc` keys return `[ENCRYPTED]`.
  PUT requires a JSON object and keeps only `tls_` keys. An encrypted
  change needs the secrets codec. Echoing `[ENCRYPTED]` preserves an existing
  secret and fails with 500 when absent. `rust_mailsec_tls_config_set`
  writes the settings and `tls_config_set` audit together.
- `GET /admin/tls/status` reads five keys. Empty domains render as `null`.
  Status uses the first certificate at `<cache_dir>/<sha256(first domain)>`
  with the parsing profile below, last CN, RFC 3339 UTC bounds and truncated
  `days_left`. An absent or unreadable cache file omits `cert_info`.
- `POST /admin/tls/import-cert` requires two named files within 10 MiB.
  `tls::validate_cert_pem` and `setjoin_tls::validate_pem_pair` run before
  file writes. Invalid uploads return 400 without side effects. The gateway
  resolves `tls.autocert_cache_dir` from startup settings, defaulting to
  `/var/cache/mailserver/autocert`. Imports create `imported` at mode 0700
  and write `custom.cert.pem` then `custom.key.pem` at 0600. Storage failure
  returns 500 and prevents the audit. A failed `tls_cert_import` audit
  also returns 500. Files already written stay on disk.
- `PUT /admin/outbound-tls-policy` requires one typed object within 1 MiB.
  Invalid `global_mode` values return 400 with the mode quoted as a JSON
  string. The policy and notifications stay unchanged.
  `rust_mailsec_tls_policy_set` upserts three policy fields, optional
  `outbound_tls_pqc_enabled` and the `config_changed` notification together.
  GET defaults missing or malformed values, including `pqc_enabled` to true.
- `tests/mailsec_oracle/tls.rs` checks settings, file modes and digests
  in a per-test directory, plus audit and notifications.

## Certificate profile and client transport (#468)

`certificate::accepts_der` exposes parse-only admission to gateway startup; it grants
no trust. The private profile uses RustCrypto `der` for canonical tag/length/primitive
reads and RustCrypto NIST curves for public point validity, then `x509-parser` for
certificate fields. P-224 is pinned to 0.14.0-rc.15: the stable 0.13 line brings
advisory-affected crypto-bigint; the release candidate shares the patched workspace
arithmetic graph. No private-key arithmetic or certificate-signature check is added.
Field OIDs have a signed 31-bit component bound. Policy OIDs retain
arbitrary-width canonical components
(validated with the existing audited byte-regex engine after DER field decoding).
TLS status and S/MIME import tests derive metadata from public certificate
fixtures and check the resulting rows and notifications.

`smime::first_certificate_dates` (#494) composes the same parsing profile for
the mailserver's owned-certificate date hints. It decodes the first PEM block
without checking its label or trailing bytes. It returns validity seconds only
and grants no trust or signature authority.

`smime::first_pem_bytes` (#494) exposes the same first-block decoding for the
independent private-key parser composed by the gateway. It performs no key
arithmetic or trust decision; private-key validation and storage stay in F21.

`smime::first_certificate_encrypt_capable` (#494) composes the same strict first
certificate parser for RSA/keyEncipherment eligibility. It grants no trust and
leaves time/email admission to the recipient-import adapter.

`smime::first_certificate_email` (#494) returns the first nonblank SAN rfc822Name,
trimmed and lowercased, under that same parsing profile. It grants no trust.
SMTP6 (#526) extracts the same certificate/PEM profile and `smime::trust` cache to
the [certificates foundation](../../certificates/DOX.md). Existing public names
remain compatibility re-exports. F06 tests cover imports and cache behavior.
