# ADR: ARCH-040 — Post-quantum hybrid TLS via aws-lc-rs, centralized setjoin-tls policy, and fail-closed outbound SMTP fallback

- **Status:** Accepted (implemented by [setjoin/setjoin#748](https://github.com/setjoin/setjoin/issues/748))
- **Date:** 2026-12-04
- **Extends:** [ARCH-035](ARCH-035-edge-tls-delegation-and-openapi-contract-strategy.md)
- **Respects:** [ARCH-002](ARCH-002-shared-db-architecture.md)

## Context

`ARCH-035` standardized Setjoin's server listeners and internal TLS transports on pure `rustls` (`server/crates/tls`), while retaining the `ring` cryptographic backend (`ring 0.17.14`) and Go-era classical-only curve policies (`[X25519, secp256r1]`) duplicated across `setjoin-tls`, `setjoin-smtp`, `setjoin-imap`, `setjoin-ldap`, `setjoin-federation`, and server binaries. Although `rustls 0.23.46` natively supports hybrid post-quantum TLS 1.3 key exchange (`X25519MLKEM768`, NIST FIPS 203 ML-KEM-768 combined with X25519), `ring` does not implement ML-KEM. Consequently, direct HTTPS, HAProxy TCP passthrough, inbound/outbound SMTP STARTTLS, IMAPS, LDAPS, Federation mTLS, and server outbound clients (`reqwest`, `ldap3`, Postgres TLS) could not negotiate `X25519MLKEM768` with modern browsers, Windows Schannel, Caddy, Gmail, or OpenSSL 3.5+ MTAs.

Earlier license concerns around `aws-lc-sys` no longer apply: modern `aws-lc-sys` carries an SPDX expression of `ISC`, `Apache-2.0`, `MIT`, and `BSD-3-Clause` variants (having dropped the legacy `OpenSSL` license string), which satisfies `server/deny.toml` with zero license exceptions.

## Decision

1. **Switch all `server/` TLS transports to `aws-lc-rs` behind a single centralized `setjoin-tls` policy:**
   - Migrate `setjoin-tls` and all server `rustls`, `tokio-rustls`, `rustls-webpki`, `ldap3`, and `tokio-postgres-rustls` dependencies from `ring` to `aws-lc-rs`.
   - Switch `reqwest` across `server/` to `rustls-tls-native-roots-no-provider` and install the centralized `aws-lc-rs` `CryptoProvider` once at binary startup (`setjoin-server`, `setjoind`, `setjoin-auth`, `mailctl`, `asrbotd`, `setjoin-updater`).
   - Order `kx_groups` as `[X25519MLKEM768, secp384r1, X25519, secp256r1]` by default. Disabling PQC removes only the hybrid group. Rustls selects the first compatible group in the client's list.
   - Order AES-256-GCM before AES-128-GCM in the TLS 1.2 and 1.3 server providers. Keep the four TLS 1.2 ECDHE suites, TLS 1.3 ChaCha20 preference rules, Federation's TLS 1.3 requirement with no resumption, and `ReloadingPem`.
   - Deliberately retain `ring` for non-TLS cryptographic primitives (`mail-auth` 0.9 pinned to avoid `CDLA-Permissive-2.0` in `server/deny.toml`, `russh`, and JWT/HMAC/config-secret helpers) and leave `clients/rust/` (`ureq` cross-compiled for mobile/HarmonyOS) out of scope.

2. **Use a layered break-glass + central DB kill-switch:**
   - Process environment variable `TLS_PQC=0` (or `false`), owned by DB-free `setjoin-tls` (`ARCH-035`), serves as the universal host-level break-glass across listeners and outbound clients—effective even when PostgreSQL or the Admin Portal is unreachable.
   - Add an optional native JSONB boolean `outbound_tls_pqc_enabled` (default `true`) to PostgreSQL `system_config` and `GET`/`PUT /admin/outbound-tls-policy` (`rust_mailsec_tls_policy_set`), evaluated as `env_tls_pqc && db_outbound_tls_pqc_enabled` so `TLS_PQC=0` always wins.

3. **Add fail-closed middlebox fallback for outbound SMTP STARTTLS:**
   - Bound the primary outbound PQC `STARTTLS` handshake at 10 seconds (clamped to the remaining command deadline).
   - If and only if the primary handshake fails with a transport or pre-certificate protocol error (timeout, TCP reset/EOF, or non-certificate TLS alert), retry **once** on a fresh TCP connection with classical `[secp384r1, X25519, secp256r1]`.
   - Never fall back on DANE TLSA mismatch, PKIX certificate verification errors, or post-TLS SMTP 4xx/5xx refusals, and never downgrade to cleartext.
   - Cache MX hosts where PQC fails and classical succeeds in a bounded in-memory cache (24-hour TTL), and record TLS-RPT outcomes from the final result of the MX attempt.

## Considered Options

- **Stay on `ring`:** Rejected; lacks `X25519MLKEM768` support, leaving mail and direct TLS exposed to Harvest-Now-Decrypt-Later collection.
- **Remove `ring` workspace-wide and migrate `clients/rust/` simultaneously:** Rejected; `mail-auth` >= 0.10 pulls `CDLA-Permissive-2.0` outside `server/deny.toml`, and `aws-lc-sys` adds CMake cross-compilation risk for iOS/Android/HarmonyOS targets without clear benefit.
- **Introduce a dedicated small settings database:** Rejected; violates `ARCH-002` (single shared PostgreSQL cluster for backups, HA failover, and upgrades) and still requires static bootstrap/break-glass environment variables before DB connectivity exists.
- **Maintain a manual `outbound_tls_pqc_skip_domains` DB list:** Rejected; automatic bounded classical fallback with a 24-hour per-MX cache handles broken middleboxes self-healingly without manual allowlist churn.

## Consequences

- Server builds (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`) require `cmake` and a C toolchain for `aws-lc-sys`.
- A hybrid client can need a TLS 1.3 `HelloRetryRequest` to send a P-384 key share to a classical server. This stays on the same connection and does not trigger a second SMTP attempt.
- Outbound `OutboundWorker` must read `outbound_tls_pqc_enabled` as native JSONB/text rather than `value->>0` (which returns `NULL` for scalar JSONB booleans).
