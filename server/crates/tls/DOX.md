# setjoin-tls (#413, #559, #560, #749–#753)

Slim pure-`rustls` (`aws-lc-rs`) TLS transport and centralized policy for all Setjoin listeners and outbound TLS clients ([ARCH-040](../../../docs/adr/ARCH-040-pqc-tls-aws-lc-rs-and-smtp-fallback.md)). Zero database access, zero business logic, zero `openssl` / `openssl-sys` / `setjoin-acme` dependencies, and standard semver `rustls = "0.23"` / `tokio-rustls = "0.26"` (no private exact `rustls` pin).

## Certificate Loading & Atomic PEM Hot-Reload (`ReloadingPem`)

`ReloadingPem` (#559, `src/reloading_pem.rs`) powers every TLS listener in Setjoin:

1. Direct HTTPS (`crates/tls` `Frontend`) & standalone auth (`bins/auth`)
2. SMTP STARTTLS / SMTPS (`crates/protocols/smtp`)
3. IMAP STARTTLS / IMAPS (`crates/protocols/imap`)
4. LDAPS (`crates/protocols/ldap`)
5. Federation mTLS (`crates/protocols/federation`)
6. `bins/setjoind` direct HTTPS startup and `CertMonitor` (`Frontend::served_chain()`)

`Frontend::from_env` reads `TLS_CERT` / `TLS_KEY` (falling back to native `TLS_CERT_FILE` / `TLS_KEY_FILE` aliases when neither primary variable is present); no configured pair returns `Ok(None)`. `ReloadingPem`:

- validates regular files (`metadata.is_file()`) and caps reads at `1 MiB` (`Read::take((1 << 20) + 1)`);
- watches subsecond metadata signatures via `std::fs::metadata()` (following symlinks such as `/etc/letsencrypt/live/...`);
- separates disk I/O from `RwLock<State>` behind a `try_lock()` reload mutex so concurrent handshakes never block;
- debounces stat checks (`1s` default), throttles repeated failures on the same `(cert_sig, key_sig)` (`3s` default) while recovering immediately on any new file signature, and retains the last-known-good `CertifiedKey` on corrupt or transient writes.

## Handshake Policy, Resumption & Optional mTLS

- Accepts TLS 1.2 and TLS 1.3 with ALPN `h2` then `http/1.1`; handshake total timeout is bounded to 30 seconds.
- Session resumption uses `rustls`'s built-in `aws-lc-rs` `Ticketer` (shared across the AES-GCM and ChaCha20 server configs; TLS 1.3 sends 1 ticket, 0-RTT disabled via `max_early_data_size = 0`). Go TLS session-ticket wire interchange (`state.rs`, `tickets.rs`, `tls-ticket-keys` DB worker) was retired in `#560`.
- Built-in ACME (`crates/acme`, `DirCache`, `TlsAlpnStore`, `setjoin-acme.socket`) was retired in `#560`. Operators manage ACME at the edge (Caddy or certbot) exporting PEM files; see `docs/guides/EDGE_TLS_ACME_MIGRATION.md`.
- `Frontend::from_env_with_client_verifier` (#468) installs the gateway's optional `aws-lc-rs`-backed rustls client verifier. The gateway exposes the connection's first verified peer leaf to HTTP requests as `PeerCertificate` request extensions; forwarded certificate headers never populate `PeerCertificate`.
- `Frontend::served_chain` returns the live chain from `ReloadingPem` for `CertMonitor`.
- `src/policy.rs` (#749–#753) sets the `aws-lc-rs` provider order to `[X25519MLKEM768, secp384r1, X25519, secp256r1]`. `TLS_PQC=0` or `false` removes only the hybrid group. `pqc_enabled_from` and `pqc_enabled` ignore case and surrounding whitespace. Rustls selects the first compatible group in the client's list, even when `ignore_client_order` enables server cipher preference.
- Server providers put AES-256-GCM before AES-128-GCM. TLS 1.2 permits only the four ECDHE AES-GCM suites, with ECDSA before RSA at each key size. TLS 1.3 puts ChaCha20 first on hosts without AES-GCM hardware acceleration. `Frontend` also puts ChaCha20 first when the client prefers it. The general `client_provider*` helpers retain the `aws-lc-rs` suite order. Federation uses its own TLS 1.3 order in both directions.
- Centralized constructors (`server_provider*`, `standard_server_provider*`, `federation_provider*`, `hybrid_client_provider`, `classical_client_provider`, `client_provider*`, `signature_verification_algorithms`, `install_default_provider`) are re-exported at crate root.
- Outbound clients (`#750`–`#753`):
  - `reqwest` across all `server/` crates uses `rustls-tls-native-roots-no-provider` (zero `ring` TLS edge) and installs the policy provider idempotently via `install_default_provider()` at startup in the runtime binaries (`setjoind`, `mailctl`, `asrbotd`), their library entrypoints (`Gateway::new`, `run_with_options`, `setjoind::run_cli`, `AuthServer::new`/`load*`, `setjoin_mailctl::run`), `setjoin_boot::run_for_subsystems`, and every `reqwest` / `rust-s3` client constructor so standalone unit/integration test processes never hit `No provider set`.
  - Explicit `rustls::ClientConfig` outbound clients (`crates/protocols/smtp` outbound `STARTTLS` with 10 s bounded pre-cert fallback + 24 h negative cache, `crates/domains/directory-sync` LDAPS/STARTTLS via `LdapConnSettings::set_config`, `bins/asrbot` `wsdial`, `bins/setjoind` Office proof/IMAP migration) consume `client_provider*` / `hybrid_client_provider` / `classical_client_provider` / `signature_verification_algorithms` directly, honoring `TLS_PQC=0` without `ring`.

## TLS before AUTH (#1552, Stage B)

[`tls_before_auth_guard::Guard`](src/tls_before_auth_guard.rs) is opt-in. The host
calls `authorize` before each credential check, including after STARTTLS. Bind one
guard to the locally resolved tenant, route owner, connection and generation.
Supply the live rustls connection and the verified certificate window for that
handshake, including on resumption. Use nondecreasing Unix seconds and an
exclusive expiry cutoff. A PEM reload cannot extend the window.

Both profiles require completed TLS 1.2 or 1.3, the listener AEAD allowlist,
a fresh key exchange and a current certificate. A policy may require TLS 1.3.
Strict requires matching SNI and negotiated ALPN. Standard permits either to
be absent on a dedicated route. Both reject conflicts and changes after admission.
Report downgrades and revocations immediately. An in-scope denial closes AUTH
for the generation. Retire the guard on disconnect, policy change or state loss.
The host still owns certificate verification and identity authorization.

## Verification

- `cargo test --locked -p setjoin-tls`:
  - `tls_before_auth_guard` unit tests cover scoped admission, in-memory rustls handshakes, downgrade refusal, certificate expiry and route binding.
  - `tests/listener.rs` — ALPN (`h2` / `http/1.1`), built-in `Ticketer` session resumption with 0-RTT disabled (`max_early_data_size == 0`), `X25519MLKEM768` default negotiation + classical fallback + `TLS_PQC=0`/`false` kill-switch, 30s handshake timeout, `TLS_CERT`/`TLS_KEY` loading.
  - `tests/pem_hot_reload.rs` — DANE-EE key-reuse & full key rotation with active h2 survival, concurrent fault tolerance & cooldown recovery, symlink rotation, size/mismatch startup refusal, and direct HTTPS + mTLS `PeerCertificate` across atomic PEM swap.
  - `tests/policy.rs` — TLS 1.2/1.3 server cipher order, client group order, P-384-only offers and ALPN negotiation with and without AES-GCM hardware acceleration, refusal alerts, same-suite resumption and cross-suite full handshakes, `pqc_enabled_from` matrix, and centralized provider invariants.
