# ADR: ARCH-035 — Edge TLS/ACME delegation, slim PEM `crates/tls`, and schema-first OpenAPI 3.1 `EdgeContract`

- **Status:** Accepted & Implemented (post-Go target architecture; landed in Wave 3, PR `#615`; extends `ARCH-014` beyond GuoMi to standard HTTPS/ACME; informed by [schema-first contracts research](../research/2026-11-22-schema-first-rust-ts-contracts.md) and [extension API longevity](../design/2026-09-06-extension-api-longevity.md))
- **Date:** 2026-11-22
- **Authority:** Wayfinder map [setjoin/setjoin#520](https://github.com/setjoin/setjoin/issues/520), resolved in [setjoin/setjoin#531](https://github.com/setjoin/setjoin/issues/531)

## Context

`ARCH-014` already delegates GuoMi TLCP termination to an edge proxy (Tongsuo + Angie/Tengine). Meanwhile, `server/crates/tls` and the former `crates/acme` carried significant Go-parity complexity: private `rustls 0.23.46` session-ticket wire interchange (`state.rs`), multi-provider DNS-01/HTTP-01/TLS-ALPN-01 ACME issuance, and vendored OpenSSL retained solely for Go-compatible RFC2136 SHA1/SHA224 TSIG HMAC. At the same time, Setjoin's ~943 non-JMAP/non-DAV HTTP routes lacked a machine-checked contract between `server/` (50 workspace crates on raw `hyper = "=1.12.0"`) and `webmail/` (whose `webmail/src/lib/admin/client.ts` alone is ~5,000 lines of hand-written fetch calls).

## Decision

1. **Make edge-proxy termination primary for HTTPS/HTTP3/ACME; retire embedded `crates/acme` and Go TLS baggage.**
   - Extend `ARCH-014`: an edge reverse proxy (Caddy/Envoy, or Tongsuo+Angie for GuoMi) is the primary recommended deployment posture for HTTPS, HTTP/3, and ACME certificate issuance/renewal.
   - **Retire `crates/acme` over two releases:** Release N ships official Caddy/certbot PEM-export deployment templates (preserving `DANE-EE` private-key reuse for mail protocols reading the same PEM cert+key on disk) and emits a startup deprecation warning when embedded ACME is active. Release N+1 removes `crates/acme`, `setjoin-acme.socket`, vendored OpenSSL TSIG, and Go session-ticket interchange (`state.rs`).
   - **Keep a slim, pure-`rustls` `server/crates/tls`:** Retained strictly for hot-reloading PEM cert+key files on atomic rename across **SMTP STARTTLS/SMTPS, IMAPS, LDAPS, Federation mTLS, optional HTTP mTLS (`PeerCertificate`)**, and simple direct single-box HTTPS — with zero embedded ACME client, zero vendored OpenSSL, and zero private `rustls` session-state pinning.
2. **Standardize the ~943 non-JMAP/non-DAV HTTP routes on OpenAPI 3.1 (`EdgeContract`).**
   - Keep protocol-native contracts where they fit: **JMAP (`RFC 8620`/`8621`)** for Mail/PIM sync, **CalDAV/CardDAV** for DAV, **UniFFI** for native shell FFI (`offline-core`, `guard-core`), and **JSON Schema** for WebSocket frames (`/rtc`, `/jmap/ws`).
   - Reject ConnectRPC/Protobuf (`connect-rust`/`buffa`, incompatible with HTTP `Range`, `multipart/form-data`, browser `EventSource` SSE, OIDC/SAML redirects, and RFC 9457 Problem Details), type-only exporters (`ts-rs`/`specta`/`typeshare`, omitting HTTP paths/methods/headers/status/errors), and `progenitor` (OpenAPI 3.0.x only).
3. **Author schema-first in TypeSpec (`@typespec/openapi3`) and enforce the 12-month compatibility window with `oasdiff`.**
   - Modular per-family TypeSpec sources compile to committed OpenAPI 3.1 JSON/YAML baselines alongside webmail's Node toolchain.
   - CI runs **`oasdiff`** against committed baselines to reject unannounced breaking wire changes and enforce the 12-month successor/deprecation window ([docs/design/2026-09-06-extension-api-longevity.md](../design/2026-09-06-extension-api-longevity.md)).
4. **Consume OpenAPI 3.1 in SvelteKit via `openapi-typescript` + `openapi-fetch` over `webmail/src/lib/http.ts`.**
   - `openapi-typescript` (MIT) emits zero-runtime TS types; `openapi-fetch` (MIT) injects Setjoin's existing `webmail/src/lib/http.ts` (`httpRequest()` DPoP proof recovery, 401/403 remediation, timeout `AbortSignal`, Problem Details) as its `fetch` transport.
   - Preserves existing wire formats for Electron, Tauri, HarmonyOS, and `offline-core` (`ureq`).
5. **Isolate contract binding strictly to `server/bins/setjoind` (zero OpenAPI proc-macros in domain crates) under a monotonic CI ratchet.**
   - **Ban OpenAPI proc-macros (`utoipa`/`aide`) from `crates/domains/*`, `crates/contracts`, and `crates/pg`** to protect 50-crate workspace compile times.
   - Generate plain `serde` edge DTOs (no proc-macros) strictly at the `server/bins/setjoind` HTTP edge (keeping raw `hyper`, without mandating a workspace-wide `axum` rewrite) and verify live handler conformance against the OpenAPI 3.1 spec in CI.
   - **Monotonic ratchet rollout:** Every new or modified non-JMAP/non-DAV route post-Go must ship with a TypeSpec → OpenAPI 3.1 contract (`oasdiff`-gated) and `openapi-fetch` consumer; existing families migrate incrementally (starting with high-drift admin consoles in `webmail/src/lib/admin/client.ts`) tracked by a CI coverage ratchet.

## Considered options

- **Delete `crates/tls` completely (require L4 proxy for SMTP/IMAP/LDAP/Federation):** Rejected. Adds fragile L4/STARTTLS proxy complexity for mail protocols and breaks `PeerCertificate` mTLS; a slim pure-`rustls` PEM hot-reload frontend is tiny and zero-maintenance once ACME and Go ticket interchange are gone.
- **ConnectRPC / Protobuf across the ~943 HTTP routes:** Rejected (`#523`). Breaks REST/Range/multipart/SSE/Problem Details/OIDC semantics, breaks native clients, and adds a pre-1.0 second Protobuf stack (`buffa`).
- **Code-first `utoipa`/`aide` proc-macros across the 22 domain crates:** Rejected (`#523`). Adds macro-expansion compile tax across 50 crates and invites silent wire drift without schema-first review.

## Consequences

- Removes vendored OpenSSL, DNS-01 provider SDKs, ACME state machines, and private `rustls` version pins from `server/` while preserving first-class TLS for mail protocols and DANE-EE key reuse via standard PEM files.
- Eliminates hand-written frontend/backend API drift incrementally without stalling other pillars or slowing Rust domain compilation.
