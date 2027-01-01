# setjoin-edge-contract — DOX

## Purpose

The crate owns plain `serde` DTOs for the [ERP reducers](#erp-reducer-contracts) and DTOs generated from `contracts/edge/openapi/edge.v1.yaml` (authored in TypeSpec under `contracts/edge/`). `routes` also owns the native HTTP registrations, segment and method matching, public mount selection, and gateway middleware metadata. Each limited registration selects a member of the closed `RouteLimit` enum. The gateway exhaustively maps these values to budgets. The gateway verifies all archived registration and middleware rows against the compiled catalog, including listener ownership, nested muxes, session requirements and explicit routes with no limiter.

## Local contracts

- `route_catalog.rs` groups native registrations by listener, router, mount, target and middleware. Add each method and pattern there, including operations outside OpenAPI. `routes::match_route` resolves the public listener. Direct auth requests use the same resolver with only their own registrations. The public gateway owns shared probes and discovery. Auth's direct reload operation stays private.
- Split URI segments before decoding percent escapes. A literal `/api/` mounts the API. Dual registrations also accept the root spelling. Concrete operations outrank their structural fallback. Explicit HEAD outranks implicit GET handling, followed by wildcard methods.
- `match_mux` and `allow_header` use the same router selection. The gateway checks app authentication and entitlement before resolving inner Chat, Drive or Meet errors. Allow values are sorted, include HEAD for GET and omit wildcard methods. A wildcard or an unknown path yields no Allow header.
- [Auth](../../bins/auth/DOX.md) owns concrete GET routes for `/auth/oidc/providers`, `/auth/oidc/link/complete` and `/auth/saml/{idp}/link/complete`. The Auth listener and the combined listener resolve the same operations. Only GET may complete a link.
- ARCH-042 §2 removed all client ingestion endpoints and their upload budget.
  Keep the [catalog regression](src/routes.rs) and [live dispatcher tests](../../bins/setjoind/tests/f16_dispatch.rs)
  aligned. Unregistered paths must stay absent from method and Allow resolution.
- #778 removes all eleven public `/admin/system/upgrades` operations.
  The [operator backup dispatcher](../domains/platform/DOX.md#operator-backup-evidence-778)
  is private to the setup-control Unix socket. Neither surface participates
  in Edge method or Allow resolution. Keep the seven authenticated 410
  responses and singular `/admin/system/upgrade/status` history read.
  `GET` and implicit `HEAD /api/admin/system/version` are read-only.
  Client update and deploy routes retain their own gates.
- The [Exchange protocol report](../../bins/setjoind/DOX.md#exchange-http) uses the F06 API-only GET registration with session and Admin budget. The host refuses implicit HEAD and all other methods.
  `ExchangeProtocolStatus.implementation` is an `Option<ExchangeProtocolImplementation>`. Serde omits `None`. The [implementation values](../../../contracts/edge/README.md#exchange-protocol-report) describe the listener's built-in mailbox provider independently of `health`.
- Native rule previews use `Scope::Endpoint` on the API mount. Both Admin previews require the Admin budget and a session. The personal preview requires a session.
- [Optional HTTP services](../../bins/setjoind/DOX.md#optional-http-services) use API-only endpoints with a session. F05 PST import and F08 sidecar administration require the Admin budget. F14 PdfSet requires the PDF entitlement. Registration alone enables none of them.
- Host tests resolve each generated operation and check listener ownership, distinct patterns, session requirements and rate limits. The API namespace and coverage guards compile this same registration source. `setjoind` refuses a nonempty `GATEWAY_ROUTE_INVENTORY`.
- `#![forbid(unsafe_code)]`.
- Generated DTOs use plain `serde::Serialize` / `serde::Deserialize`. The crate has **zero** OpenAPI proc-macro crates (`utoipa`, `aide`, `poem-openapi`, `schemars`, etc.), enforced by `scripts/guards/check-openapi-proc-macro-ban.sh`.
- Zero database, SQL, I/O, or credential dependencies; never imports any `crates/domains/*` or `crates/pg` crate.
- `scripts/guards/check-rust-family-isolation.py` rejects transitive normal dependencies on domain crates, `setjoin-pg`, `hyper`, `http-body`, `tokio`, `tokio-postgres`, and `sqlx`. It checks all crate features, including those enabled by workspace consumers. Dependencies follow one compilation target until a proc macro switches its dependency tree to a compiler host. Host triples come from the installed toolchain's compiler distribution manifest or the running compiler's host triple on a standalone installation.
- Run `npm run build` in `contracts/edge/` to regenerate `src/generated.rs`. Cargo compiles this module directly. The drift guard checks the file byte for byte. All-uppercase enum values get Rust-style variant names and retain their exact JSON spelling through Serde. The generator rejects colliding variant names.
- The [Rust generator](../../../contracts/edge/scripts/gen-rust-dtos.mjs) emits the [wire macros and Serde hooks](src/wire.rs) for #2120. Named structs require JSON objects. String enums require JSON strings. `ReadyVerdict` accepts only `"ok"`. Serialization rejects nonfinite `RuleConditionValue::Float64` values.
- Rule action parameters, template bindings, guest app entitlements, and extra view preferences reject duplicate decoded keys. The generator takes reserved keys from the wire names in `Offline.ViewPreferences.properties`. Extra preferences cannot overwrite those keys on output. Generation fails when a custom hook loses its schema or field.
- Named unions of schema references, reference arrays and scalar primitives generate untagged Rust enums. Both `Float32` and `Float64` suppress transitive Eq derivation, reject nonfinite values on output and retain their native precision. Ordinary `number` fields, array items and map values use `serde_json::Value`. Family 9 uses the recursive condition program union and rejects extra keys on leaf and group objects. Optional non-null fields in its write DTOs reject JSON null while preserving omission.
- Family 9 dispatch uses the native rule registrations, including the personal rule preview and both admin policy replay operations. A unit test verifies all 24 method and path pairs against the generated catalog.

## ERP reducer contracts

[`src/erp_api_contract.rs`](src/erp_api_contract.rs) defines the canonical
`serde` request and response DTOs for the [V030–V034 SQL reducers](../../../sql/erp.DOX.md)
granted to `setjoin_app`. Each of the 44 reducers has exactly one entry in
`ERP_API_CONTRACTS`. Request fields mirror all 222 SQL parameters in order,
dropping the `p_` prefix. Each `ReducerRequest` binds its response type to
the SQL result. Every entry defaults to OFF (`default_enabled: false`).
The module defines no HTTP endpoints and performs no dispatch.

`decimal_id`, `optional_id` and `Id` encode and decode PostgreSQL `bigint` IDs
as canonical decimal strings in the positive signed `i64` range
(`1` through `9223372036854775807`). They reject JSON numbers, signs,
leading zeros, zero and overflow. The host binds the actor, checks tenant
and company against authenticated scope and enters `CompanyTx`.

Tenant bootstrap (`erp_company_create`) precedes `CompanyTx` entry and explicitly rejects an active `CompanyTx`.

## Stage B envelope

[`envelope::validate`](src/envelope.rs) requires an independent live grant for
the operation and exactly one JSON object of at most 64 KiB. Its only fields
are integer `schemaVersion` (1), `tenantId`, `ownerId`, `resourceId`, `generation`
and `payload`. The four scope values must match the grant as unescaped positive
decimal strings in the signed 64-bit range. The payload is nonblank opaque text
of at most 32 KiB after UTF-8 decoding. Reject duplicate or unknown fields and
any disagreement between the grant, wire and supported version. Never retry a
denial with an older decoder. This module registers no routes.

## Verification

- In `contracts/edge/`, run `node --test scripts/gen-rust-dtos.test.mjs` to check regeneration and rejection of incompatible schemas.
- `cargo test --locked -p setjoin-edge-contract`
- `cargo test --locked -p setjoind --lib routes::`
- `cargo test --locked -p setjoind --test suite_misc route_ownership::`
- `bash scripts/guards/check-api-namespace.sh`
- `bash scripts/guards/check-edge-contract-drift.sh`
- `bash scripts/guards/check-edge-contract-ratchet.sh`
- `bash scripts/guards/check-openapi-proc-macro-ban.sh`
- `python3 scripts/guards/check-rust-family-isolation.py`

## HTTP errors and path bytes (#760)

The generated `ProblemDetails` type is the schema for the [HTTP problem
builder](../http-wire/DOX.md#errors-and-json-output). `routes::unescape_percent`
decodes path bytes without interpreting plus signs as spaces. The wire layer
validates text and reuses this decoder. Routing stays independent of Hyper.
