# Setjoin Edge API Contract (`contracts/edge/`)

Schema-first TypeSpec definitions that compile to the committed OpenAPI 3.1 baseline (`contracts/edge/openapi/edge.v1.yaml`) and drive deterministic code generation for:

- **Webmail TypeScript types:** `webmail/src/lib/edge/schema.d.ts` (consumed by `openapi-fetch` via `webmail/src/lib/edge/client.ts`).
- **Rust edge-only DTO crate:** `server/crates/edge-contract/src/generated.rs` (`setjoin-edge-contract`, plain `serde::Serialize`/`serde::Deserialize` structs/enums with zero OpenAPI proc-macros).

## Layout

- `main.tsp` — root service entry point (`SetjoinEdge`).
- `common/problem.tsp` — RFC 9457 `ProblemDetails` model and error response envelopes.
- `common/pagination.tsp` — shared cursor and offset pagination query/envelope models.
- `modules/health.tsp` — `/health`, `/healthz`, `/_gateway/healthz`, `/ready`.
- `modules/rules.tsp` — personal rules and [`POST /api/settings/rules/replay`](../../docs/ref/RULES.md#preview-a-personal-rule), sweeps, templates, admin rule configuration and forwarding, plus unsaved `POST /api/admin/rules/replay` and `POST /api/admin/dlp/replay`. See [preview fields and limits](../../docs/ref/RULES.md#preview-an-unsaved-policy).
- `modules/delivery.tsp` — `/api/messages/{emailId}/trace`.
- `modules/offline.tsp` — `/api/offline/size-estimate`, `/api/user/quota`, `/api/settings/view`.
- `modules/admin.tsp` — admin roles/permissions, Dengbao SoD mode, access reviews, and guest/profile management (`/api/admin/permissions`, `/api/admin/roles*`, `/api/admin/users/{id}/effective-permissions`, `/api/admin/dengbao/sod-mode`, `/api/admin/access-reviews*`, `/api/admin/guests*`, `/api/admin/guest-profiles*`, `/api/admin/guest-profile-domains`).
- `modules/auth.tsp` — authentication, session lifecycle, MFA reauth/possession, TOTP, push status, WebAuthn/passkeys, guest invite acceptance, and impersonation (`/auth/*`).
- `modules/drive.tsp` — Drive spaces, members, tree/nodes/changes, chunks, versions/history, Range/206 content & PDF preview (`/api/drive/versions/{id}/content`, `/api/drive/versions/{id}/preview`), branches, labels, locks, watches, activity, folder admins, ACL/governed access, Office launches, export, search, trash, audit, and as-of views (`/api/drive/*`).
- `modules/sharing.tsp` — end-user mailbox delegation and calendar sharing defaults (`/api/me/sharing*`).
- `modules/stage-b.tsp` — [optional PdfSet, sidecar administration and PST import operations](../../server/bins/setjoind/DOX.md#optional-http-services). All default OFF.
- `openapi/edge.v1.yaml` — committed OpenAPI 3.1.0 baseline emitted by `@typespec/openapi3`.
- `scripts/gen-rust-dtos.mjs` — deterministic OpenAPI 3.1 → plain `serde` Rust DTO generator.
- `approved-breaking.json` — explicit sunset waiver ledger for planned breaking changes.

## Exchange protocol report

[`GET /api/admin/exchange-protocols`](modules/admin.tsp) reports route selection in `enabled`. The optional `implementation` field describes the built-in mailbox provider on this listener. A missing or unrecognized value makes no claim about support. An enabled route without current probe evidence retains `health: "unknown"` regardless of its implementation.

| Route ID | `implementation` | Meaning |
| --- | --- | --- |
| `autodiscover` | `discovery-only` | Autodiscover publishes no EWS URL. |
| `autodiscover` | `discovery-with-ews` | Autodiscover publishes the EWS URL. |
| `ews` | `ews-subset` | EWS supports selected operations. It excludes `SendItem`. |
| `activesync`, `oab-v4` | `qualification-only` | Admitted requests return HTTP 501. |
| `mapi-http` | `mapi-no-support` | MAPI Connect and NSPI return `MAPI_E_NO_SUPPORT`. |

The report omits `implementation` for disabled routes, custom or unknown providers, and `drive-git`. It also omits the field for Autodiscover when discovery settings are missing or inconsistent.

## Unknown outcomes

An ordinary 503 response for administration, sharing, or authentication carries no recoverable operation ID. Guest invitation and reinvitation may return the delivery-unconfirmed JSON body alongside the Problem Details alternative. Refresh the relevant state before retrying. Only an operation that durably records a recoverable effect may declare an `X-Operation-ID` response header on its own envelope.

## Authoring & Compilation

```bash
cd contracts/edge
npm ci
npm run build
```

`npm run build` runs:
1. `npm run compile` — compiles `main.tsp` to `openapi/edge.v1.yaml` (OpenAPI 3.1.0).
2. `npm run gen:ts` — emits `webmail/src/lib/edge/schema.d.ts` via `openapi-typescript`.
3. `npm run gen:rust` — emits `server/crates/edge-contract/src/generated.rs` via `scripts/gen-rust-dtos.mjs`.

Verify zero drift against committed artifacts:

```bash
bash scripts/guards/check-edge-contract-drift.sh
```

## 12-Month Compatibility Window Policy (Suspended Pre-GA per ARCH-041)

Pre-GA breaking-change and 365-day sunset window enforcement (`EDGE_CONTRACT_ENFORCE_COMPAT_WINDOW=1`) is **suspended until first GA** per `ARCH-041` (`#757`), while OpenAPI `3.1.x` header validation, drift (`check-edge-contract-drift.sh`), OpenAPI proc-macro ban (`check-openapi-proc-macro-ban.sh`), and route coverage ratchet (`check-edge-contract-ratchet.sh`) remain strictly enforced.

Once first GA activates `EDGE_CONTRACT_ENFORCE_COMPAT_WINDOW=1`, all contracted HTTP edge APIs follow a **12-month compatibility window**:

- **Additive changes** (new endpoints, new optional request fields, new optional response fields, widened unions) are non-breaking and allowed at any time.
- **Breaking changes** (removed paths/methods, removed response properties, newly required request properties, narrowed enums, incompatible property types) are **blocked in CI** by `scripts/guards/check-edge-contract-breaking.sh` (`oasdiff breaking` + deterministic OpenAPI 3.1 diff checker).
- A breaking change may land **only** after a 12-month deprecation period recorded in `contracts/edge/approved-breaking.json` with:
  - `id`: unique waiver identifier (e.g., `EDGE-BREAK-2026-001`)
  - `change_key`: exact breaking change fingerprint reported by `check-edge-contract-breaking.py`
  - `deprecated_on`: `YYYY-MM-DD` date deprecation was announced
  - `sunset_after`: `YYYY-MM-DD` date at least 365 days after `deprecated_on`, and on or before today's UTC date when the breaking removal is merged
  - `issue`: tracking GitHub issue reference
  - `reason`: short operator/client migration rationale

## Coverage Ratchet & Proc-Macro Ban

- `scripts/guards/check-edge-contract-ratchet.sh` + `config/edge-contract-ratchet.json` enforce a monotonic coverage ratchet over non-JMAP/non-DAV HTTP routes in `server/crates/edge-contract/src/route_catalog.rs`: no new contractable route may land without an `EdgeContract` entry, and covered routes can never regress. The guard uses `rustc` to enumerate the same typed registrations as the server, including concrete paths at both mounts. Supply a reachable Git base to compare changes in admission and ownership.
- `scripts/guards/check-openapi-proc-macro-ban.sh` enforces that OpenAPI proc-macro crates (`utoipa`, `aide`, `poem-openapi`, `schemars`, etc.) never enter `server/crates/domains/*`, `server/crates/contracts/*`, or `server/crates/pg/*`.
