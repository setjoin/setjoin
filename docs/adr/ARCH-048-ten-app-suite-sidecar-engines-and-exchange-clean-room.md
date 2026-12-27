# ADR: ARCH-048 — Ten-App Suite, Sidecar Engines and Exchange Clean Room

- **Status:** Accepted
- **Date:** 2026-12-27
- **Authority:** `/grill-with-docs` session and the [Setjoin glossary](../../CONTEXT.md)

## Context

Adding PdfSet brings the suite to ten apps. The suite needs consistent names across languages and a way to compare external engines with [Setjoin's native Office slices](../../server/DOX.md#office-engine-slice-index) while retaining control of documents and versions. Exchange GA also needs a reproducible interoperability gate based on published specifications and observable client behavior.

## Decision

### 1. Brand and ten-app naming (Scheme B)

Use **setjoin** / **Setjoin** in English and **合集集** (*Hé Jí Jí*) in Chinese. The user chose 合集集 as a playful nod to Microsoft. 集合 is the historical form. Keep **setjoin.com** as the primary domain and freeze the identifier root `com.setjoin`, URN prefix `urn:setjoin:` and deep-link scheme `setjoin://`.

| English (`*Set`) | Formal Chinese (Scheme B) | Normal UI / Sidebar label |
| --- | --- | --- |
| `MailSet` | 合集邮件 | 邮件 |
| `WordSet` | 合集文档 | 文档 |
| `GridSet` | 合集表格 | 表格 |
| `SlideSet` | 合集演示 | 演示 |
| `PdfSet` | 合集 PDF | PDF |
| `NoteSet` | 合集笔记 | 笔记 |
| `DriveSet` | 合集云盘 | 云盘 |
| `MeetSet` | 合集会议 | 会议 |
| `MigrateSet` | 合集迁移 | 迁移 |
| `FlowSet` | 合集流程 | 流程 |

Use the two-character labels (or `PDF`) in the normal UI and sidebar. Pair each with a Microsoft Office/Fluent-style content graphic. Never use a single Hanzi as a logo.

### 2. PdfSet, Envelope Encryption and Delete-Protected Version

- **PdfSet** is the tenth app. P01 fails closed. Only `SafeEditable` allows edits. Downgrade signed, encrypted, scripted, XFA or object-stream (`/ObjStm`) PDFs to `ReadOnly`. Return `Rejected` when safe admission cannot be established.
- **Redaction** requires a successful `audit` of the proposed copy before saving. Require zero faux redactions. A visual cover over recoverable content fails the gate, as does a missing or inconclusive audit.
- **Envelope Encryption** wraps an already-signed PDF in an outer encryption layer. Never rewrite the signed bytes. Unwrapping restores the exact PDF and preserves signature validity.
- **Delete-Protected Version** is a per-version tag the owner or space admin can toggle. Apply `tag OR Legal Hold OR WORM` independently to each version. Removing one protection leaves the others in force. File deletion removes only unprotected versions. Retain protected versions and keep their strong SHA-256 references live for garbage collection in [`config/blob-reference-manifest.json`](../../config/blob-reference-manifest.json).

### 3. Single-mode Microsoft compatibility, hybrid architecture and gradient replacement

Use one Microsoft Compatibility core. Isolate quirks such as Excel's fictitious 1900 leap day in internal constants. Expose no dual-mode toggle. The Impeccable SvelteKit DOM shell owns the Ribbon, dialogs, comments, accessibility and a hidden CJK IME proxy.

- **Phase A** renders tiles in server sidecars and presents them in the SvelteKit DOM shell.
- **Phase B** moves the viewport to client-side Rust/WASM while retaining the DOM shell ([#1521](https://github.com/setjoin/setjoin/issues/1521)).

Compare each candidate against the corresponding self-built Office slice using Office 2024 LTSC as the oracle. Proceed in order from PdfSet (`pdfcraft`) → `wordcraft` → `deckcraft` → `gridcraft`.

**Graduation gate.** Freeze the engine revision and take ownership only when both thresholds hold for two consecutive months — Strict ≥ 98% (minimum cutoff) and upstream hits < 5%. Until then, continue comparative qualification.

### 4. Register all 20 `MIT OR Apache-2.0` dual-licensed `storytold` apps default-OFF

The [compile-time catalog](../../server/crates/domains/office/src/craft_sidecar_catalog.rs) binds each ID to `storytold/<id>`. Every registered app declares `license = "MIT OR Apache-2.0"` in `Cargo.toml` and ships both `LICENSE-MIT` and `LICENSE-APACHE`. Registration alone grants no runtime activation.

| Tier | Count | App IDs |
| --- | ---: | --- |
| `CoreOfficeEngine` | 4 | `pdfcraft`, `wordcraft`, `gridcraft`, `deckcraft` |
| `ThirdPartySidecar` | 15 | `photocraft`, `filmcraft`, `lightcraft`, `vectorcraft`, `effectcraft`, `cadcraft`, `figcraft`, `designcraft`, `soundcraft`, `texturecraft`, `anicraft`, `materialcraft`, `loopcraft`, `stencilcraft`, `fontcraft` |
| `OperatorDesktopOnly` | 1 | `boxcraft` (`sidecar_allowed_in_server: false`) |

Server engines must be isolated and headless. Exclude GUI (`egui`, `eframe`, `winit`), account (`artcraft-account`, `suite-account`), cloud and HTTP-server crates from their dependency graphs. Reject `Apache-2.0`-only and `AGPL-3.0-only` apps (including `tokencraft`); MIT dual licensing is required. Exclude non-app repositories `artcraft`, `autocraft`, `craft-launcher`, `craft-repo-status-app`, `artcraft-services`, `craft-wiki`, `craft-skills`, `craft-pr-review-tool` and `craft-libs`, including its account and cloud crates.

### 5. Exchange clean-room GA exit gate

**Never decompile Microsoft Exchange `.NET` DLLs.** Implement from Microsoft Open Specifications `[MS-OXDSCLI]`, `[MS-OXCMAPIHTTP]`, `[MS-OXCROPS]`, `[MS-OXNSPI]`, `[MS-OXOAB]`, `[MS-ASCMD]`, `[MS-ASWBXML]` and `[MS-OXWSCORE]`. Verify observable behavior through black-box interoperability in the [ARCH-047 reference lab](ARCH-047-meet-semantic-recording-and-qualification-boundaries.md).

Record results for **four clients × seven live journeys**. Outlook 2024 LTSC (Windows), Android Outlook and iOS Outlook must pass every journey. Run iOS Mail as the non-blocking compatibility probe and report its outcomes separately.

1. Discover the service through Autodiscover and sign in.
2. Send and retrieve attachments and find messages through search.
3. Send from a shared mailbox, revoke access and verify further sends are denied.
4. Schedule a calendar meeting, cancel it and verify attendee updates.
5. Work offline, restart and verify cached state and synchronization after reconnect.
6. Disable the account in Active Directory and verify revocation across all protocols.
7. Run a controlled migration and recover new mail after cutover. Reconcile messages with **zero loss and zero duplicates**.

V1 excludes public folders ([#990](https://github.com/setjoin/setjoin/issues/990)), Hybrid deployments, database availability groups (DAG) and Exchange PowerShell cmdlets.

## Relationship to prior ADRs

[ARCH-046](ARCH-046-drive-office-branches-and-post-ga-git-spaces.md) retains Drive's lock and branch authority. PdfSet expands the nine-app scope described in [ARCH-047](ARCH-047-meet-semantic-recording-and-qualification-boundaries.md) while preserving its separation of optional workloads from Core GA and of reference lab evidence from customer acceptance.

## Consequences

Engine qualification, graduation and rollout remain separate decisions. Catalog validation checks declared metadata. Qualifying an engine still requires checking its actual dependencies and behavior. Exchange release evidence must distinguish required client passes, probe results and customer sign-off.
