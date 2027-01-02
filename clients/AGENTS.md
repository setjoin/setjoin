# clients/ — AGENTS.md

Owns Electron desktop shell and shared client Rust crates; webmail remains the single UI. Keep native modules engine-agnostic; current Desktop contract owns N-API versus optional sidecar status. `guard-core` is security-only; `offline-core` is app-agnostic; JS never receives keys. Bridge v2 opens mail through the managed v3 schema. Preserve ambiguous encrypted bytes pending review. Native mail cache work shares the Webmail SyncCoordinator and observes OS link cost for device policy. Native separation/SQL allowlists cannot rely on renderer checks. ABI changes update affected bindings/versions. Preserve Electron fuses, origin-validated IPC, session lockdown and patch cadence. Office local-open remains gated: IDs not paths, main revalidation, allowlisted editors, shell:false, no tokens. Read affected ARCH-012/013/014/015 and platform contracts.

A wiped vault stays locked. The desktop bridge may report its wipe status without returning the guard or permitting re-enrolment. See [capability-session](DOX.md#capability-session-clientsrustcapability-session).

## A01 offline read

[A01 body eviction](DOX.md#a01) keeps the owner, account and message download timestamp through restart. Clear the payload and inline references atomically with the metadata change. Only a newer download can restore a cleared body.

## A02 offline send

[A02 recovery](DOX.md#a02) skips live operation markers across cores and processes. Keep SQLite transactions and core locks out of transport calls. Remove a marker only under an immediate write transaction. Unwinding releases the OS lock and leaves cleanup to recovery. An abandoned submission becomes `unconfirmed` and must never auto-resend.

[Draft and outbox sessions](rust/offline-core/src/a02.rs) on one core share an unlocked owner lifetime. Lock, owner wipe or account replacement retires old editors. Recheck the original operation inside the transaction after each network call. A late submission result may settle only that operation, without returning mail to a retired editor. [SQLCipher tests](rust/offline-core/tests/a02_offline_send.rs) use a synthetic recipient and do not establish hosted delivery or Outlook parity.

## DOX sections

- [Purpose](DOX.md#purpose)
- [Ownership](DOX.md#ownership)
  - [Office local-open boundary (default OFF)](DOX.md#office-local-open-boundary-default-off)
  - [Offline Office recovery](DOX.md#offline-office-recovery) stays in main. Keep verified edits across failed uploads and normal quit. Purge on confirmed revocation and require a matching operation receipt for settlement.
- [Local Contracts](DOX.md#local-contracts)
  - [Rust workspace](DOX.md#rust-workspace)
  - [FFI contract (the shared crate ABI)](DOX.md#ffi-contract-the-shared-crate-abi)
  - [Key files](DOX.md#key-files)
- [Features / Capabilities](DOX.md#features--capabilities)
  - [Desktop — Electron (Chromium), the sole desktop shell (`clients/desktop/electron/`)](DOX.md#desktop--electron-chromium-the-sole-desktop-shell-clientsdesktopelectron)
    - [Drive roots](DOX.md#drive-roots) for Windows
    - [Electron security hardening (decided 2026-06-23 — ARCH-013 decision 4)](DOX.md#electron-security-hardening-decided-2026-06-23--arch-013-decision-4)
  - [Shared Rust Crates](DOX.md#shared-rust-crates)
    - [`capability-session` (`clients/rust/capability-session/`)](DOX.md#capability-session-clientsrustcapability-session)
    - [`guard-core` (`clients/rust/guard-core/`)](DOX.md#guard-core-clientsrustguard-core)
    - [`offline-core` (`clients/rust/offline-core/`) — app-agnostic offline substrate (offline #1a, created)](DOX.md#offline-core-clientsrustoffline-core--app-agnostic-offline-substrate-offline-1a-created)
    - [`setjoin-agent` (`clients/rust/setjoin-agent/`) — Agent Access CLI, `mcp-stdio` bridge & `SKILL.md`](DOX.md#setjoin-agent-clientsrustsetjoin-agent--agent-access-cli-mcp-stdio-bridge--skillmd) and local browser completion
    - [`mail-core` — REMOVED (C2)](DOX.md#mail-core--removed-c2)
- [Work Guidance](DOX.md#work-guidance)
- [Verification](DOX.md#verification)
- [ENG-REVIEW OPTIMIZATIONS (2026-06-23)](DOX.md#eng-review-optimizations-2026-06-23)
- [Child DOX Index](DOX.md#child-dox-index)
