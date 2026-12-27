# ADR: ARCH-046 — Drive Office Branches and Post-GA Git Repository Spaces

- **Status:** Accepted product architecture direction
- **Date:** 2026-12-25
- **Authority:** Domain-modeling grill session (`Refs #948`); canonical vocabulary in [`CONTEXT.md`](../../CONTEXT.md); consistent with [ARCH-020](ARCH-020-drive-effective-access-module.md), [DES-009](DES-009-chat-bound-drive-space-governance.md), and the native Office engine ownership direction (`ARCH-043`, tracked outside this baseline commit — see [`server/DOX.md`](../../server/DOX.md))

## Context

Drive already implements per-file Git-like version trees, soft/hard checkout locks, conflict auto-branching (`public.drive_file_branches`, `public.drive_file_locks`), and four explicit branch-resolution verbs in [`sql/reducers/drive_file_put_version.sql`](../../sql/reducers/drive_file_put_version.sql) and [`sql/reducers/drive_branch_resolve.sql`](../../sql/reducers/drive_branch_resolve.sql). As native Office handoff (`P02`) arrives and engineers consider dogfooding Setjoin Drive for native `git` repositories (including Setjoin's own source repository), two structural questions must be settled cleanly:

1. Should Office conflict handling invent a parallel sibling-file "conflict copy" mechanism, or reuse Drive's existing lock and branch authority directly?
2. Should ordinary ACL-governed Drive spaces also serve native `git clone` / `git push`, or should Git repositories be a distinct space mode deferred post-GA?

Because Git commit hashes bind an entire repository tree, native Git cannot honor per-subfolder ACLs without breaking commit integrity or leaking unauthorized objects.

## Decision

1. **`Office Space` retains per-file version trees and auto-branching (`public.drive_file_branches`).**
   - `P02` native Office handoff reuses Drive's existing lock and branch authority directly via [`sql/reducers/drive_file_put_version.sql`](../../sql/reducers/drive_file_put_version.sql) and [`sql/reducers/drive_branch_resolve.sql`](../../sql/reducers/drive_branch_resolve.sql). Concurrent edits and saves against another user's soft lock auto-branch rather than overwriting head or rejecting work.
   - Branch resolution uses the existing four verbs: `ff`, `adopt`, `keep_both`, and `discard`.
   - Do **not** invent a parallel sibling-file conflict copy store. Sibling files appear only via explicit `keep_both` resolution or when projecting to non-branch external desktop/OneDrive folder mirrors.
   - Keep `public.office_wopi_locks` opaque-lock isolation fenced behind shared transaction-level lock enforcement. Do not merge sensitive protocol lock strings (`opaque_lock_value`) into user-readable `public.drive_file_locks`.

2. **Defer `Git Repository Space` post-GA as a distinct space mode.**
   - Support for native `git` CLI (`git clone` / `git push`, usable for dogfooding Setjoin's own repository) is deferred post-GA as a separate space mode governed strictly by **space-level permissions** (no per-subfolder ACLs, avoiding mathematically impossible tree-hash breaks).
   - Reuse the existing SHA-256 SeaweedFS content-addressed blob store.
   - Expose **Git Smart HTTP v2** with **Partial Clone (`--filter=blob:none`)**.
   - Explicitly exclude Git LFS and GitHub-proprietary `gh` CLI emulation; agent and CI automation uses `setjoin-agent` CLI / MCP ([ARCH-039](ARCH-039-agent-access-door.md)).

## Relationship to prior ADRs

- **[ARCH-020](ARCH-020-drive-effective-access-module.md):** Preserved intact. Ordinary `Office Space` nodes continue to resolve access through the single PostgreSQL effective-access module; future `Git Repository Space` avoids per-node ACL semantics by scoping access strictly at the space boundary.
- **[DES-009](DES-009-chat-bound-drive-space-governance.md):** Preserved intact. Chat- and meeting-bound Drive spaces remain immutable, hidden from `/drive`, and governed strictly by derived channel/attendance facts.
- **`ARCH-043` direction (native Office engine ownership):** Consistent; native Office handoff builds on Drive's lock/branch substrate rather than duplicating version/conflict logic per editor. (`ARCH-043` is not yet merged into this repository baseline.)

## Consequences

- `P02` native Office handoff requires zero new conflict-copy tables and inherits Drive's existing audit, quota, anti-oracle chunk proofs, and `BZ175` bound-space immutability guards.
- Opaque WOPI lock secrets never leak to ordinary Drive lock readers.
- Post-GA native Git support keeps Core GA focused while guaranteeing a clean cryptographic boundary once shipped.
