# ADR: ARCH-034 — Two-Tier Search Architecture (PostgreSQL authority + embedded MIT `tantivy` peripheral) and deterministic eDiscovery completeness

- **Status:** Accepted & Implemented (post-Go target architecture; landed in Wave 3, PR `#615`; builds on [ARCH-037](ARCH-037-setjoind-modular-monolith-topology.md), [ARCH-038](ARCH-038-unconditional-force-rls-capability-tx-two-layer-authz.md), and [ARCH-033](ARCH-033-durable-workqueue-wakeup-bells-and-blob-mark-sweep-gc.md); informed by [search/eDiscovery research](../research/2026-11-22-search-ediscovery-indexing.md))
- **Date:** 2026-11-22
- **Authority:** Wayfinder map [setjoin/setjoin#520](https://github.com/setjoin/setjoin/issues/520), resolved in [setjoin/setjoin#530](https://github.com/setjoin/setjoin/issues/530)

## Context

Setjoin's prior search spanned `'simple'` `tsvector` GIN indexes on Mail and Chat (which treat contiguous CJK sentences as a single token), `pg_trgm` `ILIKE` on Chat (which cannot use GIN trigram indexes for 1–2 char CJK terms), and unindexed sequential scans on Drive node names, attachment content, Drive file contents, `chat_message_revisions`, and pending `scheduled_actions`. Primary-source evaluation ([docs/research/2026-11-22-search-ediscovery-indexing.md](../research/2026-11-22-search-ediscovery-indexing.md), `#522`) disqualified ParadeDB `pg_search` (AGPL-3.0, Enterprise-gated physical WAL replication, `shared_preload_libraries` / 信创 incompatibility, prior reverted attempt), Quickwit (≥8 GB RAM / 120 GB disk / no updates), Meilisearch daemon (extra LMDB daemon + `.dump` upgrade friction on an 8 GB single-VPS floor), and `PGroonga` (LGPL-2.1, crash-safer/WAL caveats).

## Decision

1. **Adopt a Two-Tier `SearchEngine` architecture.**
   - **Tier 1 (PostgreSQL baseline — always available, 信创-safe, eDiscovery fallback):** PostgreSQL remains the sole authority for ACLs, legal holds, and audit. Close the 1–2 char CJK `pg_trgm` blind spot with optional `pg_bigm` (PostgreSQL License, PG 17/18, no `shared_preload_libraries`) where installed, degrading cleanly to built-in `tsvector` + `ILIKE` on extension-restricted or 信创 engines.
   - **Tier 2 (Embedded Rust `tantivy` — MIT, `WorkQueue`-fed, strictly rebuildable peripheral):** Run `tantivy` in-process inside `setjoind` (zero external daemon) with a bounded `IndexWriter` heap (`32–50 MB`) and OS page-cache `MmapDirectory`, fitting cleanly inside the 4 CPU / 8 GB VPS floor. Pin the exact version only after passing `cargo deny check` (`unmaintained`/`unsound = "all"`).
2. **CJK + multilingual tokenization with strict `deny.toml` licence discipline.**
   - Combine **`jieba-rs` (`MIT`)** for Chinese + **`lindera` (`ipadic` `MIT` + `ko-dic` `MIT`/`Apache-2.0`)** for Japanese/Korean + Unicode/English folding, **explicitly banning `lindera-cc-cedict` (`CC-BY-SA-4.0`)**.
   - Pair with a pure-MIT **bigram / identifier n-gram field** (`NgramTokenizer`) so 1–2 char Han queries (`"发票"`, `"合同"`), email addresses, and filenames achieve 100% exact substring recall.
3. **Bounded pure-Rust extraction deduplicated by `blob_sha256` / `content_sha256`.**
   - Feed indexing asynchronously from `WorkQueue` ([ARCH-033](ARCH-033-durable-workqueue-wakeup-bells-and-blob-mark-sweep-gc.md)) covering Mail (headers/body/attachments), Chat (`chat_messages`, `chat_message_revisions`, attachments, pending `scheduled_actions` for eDiscovery), and Drive (node names + `drive_file_versions` text).
   - Use only `deny.toml`-compatible pure-Rust extractors (`setjoin-mime`, `calamine` MIT, `quick-xml` + `zip` MIT for OOXML/ODF, `lopdf`/`pdf-extract` MIT — no GPL `poppler`, no JVM Tika) with strict per-file byte/page/CPU bounds. **OCR is explicitly out of scope** for core search v1.
   - Cache extracted text once per unique `blob_sha256`/`content_sha256` with an explicit **`extraction_status`** (`extracted` | `encrypted` | `unsupported` | `truncated_limit` | `failed`). Still index filenames/headers when extraction fails, and report unextractable/truncated item counts and reasons honestly in eDiscovery results.
4. **PostgreSQL-enforced ACLs, deterministic eDiscovery completeness, and lawful-purge eviction.**
   - **Zero ACL trust in `tantivy`:** Coarse scope keys (`mailbox_id`, `channel_id`, `space_id`) prune candidates only; **every returned candidate ID must be hydrated and re-authorized inside PostgreSQL** (`MailboxTx`/`UserTx` `FORCE RLS`, `GUEST_HISTORY_FLOOR`, `drive_runtime_capability_sources_set`, `AdminReadTx` for eDiscovery) before returning rows or snippets.
   - **Deterministic eDiscovery completeness:** Move eDiscovery searches off the process-local 2 h worker onto `WorkQueue`. Track a monotonic `indexed_outbox_seq` watermark in Postgres: eDiscovery unions `tantivy` hits with a **PostgreSQL tail scan over rows `> indexed_outbox_seq`**, automatically falling back to a full Tier-1 Postgres scan when the index is `rebuilding` or `degraded`, and records the engine/watermark in the search audit record.
   - **Soft-delete vs. lawful purge:** Tag `tantivy` documents with `visibility_state` (`live` vs. `compliance_only`, always re-checked in Postgres) so soft-deleted/held items remain searchable by `AdminReadTx` eDiscovery without leaking into user search. On lawful compliance purge (`destroyedElems`), issue `delete_term` + scheduled segment compaction (plus `mailctl search rebuild`/`verify`) and govern extracted-text cache cleanup under [ARCH-033](ARCH-033-durable-workqueue-wakeup-bells-and-blob-mark-sweep-gc.md) Mark-and-Sweep GC.
5. **Single-VPS vs. Multi-Node HA topology and zero-downtime rebuilds.**
   - Expose search behind one narrow **`SearchEngine` interface**: in-process local SSD `MmapDirectory` (`IndexWriter` in `workers`, `IndexReader` in `http`) on single-node `--subsystems=all`; single-writer leader holding a Postgres `SKIP LOCKED` search lease reached by stateless `http` nodes via an internal RPC adapter on multi-node HA (never concurrent multi-writer NFS; stateless nodes fall back to Tier-1 Postgres if the search leader is unreachable).
   - Treat the index directory as a strictly rebuildable derived cache excluded from transactional `pg_dump`. Use epoch-versioned directories (`index-v<N>`) so incompatible `tantivy` format upgrades rebuild cleanly in the background while Tier-1 continues serving.

## Considered options

- **ParadeDB `pg_search`:** Rejected (AGPL-3.0, Enterprise-gated physical HA replication, `shared_preload_libraries`/信创 incompatibility, prior reverted attempt).
- **Quickwit or Meilisearch sidecar daemon:** Rejected (Quickwit exceeds the 8 GB VPS floor and lacks document updates; Meilisearch adds another LMDB daemon and `.dump` upgrade friction).
- **`PGroonga`:** Rejected (LGPL-2.1 Groonga, custom `pgrn.*` files, crash-safer/WAL write penalties, 信创 incompatibility).
- **OCR in core search v1:** Deferred (heavy native/CPU dependencies outside single-VPS budget; honest `extraction_status` reporting handles unextractable scans transparently).

## Consequences

- Closes Setjoin's CJK 1–2 char recall gap and adds attachment, Drive content, and full Chat eDiscovery indexing without introducing any external daemon or AGPL/LGPL/CC-BY-SA licence risk.
- Preserves PostgreSQL as the sole authority for security, backup/restore, and legal-hold completeness.
- Adds `tantivy` + pure-Rust extractors behind `cargo deny check` gating and a `WorkQueue` consumer under `WorkerSupervisor` ([ARCH-033](ARCH-033-durable-workqueue-wakeup-bells-and-blob-mark-sweep-gc.md)).
