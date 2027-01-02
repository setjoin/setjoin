#![forbid(unsafe_code)]
//! Foundation two-tier search crate (`setjoin-search`, Wave 3.1 / #556).
//!
//! Provides:
//! - Object-safe [`SearchEngine`] and [`SearchIndexer`] trait seams.
//! - 100% permissive pure-MIT Tantivy tokenizers (`zh_jieba`, `cjk_bigram`, `ident_exact`)
//!   with lazy `OnceLock<Arc<_>>` dictionary loading (zero startup/RAM cost for Tier-1-only).
//! - Embedded [`TantivySearchEngine`] with `<= 50 MB` writer heap cap, atomic `(reader, generation)`
//!   swap, S/MIME `V029` C7 encryption boundary, and single-deadline `Semaphore(4)` + `250ms`
//!   timeout + `catch_unwind`.
//! - Optional `pg_bigm` [`Tier1PgSearchEngine`] baseline and mandatory PG re-authorization
//!   helpers (`reauthorize_mail_candidates`, `reauthorize_chat_candidates`,
//!   `reauthorize_drive_candidates`) + bounded overfetch pagination (`<= 1500` candidates).

pub mod chat_message_followup;
pub mod config;
pub mod ediscovery;
pub mod exchange_mailbox_query;
pub mod exchange_search_facade;
pub mod extract;
pub mod ha_rpc;
pub mod kql_exchange;
pub mod model;
pub mod pipeline;
pub mod reauth;
pub mod scoped_hits;
pub mod tantivy_engine;
pub mod tier1_pg;
pub mod tokenizers;
pub mod two_tier;

pub use config::{
    clamp_writer_heap_bytes, generate_cursor_secret, SearchConfig, DEFAULT_INDEX_DIR,
    DEFAULT_MAX_CONCURRENT_SEARCHES, DEFAULT_QUERY_TIMEOUT, DEFAULT_WRITER_HEAP_BYTES,
    MAX_DOC_BODY_BYTES, MAX_INFLIGHT_BYTES, MAX_INFLIGHT_DOCS, MAX_WRITER_HEAP_BYTES,
    MIN_WRITER_HEAP_BYTES,
};
pub use ediscovery::{
    EdiscoveryProvenance, EdiscoverySearchExecutor, ExtractionStatusSummary, KqlCompiler,
    SearchEdiscoveryPayload, SearchPurgeEvictPayload, WORK_KIND_SEARCH_EDISCOVERY,
    WORK_KIND_SEARCH_PURGE_EVICT,
};
pub use extract::{
    decode_text_bytes, extract_bytes, extract_html_text, truncate_utf8_owned, ExtractionResult,
    ExtractionStatus, ExtractionStoragePlane, EXTRACTOR_VERSION, MAX_EXTRACTED_TEXT_BYTES,
    MAX_EXTRACT_INPUT_BYTES, MAX_ZIP_COMPRESSION_RATIO, MAX_ZIP_DECOMPRESSED_BYTES,
    MAX_ZIP_ENTRIES,
};
pub use ha_rpc::{
    current_search_leader, heartbeat_search_leader, release_search_leader, sign_rpc_request,
    try_acquire_search_leader, verify_rpc_request, DbLeaderResolver, LeaderAcquireResult,
    LeaderLeaseState, LeaderResolver, RemoteSearchEngine, RpcAuthError, RpcCandidateRequest,
    RpcCandidateResponse, RpcHealthResponse, StaticLeaderResolver, HEADER_SEARCH_SIG,
    HEADER_SEARCH_TS, INTERNAL_SEARCH_CANDIDATES_PATH, INTERNAL_SEARCH_HEALTH_PATH,
    MAX_RPC_BODY_BYTES, MAX_RPC_CLOCK_SKEW_SECS,
};
pub use model::{
    BoxFuture, CandidateBatch, CandidateQuery, CursorBinding, DocCorpus, DocumentKey, EngineHealth,
    IndexDocument, NormalizedQuery, OpaqueCursor, PurgeCompactionReport, QueryValidationError,
    ScopeHint, SearchEngine, SearchError, SearchIndexer, SearchTier, SearchVisibility,
    MAX_CANDIDATE_LIMIT, MAX_CURSOR_OFFSET, MAX_CURSOR_TOKEN_BYTES, MAX_QUERY_BYTES,
    MAX_QUERY_TERMS, MAX_SCOPE_IDS,
};
pub use pipeline::{
    chat_revision_doc_id, enqueue_outbox, ensure_search_watermarks_initialized,
    has_unprocessed_outbox_rows, normalize_blob_object_key, scheduled_action_doc_id,
    unprocessed_counts_by_corpus, ContentExtractionService, ContentExtractor,
    DefaultContentExtractor, ExtractCacheOutcome, ExtractionSingleFlight, IndexBatchSummary,
    ObjectByteReader, SearchExtractPayload, SearchIndexBatchPayload, SearchIndexPipeline,
    SearchPipelineDb, SingleFlightGuard, DEFAULT_INDEX_BATCH_LIMIT, WORK_KIND_SEARCH_EXTRACT,
    WORK_KIND_SEARCH_INDEX_BATCH,
};
pub use reauth::{
    execute_overfetch_page, overfetch_limit, reauthorize_admin_chat_candidates,
    reauthorize_admin_drive_candidates, reauthorize_admin_mail_candidates,
    reauthorize_chat_candidates, reauthorize_drive_candidates, reauthorize_mail_candidates,
    AdminChatReauthFilter, AdminDriveReauthFilter, AdminMailReauthFilter, AuthorizedAdminChatHit,
    AuthorizedAdminDriveHit, AuthorizedAdminMailHit, AuthorizedChatHit, AuthorizedDriveHit,
    AuthorizedMailHit, AuthorizedPage, MailReauthFilter, MAX_OVERFETCH_CANDIDATES,
    MAX_OVERFETCH_ROUNDS,
};
pub use tantivy_engine::{
    schema_hash, EpochInspectStats, EpochManifest, StagingEpoch, TantivySearchEngine,
};
pub use tier1_pg::{
    escape_like_pattern, probe_pg_capabilities_client, probe_pg_capabilities_pool,
    tier1_chat_candidates, tier1_drive_candidates, tier1_mail_candidates, PgSearchCapabilities,
    Tier1PgSearchEngine, Tier1Resolver,
};
pub use tokenizers::{
    is_cjk_char, is_jieba_initialized, register_tokenizers, CjkBigramTokenizer,
    IdentExactTokenizer, ZhJiebaTokenizer, CJK_BIGRAM_TOKENIZER, IDENT_EXACT_TOKENIZER,
    ZH_JIEBA_TOKENIZER,
};
pub use two_tier::{
    AlwaysFresh, FreshnessFence, LeaderLeaseGate, SearchRuntime, SnapshotFreshnessFence,
    TwoTierSearchEngine, WatermarkSnapshot,
};

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::Timestamp;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tempfile::TempDir;

    /// PostgreSQL `TIMESTAMPTZ` and `DocumentKey::encode_doc_key` store microsecond precision.
    fn now_micros() -> Timestamp {
        let now = Timestamp::now();
        Timestamp::from_microsecond(now.as_microsecond()).unwrap_or(now)
    }

    fn mail_doc(
        mailbox_id: i64,
        id: i64,
        subject: &str,
        body: Option<&str>,
        headers: Vec<&str>,
        identifiers: Vec<&str>,
        crypto_sealed: bool,
    ) -> IndexDocument {
        IndexDocument {
            key: DocumentKey::Mail {
                mailbox_id,
                id,
                received_at: now_micros(),
            },
            visibility: SearchVisibility::Live,
            title: subject.to_owned(),
            body: body.map(str::to_owned),
            headers: headers.into_iter().map(str::to_owned).collect(),
            identifiers: identifiers.into_iter().map(str::to_owned).collect(),
            sort_i64: id,
            sort_name: subject.to_owned(),
            crypto_sealed,
        }
    }

    fn mail_query(mailbox_id: i64, raw: &str) -> CandidateQuery {
        CandidateQuery {
            corpus: DocCorpus::Mail,
            scope_hint: ScopeHint::Mailbox(mailbox_id),
            terms: NormalizedQuery::parse(raw).expect("valid query"),
            visibility: SearchVisibility::Live,
            limit: 20,
            continuation: None,
            metadata_only: false,
            calculate_total: false,
        }
    }

    fn stub_tier1(keys: Vec<DocumentKey>, calls: Arc<AtomicUsize>) -> Arc<dyn SearchEngine> {
        Arc::new(Tier1PgSearchEngine::new(
            PgSearchCapabilities::default(),
            Arc::new(move |_q: &CandidateQuery| {
                let keys = keys.clone();
                let calls = Arc::clone(&calls);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(CandidateBatch {
                        keys,
                        generation: 0,
                        continuation: None,
                        tier: SearchTier::Tier1Pg,
                        degraded: false,
                    })
                })
            }),
        ))
    }

    #[test]
    fn traits_are_object_safe() {
        fn assert_engine(_: Arc<dyn SearchEngine>) {}
        fn assert_indexer(_: Arc<dyn SearchIndexer>) {}

        let dir = TempDir::new().expect("tempdir");
        let cfg = SearchConfig {
            tier2_enabled: true,
            index_dir: dir.path().to_path_buf(),
            ..SearchConfig::default()
        };
        let eng = Arc::new(TantivySearchEngine::open_or_degraded(cfg));
        let e: Arc<dyn SearchEngine> = eng.clone();
        let i: Arc<dyn SearchIndexer> = eng;
        assert_engine(e);
        assert_indexer(i);
    }

    #[test]
    fn writer_heap_budget_strictly_clamps_to_50mb_cap() {
        assert_eq!(clamp_writer_heap_bytes(0), MIN_WRITER_HEAP_BYTES);
        assert_eq!(clamp_writer_heap_bytes(1_000_000), MIN_WRITER_HEAP_BYTES);
        assert_eq!(clamp_writer_heap_bytes(32_000_000), 32_000_000);
        assert_eq!(clamp_writer_heap_bytes(50_000_000), MAX_WRITER_HEAP_BYTES);
        assert_eq!(clamp_writer_heap_bytes(128_000_000), MAX_WRITER_HEAP_BYTES);
        assert_eq!(clamp_writer_heap_bytes(usize::MAX), MAX_WRITER_HEAP_BYTES);

        let env_cfg = SearchConfig::from_lookup(&|k| match k {
            "SETJOIN_SEARCH_WRITER_HEAP_BYTES" => Some("256000000".to_owned()),
            _ => None,
        });
        assert_eq!(env_cfg.effective_writer_heap_bytes(), MAX_WRITER_HEAP_BYTES);
        assert!(!env_cfg.tier2_enabled, "Tier-2 must default OFF");
        assert_eq!(env_cfg.cursor_secret.len(), 32);
    }

    #[test]
    fn query_validation_enforces_dos_bounds_and_allows_paths() {
        // 256 bytes allowed, 257 bytes rejected
        let ok_256 = "a".repeat(MAX_QUERY_BYTES);
        assert!(NormalizedQuery::parse(&ok_256).is_ok());
        let too_long_257 = "a".repeat(MAX_QUERY_BYTES + 1);
        assert!(matches!(
            NormalizedQuery::parse(&too_long_257),
            Err(QueryValidationError::TooLong {
                bytes: 257,
                max: 256
            })
        ));

        // Leading wildcards rejected
        assert_eq!(
            NormalizedQuery::parse("*invoice"),
            Err(QueryValidationError::LeadingWildcard)
        );
        assert_eq!(
            NormalizedQuery::parse("report ?foo"),
            Err(QueryValidationError::LeadingWildcard)
        );

        // User regex rejected, while filesystem paths like /var/lib/setjoin are allowed
        assert_eq!(
            NormalizedQuery::parse("/inv-[0-9]+/"),
            Err(QueryValidationError::RegexNotAllowed)
        );
        assert_eq!(
            NormalizedQuery::parse("/secret/i"),
            Err(QueryValidationError::RegexNotAllowed)
        );
        assert_eq!(
            NormalizedQuery::parse("/secret/gim"),
            Err(QueryValidationError::RegexNotAllowed)
        );
        assert!(
            NormalizedQuery::parse("/var/lib/setjoin").is_ok(),
            "filesystem paths must not be misclassified as regexes"
        );

        // > 32 terms rejected
        let terms_33 = (0..33)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(matches!(
            NormalizedQuery::parse(&terms_33),
            Err(QueryValidationError::TooManyTerms { terms: 33, max: 32 })
        ));

        // Empty / control chars rejected
        assert_eq!(
            NormalizedQuery::parse("   "),
            Err(QueryValidationError::Empty)
        );
        assert_eq!(
            NormalizedQuery::parse("abc\0def"),
            Err(QueryValidationError::ControlCharacter)
        );
        for control in '\u{7f}'..='\u{9f}' {
            assert_eq!(
                NormalizedQuery::parse(&format!("abc{control}def")),
                Err(QueryValidationError::ControlCharacter)
            );
        }
        assert_eq!(
            NormalizedQuery::parse("abc\tdef\n").map(|q| q.terms().to_vec()),
            Ok(vec!["abc".to_owned(), "def".to_owned()])
        );
    }

    #[test]
    fn opaque_cursor_binds_full_context_and_enforces_caps() {
        let secret = b"unit-test-secret-key-32-bytes-ok";
        let base = CursorBinding {
            corpus: DocCorpus::Mail,
            visibility: SearchVisibility::Live,
            scope_key: "mail:42",
            query_hash: "hash-a",
            generation: 7,
        };
        let cursor = OpaqueCursor::mint(secret, base, 100).expect("mint");
        assert_eq!(cursor.verify(secret, base).expect("ok"), 100);

        // Wrong corpus
        assert_eq!(
            cursor.verify(
                secret,
                CursorBinding {
                    corpus: DocCorpus::Chat,
                    ..base
                }
            ),
            Err(SearchError::InvalidCursor)
        );
        // Wrong visibility
        assert_eq!(
            cursor.verify(
                secret,
                CursorBinding {
                    visibility: SearchVisibility::ComplianceOnly,
                    ..base
                }
            ),
            Err(SearchError::InvalidCursor)
        );
        // Wrong scope
        assert_eq!(
            cursor.verify(
                secret,
                CursorBinding {
                    scope_key: "mail:99",
                    ..base
                }
            ),
            Err(SearchError::InvalidCursor)
        );
        // Wrong query hash
        assert_eq!(
            cursor.verify(
                secret,
                CursorBinding {
                    query_hash: "hash-b",
                    ..base
                }
            ),
            Err(SearchError::InvalidCursor)
        );
        // Stale generation
        assert_eq!(
            cursor.verify(
                secret,
                CursorBinding {
                    generation: 8,
                    ..base
                }
            ),
            Err(SearchError::InvalidCursor)
        );
        // Offset > MAX_CURSOR_OFFSET rejected
        assert_eq!(
            OpaqueCursor::mint(secret, base, MAX_CURSOR_OFFSET + 1),
            Err(SearchError::InvalidCursor)
        );
        // Oversized cursor (> 512 bytes) rejected before hex decode
        let huge = OpaqueCursor::from_raw("a".repeat(MAX_CURSOR_TOKEN_BYTES + 1));
        assert_eq!(huge.verify(secret, base), Err(SearchError::InvalidCursor));
    }

    #[tokio::test]
    async fn punctuation_only_queries_fail_closed_with_empty_batch() {
        let dir = TempDir::new().expect("tempdir");
        let cfg = SearchConfig {
            tier2_enabled: true,
            index_dir: dir.path().to_path_buf(),
            ..SearchConfig::default()
        };
        let engine = TantivySearchEngine::open_or_degraded(cfg.clone());
        engine
            .rebuild_epoch(
                &[mail_doc(
                    10,
                    1,
                    "Important Invoice",
                    Some("hello world"),
                    vec![],
                    vec![],
                    false,
                )],
                1,
                Some(Timestamp::now()),
            )
            .expect("rebuild");

        for punct in [",", "!", "()", "[]", ";;", "Important ()"] {
            let batch = engine
                .candidates(&mail_query(10, punct))
                .await
                .expect("punct query");
            assert!(
                batch.keys.is_empty(),
                "punctuation query {punct:?} must fail closed (0 hits), got {:?}",
                batch.keys
            );
        }
    }

    #[tokio::test]
    async fn online_rebuild_accepts_live_upserts_but_rejects_superseded_staging() {
        let dir = TempDir::new().expect("tempdir");
        let cfg = SearchConfig {
            tier2_enabled: true,
            index_dir: dir.path().to_owned(),
            ..SearchConfig::default()
        };
        let live = TantivySearchEngine::open_or_degraded(cfg.clone());
        let base = live.rebuild_epoch(&[], 1, None).expect("initial epoch");
        let rebuild = TantivySearchEngine::open_or_degraded(cfg.clone());
        let mut staging = rebuild.begin_rebuild().expect("stage");
        let stale = rebuild.begin_rebuild().expect("competing rebuild");
        let doc = mail_doc(4, 1, "invoice", None, vec![], vec![], false);
        staging.add_batch(std::slice::from_ref(&doc)).expect("add");
        live.upsert_batch(std::slice::from_ref(&doc))
            .await
            .expect("live upsert");
        let updated = live.current_manifest().expect("updated");
        assert_eq!(updated.epoch, base.epoch);
        assert!(updated.generation > base.generation);
        assert_ne!(updated.watermark_ts, base.watermark_ts);

        let published = rebuild.commit_rebuild_online(staging, None).expect("swap");
        assert!(published.epoch > updated.epoch);
        assert!(published.generation > updated.generation);
        assert!(matches!(
            rebuild.commit_rebuild_online(stale, None),
            Err(SearchError::Unavailable(_))
        ));
        let reopened = TantivySearchEngine::open_read_only(cfg).expect("reopen");
        assert_eq!(reopened.current_manifest(), Some(published));
        assert!(reopened.contains_doc_key(&doc.key).expect("staged key"));
    }

    #[tokio::test]
    async fn read_only_reload_preserves_retained_epochs_and_refuses_writes() {
        let dir = TempDir::new().expect("tempdir");
        let cfg = SearchConfig {
            tier2_enabled: true,
            index_dir: dir.path().to_owned(),
            ..SearchConfig::default()
        };
        let writer = TantivySearchEngine::open_or_degraded(cfg.clone());
        let first = writer.rebuild_epoch(&[], 1, None).expect("initial epoch");
        let reader = TantivySearchEngine::open_read_only(cfg).expect("verify");
        let stage = writer.begin_rebuild().expect("stage");
        let next = writer.commit_rebuild_online(stage, None).expect("publish");
        let current = std::fs::read(writer.current_manifest_path()).expect("CURRENT");

        assert!(reader.reload_if_disk_epoch_advanced().expect("reload"));
        assert_eq!(reader.inspect_epoch().expect("inspect").epoch, next.epoch);
        assert!(writer.epoch_dir_path(first.epoch).is_dir());
        assert_eq!(reader.garbage_collect_stale_epochs(), 0);
        assert!(matches!(
            reader.begin_rebuild(),
            Err(SearchError::Unavailable(_))
        ));
        assert!(matches!(
            reader.commit_generation().await,
            Err(SearchError::Unavailable(_))
        ));
        assert_eq!(reader.try_load_current().expect("read CURRENT"), next);
        assert_eq!(
            std::fs::read(writer.current_manifest_path()).expect("CURRENT"),
            current
        );
        assert!(writer.epoch_dir_path(first.epoch).is_dir());
    }

    #[tokio::test]
    async fn online_rebuild_cannot_restore_a_purge_after_another_writer_commits() {
        let dir = TempDir::new().expect("tempdir");
        let cfg = SearchConfig {
            tier2_enabled: true,
            index_dir: dir.path().to_owned(),
            ..SearchConfig::default()
        };
        let live = TantivySearchEngine::open_or_degraded(cfg.clone());
        live.rebuild_epoch(&[], 1, None).expect("initial epoch");
        let rebuild = TantivySearchEngine::open_or_degraded(cfg.clone());
        let doc = mail_doc(4, 1, "invoice", None, vec![], vec![], false);
        live.upsert_batch(std::slice::from_ref(&doc))
            .await
            .expect("index");
        let mut staging = rebuild.begin_rebuild().expect("stage");
        staging.add_batch(std::slice::from_ref(&doc)).expect("add");
        live.evict_and_compact(std::slice::from_ref(&doc.key))
            .await
            .expect("purge");
        let fresh = rebuild.begin_rebuild().expect("stage after purge");
        rebuild.commit_generation().await.expect("advance");
        let current = rebuild.current_manifest().expect("current");
        assert!(matches!(
            rebuild.commit_rebuild_online(staging, None),
            Err(SearchError::Unavailable(_))
        ));
        let reopened = TantivySearchEngine::open_read_only(cfg).expect("reopen");
        assert_eq!(reopened.current_manifest(), Some(current));
        assert!(!reopened.contains_doc_key(&doc.key).expect("purged key"));
        rebuild
            .commit_rebuild_online(fresh, None)
            .expect("post-purge staging used the on-disk counter");
    }

    #[tokio::test]
    async fn queued_upserts_cannot_restore_a_purge_in_the_same_epoch() {
        let dir = TempDir::new().expect("tempdir");
        let cfg = SearchConfig {
            tier2_enabled: true,
            index_dir: dir.path().to_owned(),
            ..SearchConfig::default()
        };
        let live = TantivySearchEngine::open_or_degraded(cfg.clone());
        live.rebuild_epoch(&[], 1, None).expect("initial epoch");
        let peer = TantivySearchEngine::open_or_degraded(cfg.clone());
        let doc = mail_doc(4, 1, "invoice", None, vec![], vec![], false);
        let docs = std::slice::from_ref(&doc);
        let queued = live.upsert_batch(docs);
        live.commit_generation().await.expect("advance");
        assert_eq!(queued.await.expect("ordinary generation change"), 1);

        let before_hydration = live.upsert_fence();
        let local = live.upsert_batch(docs);
        let remote = peer.upsert_batch(docs);
        live.evict_and_compact(std::slice::from_ref(&doc.key))
            .await
            .expect("purge");
        let purged = live.current_manifest().expect("purged");
        assert!(matches!(local.await, Err(SearchError::Unavailable(_))));
        assert!(matches!(remote.await, Err(SearchError::Unavailable(_))));
        assert!(matches!(
            live.upsert_batch_fenced(docs, None, before_hydration).await,
            Err(SearchError::Unavailable(_))
        ));
        let reopened = TantivySearchEngine::open_read_only(cfg).expect("reopen");
        assert_eq!(reopened.current_manifest(), Some(purged.clone()));
        assert!(!reopened.contains_doc_key(&doc.key).expect("purged key"));
        assert!(peer.reload_if_disk_epoch_advanced().expect("refresh"));
        assert_eq!(peer.current_manifest(), Some(purged));
    }

    #[tokio::test]
    async fn ingest_counts_the_full_body_before_cloning_the_batch() {
        let dir = TempDir::new().expect("tempdir");
        let engine = TantivySearchEngine::open_or_degraded(SearchConfig {
            index_dir: dir.path().to_owned(),
            ..SearchConfig::default()
        });
        let mut doc = mail_doc(4, 1, "", None, vec![], vec![], false);
        doc.body = Some("a".repeat(MAX_INFLIGHT_BYTES + 1));
        assert!(matches!(
            engine.upsert_batch(&[doc]).await,
            Err(SearchError::Unavailable(reason)) if reason.contains("MAX_INFLIGHT_BYTES")
        ));
        assert!(!engine.current_manifest_path().exists());
    }

    #[tokio::test]
    async fn readers_follow_same_epoch_commits_and_reject_generation_rollback() {
        let dir = TempDir::new().expect("tempdir");
        let cfg = SearchConfig {
            index_dir: dir.path().to_owned(),
            ..SearchConfig::default()
        };
        let writer = TantivySearchEngine::open_or_degraded(cfg.clone());
        let base = writer.rebuild_epoch(&[], 1, None).expect("publish");
        let reader = TantivySearchEngine::open_read_only(cfg).expect("reader");
        let doc = mail_doc(4, 1, "invoice", None, vec![], vec![], false);
        writer
            .upsert_batch(std::slice::from_ref(&doc))
            .await
            .expect("index");
        let updated = writer.current_manifest().expect("updated");
        assert_eq!(updated.epoch, base.epoch);
        assert!(updated.generation > base.generation);
        assert!(reader.load_snapshot().is_some());
        assert_eq!(reader.current_manifest(), Some(updated.clone()));
        assert!(reader.contains_doc_key(&doc.key).expect("indexed key"));

        let previous = serde_json::to_vec(&base).expect("json");
        std::fs::write(writer.current_manifest_path(), previous).expect("restore old manifest");
        assert!(reader.load_snapshot().is_none());
        assert!(matches!(
            writer.try_load_current(),
            Err(SearchError::CorruptIndex(_))
        ));
        assert!(matches!(
            writer.commit_generation().await,
            Err(SearchError::CorruptIndex(_))
        ));
        assert_eq!(writer.current_manifest(), Some(updated));
    }

    #[tokio::test]
    async fn readers_reject_unfinished_and_regressed_purge_manifests() {
        let dir = TempDir::new().expect("tempdir");
        let cfg = SearchConfig {
            index_dir: dir.path().to_owned(),
            ..SearchConfig::default()
        };
        let writer = TantivySearchEngine::open_or_degraded(cfg.clone());
        let base = writer.rebuild_epoch(&[], 1, None).expect("publish");
        let reader = TantivySearchEngine::open_read_only(cfg).expect("reader");
        let write = |m: &EpochManifest| {
            let json = serde_json::to_vec(m).expect("json");
            std::fs::write(writer.current_manifest_path(), json).expect("write manifest");
        };
        let mut dirty = base.clone();
        dirty.purge_count += 1;
        dirty.clean_shutdown = false;
        write(&dirty);
        assert!(reader.load_snapshot().as_ref().is_none());
        assert_eq!(reader.current_manifest(), Some(base.clone()));
        let recovered = writer.try_load_current().expect("recover");
        assert!(reader.reload_if_disk_epoch_advanced().expect("refresh"));
        write(&base);
        assert!(reader.load_snapshot().as_ref().is_none());
        assert!(writer.load_snapshot().as_ref().is_none());
        assert_eq!(writer.current_manifest(), Some(recovered));
        assert!(matches!(
            writer.commit_generation().await,
            Err(SearchError::CorruptIndex(_))
        ));
    }

    #[tokio::test]
    async fn snapshots_and_incremental_writes_reject_same_epoch_schema_drift() {
        let dir = TempDir::new().expect("tempdir");
        let engine = TantivySearchEngine::open_or_degraded(SearchConfig {
            index_dir: dir.path().to_owned(),
            ..SearchConfig::default()
        });
        let mut manifest = engine.rebuild_epoch(&[], 1, None).expect("publish");
        manifest.schema_hash.push('0');
        let current = serde_json::to_vec(&manifest).expect("json");
        std::fs::write(engine.current_manifest_path(), &current).expect("change schema");
        assert!(engine.load_snapshot().as_ref().is_none());
        assert!(matches!(
            engine.commit_generation().await,
            Err(SearchError::CorruptIndex(_))
        ));
        assert_eq!(
            std::fs::read(engine.current_manifest_path()).expect("read"),
            current
        );
    }

    #[tokio::test]
    async fn exhausted_epoch_or_generation_preserves_the_published_index() {
        let doc = mail_doc(4, 1, "invoice", None, vec![], vec![], false);
        let docs = std::slice::from_ref(&doc);
        for max_epoch in [false, true] {
            let dir = TempDir::new().expect("tempdir");
            let cfg = SearchConfig {
                tier2_enabled: true,
                index_dir: dir.path().to_owned(),
                ..SearchConfig::default()
            };
            let engine = TantivySearchEngine::open_or_degraded(cfg.clone());
            let manifest = if max_epoch {
                let mut staging = engine.begin_rebuild_at_min_epoch(u64::MAX).expect("stage");
                staging.add_batch(docs).expect("add");
                engine.commit_rebuild(staging, None).expect("publish")
            } else {
                let manifest = engine.rebuild_epoch(docs, u64::MAX, None).expect("publish");
                assert!(matches!(
                    engine.delete_batch(std::slice::from_ref(&doc.key)).await,
                    Err(SearchError::Unavailable(_))
                ));
                manifest
            };
            assert!(matches!(
                engine.rebuild_epoch(&[], 0, None),
                Err(SearchError::Unavailable(_))
            ));
            let staging = engine.begin_rebuild().expect("stage");
            assert!(matches!(
                engine.commit_rebuild(staging, None),
                Err(SearchError::Unavailable(_))
            ));
            let reopened = TantivySearchEngine::open_or_degraded(cfg);
            assert_eq!(reopened.current_manifest(), Some(manifest));
            assert!(reopened.contains_doc_key(&doc.key).expect("original key"));
        }
    }

    #[tokio::test]
    async fn unloaded_writer_cannot_skip_deletes_or_replace_a_published_epoch() {
        let dir = TempDir::new().expect("tempdir");
        let cfg = SearchConfig {
            tier2_enabled: true,
            index_dir: dir.path().to_owned(),
            ..SearchConfig::default()
        };
        let stale = TantivySearchEngine::open_or_degraded(cfg.clone());
        let doc = mail_doc(1, 1, "original", None, vec![], vec![], false);
        let published = TantivySearchEngine::open_or_degraded(cfg.clone())
            .rebuild_epoch(std::slice::from_ref(&doc), 1, None)
            .expect("publish");
        assert!(matches!(
            stale.delete_batch(std::slice::from_ref(&doc.key)).await,
            Err(SearchError::Unavailable(_))
        ));
        let other = mail_doc(1, 2, "other", None, vec![], vec![], false);
        assert!(matches!(
            stale.upsert_batch(&[other]).await,
            Err(SearchError::Unavailable(_))
        ));
        let reopened = TantivySearchEngine::open_read_only(cfg).expect("reopen");
        assert_eq!(reopened.current_manifest(), Some(published));
        assert!(reopened.contains_doc_key(&doc.key).expect("original key"));
    }

    #[test]
    fn online_rebuild_rejects_staging_from_a_different_index() {
        let dir = TempDir::new().expect("tempdir");
        let open = |name: &str| {
            TantivySearchEngine::open_or_degraded(SearchConfig {
                tier2_enabled: true,
                index_dir: dir.path().join(name),
                ..SearchConfig::default()
            })
        };
        let source = open("source");
        let target = open("target");
        let staging = source.begin_rebuild().expect("source stage");
        let local = target.begin_rebuild().expect("target stage");
        assert!(matches!(
            target.commit_rebuild_online(staging, None),
            Err(SearchError::Unavailable(_))
        ));
        assert!(!target.current_manifest_path().exists());
        target.commit_rebuild_online(local, None).expect("publish");
    }

    #[test]
    fn epoch_cleanup_preserves_disk_index_when_current_is_unreadable() {
        let dir = TempDir::new().expect("tempdir");
        let cfg = SearchConfig {
            tier2_enabled: true,
            index_dir: dir.path().to_owned(),
            ..SearchConfig::default()
        };
        let stale = TantivySearchEngine::open_or_degraded(cfg.clone());
        let published = TantivySearchEngine::open_or_degraded(cfg)
            .rebuild_epoch(&[], 1, None)
            .expect("publish");
        let staging = stale.begin_rebuild().expect("stage");
        std::fs::write(stale.current_manifest_path(), b"{").expect("truncate manifest");
        assert_eq!(stale.garbage_collect_stale_epochs(), 0);
        assert!(matches!(
            stale.commit_rebuild_online(staging, None),
            Err(SearchError::CorruptIndex(_))
        ));
        assert!(matches!(
            stale.begin_rebuild(),
            Err(SearchError::CorruptIndex(_))
        ));
        assert!(matches!(
            stale.rebuild_epoch(&[], 1, None),
            Err(SearchError::CorruptIndex(_))
        ));
        assert_eq!(
            std::fs::read(stale.current_manifest_path()).expect("read"),
            b"{"
        );
        assert!(stale.epoch_dir_path(published.epoch).is_dir());
    }

    #[tokio::test]
    async fn monotonic_generation_crash_recovery_stale_epoch_and_scope_dedup() {
        let dir = TempDir::new().expect("tempdir");
        let cfg = SearchConfig {
            tier2_enabled: true,
            index_dir: dir.path().to_path_buf(),
            ..SearchConfig::default()
        };
        let eng_a = TantivySearchEngine::open_or_degraded(cfg.clone());
        let m1 = eng_a
            .rebuild_epoch(
                &[mail_doc(1, 1, "one", None, vec![], vec![], false)],
                5,
                Some(Timestamp::now()),
            )
            .expect("epoch 1");
        assert_eq!(m1.epoch, 1);
        assert_eq!(m1.generation, 5);

        // Even if caller passes a lower/equal generation on rebuild, generation advances strictly monotonically!
        let m2 = eng_a
            .rebuild_epoch(
                &[mail_doc(1, 2, "two", None, vec![], vec![], false)],
                5,
                Some(Timestamp::now()),
            )
            .expect("epoch 2");
        assert_eq!(m2.epoch, 2);
        assert_eq!(m2.generation, 6);

        // Simulate stale writer holding old epoch 2 while an out-of-band rebuild advances CURRENT to epoch 3.
        let eng_b = TantivySearchEngine::open_or_degraded(cfg.clone());
        let m3 = eng_b
            .rebuild_epoch(
                &[mail_doc(1, 3, "three", None, vec![], vec![], false)],
                6,
                Some(Timestamp::now()),
            )
            .expect("epoch 3");
        assert_eq!(m3.epoch, 3);
        assert_eq!(m3.generation, 7);

        assert!(matches!(
            eng_a
                .upsert_batch(&[mail_doc(1, 4, "stale", None, vec![], vec![], false)])
                .await,
            Err(SearchError::StaleEpoch {
                expected: 2,
                on_disk: 3
            })
        ));

        // Simulate crash leaving clean_shutdown == false on disk -> open recovers by bumping generation!
        let mut dirty_manifest = m3.clone();
        dirty_manifest.clean_shutdown = false;
        std::fs::write(
            dir.path().join("CURRENT"),
            serde_json::to_vec_pretty(&dirty_manifest).expect("json"),
        )
        .expect("write dirty CURRENT");
        let recovered = TantivySearchEngine::open_or_degraded(cfg);
        let rec_m = recovered.current_manifest().expect("recovered manifest");
        assert!(rec_m.clean_shutdown);
        assert_eq!(rec_m.generation, m3.generation + 1);

        // ScopeHint deduplicates & caps to MAX_SCOPE_IDS before Tantivy clauses.
        let dup_scope = ScopeHint::Channels(vec![5, 5, 2, 5, 2, 1]);
        assert_eq!(
            dup_scope.tantivy_scope_keys(),
            Some(vec![
                "chat:1".to_owned(),
                "chat:2".to_owned(),
                "chat:5".to_owned()
            ])
        );
    }

    #[tokio::test]
    async fn cjk_1_and_2_char_zh_ja_ko_recall_and_ident_exact_recall() {
        let dir = TempDir::new().expect("tempdir");
        let cfg = SearchConfig {
            tier2_enabled: true,
            index_dir: dir.path().to_path_buf(),
            ..SearchConfig::default()
        };
        let engine = TantivySearchEngine::open_or_degraded(cfg.clone());

        // Verify schema stores ONLY doc_key (zero plaintext body storage).
        assert_eq!(engine.stored_field_names(), vec!["doc_key".to_owned()]);

        let docs = vec![
            mail_doc(
                10,
                1,
                "北京人工智能发票审批",
                Some("请核对上海项目月报与财务合同，单字测试：龙"),
                vec!["a+b@example.org", "Alice Zhang"],
                vec![
                    "inv-2026_01.pdf",
                    "550e8400-e29b-41d4-a716-446655440000",
                    "a+b@example.org",
                    "ÜBER-FILE.PDF",
                ],
                false,
            ),
            mail_doc(
                10,
                2,
                "東京プロジェクト報告書",
                Some("カタカナ検索とひらがな確認：桜"),
                vec!["tanaka@corp.jp"],
                vec!["spec_v2.jp.pdf"],
                false,
            ),
            mail_doc(
                10,
                3,
                "서울 프로젝트 보고서",
                Some("한국어 검색 테스트 단일 글자: 별"),
                vec!["kim@corp.kr"],
                vec!["kr-report-2026.xlsx"],
                false,
            ),
        ];

        let manifest = engine
            .rebuild_epoch(&docs, 1, Some(Timestamp::now()))
            .expect("rebuild");
        assert_eq!(manifest.epoch, 1);
        assert_eq!(manifest.generation, 1);

        // Verify Unix 0o700 permissions on private index directory.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path())
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "index_dir must have 0700 permissions");
        }

        // Chinese 1-char & 2-char & compound recall
        for q in ["龙", "发票", "北京", "人工智能", "财务"] {
            let batch = engine
                .candidates(&mail_query(10, q))
                .await
                .expect("zh search");
            assert_eq!(batch.keys.len(), 1, "expected 1 ZH hit for query {q:?}");
            assert!(matches!(batch.keys[0], DocumentKey::Mail { id: 1, .. }));
        }

        // Japanese 1-char & 2-char Kanji/Katakana/Hiragana recall
        for q in ["桜", "東京", "検索", "カタ", "ひらがな"] {
            let batch = engine
                .candidates(&mail_query(10, q))
                .await
                .expect("ja search");
            assert_eq!(batch.keys.len(), 1, "expected 1 JA hit for query {q:?}");
            assert!(matches!(batch.keys[0], DocumentKey::Mail { id: 2, .. }));
        }

        // Korean 1-char & 2-char Hangul recall
        for q in ["별", "서울", "검색", "프로젝트"] {
            let batch = engine
                .candidates(&mail_query(10, q))
                .await
                .expect("ko search");
            assert_eq!(batch.keys.len(), 1, "expected 1 KO hit for query {q:?}");
            assert!(matches!(batch.keys[0], DocumentKey::Mail { id: 3, .. }));
        }

        // Exact email, filename, UUID, Unicode lowercase, and delimiter sub-token recall via ident_exact
        for q in [
            "a+b@example.org",
            "inv-2026_01.pdf",
            "550e8400-e29b-41d4-a716-446655440000",
            "über-file.pdf",
            "example",
            "pdf",
        ] {
            let batch = engine
                .candidates(&mail_query(10, q))
                .await
                .expect("ident search");
            assert!(
                batch
                    .keys
                    .iter()
                    .any(|k| matches!(k, DocumentKey::Mail { id: 1, .. })),
                "expected doc 1 hit for identifier query {q:?}"
            );
        }
    }

    #[tokio::test]
    async fn smime_crypto_sealed_omits_body_attachment_and_non_envelope_identifiers() {
        let dir = TempDir::new().expect("tempdir");
        let cfg = SearchConfig {
            tier2_enabled: true,
            index_dir: dir.path().to_path_buf(),
            ..SearchConfig::default()
        };
        let engine = TantivySearchEngine::open_or_degraded(cfg.clone());

        let sealed_mail = mail_doc(
            77,
            501,
            "Cleartext Envelope Subject",
            Some("TOP_SECRET_SMIME_PLAINTEXT_TOKEN 机密正文密码"),
            vec!["sender.sealed@example.org", "Bob Encrypted"],
            vec!["NON_ENVELOPE_BODY_IDENT_SECRET"],
            true, // V029 C7: crypto_sealed = true
        );
        let sealed_attachment = IndexDocument {
            key: DocumentKey::MailAttachment {
                mailbox_id: 77,
                id: 501,
                received_at: now_micros(),
                sub_id: 99,
            },
            visibility: SearchVisibility::Live,
            title: "SECRET_ATTACHMENT_FILENAME.pdf".to_owned(),
            body: Some("SECRET_ATTACHMENT_BODY".to_owned()),
            headers: vec!["sender.sealed@example.org".to_owned()],
            identifiers: vec!["SECRET_ATTACHMENT_FILENAME.pdf".to_owned()],
            sort_i64: 501,
            sort_name: "SECRET_ATTACHMENT_FILENAME.pdf".to_owned(),
            crypto_sealed: true,
        };
        engine
            .rebuild_epoch(&[sealed_mail, sealed_attachment], 1, Some(Timestamp::now()))
            .expect("rebuild");

        // Cleartext subject & From header MUST remain searchable.
        let subj_hits = engine
            .candidates(&mail_query(77, "Envelope"))
            .await
            .expect("subject search");
        assert_eq!(subj_hits.keys.len(), 1);
        let hdr_hits = engine
            .candidates(&mail_query(77, "sender.sealed@example.org"))
            .await
            .expect("header search");
        assert_eq!(hdr_hits.keys.len(), 1);

        // Sealed body plaintext AND non-envelope identifiers MUST NOT be indexed.
        for forbidden in [
            "TOP_SECRET_SMIME_PLAINTEXT_TOKEN",
            "机密正文密码",
            "机密",
            "NON_ENVELOPE_BODY_IDENT_SECRET",
        ] {
            let hits = engine
                .candidates(&mail_query(77, forbidden))
                .await
                .expect("sealed mail probe");
            assert!(
                hits.keys.is_empty(),
                "V029 C7 violation: sealed mail term {forbidden:?} matched!"
            );
        }

        // Sealed MailAttachment filename/body MUST NOT be indexed.
        for forbidden in ["SECRET_ATTACHMENT_FILENAME.pdf", "SECRET_ATTACHMENT_BODY"] {
            let q = CandidateQuery {
                corpus: DocCorpus::MailAttachment,
                scope_hint: ScopeHint::Mailbox(77),
                terms: NormalizedQuery::parse(forbidden).expect("q"),
                visibility: SearchVisibility::Live,
                limit: 20,
                continuation: None,
                metadata_only: false,
                calculate_total: false,
            };
            let hits = engine
                .candidates(&q)
                .await
                .expect("sealed attachment probe");
            assert!(
                hits.keys.is_empty(),
                "V029 C7 violation: sealed attachment term {forbidden:?} matched!"
            );
        }
    }

    #[tokio::test]
    async fn atomic_epoch_swap_incremental_generation_and_corrupt_fallback() {
        let dir = TempDir::new().expect("tempdir");
        let cfg = SearchConfig {
            tier2_enabled: true,
            index_dir: dir.path().to_path_buf(),
            ..SearchConfig::default()
        };
        let engine = Arc::new(TantivySearchEngine::open_or_degraded(cfg.clone()));

        // Epoch 1 -> doc 1
        let m1 = engine
            .rebuild_epoch(
                &[mail_doc(
                    5,
                    1,
                    "alpha-epoch-one",
                    None,
                    vec![],
                    vec![],
                    false,
                )],
                1,
                Some(Timestamp::now()),
            )
            .expect("epoch 1");
        assert_eq!(m1.epoch, 1);
        assert!(engine.epoch_dir_path(1).is_dir());

        // Incremental upsert via non-blocking SearchIndexer advances generation atomically!
        let upserted = engine
            .upsert_batch(&[mail_doc(
                5,
                11,
                "incremental-upsert-token",
                None,
                vec![],
                vec![],
                false,
            )])
            .await
            .expect("upsert");
        assert_eq!(upserted, 1);
        assert_eq!(engine.current_manifest().expect("m").generation, 2);

        // Atomic swap to Epoch 2 -> doc 2; Epoch 1 dir is cleaned up on drop.
        let m2 = engine
            .rebuild_epoch(
                &[mail_doc(
                    5,
                    2,
                    "beta-epoch-two",
                    None,
                    vec![],
                    vec![],
                    false,
                )],
                3,
                Some(Timestamp::now()),
            )
            .expect("epoch 2");
        assert_eq!(m2.epoch, 2);
        assert!(engine.epoch_dir_path(2).is_dir());
        assert!(!engine.epoch_dir_path(1).exists());

        let hit_old = engine
            .candidates(&mail_query(5, "alpha-epoch-one"))
            .await
            .expect("old term");
        assert!(hit_old.keys.is_empty());
        let hit_new = engine
            .candidates(&mail_query(5, "beta-epoch-two"))
            .await
            .expect("new term");
        assert_eq!(hit_new.keys.len(), 1);
        assert_eq!(hit_new.generation, 3);

        // Corrupt CURRENT JSON on disk -> fresh open degrades cleanly to Tier-1!
        std::fs::write(dir.path().join("CURRENT"), b"{corrupt json").expect("corrupt CURRENT");
        assert!(engine.load_snapshot().as_ref().is_none());
        let reopened = Arc::new(TantivySearchEngine::open_or_degraded(cfg.clone()));
        assert!(!reopened.health().is_healthy());

        let fallback_calls = Arc::new(AtomicUsize::new(0));
        let fallback_key = DocumentKey::Mail {
            mailbox_id: 5,
            id: 999,
            received_at: now_micros(),
        };
        let two_tier = TwoTierSearchEngine::new(
            cfg,
            stub_tier1(vec![fallback_key.clone()], Arc::clone(&fallback_calls)),
            Some(reopened),
        );
        let res = two_tier
            .candidates(&mail_query(5, "beta-epoch-two"))
            .await
            .expect("graceful fallback");
        assert_eq!(res.tier, SearchTier::Tier1Pg);
        assert!(res.degraded);
        assert_eq!(res.keys, vec![fallback_key]);
        assert_eq!(fallback_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn fail_closed_watermark_timeout_and_panic_degrade_to_tier1() {
        let dir = TempDir::new().expect("tempdir");
        let cfg = SearchConfig {
            tier2_enabled: true,
            index_dir: dir.path().to_path_buf(),
            query_timeout: Duration::from_millis(40),
            ..SearchConfig::default()
        };
        let t2 = Arc::new(TantivySearchEngine::open_or_degraded(cfg.clone()));
        t2.rebuild_epoch(
            &[mail_doc(
                9,
                10,
                "quarterly budget",
                None,
                vec![],
                vec![],
                false,
            )],
            3,
            Some(Timestamp::now()),
        )
        .expect("rebuild");

        let fallback_calls = Arc::new(AtomicUsize::new(0));
        let fallback_key = DocumentKey::Mail {
            mailbox_id: 9,
            id: 777,
            received_at: now_micros(),
        };
        // Default fence is UNSET -> must fail closed to Tier-1!
        let fence = Arc::new(SnapshotFreshnessFence::unset());
        let two_tier = TwoTierSearchEngine::new(
            cfg,
            stub_tier1(vec![fallback_key.clone()], Arc::clone(&fallback_calls)),
            Some(Arc::clone(&t2)),
        )
        .with_freshness_fence(Arc::clone(&fence) as Arc<dyn FreshnessFence>);

        let unset_res = two_tier
            .candidates(&mail_query(9, "quarterly"))
            .await
            .expect("unset fails closed");
        assert_eq!(unset_res.tier, SearchTier::Tier1Pg);
        assert!(unset_res.degraded);
        assert_eq!(fallback_calls.load(Ordering::SeqCst), 1);

        // Generation mismatch (behind or ahead) -> fails closed to Tier-1
        fence.set_watermark(DocCorpus::Mail, 4, 0);
        let behind = two_tier
            .candidates(&mail_query(9, "quarterly"))
            .await
            .expect("behind fails closed");
        assert_eq!(behind.tier, SearchTier::Tier1Pg);
        assert!(behind.degraded);
        assert_eq!(fallback_calls.load(Ordering::SeqCst), 2);

        fence.set_watermark(DocCorpus::Mail, 2, 0);
        let ahead = two_tier
            .candidates(&mail_query(9, "quarterly"))
            .await
            .expect("ahead fails closed");
        assert_eq!(ahead.tier, SearchTier::Tier1Pg);
        assert!(ahead.degraded);
        assert_eq!(fallback_calls.load(Ordering::SeqCst), 3);

        // Exact generation match + dirty_count == 0 -> Tier-2 serves!
        fence.set_watermark(DocCorpus::Mail, 3, 0);
        let ok = two_tier
            .candidates(&mail_query(9, "quarterly"))
            .await
            .expect("healthy tier2");
        assert_eq!(ok.tier, SearchTier::Tier2Tantivy);
        assert!(!ok.degraded);
        assert_eq!(fallback_calls.load(Ordering::SeqCst), 3);

        // Dirty keys present -> degrades to Tier-1
        fence.set_watermark(DocCorpus::Mail, 3, 1);
        let dirty = two_tier
            .candidates(&mail_query(9, "quarterly"))
            .await
            .expect("dirty fallback");
        assert_eq!(dirty.tier, SearchTier::Tier1Pg);
        assert!(dirty.degraded);
        assert_eq!(fallback_calls.load(Ordering::SeqCst), 4);
        fence.set_watermark(DocCorpus::Mail, 3, 0);

        // Panic inside spawn_blocking -> caught by catch_unwind, degrades to Tier-1
        t2.set_inject_panic(true);
        let panicked = two_tier
            .candidates(&mail_query(9, "quarterly"))
            .await
            .expect("panic fallback");
        assert_eq!(panicked.tier, SearchTier::Tier1Pg);
        assert!(panicked.degraded);
        assert_eq!(fallback_calls.load(Ordering::SeqCst), 5);
        t2.set_inject_panic(false);

        // Timeout (> 40ms) -> degrades to Tier-1
        t2.set_inject_delay_ms(120);
        let timed_out = two_tier
            .candidates(&mail_query(9, "quarterly"))
            .await
            .expect("timeout fallback");
        assert_eq!(timed_out.tier, SearchTier::Tier1Pg);
        assert!(timed_out.degraded);
        assert_eq!(fallback_calls.load(Ordering::SeqCst), 6);
        t2.set_inject_delay_ms(0);
    }

    #[tokio::test]
    async fn overfetch_rejects_oversized_batches_and_bounds_fallback_pages() {
        let engine = Tier1PgSearchEngine::new(
            PgSearchCapabilities::default(),
            Arc::new(|query: &CandidateQuery| {
                let count = query.effective_limit() + 1;
                Box::pin(async move {
                    let key = DocumentKey::Mail {
                        mailbox_id: 4,
                        id: 1,
                        received_at: Timestamp::UNIX_EPOCH,
                    };
                    Ok(CandidateBatch {
                        keys: vec![key; count],
                        generation: 1,
                        continuation: None,
                        tier: SearchTier::Tier2Tantivy,
                        degraded: false,
                    })
                })
            }),
        );
        let mut query = mail_query(4, "invoice");
        for metadata_only in [false, true] {
            query.metadata_only = metadata_only;
            let page = execute_overfetch_page(
                &engine,
                &query,
                2,
                |_| async { Ok(vec![99]) },
                || async { Ok(vec![1, 2, 3]) },
            )
            .await
            .expect("bounded fallback");
            assert_eq!(page.items, [1, 2]);
            assert_eq!(page.tier, SearchTier::Tier1Pg);
            assert_eq!(page.degraded, !metadata_only);
            assert_eq!(page.inspected_candidates, 0);
        }
    }

    #[tokio::test]
    async fn overfetch_pagination_caps_total_candidates_and_falls_back() {
        assert_eq!(overfetch_limit(10), 64);
        assert_eq!(overfetch_limit(50), 150);
        assert_eq!(overfetch_limit(200), 500);

        let dir = TempDir::new().expect("tempdir");
        let cfg = SearchConfig {
            tier2_enabled: true,
            index_dir: dir.path().to_path_buf(),
            ..SearchConfig::default()
        };
        let t2 = TantivySearchEngine::open_or_degraded(cfg);

        // Index 1700 docs matching "overfetchtoken", request page_limit=200 (overfetch=500):
        // Round 1=500, Round 2=500, Round 3=500 -> total=1500 (strictly <= MAX_OVERFETCH_CANDIDATES!)
        let docs: Vec<IndexDocument> = (1..=1700)
            .map(|i| mail_doc(4, i, "overfetchtoken item", None, vec![], vec![], false))
            .collect();
        t2.rebuild_epoch(&docs, 1, Some(Timestamp::now()))
            .expect("rebuild");

        let q = mail_query(4, "overfetchtoken");
        let page: AuthorizedPage<i64> = execute_overfetch_page(
            &t2,
            &q,
            200,
            |_cands| async { Ok(Vec::new()) },
            || async { Ok(vec![42]) },
        )
        .await
        .expect("overfetch fallback");
        assert_eq!(page.tier, SearchTier::Tier1Pg);
        assert!(page.degraded);
        assert!(
            page.inspected_candidates <= MAX_OVERFETCH_CANDIDATES,
            "inspected {} exceeded hard cap {}",
            page.inspected_candidates,
            MAX_OVERFETCH_CANDIDATES
        );
        assert_eq!(page.inspected_candidates, MAX_OVERFETCH_CANDIDATES);
        assert_eq!(page.items, vec![42]);
    }

    fn count_needle_in_dir(root: &std::path::Path, needle: &[u8]) -> usize {
        let mut total = 0usize;
        let mut stack = vec![root.to_path_buf()];
        while let Some(path) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&path) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.is_file() {
                    if let Ok(bytes) = std::fs::read(&p) {
                        if !needle.is_empty() && bytes.len() >= needle.len() {
                            total += bytes.windows(needle.len()).filter(|w| *w == needle).count();
                        }
                    }
                }
            }
        }
        total
    }

    #[tokio::test]
    async fn lawful_purge_evict_and_compact_erases_purged_bytes_from_disk() {
        let dir = TempDir::new().expect("tempdir");
        let cfg = SearchConfig {
            tier2_enabled: true,
            index_dir: dir.path().to_path_buf(),
            ..SearchConfig::default()
        };
        let engine = TantivySearchEngine::open_or_degraded(cfg.clone());
        let canary = "lawfulpurgecanary987654321";
        let survivor = "survivorkeepneedle112233";

        let purged_doc = mail_doc(
            42,
            1001,
            canary,
            Some(&format!("confidential body {canary}")),
            vec!["secret@example.test"],
            vec![canary],
            false,
        );
        let purged_key = purged_doc.key.clone();
        let kept_doc = mail_doc(
            42,
            1002,
            survivor,
            Some(&format!("kept body {survivor}")),
            vec!["keep@example.test"],
            vec![survivor],
            false,
        );
        let kept_key = kept_doc.key.clone();

        // Create two segments via rebuild + incremental upsert so both single-segment and multi-segment compaction paths are exercised.
        let m1 = engine
            .rebuild_epoch(&[purged_doc], 1, Some(Timestamp::now()))
            .expect("rebuild");
        engine.upsert_batch(&[kept_doc]).await.expect("upsert");

        let epoch_dir = engine.epoch_dir_path(m1.epoch);
        let before_count = count_needle_in_dir(&epoch_dir, canary.as_bytes());
        assert!(
            before_count > 0,
            "canary bytes must be physically present in segment files on disk before purge compaction"
        );
        assert!(engine
            .contains_doc_key(&purged_key)
            .expect("contains purged"));
        assert!(engine.contains_doc_key(&kept_key).expect("contains kept"));

        // Execute lawful physical purge eviction + segment compaction.
        let report = engine
            .evict_and_compact(std::slice::from_ref(&purged_key))
            .await
            .expect("evict_and_compact");
        assert_eq!(report.evicted_keys, 1);
        assert!(report.generation > m1.generation);

        // Verify query & key lookup no longer find the purged doc while survivor remains searchable.
        assert!(!engine.contains_doc_key(&purged_key).expect("purged gone"));
        assert!(engine.contains_doc_key(&kept_key).expect("kept stays"));
        let hits = engine
            .candidates(&mail_query(42, survivor))
            .await
            .expect("survivor query");
        assert_eq!(
            hits.keys,
            vec![kept_key.clone()],
            "unexpected survivor query result after purge compaction: {hits:?}"
        );

        // Recursive byte-level scan across EVERY file in the epoch directory: 0 occurrences of purged canary!
        let after_count = count_needle_in_dir(&epoch_dir, canary.as_bytes());
        assert_eq!(
            after_count, 0,
            "lawful purge compaction left {after_count} occurrences of purged canary bytes on disk under {}",
            epoch_dir.display()
        );

        // Also test single-segment purge compaction (now only 1 merged segment remains with survivor)!
        let survivor_before = count_needle_in_dir(&epoch_dir, survivor.as_bytes());
        assert!(
            survivor_before > 0,
            "survivor bytes present before second purge"
        );
        let report2 = engine
            .evict_and_compact(std::slice::from_ref(&kept_key))
            .await
            .expect("second evict_and_compact");
        assert_eq!(report2.evicted_keys, 1);
        let survivor_after = count_needle_in_dir(&epoch_dir, survivor.as_bytes());
        assert_eq!(
            survivor_after, 0,
            "single-segment purge left {survivor_after} occurrences on disk"
        );

        // Unloaded empty engine MUST fail closed on evict_and_compact (never silently Ok)!
        let empty_dir = TempDir::new().expect("empty dir");
        let empty_engine = TantivySearchEngine::open_or_degraded(SearchConfig {
            tier2_enabled: true,
            index_dir: empty_dir.path().to_path_buf(),
            ..SearchConfig::default()
        });
        assert!(
            matches!(
                empty_engine
                    .evict_and_compact(std::slice::from_ref(&purged_key))
                    .await,
                Err(SearchError::Unavailable(_))
            ),
            "evict_and_compact must fail closed when no epoch is loaded"
        );

        // External online rebuild (commit_rebuild_online) + private staging concurrency +
        // live handle auto-reload + stale epoch physical erasure on purge + chmod 0500 read-only verify:
        let ext = TantivySearchEngine::open_or_degraded(cfg.clone());
        let mut st_a = ext.begin_rebuild().expect("begin concurrent rebuild A");
        let st_b = ext.begin_rebuild().expect("begin concurrent rebuild B");
        st_a.add_batch(&[mail_doc(
            7,
            777,
            "ReloadedEpochDoc",
            Some("auto reloaded body"),
            vec![],
            vec![],
            false,
        )])
        .expect("stage doc A");
        // Dropping aborted concurrent rebuild B MUST NOT disturb rebuild A's private staging dir!
        drop(st_b);
        let m_new = ext
            .commit_rebuild_online(st_a, Some(Timestamp::now()))
            .expect("commit_rebuild_online");
        assert!(m_new.epoch > 1);
        assert!(
            engine
                .reload_if_disk_epoch_advanced()
                .expect("reload advanced epoch"),
            "live gateway engine must pick up external online rebuild epoch"
        );
        assert_eq!(
            engine.current_manifest().expect("reloaded manifest").epoch,
            m_new.epoch
        );

        // Lawful purge compaction MUST also physically remove retained stale pre-rebuild epochs on disk!
        let stale_epoch_dir = engine.epoch_dir_path(1);
        assert!(
            stale_epoch_dir.exists() || m_new.epoch == 2,
            "verify epoch layout before purge GC"
        );
        let purge_report = engine
            .evict_and_compact(&[DocumentKey::Mail {
                mailbox_id: 7,
                id: 777,
                received_at: Timestamp::from_second(1_700_000_000).expect("ts"),
            }])
            .await
            .expect("evict_and_compact cleans stale epochs");
        assert_eq!(purge_report.epoch, m_new.epoch);
        assert!(
            !stale_epoch_dir.exists(),
            "stale pre-rebuild epoch dir must be physically removed during lawful purge compaction"
        );

        // Strictly read-only `open_read_only` MUST succeed with ZERO write/lockfile syscalls
        // even on a `chmod 0500` read-only epoch directory!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let active_dir = engine.epoch_dir_path(m_new.epoch);
            let orig_mode = std::fs::metadata(&active_dir)
                .expect("stat active_dir")
                .permissions()
                .mode();
            std::fs::set_permissions(&active_dir, std::fs::Permissions::from_mode(0o500))
                .expect("chmod 0500");
            let ro_res = TantivySearchEngine::open_read_only(cfg);
            std::fs::set_permissions(&active_dir, std::fs::Permissions::from_mode(orig_mode))
                .expect("restore perms");
            let ro_engine = ro_res.expect("open_read_only must succeed on chmod 0500 dir");
            assert_eq!(
                ro_engine.inspect_epoch().expect("inspect ro").epoch,
                m_new.epoch
            );
        }
    }

    #[test]
    fn ha_rpc_hmac_signing_replay_window_and_body_cap() {
        let secret = b"super-secret-ha-rpc-key-32-bytes";
        let body = br#"{"corpus":"mail"}"#;
        let now = 1_700_000_000i64;
        let sig = sign_rpc_request(secret, "POST", INTERNAL_SEARCH_CANDIDATES_PATH, now, body)
            .expect("sign");

        // Valid within ±30s window
        assert!(verify_rpc_request(
            secret,
            "POST",
            INTERNAL_SEARCH_CANDIDATES_PATH,
            Some(&now.to_string()),
            Some(&sig),
            body,
            now + 29,
        )
        .is_ok());

        // Outside ±30s replay window -> rejected
        for (clock, timestamp) in [(i64::MIN, i64::MAX), (i64::MAX, i64::MIN)] {
            assert_eq!(
                verify_rpc_request(
                    secret,
                    "POST",
                    INTERNAL_SEARCH_CANDIDATES_PATH,
                    Some(&timestamp.to_string()),
                    None,
                    body,
                    clock,
                ),
                Err(RpcAuthError::TimestampOutOfWindow)
            );
        }
        assert_eq!(
            verify_rpc_request(
                secret,
                "POST",
                INTERNAL_SEARCH_CANDIDATES_PATH,
                Some(&now.to_string()),
                Some(&sig),
                body,
                now + 31,
            ),
            Err(RpcAuthError::TimestampOutOfWindow)
        );

        // Tampered body -> rejected
        assert_eq!(
            verify_rpc_request(
                secret,
                "POST",
                INTERNAL_SEARCH_CANDIDATES_PATH,
                Some(&now.to_string()),
                Some(&sig),
                br#"{"corpus":"chat"}"#,
                now,
            ),
            Err(RpcAuthError::InvalidSignature)
        );

        // Empty secret -> fail closed 503
        assert_eq!(
            verify_rpc_request(
                b"",
                "POST",
                INTERNAL_SEARCH_CANDIDATES_PATH,
                Some(&now.to_string()),
                Some(&sig),
                body,
                now,
            ),
            Err(RpcAuthError::SecretNotConfigured)
        );

        // Body > 64 KiB -> rejected 413
        let huge = vec![b'a'; MAX_RPC_BODY_BYTES + 1];
        assert_eq!(
            verify_rpc_request(
                secret,
                "POST",
                INTERNAL_SEARCH_CANDIDATES_PATH,
                Some(&now.to_string()),
                Some(&sig),
                &huge,
                now,
            ),
            Err(RpcAuthError::BodyTooLarge)
        );
    }
}
