//! Thin gateway adapter for F08 storage runtime (#459) over `setjoin_platform::storage_runtime`.
use crate::blob_store::{ObjectStore as _, S3Store};
use futures_util::TryStreamExt;
use serde_json::Value;
use setjoin_pg::WorkerPool;
pub use setjoin_platform::storage_runtime::{
    BoxFuture, MigrationConfig, MigrationSource, MigrationVisitor, ObjectMetadata, ObjectPage,
    RefcountDrift, StorageFailure as Failure, StorageObjectStore, StorageRuntime,
    StorageRuntimeStore,
};
use std::{collections::BTreeSet, path::Path, sync::Arc};
use tokio_util::sync::CancellationToken;

struct GatewayStorageObjectStore(Arc<S3Store>);

fn list_continuation(
    previous: Option<&str>,
    truncated: bool,
    next: Option<String>,
) -> Result<Option<String>, String> {
    if !truncated {
        return Ok(None);
    }
    let token = next
        .filter(|token| !token.trim().is_empty() && Some(token.as_str()) != previous)
        .ok_or("invalid storage listing continuation")?;
    Ok(Some(token))
}

impl StorageObjectStore for GatewayStorageObjectStore {
    fn bucket_name(&self) -> String {
        self.0.bucket_name()
    }

    fn bucket_count(&self) -> BoxFuture<'_, Result<usize, String>> {
        Box::pin(async move {
            let bucket = self
                .0
                .bucket()
                .await
                .map_err(|_| "storage bucket unavailable")?;
            let credentials = bucket
                .credentials()
                .await
                .map_err(|_| "storage bucket unavailable")?;
            setjoin_tls::install_default_provider();
            s3::Bucket::list_buckets(bucket.region(), credentials)
                .await
                .map(|b| b.buckets.bucket.len())
                .map_err(|_| "storage bucket listing failed".to_owned())
        })
    }

    fn stage_reactivation<'a>(
        &'a self,
        sha: &'a str,
        operation: [u8; 16],
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let key = format!(
                "{}{}",
                crate::blob_retention::BLOB_STAGING_PREFIX,
                setjoin_backup::hex(&operation)
            );
            self.0.promote(sha, &key).await?;
            Ok(key)
        })
    }
    fn delete_staging<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.0
                .delete_blob_checked(key, crate::blob_gc::DEFAULT_S3_HTTP_TIMEOUT)
                .await
                .map(|_| ())
        })
    }

    fn head_object<'a>(&'a self, sha: &'a str) -> BoxFuture<'a, Result<ObjectMetadata, String>> {
        Box::pin(async move {
            let bucket = self.0.bucket().await?;
            let (head, code) = bucket.head_object(sha).await.map_err(|e| e.to_string())?;
            Ok(ObjectMetadata {
                content_length: head.content_length,
                content_type: head.content_type,
                code,
            })
        })
    }

    fn list_page(
        &self,
        continuation_token: Option<String>,
    ) -> BoxFuture<'_, Result<ObjectPage, String>> {
        Box::pin(async move {
            let bucket = self.0.bucket().await?;
            let (page, code) = bucket
                .list_page(
                    String::new(),
                    None,
                    continuation_token.clone(),
                    None,
                    Some(1000),
                )
                .await
                .map_err(|e| e.to_string())?;
            let next = list_continuation(
                continuation_token.as_deref(),
                page.is_truncated,
                page.next_continuation_token,
            )?;
            let items = page
                .contents
                .into_iter()
                .map(|obj| (obj.key, obj.size as i64))
                .collect();
            Ok(ObjectPage {
                contents: items,
                next_token: next,
                code,
            })
        })
    }
}

impl MigrationSource for GatewayStorageObjectStore {
    fn download_source_to_file<'a>(
        &'a self,
        key: &'a str,
        minio_ref: &'a str,
        dest: &'a Path,
        expected: u64,
        stop: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<(u64, String), String>> {
        Box::pin(async move {
            use s3::request::Request as _;
            use sha2::{Digest, Sha256};
            use tokio::io::AsyncWriteExt;
            let bucket = tokio::select! {
                biased;
                _ = stop.cancelled() => return Err("migration stopped".into()),
                bucket = self.0.bucket() => bucket?,
            };
            let preferred = setjoin_backup::worker::resolve_primary_source_key(key, minio_ref);
            let fallback = if preferred == key {
                format!("blobs/{key}")
            } else {
                key.to_owned()
            };
            let mut response = {
                let request = s3::request::tokio_backend::ReqwestRequest::new(
                    &bucket,
                    &preferred,
                    s3::command::Command::GetObject,
                )
                .await
                .map_err(|e| e.to_string())?;
                let first = tokio::select! {
                    biased;
                    _ = stop.cancelled() => return Err("migration stopped".into()),
                    response = request.response() => response.map_err(|e| e.to_string())?,
                };
                if first.status().as_u16() == 404 {
                    let alt_req = s3::request::tokio_backend::ReqwestRequest::new(
                        &bucket,
                        &fallback,
                        s3::command::Command::GetObject,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    tokio::select! {
                        biased;
                        _ = stop.cancelled() => return Err("migration stopped".into()),
                        response = alt_req.response() => response.map_err(|e| e.to_string())?,
                    }
                } else {
                    first
                }
            };
            if response.status().as_u16() != 200 {
                return Err(format!("source HTTP {}", response.status()));
            }
            let modified = response
                .headers()
                .get("last-modified")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if ![
                "%a, %-d %b %Y %H:%M:%S GMT",
                "%a, %e %b %Y %H:%M:%S GMT",
                "%a, %e %b %y %H:%M:%S GMT",
            ]
            .iter()
            .any(|f| jiff::civil::DateTime::strptime(f, modified).is_ok())
            {
                return Err("invalid source Last-Modified".into());
            }
            let mut file = tokio::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(dest)
                .await
                .map_err(|e| e.to_string())?;
            let (mut hash, mut count) = (Sha256::new(), 0u64);
            loop {
                let next = tokio::select! {
                    biased;
                    _ = stop.cancelled() => return Err("migration stopped".into()),
                    next = response.chunk() => next.map_err(|e| e.to_string())?,
                };
                let Some(bytes) = next else { break };
                if bytes.len() as u64 > expected - count {
                    return Err("source exceeds catalog length".into());
                }
                hash.update(&bytes);
                count += bytes.len() as u64;
                file.write_all(&bytes).await.map_err(|e| e.to_string())?;
            }
            file.sync_all().await.map_err(|e| e.to_string())?;
            drop(file);
            Ok((count, format!("{:x}", hash.finalize())))
        })
    }
}

struct GatewayStorageRuntimeStore(WorkerPool);

impl StorageRuntimeStore for GatewayStorageRuntimeStore {
    fn scan_keys(&self) -> BoxFuture<'_, Result<BTreeSet<String>, String>> {
        Box::pin(scan_keys(&self.0))
    }
    fn scan_drift(&self) -> BoxFuture<'_, Result<Vec<RefcountDrift>, String>> {
        Box::pin(scan_drift(&self.0))
    }
    fn scan_failed(&self, id: i64) -> BoxFuture<'_, ()> {
        Box::pin(scan_failed(&self.0, id))
    }
    fn scan_progress<'a>(
        &'a self,
        id: i64,
        counts: [i64; 4],
        details: &'a [Value],
        complete: bool,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(scan_progress(&self.0, id, counts, details, complete))
    }
    fn migration_rows<'a>(
        &'a self,
        stop: &'a CancellationToken,
        visitor: &'a mut dyn MigrationVisitor,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let pool = &self.0;
            let mut tx = pool
                .begin_repeatable_read_only()
                .await
                .map_err(|e| e.message)?;
            let mut rows = tx.query_stream(
            "SELECT sha256,size_bytes,minio_ref FROM public.blob_live_catalog() ORDER BY sha256",
            &[],
        ).await.map_err(|e| e.message)?;
            loop {
                let next = tokio::select! {
                    biased;
                    _ = stop.cancelled() => return Err("migration stopped".into()),
                    row = rows.try_next() => row.map_err(|e| e.message)?,
                };
                let Some(row) = next else { break };
                let sha: String = row.try_get(0).map_err(|e| e.to_string())?;
                let size: i64 = row.try_get(1).map_err(|e| e.to_string())?;
                let minio_ref: String = row.try_get(2).map_err(|e| e.to_string())?;
                visitor.visit(sha, size, minio_ref).await?;
            }
            if stop.is_cancelled() {
                return Err("migration stopped".into());
            }
            drop(rows);
            tx.commit().await.map_err(|e| e.message)
        })
    }
    fn migration_status_write<'a>(
        &'a self,
        id: i64,
        status: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(migration_status_write(&self.0, id, status))
    }
    fn migration_progress<'a>(
        &'a self,
        id: i64,
        migrated: i64,
        total: i64,
        last_key: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(migration_progress(&self.0, id, migrated, total, last_key))
    }
    fn migration_orphans(&self) -> BoxFuture<'_, Result<Vec<(i64, String)>, String>> {
        Box::pin(migration_orphans(&self.0))
    }
}

pub struct Runtime(StorageRuntime);

impl Runtime {
    pub fn new(store: Arc<S3Store>, master: String) -> Result<Self, String> {
        StorageRuntime::new(Arc::new(GatewayStorageObjectStore(store)), master).map(Self)
    }
    /// The master URL uses the shared S3 scheme and host, replacing an explicit port.
    pub fn from_env() -> Result<Self, String> {
        let store = Arc::new(S3Store::from_env()?);
        let mut master = reqwest::Url::parse(store.endpoint()).map_err(|e| e.to_string())?;
        // URL normalizes explicit :80/:443 away; Go still replaces those ports.
        if store
            .endpoint()
            .parse::<hyper::Uri>()
            .ok()
            .and_then(|uri| uri.port_u16())
            .is_some()
        {
            master
                .set_port(Some(9333))
                .map_err(|_| "invalid storage master port")?;
        }
        let bucket = store.bucket_name();
        Ok(
            Self::new(store, master.to_string().trim_end_matches('/').into())?
                .with_migration_config(MigrationConfig {
                    provider: std::env::var("STORAGE_PROVIDER").unwrap_or_default(),
                    endpoint: std::env::var("STORAGE_ENDPOINT").unwrap_or_default(),
                    access: std::env::var("STORAGE_ACCESS_KEY").unwrap_or_default(),
                    secret: std::env::var("STORAGE_SECRET_KEY").unwrap_or_default(),
                    bucket,
                }),
        )
    }

    pub fn with_database(self, pool: WorkerPool) -> Self {
        Self(
            self.0
                .with_database(Arc::new(GatewayStorageRuntimeStore(pool))),
        )
    }
    pub fn with_migration_config(self, config: MigrationConfig) -> Self {
        Self(self.0.with_migration_config(config))
    }
    pub fn as_domain(&self) -> &StorageRuntime {
        &self.0
    }
}

impl std::ops::Deref for Runtime {
    type Target = StorageRuntime;
    fn deref(&self) -> &StorageRuntime {
        self.as_domain()
    }
}

async fn scan_keys(
    pool: &setjoin_pg::WorkerPool,
) -> Result<std::collections::BTreeSet<String>, String> {
    let mut tx = pool
        .begin_repeatable_read_only()
        .await
        .map_err(|e| e.message)?;
    let mut rows = tx
        .query_stream("SELECT sha256 FROM blobs", &[])
        .await
        .map_err(|e| e.message)?;
    let mut keys = std::collections::BTreeSet::new();
    // #321: propagate cursor errors rather than completing a partial scan.
    while let Some(row) = rows.try_next().await.map_err(|e| e.message)? {
        let key: String = row.try_get(0).map_err(|_| "invalid catalog key")?;
        keys.insert(key);
    }
    drop(rows);
    tx.commit().await.map_err(|e| e.message)?;
    Ok(keys)
}

async fn scan_drift(pool: &setjoin_pg::WorkerPool) -> Result<Vec<RefcountDrift>, String> {
    let mut tx = pool
        .begin_repeatable_read_only()
        .await
        .map_err(|e| e.message)?;
    let mut rows = tx
        .query_stream(
            "SELECT b.sha256, \
                    CASE WHEN lc.sha256 IS NOT NULL THEN 1::bigint ELSE 0::bigint END, \
                    CASE WHEN COALESCE(s.gc_state, 'active') = 'active' THEN 1::bigint ELSE 0::bigint END \
               FROM public.blobs b \
               LEFT JOIN public.blob_live_catalog() lc ON lc.sha256 = b.sha256 \
               LEFT JOIN public.blob_gc_state s ON s.blob_sha256 = b.sha256 \
              WHERE (lc.sha256 IS NOT NULL AND COALESCE(s.gc_state, 'active') <> 'active') \
                 OR (lc.sha256 IS NULL AND COALESCE(s.gc_state, 'active') = 'active' \
                     AND COALESCE(s.last_touched_at, b.created_at) < now() - interval '48 hours')",
            &[],
        )
        .await.map_err(|e| e.message)?;
    let mut drift = vec![];
    // #321: propagate cursor errors rather than completing a partial drift check.
    while let Some(row) = rows.try_next().await.map_err(|e| e.message)? {
        drift.push(RefcountDrift {
            sha: row.try_get(0).map_err(|_| "invalid blob drift key")?,
            expected: row.try_get(1).map_err(|_| "invalid expected blob state")?,
            actual: row.try_get(2).map_err(|_| "invalid actual blob state")?,
        });
    }
    drop(rows);
    tx.commit().await.map_err(|e| e.message)?;
    Ok(drift)
}

async fn scan_failed(pool: &setjoin_pg::WorkerPool, id: i64) {
    if let Ok(mut tx) = pool.begin_read_write().await {
        match tx
            .execute(
                "UPDATE storage_dr_scans SET status='failed',completed_at=now() WHERE id=$1 AND status='running'",
                &[(&id, setjoin_pg::Type::INT8)],
            )
            .await
        {
            Ok(_) => {
                if let Err(e) = tx.commit().await {
                    eprintln!(
                        "storage scan {id}: failure status commit failed: {}",
                        e.message
                    );
                }
            }
            Err(_) => {
                let _ = tx.rollback().await;
            }
        }
    }
}

async fn scan_progress(
    pool: &setjoin_pg::WorkerPool,
    id: i64,
    counts: [i64; 4],
    details: &[serde_json::Value],
    complete: bool,
) -> Result<(), String> {
    let [total, orphaned, missing, drift] = counts;
    let mut params: Vec<setjoin_pg::Param<'_>> = vec![
        (&total, setjoin_pg::Type::INT8),
        (&orphaned, setjoin_pg::Type::INT8),
        (&missing, setjoin_pg::Type::INT8),
        (&drift, setjoin_pg::Type::INT8),
        (&id, setjoin_pg::Type::INT8),
    ];
    let text = if details.is_empty() {
        "null".into()
    } else {
        serde_json::to_string(details).map_err(|e| e.to_string())?
    };
    let sql = if complete {
        params.push((&text, setjoin_pg::Type::TEXT));
        "UPDATE storage_dr_scans SET status='completed',total_scanned=$1,orphaned_count=$2,missing_count=$3,refcount_drift_count=$4,details=COALESCE(details,'[]'::jsonb)||$6::jsonb,completed_at=now() WHERE id=$5"
    } else if details.is_empty() {
        "UPDATE storage_dr_scans SET total_scanned=$1,orphaned_count=$2,missing_count=$3,refcount_drift_count=$4 WHERE id=$5"
    } else {
        params.push((&text, setjoin_pg::Type::TEXT));
        "UPDATE storage_dr_scans SET total_scanned=$1,orphaned_count=$2,missing_count=$3,refcount_drift_count=$4,details=COALESCE(details,'[]'::jsonb)||$6::jsonb WHERE id=$5"
    };
    persist_progress(pool, sql, &params)
        .await
        .inspect_err(|error| {
            eprintln!("storage scan {id} progress failed: {error}");
        })
}

async fn persist_progress(
    pool: &WorkerPool,
    sql: &'static str,
    params: &[setjoin_pg::Param<'_>],
) -> Result<(), String> {
    let mut tx = pool.begin_read_write().await.map_err(|e| e.message)?;
    match tx.execute(sql, params).await {
        Ok(1) => tx.commit().await.map_err(|e| e.message),
        result => {
            let _ = tx.rollback().await;
            Err(match result {
                Ok(count) => format!("progress update affected {count} rows"),
                Err(error) => error.message,
            })
        }
    }
}

async fn migration_status_write(
    pool: &setjoin_pg::WorkerPool,
    id: i64,
    status: &str,
) -> Result<(), String> {
    let sql = if matches!(status, "failed" | "cancelled" | "completed") {
        "UPDATE storage_migrations SET status=$1,completed_at=now() WHERE id=$2"
    } else {
        "UPDATE storage_migrations SET status=$1 WHERE id=$2"
    };
    let mut tx = pool.begin_read_write().await.map_err(|e| e.message)?;
    let res = tx
        .execute(
            sql,
            &[
                (&status, setjoin_pg::Type::TEXT),
                (&id, setjoin_pg::Type::INT8),
            ],
        )
        .await;
    match res {
        Ok(_) => tx.commit().await.map_err(|e| e.message),
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e.message)
        }
    }
}

async fn migration_progress(
    pool: &setjoin_pg::WorkerPool,
    id: i64,
    migrated: i64,
    total: i64,
    last: Option<&str>,
) -> Result<(), String> {
    persist_progress(
        pool,
        "UPDATE storage_migrations SET migrated=$1,total_blobs=$2,last_key=COALESCE($3,last_key) WHERE id=$4",
        &[
            (&migrated, setjoin_pg::Type::INT8),
            (&total, setjoin_pg::Type::INT8),
            (&last, setjoin_pg::Type::TEXT),
            (&id, setjoin_pg::Type::INT8),
        ],
    )
    .await
    .inspect_err(|error| eprintln!("storage migration {id} progress failed: {error}"))
}

async fn migration_orphans(pool: &setjoin_pg::WorkerPool) -> Result<Vec<(i64, String)>, String> {
    let mut tx = pool
        .begin_repeatable_read_only()
        .await
        .map_err(|e| e.message)?;
    let rows = match tx
        .query(
            "SELECT id,status FROM storage_migrations WHERE status IN('dual_write','backfill') ORDER BY id",
            &[],
        )
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(e.message);
        }
    };
    tx.commit().await.map_err(|e| e.message)?;
    rows.iter()
        .map(|r| {
            Ok((
                r.try_get(0).map_err(|_| "invalid migration id")?,
                r.try_get(1).map_err(|_| "invalid migration status")?,
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::{service::service_fn, Response};
    use hyper_util::rt::TokioIo;
    use sha2::{Digest, Sha256};

    #[test]
    fn truncated_listings_require_an_advancing_token() {
        for next in [None, Some(""), Some(" "), Some("current")] {
            assert!(list_continuation(Some("current"), true, next.map(str::to_owned)).is_err());
        }
        assert!(list_continuation(None, true, None).is_err());
        assert_eq!(
            list_continuation(Some("current"), true, Some("next+/=".into())),
            Ok(Some("next+/=".into()))
        );
        assert_eq!(
            list_continuation(Some("current"), false, Some("current".into())),
            Ok(None)
        );
    }

    #[tokio::test]
    async fn copy_blob_backfills_both_bare_and_prefixed_source_layouts() {
        let bare_bytes = b"platform backfill bare payload".to_vec();
        let bare_sha = format!("{:x}", Sha256::digest(&bare_bytes));
        let prefixed_bytes = b"platform backfill prefixed payload".to_vec();
        let prefixed_sha = format!("{:x}", Sha256::digest(&prefixed_bytes));

        let bare_key = bare_sha.clone();
        let prefixed_key = format!("blobs/{prefixed_sha}");
        let bare_body = bare_bytes.clone();
        let prefixed_body = prefixed_bytes.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let bk = bare_key.clone();
                let pk = prefixed_key.clone();
                let bb = bare_body.clone();
                let pb = prefixed_body.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req| {
                        let bk = bk.clone();
                        let pk = pk.clone();
                        let bb = bb.clone();
                        let pb = pb.clone();
                        async move {
                            let path = req.uri().path();
                            let query = req.uri().query().unwrap_or("");
                            let resp = if query == "location=" {
                                Response::builder()
                                    .status(200)
                                    .body(Full::new(Bytes::from(
                                        "<LocationConstraint>us-east-1</LocationConstraint>",
                                    )))
                                    .expect("resp")
                            } else if path == format!("/mailblobs/{bk}") {
                                Response::builder()
                                    .status(200)
                                    .header("last-modified", "Thu, 01 Jan 2026 00:00:00 GMT")
                                    .body(Full::new(Bytes::from(bb)))
                                    .expect("resp")
                            } else if path == format!("/mailblobs/{pk}") {
                                Response::builder()
                                    .status(200)
                                    .header("last-modified", "Thu, 01 Jan 2026 00:00:00 GMT")
                                    .body(Full::new(Bytes::from(pb)))
                                    .expect("resp")
                            } else {
                                Response::builder()
                                    .status(404)
                                    .body(Full::new(Bytes::new()))
                                    .expect("resp")
                            };
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let source = GatewayStorageObjectStore(Arc::new(
            S3Store::new(&format!("http://{addr}"), "mailblobs", "ak", "sk").expect("source s3"),
        ));
        let root = tempfile::tempdir().unwrap();
        let tmp = root.path();
        let target = setjoin_backup::store::Store::driver(
            "posix",
            "",
            "",
            tmp.to_str().expect("utf8"),
            "",
            "",
        )
        .expect("target posix");
        let stop = tokio_util::sync::CancellationToken::new();

        // 1. Bare source key (minio_ref = "mailblobs/<sha>")
        StorageRuntime::copy_blob(
            &source,
            &target,
            &bare_sha,
            &format!("mailblobs/{bare_sha}"),
            bare_bytes.len() as i64,
            &stop,
            true,
        )
        .await
        .expect("backfill bare blob");
        assert_eq!(
            target.get(&bare_sha, 1024).await.expect("read bare"),
            bare_bytes
        );

        // 2. Prefixed-only source key (minio_ref = "blobs/<sha>")
        StorageRuntime::copy_blob(
            &source,
            &target,
            &prefixed_sha,
            &format!("blobs/{prefixed_sha}"),
            prefixed_bytes.len() as i64,
            &stop,
            true,
        )
        .await
        .expect("backfill prefixed blob");
        assert_eq!(
            target
                .get(&prefixed_sha, 1024)
                .await
                .expect("read prefixed"),
            prefixed_bytes
        );

        server.abort();
    }
}
