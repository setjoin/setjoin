//! Thin gateway adapter for F08 storage runtime (#459) over `setjoin_platform::storage_runtime`.
use crate::recovery_worker::{ObjectStore as _, S3Store};
use serde_json::Value;
use setjoin_pg::WorkerPool;
pub use setjoin_platform::storage_runtime::{
    BoxFuture, MigrationConfig, NoopStorageRuntimeStore, StorageFailure as Failure,
    StorageObjectStore, StorageRuntime, StorageRuntimeStore,
};
use std::{collections::BTreeSet, path::Path, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

struct GatewayStorageObjectStore(Arc<S3Store>);

impl StorageObjectStore for GatewayStorageObjectStore {
    fn bucket_name(&self) -> String {
        self.0.bucket_name()
    }

    fn bucket_count(&self) -> BoxFuture<'_, usize> {
        Box::pin(async move {
            match self.0.bucket().await {
                Ok(bucket) => match bucket.credentials().await {
                    Ok(credentials) => s3::Bucket::list_buckets(bucket.region(), credentials)
                        .await
                        .map(|b| b.buckets.bucket.len())
                        .unwrap_or(0),
                    Err(_) => 0,
                },
                Err(_) => 0,
            }
        })
    }

    fn promote<'a>(
        &'a self,
        sha: &'a str,
        staging_key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { self.0.promote(sha, staging_key).await })
    }

    fn delete_blob_checked<'a>(
        &'a self,
        key: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { self.0.delete_blob_checked(key, timeout).await.map(|_| ()) })
    }

    fn head_object<'a>(
        &'a self,
        sha: &'a str,
    ) -> BoxFuture<'a, Result<(Option<i64>, Option<String>, u16), String>> {
        Box::pin(async move {
            let bucket = self.0.bucket().await?;
            let (head, code) = bucket.head_object(sha).await.map_err(|e| e.to_string())?;
            Ok((head.content_length, head.content_type, code))
        })
    }

    fn list_page(
        &self,
        continuation_token: Option<String>,
    ) -> BoxFuture<'_, Result<(Vec<(String, i64)>, Option<String>, u16), String>> {
        Box::pin(async move {
            let bucket = self.0.bucket().await?;
            let (page, code) = bucket
                .list_page(String::new(), None, continuation_token, None, Some(1000))
                .await
                .map_err(|e| e.to_string())?;
            let items = page
                .contents
                .into_iter()
                .map(|obj| (obj.key, obj.size as i64))
                .collect();
            let next = page.next_continuation_token.filter(|_| page.is_truncated);
            Ok((items, next, code))
        })
    }

    fn download_source_to_file<'a>(
        &'a self,
        key: &'a str,
        minio_ref: &'a str,
        dest: &'a Path,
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
    fn has_db(&self) -> bool {
        true
    }

    fn scan_keys(&self) -> BoxFuture<'_, Result<BTreeSet<String>, String>> {
        Box::pin(async move {
            let mut tx = self
                .0
                .begin_repeatable_read_only()
                .await
                .map_err(|e| e.message)?;
            let rows = match tx.query("SELECT sha256 FROM blobs", &[]).await {
                Ok(rows) => rows,
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(e.message);
                }
            };
            tx.commit().await.map_err(|e| e.message)?;
            let mut keys = BTreeSet::new();
            for row in rows {
                if let Ok(key) = row.try_get::<_, String>(0) {
                    keys.insert(key);
                }
            }
            Ok(keys)
        })
    }

    fn scan_drift(&self) -> BoxFuture<'_, Result<Vec<(String, i64, i64)>, String>> {
        Box::pin(async move {
            let mut tx = self
                .0
                .begin_repeatable_read_only()
                .await
                .map_err(|e| e.message)?;
            let rows = match tx
                .query(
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
                .await
            {
                Ok(rows) => rows,
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(e.message);
                }
            };
            tx.commit().await.map_err(|e| e.message)?;
            let mut drift = vec![];
            for row in rows {
                if let (Ok(key), Ok(expected), Ok(actual)) =
                    (row.try_get(0), row.try_get(1), row.try_get(2))
                {
                    drift.push((key, expected, actual));
                }
            }
            Ok(drift)
        })
    }

    fn scan_failed(&self, id: i64) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Ok(mut tx) = self.0.begin_read_write().await {
                match tx
                    .execute(
                        "UPDATE storage_dr_scans SET status='failed',completed_at=now() WHERE id=$1",
                        &[(&id, setjoin_pg::Type::INT8)],
                    )
                    .await
                {
                    Ok(_) => {
                        if let Err(e) = tx.commit().await {
                            eprintln!("platform-storage: scan_failed commit failed for {id}: {}", e.message);
                        }
                    }
                    Err(_) => {
                        let _ = tx.rollback().await;
                    }
                }
            }
        })
    }

    fn scan_progress<'a>(
        &'a self,
        id: i64,
        counts: [i64; 4],
        details: &'a [Value],
        complete: bool,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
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
                serde_json::to_string(details).unwrap_or_else(|_| "[]".into())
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
            if let Ok(mut tx) = self.0.begin_read_write().await {
                match tx.execute(sql, &params).await {
                    Ok(_) => {
                        if let Err(e) = tx.commit().await {
                            eprintln!(
                                "platform-storage: scan_progress commit failed for {id}: {}",
                                e.message
                            );
                        }
                    }
                    Err(_) => {
                        let _ = tx.rollback().await;
                    }
                }
            }
        })
    }

    fn migration_rows(&self) -> BoxFuture<'_, Result<Vec<(String, i64, String)>, String>> {
        Box::pin(async move {
            let mut tx = self
                .0
                .begin_repeatable_read_only()
                .await
                .map_err(|e| e.message)?;
            let rows = match tx
                .query(
                    "SELECT sha256,size_bytes,minio_ref FROM public.blob_live_catalog() ORDER BY sha256",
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
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                if let (Ok(sha), Ok(size), Ok(minio_ref)) =
                    (row.try_get(0), row.try_get(1), row.try_get(2))
                {
                    out.push((sha, size, minio_ref));
                }
            }
            Ok(out)
        })
    }

    fn migration_status_write<'a>(
        &'a self,
        id: i64,
        status: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let sql = if matches!(status, "failed" | "cancelled" | "completed") {
                "UPDATE storage_migrations SET status=$1,completed_at=now() WHERE id=$2"
            } else {
                "UPDATE storage_migrations SET status=$1 WHERE id=$2"
            };
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            match tx
                .execute(
                    sql,
                    &[
                        (&status, setjoin_pg::Type::TEXT),
                        (&id, setjoin_pg::Type::INT8),
                    ],
                )
                .await
            {
                Ok(_) => tx.commit().await.map_err(|e| e.message),
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e.message)
                }
            }
        })
    }

    fn migration_progress<'a>(
        &'a self,
        id: i64,
        migrated: i64,
        total: i64,
        last_key: Option<&'a str>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let Ok(mut tx) = self.0.begin_read_write().await else {
                eprintln!("storage migration {id} progress failed: pool unavailable");
                return;
            };
            let result = if let Some(key) = last_key {
                tx.execute(
                    "UPDATE storage_migrations SET migrated=$1,total_blobs=$2,last_key=$3 WHERE id=$4",
                    &[
                        (&migrated, setjoin_pg::Type::INT8),
                        (&total, setjoin_pg::Type::INT8),
                        (&key, setjoin_pg::Type::TEXT),
                        (&id, setjoin_pg::Type::INT8),
                    ],
                )
                .await
            } else {
                tx.execute(
                    "UPDATE storage_migrations SET migrated=$1,total_blobs=$2 WHERE id=$3",
                    &[
                        (&migrated, setjoin_pg::Type::INT8),
                        (&total, setjoin_pg::Type::INT8),
                        (&id, setjoin_pg::Type::INT8),
                    ],
                )
                .await
            };
            match result {
                Ok(_) => {
                    if let Err(error) = tx.commit().await {
                        eprintln!(
                            "storage migration {id} progress commit failed: {}",
                            error.message
                        );
                    }
                }
                Err(error) => {
                    let _ = tx.rollback().await;
                    eprintln!("storage migration {id} progress failed: {}", error.message);
                }
            }
        })
    }

    fn migration_orphans(&self) -> BoxFuture<'_, Result<Vec<(i64, String)>, String>> {
        Box::pin(async move {
            let mut tx = self
                .0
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
            Ok(rows
                .iter()
                .filter_map(|r| Some((r.try_get(0).ok()?, r.try_get(1).ok()?)))
                .collect())
        })
    }
}

pub struct Runtime(Arc<StorageRuntime>);

impl Runtime {
    pub fn new(store: Arc<S3Store>, master: String) -> Result<Self, String> {
        Ok(Self(Arc::new(StorageRuntime::new(
            Arc::new(GatewayStorageObjectStore(store)),
            Arc::new(NoopStorageRuntimeStore),
            master,
        )?)))
    }

    pub fn from_env() -> Result<Self, String> {
        let store = Arc::new(S3Store::from_env()?);
        let mut master = reqwest::Url::parse(store.endpoint()).map_err(|e| e.to_string())?;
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
        let inner = Arc::try_unwrap(self.0)
            .unwrap_or_else(|_| panic!("with_database before sharing Runtime"))
            .with_database(Arc::new(GatewayStorageRuntimeStore(pool)));
        Self(Arc::new(inner))
    }

    pub fn with_migration_config(self, config: MigrationConfig) -> Self {
        let inner = Arc::try_unwrap(self.0)
            .unwrap_or_else(|_| panic!("with_migration_config before sharing Runtime"))
            .with_migration_config(config);
        Self(Arc::new(inner))
    }

    pub fn as_domain(&self) -> &Arc<StorageRuntime> {
        &self.0
    }

    pub async fn recover(&self) {
        self.0.recover().await;
    }

    pub async fn shutdown(&self) {
        self.0.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::{service::service_fn, Response};
    use hyper_util::rt::TokioIo;
    use sha2::{Digest, Sha256};

    #[tokio::test]
    async fn copy_blob_backfills_both_bare_and_prefixed_source_layouts() {
        let bare_bytes = b"platform backfill bare payload".to_vec();
        let bare_sha = format!("{:x}", Sha256::digest(&bare_bytes));
        let prefixed_bytes = b"platform backfill prefixed payload".to_vec();
        let prefixed_sha = format!("{:x}", Sha256::digest(&prefixed_bytes));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bare_key = bare_sha.clone();
        let prefixed_key = format!("blobs/{prefixed_sha}");
        let bare_body = bare_bytes.clone();
        let prefixed_body = prefixed_bytes.clone();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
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
        let tmp = std::env::temp_dir().join(format!(
            "setjoin-platform-backfill-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let target = setjoin_backup::store::Store::driver(
            "posix",
            "",
            "",
            tmp.to_str().expect("utf8"),
            "",
            "",
        )
        .expect("target posix");
        let stop = CancellationToken::new();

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
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
