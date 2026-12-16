//! Native HTTP and PostgreSQL faults for the storage contract (#684, ARCH-026).
use crate::{
    common::{self, commit::CommitCut, BoxError},
    platform_oracle::SERIAL,
};
use hyper::{Method, Request, Response};
use serde_json::{json, Value};
use setjoin_admin_adapters::{
    platform_jobs::PlatformJobsRoute,
    platform_storage::{MigrationConfig, Runtime},
};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoin_worker_adapters::blob_store::S3Store;
use setjoind::{Config, Gateway, RouteTable};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use tokio_postgres::Client;

struct Storage {
    owner: Client,
    address: SocketAddr,
    bearer: String,
    app: setjoin_pg::AppPool,
    worker: setjoin_pg::WorkerPool,
}

impl Storage {
    async fn request(
        &self,
        method: Method,
        path: &str,
    ) -> Result<(u16, hyper::HeaderMap, Value), BoxError> {
        let response = common::send(
            self.address,
            Request::builder()
                .method(method)
                .uri(format!("/api/admin/storage/{path}"))
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("authorization", &self.bearer)
                .body(common::full(""))?,
        )
        .await;
        let code = response.status().as_u16();
        let headers = response.headers().clone();
        Ok((
            code,
            headers,
            serde_json::from_slice(&common::body_bytes(response).await)?,
        ))
    }

    async fn read_scan(&self, id: i64) -> Result<Value, BoxError> {
        let mut headers = hyper::HeaderMap::new();
        headers.insert("authorization", self.bearer.parse()?);
        let keys = Arc::new(common::recovery_keys());
        let auth =
            setjoin_authz::authorize_request(&self.app, &keys, "mailserver", &headers, "http")
                .await
                .ok_or("scan authentication failed")?;
        let factory = common::tx_factory_with(&self.app, &self.worker);
        let admin = factory
            .mint_admin_from_authorized(&auth, "127.0.0.1")
            .await
            .map_err(|e| format!("scan principal: {e:?}"))?;
        let permission = admin
            .require_permission("domains.read")
            .map_err(|e| format!("scan permission: {e:?}"))?;
        if !setjoin_platform::storage_read_org_wide(&factory, &permission)
            .await
            .map_err(|e| e.message)?
        {
            return Err("missing organization-wide storage read".into());
        }
        let scan = setjoin_platform::storage::dr_scan_get(&factory, &permission, id)
            .await
            .map_err(|e| e.message)?
            .ok_or("missing scan after lost COMMIT")?;
        Ok(serde_json::from_str(&scan)?)
    }
}

async fn with_storage(
    db: &Db,
    command_dsn: &str,
    s3: SocketAddr,
    migration: Option<MigrationConfig>,
    check: impl AsyncFnOnce(&Storage) -> Result<(), BoxError>,
) -> Result<(), BoxError> {
    let owner = db.connect().await?;
    let prior: Vec<String> = owner
        .query_one(
            "SELECT ARRAY(SELECT operation_id::text FROM rust_operation_receipts ORDER BY 1)",
            &[],
        )
        .await?
        .get(0);
    let app = common::patient_exec(db.app_dsn(), 2)?;
    let command = common::patient_exec(command_dsn, 1)?;
    let worker = common::patient_worker(db.worker.as_deref().ok_or("missing worker DSN")?, 4)?;
    let runtime = Runtime::new(
        Arc::new(S3Store::new(
            &format!("http://{s3}"),
            "mailblobs",
            "test-access",
            "test-secret",
        )?),
        format!("http://{s3}"),
    )?
    .with_database(worker.clone());
    let runtime = Arc::new(match migration {
        Some(config) => runtime.with_migration_config(config),
        None => runtime,
    });
    let route = PlatformJobsRoute {
        exec: app.clone(),
        keys: Arc::new(common::recovery_keys()),
        issuer: "mailserver".into(),
        tx_factory: common::tx_factory_with(&command, &worker),
        storage: Some(runtime.clone()),
    };
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::default().with(route),
    )?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let actor = fixture::account(&owner, "storage-fault").await?;
    let role = format!("storage-fault-{}", actor.user);
    owner.execute(
        "INSERT INTO admin_role_groups(name, permissions) VALUES ($1, ARRAY['system.config','domains.read'])",
        &[&role],
    ).await?;
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible)
         SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2",
            &[&actor.user, &role],
        )
        .await?;
    let bearer = format!(
        "Bearer {}",
        common::recovery_token_with(actor.user, json!({"admin":true}))
    );
    let storage = Storage {
        owner,
        address,
        bearer,
        app,
        worker,
    };
    let (stop, cancel) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(gateway.serve_until(listener, async {
        let _ = cancel.await;
    }));
    let result = check(&storage).await;
    let _ = stop.send(());
    server.await?;
    runtime.shutdown().await;
    let after: Vec<String> = storage
        .owner
        .query_one(
            "SELECT ARRAY(SELECT operation_id::text FROM rust_operation_receipts ORDER BY 1)",
            &[],
        )
        .await?
        .get(0);
    storage
        .owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id=$1",
            &[&actor.user],
        )
        .await?;
    storage
        .owner
        .execute("DELETE FROM admin_role_groups WHERE name=$1", &[&role])
        .await?;
    fixture::remove(&storage.owner, &actor).await?;
    result?;
    assert_eq!(
        after, prior,
        "storage commands must preserve the receipt set"
    );
    Ok(())
}

async fn reactivation_failure(cut: Option<CommitCut>) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("platform-storage-reactivation") else {
        return Ok(());
    };
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    let s3 = common::fake_upstream(move |req| {
        let seen = seen.clone();
        async move {
            if req.uri().query().is_some_and(|q| q.contains("location")) {
                return Response::new(common::full("<LocationConstraint/>"));
            }
            seen.lock().unwrap().push((
                req.method().clone(),
                req.uri().path().to_owned(),
                req.headers()
                    .get("x-amz-copy-source")
                    .and_then(|h| h.to_str().ok())
                    .map(str::to_owned),
            ));
            if req.method() == Method::PUT && req.headers().contains_key("x-amz-copy-source") {
                return Response::new(common::full(
                    "<CopyObjectResult><ETag>\"copy\"</ETag></CopyObjectResult>",
                ));
            }
            Response::builder()
                .status(404)
                .body(common::full(""))
                .unwrap()
        }
    })
    .await;
    let (dsn, mut proxy) = if let Some(cut) = cut {
        let (dsn, task) = common::commit::commit_cut_proxy(db.app_dsn(), cut).await;
        (dsn, Some(task))
    } else {
        (db.app_dsn().to_owned(), None)
    };
    let result = with_storage(&db, &dsn, s3, None, async |storage| {
        let owner = &storage.owner;
        let sha = setjoin_backup::digest(b"storage-reactivation");
        owner
            .execute(
                "INSERT INTO blobs(sha256,minio_ref,size_bytes,content_type)
                       VALUES($1,'mailblobs/'||$1,20,'text/plain')",
                &[&sha],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO blob_gc_state(blob_sha256,gc_state,reclaim_eligible_at,purging_at)
                       VALUES($1,'purging',now(),now())",
                &[&sha],
            )
            .await?;
        let details = json!([{"sha256":sha,"issue":"orphaned"}]).to_string();
        let id: i64 = owner
            .query_one(
                "INSERT INTO storage_dr_scans(status,details,reimported_count)
             VALUES('completed',$1::text::jsonb,7) RETURNING id",
                &[&details],
            )
            .await?
            .get(0);
        // Keep the real work item and GC state change. Only corrupt the
        // result seen by the client after the pipelined COMMIT.
        let original = if cut.is_none() {
            let sql: String = owner.query_one(
                "SELECT pg_get_functiondef('public.blob_gc_reactivate_v2(text,text)'::regprocedure)", &[],
            ).await?.get(0);
            let broken = sql.replace("'was_purging', v_was_purging", "'was_purging', NULL");
            assert_ne!(sql, broken);
            owner.batch_execute(&broken).await?;
            Some(sql)
        } else {
            None
        };
        let outcome =
            async {
                let (code, headers, body) = storage
                    .request(Method::POST, &format!("dr-scan/{id}/reconcile"))
                    .await?;
                let observed = match &mut proxy {
                    Some(task) => Some(tokio::time::timeout(std::time::Duration::from_secs(10), task).await???),
                    None => None,
                };
                if observed != cut || code != 503 || body["detail"] != "operation outcome unknown" {
                    return Err(format!("{observed:?} returned HTTP {code}: {body}").into());
                }
                if headers.contains_key("x-operation-id") {
                    return Err("ordinary reactivation exposed an operation ID".into());
                }
                let staging = {
                    let calls = requests.lock().unwrap();
                    let [(method, path, Some(source))] = calls.as_slice() else {
                        return Err("expected a single staged copy and no deletion".into());
                    };
                    let key = path.strip_prefix("/mailblobs/").ok_or("wrong bucket")?;
                    let suffix = key
                        .strip_prefix("tmp/blob-upload/")
                        .ok_or("wrong staging prefix")?;
                    if method != Method::PUT
                        || source.trim_start_matches('/') != format!("mailblobs/{sha}")
                        || suffix.len() != 32
                        || !suffix.bytes().all(|c| c.is_ascii_hexdigit())
                    {
                        return Err("staging copy must preserve the expected blob".into());
                    }
                    key.to_owned()
                };
                let scan = storage.read_scan(id).await?;
                if scan["id"] != id
                    || scan["reimportedCount"] != 7
                    || scan["status"] != "completed"
                    || scan["details"] != serde_json::from_str::<Value>(&details)?
                {
                    return Err(
                        "authorized scan changed across a lost reactivation acknowledgment".into(),
                    );
                }
                let row = owner.query_one(
                "SELECT gc_state, (SELECT reimported_count FROM storage_dr_scans WHERE id=$2),
                    (SELECT count(*) FROM work_items WHERE kind='blob.promote_verify'
                       AND payload->>'sha256'=$1 AND payload->>'staging_key'=$3)
                 FROM blob_gc_state WHERE blob_sha256=$1", &[&sha, &id, &staging],
            ).await?;
                let actual = (
                    row.get::<_, &str>(0),
                    row.get::<_, i64>(1),
                    row.get::<_, i64>(2),
                );
                let expected = match cut {
                    Some(CommitCut::BeforeCommit) => ("purging", 7, 0),
                    Some(CommitCut::AfterCommit) | None => ("active", 7, 1),
                };
                if actual != expected {
                    return Err(format!(
                        "GC, scan count and verification: {actual:?} != {expected:?}"
                    )
                    .into());
                }
                Ok::<_, BoxError>(())
            }
            .await;
        if let Some(original) = original {
            owner.batch_execute(&original).await?;
        }
        owner
            .execute(
                "DELETE FROM work_items WHERE kind='blob.promote_verify' AND payload->>'sha256'=$1",
                &[&sha],
            )
            .await?;
        owner
            .execute("DELETE FROM storage_dr_scans WHERE id=$1", &[&id])
            .await?;
        owner
            .execute("DELETE FROM blobs WHERE sha256=$1", &[&sha])
            .await?;
        outcome
    })
    .await;
    if let Some(task) = proxy.filter(|task| !task.is_finished()) {
        task.abort();
        let _ = task.await;
    }
    result
}

#[tokio::test]
async fn malformed_reactivation_result_keeps_the_staged_copy() -> Result<(), BoxError> {
    reactivation_failure(None).await
}

#[tokio::test]
async fn reactivation_lost_commit_ack_keeps_staging_for_verification() -> Result<(), BoxError> {
    reactivation_failure(Some(CommitCut::AfterCommit)).await
}

#[tokio::test]
async fn reactivation_lost_before_commit_keeps_staging_without_verification() -> Result<(), BoxError>
{
    reactivation_failure(Some(CommitCut::BeforeCommit)).await
}

impl Storage {
    async fn run_job(&self, path: &str) -> Result<Value, BoxError> {
        let (status, _, admission) = self.request(Method::POST, path).await?;
        if status != 202 {
            return Err(format!("job admission returned {status}: {admission}").into());
        }
        let id = admission["id"].as_i64().ok_or("job ID missing")?;
        let read = format!("{}/{id}", path.split('?').next().unwrap());
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            loop {
                let (code, _, row) = self.request(Method::GET, &read).await?;
                if code != 200 || row["id"] != id {
                    return Err(format!("job status returned {code}: {row}").into());
                }
                if !matches!(
                    row["status"].as_str(),
                    Some("running" | "dual_write" | "backfill")
                ) {
                    return Ok(row);
                }
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            }
        })
        .await
        .map_err(|_| format!("{read} never reached a terminal state"))?
    }
}

async fn scan_peer() -> SocketAddr {
    common::fake_upstream(move |req| async move {
        let query = req.uri().query().unwrap_or("");
        if !query.contains("list-type=2") {
            return Response::new(common::full("<LocationConstraint/>"));
        }
        let last = query.contains("continuation-token=");
        let range = if last { 1001..=1001 } else { 1..=1000 };
        let mut xml = String::from("<ListBucketResult><Name>mailblobs</Name>");
        if last {
            xml.push_str("<IsTruncated>false</IsTruncated>");
        } else {
            xml.push_str("<IsTruncated>true</IsTruncated><NextContinuationToken>tail</NextContinuationToken>");
        }
        for index in range {
            xml.push_str(&format!("<Contents><Key>{index:064x}</Key><Size>4</Size><LastModified>2026-10-01T00:00:00Z</LastModified></Contents>"));
        }
        xml.push_str("</ListBucketResult>");
        Response::new(common::full(xml))
    }).await
}

#[tokio::test]
async fn failed_scan_checkpoint_blocks_completion_and_a_new_scan_can_retry() -> Result<(), BoxError>
{
    scan_progress_failure(
        "CREATE TRIGGER reject_scan BEFORE UPDATE ON storage_dr_scans FOR EACH ROW
         WHEN (NEW.status='running' AND NEW.total_scanned=1000)
         EXECUTE FUNCTION storage_scan_fault()",
        0,
    )
    .await
}

#[tokio::test]
async fn rejected_final_scan_commit_keeps_the_last_durable_details() -> Result<(), BoxError> {
    scan_progress_failure(
        "CREATE CONSTRAINT TRIGGER reject_scan AFTER UPDATE ON storage_dr_scans
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.status='completed')
         EXECUTE FUNCTION storage_scan_fault()",
        1000,
    )
    .await
}

async fn scan_progress_failure(trigger: &'static str, saved: usize) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("platform-storage-scan") else {
        return Ok(());
    };
    with_storage(
        &db,
        db.app_dsn(),
        scan_peer().await,
        None,
        async |storage| {
            storage
                .owner
                .batch_execute(
                    "CREATE FUNCTION storage_scan_fault() RETURNS trigger LANGUAGE plpgsql AS
             $$BEGIN RAISE EXCEPTION 'scan checkpoint rejected'; END$$",
                )
                .await?;
            storage.owner.batch_execute(trigger).await?;
            let aborted = storage.run_job("dr-scan").await;
            storage.owner.batch_execute(
            "DROP TRIGGER reject_scan ON storage_dr_scans; DROP FUNCTION storage_scan_fault()"
        ).await?;
            let failed = aborted?;
            let retry = storage.run_job("dr-scan").await?;
            storage
                .owner
                .execute(
                    "DELETE FROM storage_dr_scans WHERE id IN ($1,$2)",
                    &[
                        &failed["id"].as_i64().unwrap(),
                        &retry["id"].as_i64().unwrap(),
                    ],
                )
                .await?;
            if failed["status"] != "failed"
                || failed["totalScanned"] != saved
                || failed["orphanedCount"] != saved
                || failed["details"].as_array().map(Vec::len) != Some(saved)
                || (saved != 0 && failed["details"][saved - 1]["sha256"] != format!("{saved:064x}"))
            {
                return Err(format!(
                    "scan after rejected checkpoint: status {} total {} details {}",
                    failed["status"],
                    failed["totalScanned"],
                    failed["details"].as_array().map_or(0, Vec::len)
                )
                .into());
            }
            if retry["status"] != "completed"
                || retry["totalScanned"] != 1001
                || retry["orphanedCount"] != 1001
                || retry["details"][999]["sha256"] != format!("{:064x}", 1000)
                || retry["details"][1000]["sha256"] != format!("{:064x}", 1001)
            {
                return Err("a new scan did not recover all orphan details".into());
            }
            Ok(())
        },
    )
    .await
}

#[tokio::test]
async fn lost_migration_checkpoint_blocks_cutover_and_allows_retry() -> Result<(), BoxError> {
    migration_progress_failure(
        "CREATE TRIGGER reject_migration BEFORE UPDATE ON storage_migrations FOR EACH ROW
         WHEN (NEW.migrated=1000 AND OLD.migrated=0)
         EXECUTE FUNCTION storage_migration_fault('skip')",
        0,
    )
    .await
}

#[tokio::test]
async fn rejected_final_migration_commit_preserves_progress_and_withholds_cutover(
) -> Result<(), BoxError> {
    migration_progress_failure(
        "CREATE CONSTRAINT TRIGGER reject_migration AFTER UPDATE ON storage_migrations
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
         WHEN (NEW.status='backfill' AND NEW.migrated=1001 AND OLD.migrated=1000)
         EXECUTE FUNCTION storage_migration_fault('abort')",
        1000,
    )
    .await
}

async fn migration_progress_failure(trigger: &'static str, saved: usize) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("platform-storage-migration") else {
        return Ok(());
    };
    let target = tempfile::tempdir()?;
    let config = MigrationConfig {
        provider: "posix".into(),
        bucket: target.path().to_string_lossy().into_owned(),
        ..Default::default()
    };
    // Pre-populate the first 999 verified targets. The next network copy crosses
    // the real checkpoint and the final key tells us whether copying stopped.
    let mut blobs = (0u32..1001)
        .map(|index| {
            let bytes = index.to_be_bytes();
            (setjoin_backup::digest(&bytes), bytes)
        })
        .collect::<Vec<_>>();
    blobs.sort();
    let keys = blobs
        .iter()
        .map(|(key, _)| key.as_str())
        .collect::<Vec<_>>();
    let path = |key: &str| target.path().join(&key[..2]).join(key);
    for (key, bytes) in &blobs[..999] {
        let file = path(key);
        std::fs::create_dir_all(file.parent().unwrap())?;
        std::fs::write(file, bytes)?;
    }
    let source = Arc::new(blobs[999..].to_vec());
    let s3 = common::fake_upstream(move |req| {
        let source = source.clone();
        async move {
            if req.uri().query().is_some_and(|q| q.contains("location")) {
                return Response::new(common::full("<LocationConstraint/>"));
            }
            for (key, bytes) in source.iter() {
                if req.method() == Method::GET && req.uri().path() == format!("/mailblobs/{key}") {
                    return Response::builder()
                        .header("last-modified", "Thu, 01 Oct 2026 00:00:00 GMT")
                        .body(common::full(bytes.to_vec()))
                        .unwrap();
                }
            }
            Response::builder()
                .status(404)
                .body(common::full(""))
                .unwrap()
        }
    })
    .await;
    with_storage(&db, db.app_dsn(), s3, Some(config), async |storage| {
        let owner = &storage.owner;
        owner.execute("INSERT INTO blobs(sha256,minio_ref,size_bytes,content_type)
                       SELECT k, 'mailblobs/' || k, 4, 'application/octet-stream' FROM unnest($1::text[]) k",
                       &[&keys]).await?;
        owner.execute("INSERT INTO chat_link_previews(url_hash,url,status,image_blob_sha256)
                       SELECT k, 'https://storage.test/' || k, 'ok', k FROM unnest($1::text[]) k",
                       &[&keys]).await?;
        owner.batch_execute(
            "CREATE FUNCTION storage_migration_fault() RETURNS trigger LANGUAGE plpgsql AS
             $$BEGIN
                IF TG_ARGV[0]='skip' THEN RETURN NULL; END IF;
                RAISE EXCEPTION 'migration checkpoint rejected';
             END$$",
        ).await?;
        owner.batch_execute(trigger).await?;
        let aborted = storage.run_job("migrate?target=posix").await;
        owner.batch_execute(
            "DROP TRIGGER reject_migration ON storage_migrations; DROP FUNCTION storage_migration_fault()"
        ).await?;
        let failed = aborted?;
        let last_copied = path(keys[1000]).exists();
        let retry = storage.run_job("migrate?target=posix").await?;
        owner.execute("DELETE FROM storage_migrations WHERE id IN ($1,$2)",
            &[&failed["id"].as_i64().unwrap(), &retry["id"].as_i64().unwrap()]).await?;
        owner.execute("DELETE FROM chat_link_previews WHERE url_hash=ANY($1)", &[&keys]).await?;
        owner.execute("DELETE FROM blobs WHERE sha256=ANY($1)", &[&keys]).await?;
        if failed["status"] != "failed" || failed["migrated"] != saved || failed["total"] != saved
            || last_copied != (saved != 0)
            || (saved != 0 && failed["last_key"] != keys[saved-1])
        {
            return Err(format!("migration after rejected progress: {failed} last copied={last_copied}").into());
        }
        if retry["status"] != "cutover" || retry["migrated"] != 1001 || retry["total"] != 1001
            || std::fs::read(path(keys[1000]))? != blobs[1000].1
        {
            return Err(format!("migration did not recover: {retry}").into());
        }
        Ok(())
    }).await
}
