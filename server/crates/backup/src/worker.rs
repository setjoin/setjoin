//! Backup engine with a direct publisher session, CAS claims and manifest-last commit.
mod publisher;
#[cfg(test)]
mod signing_tests;

use crate::{
    digest, json,
    restore::{parse_pin, BlobManifest, Index},
    store::Store,
};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
use publisher::{DirectDsn, Publisher, Session};
use setjoin_config_secret::artifact_signing::{
    PublicKey, SigningAlgorithm, SigningKey, MAX_PKCS8_LEN,
};
use setjoin_pg::{workers::DirectListener, Type, WorkerPool, WorkerTx};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    io::Read,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};
use zeroize::Zeroizing;

#[derive(serde::Serialize)]
struct ConfigEntry {
    value: String,
    encrypted: bool,
}
#[derive(Clone)]
struct Blob {
    hash: String,
    minio_ref: String,
    size: i64,
}
pub struct Engine {
    pool: WorkerPool,
    direct: DirectDsn,
    primary: Store,
    backup: Store,
    signer: SigningKey,
    index_pins: Vec<PublicKey>,
    replica: Option<Store>,
    replica_publication: std::sync::Arc<tokio::sync::Mutex<()>>,
}
/// Derives the primary object-store key from `blobs.minio_ref` (stripping a
/// leading `<bucket>/` prefix when `minio_ref` has the `<bucket>/<hash>` shape
/// while preserving explicit `blobs/<hash>` or bare `<hash>` spellings).
pub fn resolve_primary_source_key(hash: &str, minio_ref: &str) -> String {
    let trimmed = minio_ref.trim().trim_start_matches('/');
    if trimmed == hash {
        return hash.to_owned();
    }
    if let Some(rest) = trimmed.strip_suffix(hash) {
        if rest == "blobs/" {
            return format!("blobs/{hash}");
        }
        if let Some(prefix) = rest.strip_suffix('/') {
            if !prefix.is_empty() && !prefix.contains('/') {
                return hash.to_owned();
            }
        }
    }
    format!("blobs/{hash}")
}

/// Resolves the `primary_keys` entry to persist when a blob hits the verified
/// incremental skip path (#551): preserves the previous manifest's layout for
/// unchanged hashes before falling back to `minio_ref`.
fn resolve_incremental_bare_key(
    hash: &str,
    preferred_src: &str,
    prev_hashes: Option<&BTreeSet<String>>,
    prev_primary_keys: Option<&BTreeMap<String, String>>,
) -> bool {
    if let (Some(hashes), Some(keys)) = (prev_hashes, prev_primary_keys) {
        if hashes.contains(hash) {
            return keys.get(hash).is_some_and(|k| k == hash);
        }
    }
    preferred_src == hash
}

fn check_publication(config: &BTreeMap<String, ConfigEntry>) -> Result<(), String> {
    // Match restore's JSONB parser, but leave protected-value checks to recovery and restore.
    for (key, entry) in config {
        if key.is_empty() || serde_json::from_str::<serde_json::Value>(&entry.value).is_err() {
            return Err("config.json contains an invalid key or unreadable JSONB value".into());
        }
    }
    Ok(())
}

fn check_metadata_sizes(config: usize, signed_index: usize) -> Result<(), String> {
    if config > crate::restore::MAX_METADATA_BYTES {
        return Err("config.json exceeds restore size limit".into());
    }
    if signed_index > crate::restore::MAX_METADATA_BYTES {
        return Err("backup-manifest.json exceeds restore size limit".into());
    }
    Ok(())
}

fn parse_signing_seed(raw: &str) -> Option<Zeroizing<[u8; 32]>> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut seed = Zeroizing::new([0; 32]);
    for (i, byte) in seed.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(seed)
}

fn load_signer(path: &Path) -> Result<SigningKey, String> {
    const PRIVATE: &str = "backup signing key must be a regular non-symlink 0600 file";
    const INVALID: &str = "expected a 32-byte hex Ed25519 seed or a PKCS#8 DER signing key";
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| PRIVATE)?;
    let meta = file.metadata().map_err(|_| PRIVATE)?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
        return Err(PRIVATE.into());
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(MAX_PKCS8_LEN + 1));
    file.take((MAX_PKCS8_LEN + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| INVALID)?;
    if raw.len() > MAX_PKCS8_LEN {
        return Err(INVALID.into());
    }
    if let Some(seed) = std::str::from_utf8(&raw)
        .ok()
        .and_then(|text| parse_signing_seed(text.trim()))
    {
        return SigningKey::from_ed25519_seed(seed.as_slice()).map_err(|_| INVALID.into());
    }
    SigningKey::from_pkcs8_der(&raw).map_err(|_| INVALID.into())
}

fn index_pins(signer: &SigningKey, previous: Option<&str>) -> Result<Vec<PublicKey>, String> {
    let mut pins = vec![signer.public_key()];
    if let Some(pin) = previous {
        pins.push(parse_pin(pin)?);
    }
    Ok(pins)
}

type Publication = [(String, Vec<u8>, &'static str); 5];

fn prepare_publication(
    manifest: BlobManifest,
    config: Vec<u8>,
    signer: &SigningKey,
) -> Result<Publication, String> {
    let (schema_version, signing_algorithm) = match signer.algorithm() {
        SigningAlgorithm::Ed25519 => (1, None),
        SigningAlgorithm::MlDsa65 => (2, Some(SigningAlgorithm::MlDsa65)),
    };
    let public = signer.public_key();
    let mut index = Index {
        schema_version,
        timestamp: manifest.timestamp.clone(),
        config_size_bytes: config.len() as i64,
        config_sha256: digest(&config),
        blob_count: manifest.count,
        blob_total_size_bytes: manifest.total_size,
        blob_manifest: manifest,
        signing_algorithm,
        signing_key_id: digest(public.as_bytes()),
        signing_public_key: STANDARD_NO_PAD.encode(public.as_bytes()),
        signature: String::new(),
    };
    let signature = signer
        .sign(json(&index).as_bytes())
        .map_err(|_| "backup manifest signing failed")?;
    index.signature = STANDARD_NO_PAD.encode(signature);
    let signed_index = json(&index).into_bytes();
    check_metadata_sizes(config.len(), signed_index.len())?;
    let stamp = &index.timestamp;
    Ok([
        (
            format!("manifests/incr-{stamp}.json"),
            json(&index.blob_manifest).into_bytes(),
            "write blob manifest",
        ),
        (
            format!("config-{stamp}.json"),
            config.clone(),
            "write config",
        ),
        ("config.json".into(), config, "write latest config"),
        (
            format!("backup-manifest-{stamp}.json"),
            signed_index.clone(),
            "write index",
        ),
        (
            "backup-manifest.json".into(),
            signed_index,
            "write latest index",
        ),
    ])
}

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}
fn fallback(k: &str, default: &str) -> String {
    let v = env(k);
    if v.is_empty() {
        default.into()
    } else {
        v
    }
}
impl Engine {
    /// Backup configuration enables the transferred worker. The existing Go
    /// launcher must be explicitly disabled before Rust can take shared effects.
    pub fn from_environment() -> Result<Option<Self>, String> {
        if env("BACKUP_PROVIDER").is_empty() || env("BACKUP_BUCKET").is_empty() {
            return Ok(None);
        }
        if env("RUST_BACKUP_ENGINE_ENABLED") == "false" {
            return Ok(None);
        }
        let signing = (|| {
            let path = env("BACKUP_SIGNING_KEY_FILE");
            if path.trim().is_empty() {
                return Err(
                    "BACKUP_SIGNING_KEY_FILE is required when backups are enabled".to_owned(),
                );
            }
            let signer = load_signer(Path::new(&path))?;
            let previous = std::env::var_os("BACKUP_PREVIOUS_TRUSTED_PUBLIC_KEY")
                .map(|pin| pin.into_string().map_err(|_| "invalid previous backup pin"))
                .transpose()?;
            let pins = index_pins(&signer, previous.as_deref())?;
            Ok((signer, pins))
        })();
        let (signer, index_pins) = match signing {
            Ok(s) => s,
            Err(e) => {
                eprintln!("backup signing key invalid — backups disabled: {e}");
                return Ok(None);
            }
        };
        let request = env("DB_DSN");
        if request.is_empty() {
            return Err("DB_DSN is required for backup-engine".into());
        }
        let worker = env("DB_WORKER_DSN");
        let direct = DirectDsn::new(&env("DB_DIRECT_DSN"), &worker)?;
        let pool = WorkerPool::from_dsn(&worker, 2).map_err(|e| e.to_string())?;
        let primary_endpoint =
            fallback("S3_ENDPOINT", &fallback("MINIO_ENDPOINT", "127.0.0.1:9000"));
        let primary_endpoint = if primary_endpoint.contains("://") {
            primary_endpoint
        } else {
            format!(
                "{}://{primary_endpoint}",
                if fallback("S3_SECURE", &fallback("MINIO_SECURE", "false")) == "true" {
                    "https"
                } else {
                    "http"
                }
            )
        };
        let primary = Store::new(
            &primary_endpoint,
            "us-east-1",
            &fallback("S3_BUCKET", &fallback("MINIO_BUCKET", "mailblobs")),
            &fallback("S3_ACCESS_KEY", &env("MINIO_ACCESS_KEY")),
            &fallback("S3_SECRET_KEY", &env("MINIO_SECRET_KEY")),
        )?;
        let backup = match Store::driver(
            &env("BACKUP_PROVIDER"),
            &env("BACKUP_ENDPOINT"),
            &env("BACKUP_REGION"),
            &env("BACKUP_BUCKET"),
            &env("BACKUP_ACCESS_KEY"),
            &env("BACKUP_SECRET_KEY"),
        ) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("backup driver init failed — backups disabled: {e}");
                return Ok(None);
            }
        };
        let replica = if !env("BACKUP_REPLICA_PROVIDER").is_empty()
            && !env("BACKUP_REPLICA_BUCKET").is_empty()
        {
            match Store::driver(
                &env("BACKUP_REPLICA_PROVIDER"),
                &env("BACKUP_REPLICA_ENDPOINT"),
                &env("BACKUP_REPLICA_REGION"),
                &env("BACKUP_REPLICA_BUCKET"),
                &env("BACKUP_REPLICA_ACCESS_KEY"),
                &env("BACKUP_REPLICA_SECRET_KEY"),
            ) {
                Ok(s) => Some(s),
                Err(e) => {
                    eprintln!("replica driver init failed: {e}");
                    None
                }
            }
        } else {
            None
        };
        Ok(Some(Self {
            pool,
            direct,
            primary,
            backup,
            signer,
            index_pins,
            replica,
            replica_publication: Default::default(),
        }))
    }
    pub async fn run(self, stop: impl Future<Output = ()>) -> Result<(), String> {
        tokio::pin!(stop);
        let publisher = tokio::select! {
            biased;
            _ = &mut stop => return Ok(()),
            result = self.direct.acquire() => result?,
        };
        let mut initialized = false;
        let mut replicas = tokio::task::JoinSet::new();
        let mut active = None;
        let work = async {
            loop {
                match self.direct.listen().await {
                    Ok(listener) => {
                        let listener = active.insert(listener);
                        let Err(e) = self
                            .serve(listener, &publisher, &mut initialized, &mut replicas)
                            .await
                        else {
                            return;
                        };
                        eprintln!("backup listener reconnect: {e}");
                        if let Some(listener) = active.take() {
                            let _ = listener.close().await;
                        }
                    }
                    Err(e) => eprintln!("backup listener: {e}"),
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        };
        let result = publisher.run_locked(stop, work).await;
        replicas.shutdown().await;
        // A concurrent disconnect can also fail close/unlock during a clean stop.
        if let Some(listener) = active {
            if let Err(e) = listener.close().await {
                eprintln!("backup listener close: {e}");
            }
        }
        if let Err(e) = publisher.session.release().await {
            eprintln!("backup publisher release: {e}");
        }
        result
    }

    async fn begin_publisher_write(
        &self,
        publisher: &Publisher<impl Session>,
    ) -> Result<WorkerTx, String> {
        let tx = self.pool.begin_read_write().await.map_err(|e| e.message)?;
        // Checkout can block. Probe the separate lock session after it completes.
        if let Err(e) = publisher.ensure_connected().await {
            let _ = tx.rollback().await;
            return Err(e);
        }
        Ok(tx)
    }

    async fn drain_pending(
        &self,
        publisher: &Publisher<impl Session>,
        initialized: &mut bool,
        replicas: &mut tokio::task::JoinSet<()>,
    ) -> Result<(), String> {
        if !*initialized {
            let mut tx = self.begin_publisher_write(publisher).await?;
            if let Err(e) = tx
                .query(
                    "UPDATE backup_runs SET status='pending',started_at=NULL WHERE status='running'",
                    &[],
                )
                .await
            {
                let _ = tx.rollback().await;
                return Err(format!("backup stale-running reclaim: {}", e.message));
            }
            tx.commit().await.map_err(|e| e.message)?;
            *initialized = true;
        }
        // LISTEN does not replay notifications missed while disconnected.
        let mut tx = self
            .pool
            .begin_repeatable_read_only()
            .await
            .map_err(|e| e.message)?;
        let rows = match tx
            .query(
                "SELECT id FROM backup_runs WHERE status='pending' ORDER BY id",
                &[],
            )
            .await
        {
            Ok(rows) => rows,
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(format!("backup pending drain: {}", e.message));
            }
        };
        tx.commit().await.map_err(|e| e.message)?;
        for row in rows {
            self.process(row.get(0), publisher, replicas).await;
        }
        Ok(())
    }
    async fn serve(
        &self,
        listener: &mut DirectListener,
        publisher: &Publisher<impl Session>,
        initialized: &mut bool,
        replicas: &mut tokio::task::JoinSet<()>,
    ) -> Result<(), String> {
        self.drain_pending(publisher, initialized, replicas).await?;
        while let Some(n) = listener.recv().await {
            while replicas.try_join_next().is_some() {}
            if let Ok(id) = n.payload().parse::<i64>() {
                self.process(id, publisher, replicas).await;
            }
        }
        Err("backup_run LISTEN connection closed".into())
    }
    async fn process(
        &self,
        id: i64,
        publisher: &Publisher<impl Session>,
        replicas: &mut tokio::task::JoinSet<()>,
    ) {
        if let Err(e) = self.process_inner(id, publisher, replicas).await {
            eprintln!("backup run {id}: {e}");
        }
    }
    async fn process_inner(
        &self,
        id: i64,
        publisher: &Publisher<impl Session>,
        replicas: &mut tokio::task::JoinSet<()>,
    ) -> Result<(), String> {
        let mut tx = self.begin_publisher_write(publisher).await?;
        let claim = match tx
            .query(
                "UPDATE backup_runs SET status='running',started_at=now() WHERE id=$1 AND status='pending' RETURNING id",
                &[(&id, Type::INT8)],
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
        if claim.is_empty() {
            return Ok(());
        }
        let rows = {
            let mut tx = self
                .pool
                .begin_repeatable_read_only()
                .await
                .map_err(|e| e.message)?;
            match tx
                .query(
                    "SELECT sha256, minio_ref, size_bytes FROM public.blob_live_catalog()",
                    &[],
                )
                .await
            {
                Ok(rows) => {
                    tx.commit().await.map_err(|e| e.message)?;
                    rows
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    return self.fail(publisher, id, vec![e.message], (0, 0, 0)).await;
                }
            }
        };
        let mut blobs = Vec::with_capacity(rows.len());
        for r in &rows {
            let hash = r
                .try_get::<_, String>(0)
                .map_err(|e| format!("decode live catalog sha256: {e}"))?;
            let minio_ref = r
                .try_get::<_, String>(1)
                .map_err(|e| format!("decode live catalog minio_ref: {e}"))?;
            let size = r
                .try_get::<_, i64>(2)
                .map_err(|e| format!("decode live catalog size_bytes: {e}"))?;
            blobs.push(Blob {
                hash,
                minio_ref,
                size,
            });
        }
        let mut prev_manifest: Option<(BTreeSet<String>, BTreeMap<String, String>)> = None;
        let mut copied = 0i32;
        let mut skipped = 0i32;
        let mut errors = vec![];
        let mut primary_keys: BTreeMap<String, String> = BTreeMap::new();
        for blob in &blobs {
            if blob.hash.len() != 64
                || !blob
                    .hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || blob.size < 0
            {
                errors.push(format!(
                    "blob {:?} has invalid inventory metadata",
                    blob.hash
                ));
                continue;
            }
            let dest_key = format!("blobs/{}", blob.hash);
            let preferred_src = resolve_primary_source_key(&blob.hash, &blob.minio_ref);
            if self
                .backup
                .head(&dest_key)
                .await
                .is_ok_and(|s| s as i64 == blob.size)
                && verify(&self.backup, blob).await.is_ok()
            {
                if prev_manifest.is_none() {
                    let previous =
                        crate::restore::download_previous_manifest(&self.backup, &self.index_pins)
                            .await;
                    prev_manifest = Some(match previous {
                        Ok(Some(index)) => {
                            let manifest = index.blob_manifest;
                            (manifest.hashes.into_iter().collect(), manifest.primary_keys)
                        }
                        Ok(None) => Default::default(),
                        Err(e) => {
                            errors.push(e);
                            break;
                        }
                    });
                }
                let prev = prev_manifest.as_ref();
                if resolve_incremental_bare_key(
                    &blob.hash,
                    &preferred_src,
                    prev.map(|(h, _)| h),
                    prev.map(|(_, k)| k),
                ) {
                    primary_keys.insert(blob.hash.clone(), blob.hash.clone());
                }
                skipped += 1;
                continue;
            }
            // Resolve primary object key from minio_ref (supporting both bare `<sha>`
            // objects stored by blobs.rs/mailbox_io.rs and `blobs/<sha>` legacy keys).
            let alt_src = if preferred_src != dest_key {
                dest_key.clone()
            } else {
                blob.hash.clone()
            };
            let copy_res = if self.backup.needs_source_metadata() {
                // minio-go obtains source object metadata before streaming a copy.
                let source_key = if self.primary.head(&preferred_src).await.is_ok() {
                    preferred_src
                } else if self.primary.head(&alt_src).await.is_ok() {
                    alt_src
                } else {
                    preferred_src
                };
                self.backup
                    .copy_from_key(&self.primary, &source_key, &dest_key, blob.size as u64)
                    .await
                    .map(|()| source_key)
            } else {
                match self
                    .backup
                    .copy_from_key(&self.primary, &preferred_src, &dest_key, blob.size as u64)
                    .await
                {
                    Ok(()) => Ok(preferred_src),
                    Err(primary_err) => self
                        .backup
                        .copy_from_key(&self.primary, &alt_src, &dest_key, blob.size as u64)
                        .await
                        .map(|()| alt_src)
                        .map_err(|_| primary_err),
                }
            };
            let source_key = match copy_res {
                Ok(key) => key,
                Err(e) => {
                    errors.push(format!("blob {}: copy/close: {e}", blob.hash));
                    continue;
                }
            };
            if source_key == blob.hash {
                primary_keys.insert(blob.hash.clone(), blob.hash.clone());
            }
            if let Err(e) = verify(&self.backup, blob).await {
                errors.push(format!(
                    "backup integrity check failed for {}: {e}",
                    blob.hash
                ));
                continue;
            }
            copied += 1;
        }
        let counts = (blobs.len() as i32, copied, skipped);
        if !errors.is_empty() {
            return self.fail(publisher, id, errors, counts).await;
        }
        let config_rows = {
            let mut tx = self
                .pool
                .begin_repeatable_read_only()
                .await
                .map_err(|e| e.message)?;
            match tx
                .query(
                    "SELECT key,value::text,encrypted FROM system_config ORDER BY key",
                    &[],
                )
                .await
            {
                Ok(rows) => {
                    tx.commit().await.map_err(|e| e.message)?;
                    Ok(rows)
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e.message)
                }
            }
        };
        let config = match config_rows {
            Ok(rows) => rows
                .into_iter()
                .map(|r| {
                    (
                        r.get::<_, String>(0),
                        ConfigEntry {
                            value: r.get(1),
                            encrypted: r.get(2),
                        },
                    )
                })
                .collect::<BTreeMap<_, _>>(),
            Err(e) => return self.fail(publisher, id, vec![e], counts).await,
        };
        if let Err(e) = check_publication(&config) {
            return self.fail(publisher, id, vec![e], counts).await;
        }
        let config = json(&config).into_bytes();
        let stamp = jiff::Timestamp::now()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y%m%dT%H%M%SZ")
            .to_string();
        let manifest = BlobManifest {
            timestamp: stamp.clone(),
            kind: "incr".into(),
            hashes: blobs.iter().map(|b| b.hash.clone()).collect(),
            count: blobs.len() as i64,
            total_size: blobs.iter().map(|b| b.size).sum(),
            primary_keys,
        };
        let size = config.len() as i64;
        let total = manifest.total_size;
        let writes = match prepare_publication(manifest, config, &self.signer) {
            Ok(writes) => writes,
            Err(e) => return self.fail(publisher, id, vec![e], counts).await,
        };
        // A later run may replace the latest pointers before the replica reads them.
        let mut replica_objects = Vec::new();
        for (key, data, context) in writes {
            if self.replica.is_some() {
                replica_objects.push((key.clone(), data.len(), digest(&data)));
            }
            publisher.ensure_connected().await?;
            if let Err(e) = self.backup.put(&key, data).await {
                return self
                    .fail(publisher, id, vec![format!("{context}: {e}")], counts)
                    .await;
            }
        }
        let count = counts.0;
        match self.begin_publisher_write(publisher).await {
            Ok(mut tx) => {
                let res = tx
                    .query(
                        "UPDATE backup_runs SET status='completed',completed_at=now(),blob_count=$1,blobs_copied=$2,blobs_skipped=$3,config_size=$4,blob_total_size=$5,manifest_timestamp=$6 WHERE id=$7 AND status='running'",
                        &[
                            (&count, Type::INT4),
                            (&copied, Type::INT4),
                            (&skipped, Type::INT4),
                            (&size, Type::INT8),
                            (&total, Type::INT8),
                            (&stamp, Type::TEXT),
                            (&id, Type::INT8),
                        ],
                    )
                    .await;
                match res {
                    Ok(_) => {
                        if let Err(e) = tx.commit().await {
                            eprintln!(
                                "backup terminal completed-UPDATE commit failed: {}",
                                e.message
                            );
                        }
                    }
                    Err(e) => {
                        let _ = tx.rollback().await;
                        eprintln!("backup terminal completed-UPDATE failed: {}", e.message);
                    }
                }
            }
            Err(e) => eprintln!("backup terminal completed-UPDATE failed: {e}"),
        }
        publisher.ensure_connected().await?;
        if let Some(replica) = &self.replica {
            let backup = self.backup.clone();
            let replica = replica.clone();
            let publication = self.replica_publication.clone();
            let publisher = publisher.clone();
            replicas.spawn(async move {
                replicate(
                    backup,
                    replica,
                    blobs,
                    replica_objects,
                    &publication,
                    &publisher,
                )
                .await;
            });
        }
        if let Err(e) = self.retention().await {
            eprintln!("backup retention: {e}");
        }
        Ok(())
    }
    async fn fail(
        &self,
        publisher: &Publisher<impl Session>,
        id: i64,
        errors: Vec<String>,
        (count, copied, skipped): (i32, i32, i32),
    ) -> Result<(), String> {
        let errors = json(&errors);
        let mut tx = self.begin_publisher_write(publisher).await?;
        let res = tx
            .query(
                "UPDATE backup_runs SET status='failed',completed_at=now(),blob_count=$1,blobs_copied=$2,blobs_skipped=$3,error_log=$4::jsonb WHERE id=$5 AND status='running'",
                &[
                    (&count, Type::INT4),
                    (&copied, Type::INT4),
                    (&skipped, Type::INT4),
                    (&errors, Type::TEXT),
                    (&id, Type::INT8),
                ],
            )
            .await;
        match res {
            Ok(_) => {
                tx.commit().await.map_err(|e| e.message)?;
                Ok(())
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e.message)
            }
        }
    }
    async fn retention_depths(&self) -> Result<[usize; 3], String> {
        let mut scheme = "7d4w12m".to_owned();
        {
            let mut tx = self
                .pool
                .begin_repeatable_read_only()
                .await
                .map_err(|e| e.message)?;
            match tx
                .query(
                    "SELECT value::text FROM system_config WHERE key='backup.retention_policy'",
                    &[],
                )
                .await
            {
                Ok(rows) => {
                    tx.commit().await.map_err(|err| err.message)?;
                    if let Some(row) = rows.first() {
                        let policy: serde_json::Value =
                            serde_json::from_str(&row.get::<_, String>(0))
                                .map_err(|_| "invalid backup retention policy")?;
                        let policy = policy
                            .as_object()
                            .ok_or("invalid backup retention policy")?;
                        if let Some(gfs) = policy.get("gfs") {
                            scheme = gfs.as_str().ok_or("invalid GFS retention policy")?.into();
                        }
                    }
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(e.message);
                }
            }
        }
        parse_retention_depths(&scheme)
    }
    async fn retention(&self) -> Result<(), String> {
        let depths = self.retention_depths().await?;
        let rows = {
            let mut tx = self
                .pool
                .begin_repeatable_read_only()
                .await
                .map_err(|e| e.message)?;
            match tx
                .query(
                    "SELECT id,manifest_timestamp FROM backup_runs WHERE status='completed' AND manifest_timestamp IS NOT NULL",
                    &[],
                )
                .await
            {
                Ok(rows) => {
                    tx.commit().await.map_err(|e| e.message)?;
                    rows
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(e.message);
                }
            }
        };
        let mut runs: Vec<_> = rows.into_iter().map(|r| (r.get(0), r.get(1))).collect();
        'batch: for batch in prunable_runs(&mut runs, depths) {
            let (id, stamp) = &batch[0];
            for key in [
                format!("manifests/incr-{stamp}.json"),
                format!("config-{stamp}.json"),
                format!("backup-manifest-{stamp}.json"),
            ] {
                if let Err(e) = self.backup.delete(&key).await {
                    eprintln!("backup retention keeps run {id} for retry: {e}");
                    continue 'batch;
                }
            }
            for &(id, _) in batch {
                match self.pool.begin_read_write().await {
                    Ok(mut tx) => {
                        match tx
                            .query("DELETE FROM backup_runs WHERE id=$1", &[(&id, Type::INT8)])
                            .await
                        {
                            Ok(_) => {
                                if let Err(e) = tx.commit().await {
                                    eprintln!("backup retention row delete commit: {}", e.message);
                                }
                            }
                            Err(e) => {
                                let _ = tx.rollback().await;
                                eprintln!("backup retention row delete: {}", e.message);
                            }
                        }
                    }
                    Err(e) => eprintln!("backup retention row delete: {}", e.message),
                }
            }
        }
        Ok(())
    }
}
fn parse_retention_depths(mut scheme: &str) -> Result<[usize; 3], String> {
    let mut depths = [7, 4, 12];
    let mut seen = [false; 3];
    loop {
        let digits = scheme.bytes().take_while(u8::is_ascii_digit).count();
        let (count, rest) = scheme.split_at(digits);
        let tier = b"dwm"
            .iter()
            .position(|unit| rest.as_bytes().first() == Some(unit))
            .ok_or("invalid GFS retention policy")?;
        if seen[tier] {
            return Err("duplicate GFS retention tier".into());
        }
        seen[tier] = true;
        depths[tier] = count.parse().map_err(|_| "invalid GFS retention depth")?;
        scheme = &rest[1..];
        if scheme.is_empty() {
            return Ok(depths);
        }
    }
}

fn prunable_runs(
    runs: &mut [(i64, String)],
    depths: [usize; 3],
) -> impl Iterator<Item = &[(i64, String)]> {
    // A reclaimed job can publish a newer snapshot than a later queued job.
    runs.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
    let mut seen = Default::default();
    runs.chunk_by(|a, b| a.1 == b.1)
        .filter(move |batch| !retain_manifest_stamp(&mut seen, depths, &batch[0].1))
}

fn retain_manifest_stamp(
    seen: &mut [BTreeMap<String, String>; 3],
    depths: [usize; 3],
    stamp: &str,
) -> bool {
    let time = match jiff::civil::DateTime::strptime("%Y%m%dT%H%M%SZ", stamp) {
        Ok(t) if t.strftime("%Y%m%dT%H%M%SZ").to_string() == stamp => t,
        _ => return true,
    };
    let week = time.date().iso_week_date();
    let keys = [
        time.strftime("%Y-%m-%d").to_string(),
        format!("{}-W{}", week.year(), week.week()),
        time.strftime("%Y-%m").to_string(),
    ];
    let mut keep = false;
    for (n, key) in keys.into_iter().enumerate() {
        // Runs completed in the same second share all three object keys.
        if let Some(retained) = seen[n].get(&key) {
            keep |= retained == stamp;
        } else if seen[n].len() < depths[n] {
            seen[n].insert(key, stamp.to_owned());
            keep = true;
        }
    }
    keep
}

async fn verify(store: &Store, blob: &Blob) -> Result<(), String> {
    let key = format!("blobs/{}", blob.hash);
    let size = store
        .head(&key)
        .await
        .map_err(|e| format!("head object: {e}"))?;
    if size as i64 != blob.size {
        return Err(format!(
            "size mismatch (expected {}, got {size})",
            blob.size
        ));
    }
    let (hash, size) = store
        .body_digest(&key)
        .await
        .map_err(|e| format!("read/close object: {e}"))?;
    if size as i64 != blob.size {
        return Err(format!(
            "read size mismatch (expected {}, got {size})",
            blob.size
        ));
    }
    if hash != blob.hash {
        return Err(format!("sha-256 mismatch (got {hash})"));
    }
    Ok(())
}

async fn replicate(
    backup: Store,
    replica: Store,
    blobs: Vec<Blob>,
    objects: Vec<(String, usize, String)>,
    publication: &tokio::sync::Mutex<()>,
    publisher: &Publisher<impl Session>,
) {
    for blob in blobs {
        let key = format!("blobs/{}", blob.hash);
        if replica
            .head(&key)
            .await
            .is_ok_and(|n| n as i64 == blob.size)
            && verify(&replica, &blob).await.is_ok()
        {
            continue;
        }
        // minio obtains metadata before opening the source stream.
        if replica.needs_source_metadata() {
            let _ = backup.head(&key).await;
        }
        let result = async {
            replica.copy_from(&backup, &key, blob.size as u64).await?;
            verify(&replica, &blob).await
        }
        .await;
        if let Err(e) = result {
            eprintln!("replica blob {}: {e}", blob.hash);
            return;
        }
    }
    // Check the source pointers under the same lock as their publication.
    let _guard = publication.lock().await;
    // Same-second runs also share timestamped keys. Verify every source before replacing any.
    let mut pending = Vec::new();
    for (key, size, hash) in objects {
        match backup.get(&key, size).await {
            Ok(bytes) if bytes.len() == size && digest(&bytes) == hash => {
                pending.push((key, bytes));
            }
            Ok(_) => {
                eprintln!("replica manifest {key}: source changed after publication");
                return;
            }
            Err(e) => {
                eprintln!("replica manifest {key}: {e}");
                return;
            }
        }
    }
    for (key, bytes) in pending {
        if publisher.ensure_connected().await.is_err() {
            return;
        }
        if let Err(e) = replica.put(&key, bytes).await {
            eprintln!("replica manifest {key}: {e}");
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{resolve_incremental_bare_key, resolve_primary_source_key, DirectDsn, Publisher};
    use std::{
        collections::{BTreeMap, BTreeSet},
        future::{pending, ready},
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
        time::Duration,
    };
    use tokio_util::sync::CancellationToken;

    #[derive(Clone, Default)]
    struct TestSession {
        disconnected: CancellationToken,
        probes: Arc<AtomicUsize>,
        fail_at: usize,
    }

    impl super::Session for TestSession {
        async fn probe(&self) -> Result<(), String> {
            if self.probes.fetch_add(1, Ordering::SeqCst) + 1 == self.fail_at {
                return Err("probe failed".into());
            }
            Ok(())
        }

        async fn connection_lost(&self) {
            self.disconnected.cancelled().await;
        }
    }

    #[tokio::test]
    async fn run_locked_cancels_in_flight_work_on_connection_lost() {
        let publisher = Publisher::new(TestSession::default());
        let dropped = CancellationToken::new();
        let work = async {
            let _guard = dropped.clone().drop_guard();
            publisher.session.disconnected.cancel();
            pending().await
        };
        let run = publisher.run_locked(pending(), work);
        let result = tokio::time::timeout(Duration::from_secs(1), run).await;
        assert!(matches!(result, Ok(Err(e)) if e == "backup publisher lock connection lost"));
        assert!(dropped.is_cancelled());
        assert!(publisher.ensure_connected().await.is_err());
    }

    #[tokio::test]
    async fn run_locked_stop_wins_simultaneous_disconnect() {
        let publisher = Publisher::new(TestSession::default());
        publisher.session.disconnected.cancel();
        let mut started = false;
        let result = publisher
            .run_locked(ready(()), async { started = true })
            .await;
        assert_eq!(result, Ok(()));
        assert!(!started);
    }

    #[tokio::test]
    async fn run_locked_failed_replica_probe_stops_all_publishers() {
        let publisher = Publisher::new(TestSession {
            fail_at: 2,
            ..Default::default()
        });
        let replica = publisher.clone();
        let work = async {
            assert!(publisher.ensure_connected().await.is_ok());
            assert!(replica.ensure_connected().await.is_err());
            assert!(publisher.ensure_connected().await.is_err());
            pending().await
        };
        let run = publisher.run_locked(pending(), work);
        let result = tokio::time::timeout(Duration::from_secs(1), run).await;
        assert!(matches!(result, Ok(Err(_))));
        assert_eq!(publisher.session.probes.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn signing_seed_rejects_signed_byte_pairs() {
        let mut raw = "aB".repeat(32);
        assert_eq!(
            super::parse_signing_seed(&raw).as_deref(),
            Some(&[0xab; 32])
        );
        raw.replace_range(30..32, "+1");
        assert!(super::parse_signing_seed(&raw).is_none());
    }

    #[test]
    fn publication_checks_jsonb_without_reinterpreting_encrypted_rows() -> Result<(), String> {
        let row = |key: &str, value: &str, encrypted| {
            BTreeMap::from([(
                key.to_owned(),
                super::ConfigEntry {
                    value: value.to_owned(),
                    encrypted,
                },
            )])
        };
        let synthetic = row("fixture", r#"{"n": 1}"#, true);
        super::check_publication(&synthetic)?;
        assert_eq!(
            super::json(&synthetic),
            r#"{"fixture":{"value":"{\"n\": 1}","encrypted":true}}"#
        );
        let deep = format!("{}0{}", "[".repeat(256), "]".repeat(256));
        assert!(super::check_publication(&row("setting", &deep, false)).is_err());
        assert!(super::check_publication(&row("", "true", false)).is_err());
        Ok(())
    }

    #[test]
    fn publication_respects_restore_metadata_limits() {
        let limit = crate::restore::MAX_METADATA_BYTES;
        assert_eq!(super::check_metadata_sizes(limit, limit), Ok(()));
        assert_eq!(
            super::check_metadata_sizes(limit + 1, 1),
            Err("config.json exceeds restore size limit".into())
        );
        assert_eq!(
            super::check_metadata_sizes(1, limit + 1),
            Err("backup-manifest.json exceeds restore size limit".into())
        );
    }

    #[test]
    fn malformed_retention_depths_cannot_trigger_pruning() {
        use super::parse_retention_depths;
        assert_eq!(parse_retention_depths("7d4w12m"), Ok([7, 4, 12]));
        assert_eq!(parse_retention_depths("0w1d"), Ok([1, 0, 12]));
        for bad in [
            "",
            "-1d4w12m",
            "7d0d",
            "7d4w12",
            "7d4w12m!",
            "1.5d",
            "1年",
            "18446744073709551616d",
        ] {
            assert!(parse_retention_depths(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn retention_uses_snapshot_time_even_when_jobs_finish_out_of_order() {
        let runs = vec![
            (3, "20260102T110000Z".to_owned()),
            (2, "invalid".to_owned()),
            (1, "20260102T120000Z".to_owned()),
        ];
        for depths in [[1, 0, 0], [0, 1, 0], [0, 0, 1]] {
            let mut sorted = runs.clone();
            assert_eq!(
                super::prunable_runs(&mut sorted, depths).collect::<Vec<_>>(),
                [&runs[..1]]
            );
        }
    }

    #[test]
    fn retention_attempts_each_expired_object_set_once_per_pass() {
        let mut runs = [
            (1, "20260102T110000Z".to_owned()),
            (2, "20260102T120000Z".to_owned()),
            (3, "20260102T100000Z".to_owned()),
            (4, "20260102T110000Z".to_owned()),
        ];
        let batches = super::prunable_runs(&mut runs, [1, 0, 0])
            .map(|batch| batch.iter().map(|(id, _)| *id).collect::<Vec<_>>())
            .collect::<Vec<_>>();
        assert_eq!(batches, [vec![4, 1], vec![3]]);
    }

    #[test]
    fn retention_protects_every_row_sharing_a_kept_stamp() {
        for depths in [[1, 0, 0], [0, 1, 0], [0, 0, 1], [7, 4, 12]] {
            let mut seen = Default::default();
            let mut keep = |stamp: &str| super::retain_manifest_stamp(&mut seen, depths, stamp);
            assert!(keep("20260102T120000Z"));
            assert!(!keep("20260102T115959Z"));
            assert!(keep("20260102T120000Z"));
            assert!(!keep("20260102T115959Z"));
        }
    }

    #[tokio::test]
    async fn replica_rechecks_lock_before_each_latest_pointer() -> Result<(), String> {
        use super::{digest, replicate};
        use crate::recovery::tests::verified_fixture;

        let (_source, source, _) = verified_fixture().await;
        let (_target, target, _) = verified_fixture().await;
        let config = "config.json";
        let manifest = "backup-manifest.json";
        for key in [config, manifest] {
            source.put(key, b"new".to_vec()).await?;
        }
        for fail_at in [1, 2] {
            for key in [config, manifest] {
                target.put(key, b"old".to_vec()).await?;
            }
            let publisher = Publisher::new(TestSession {
                fail_at,
                ..Default::default()
            });
            replicate(
                source.clone(),
                target.clone(),
                vec![],
                vec![
                    (config.into(), 3, digest(b"new")),
                    (manifest.into(), 3, digest(b"new")),
                ],
                &tokio::sync::Mutex::new(()),
                &publisher,
            )
            .await;
            let expected = if fail_at == 1 { b"old" } else { b"new" };
            assert_eq!(target.get(config, 3).await?, expected);
            assert_eq!(target.get(manifest, 3).await?, b"old");
            assert_eq!(publisher.session.probes.load(Ordering::SeqCst), fail_at);
        }
        Ok(())
    }

    #[tokio::test]
    async fn replica_publishes_only_after_matching_blobs_and_metadata() -> Result<(), String> {
        use super::{digest, replicate, Blob};
        use crate::recovery::tests::verified_fixture;

        let (_source, source, _) = verified_fixture().await;
        let (_target, target, _) = verified_fixture().await;
        let latest = "backup-manifest.json";
        let config = "config.json";
        let stamped = "config-20260102T000000Z.json";
        let blob = Blob {
            hash: digest(b"new"),
            minio_ref: String::new(),
            size: 3,
        };
        let key = format!("blobs/{}", blob.hash);
        let publication = tokio::sync::Mutex::new(());
        let publisher = Publisher::new(TestSession::default());
        let run = || {
            replicate(
                source.clone(),
                target.clone(),
                vec![blob.clone()],
                vec![
                    (stamped.into(), 3, digest(b"cfg")),
                    (config.into(), 3, digest(b"cfg")),
                    (latest.into(), 3, digest(b"new")),
                ],
                &publication,
                &publisher,
            )
        };
        target.put(stamped, b"old".to_vec()).await?;
        source.put(stamped, b"cfg".to_vec()).await?;
        target.put(latest, b"old".to_vec()).await?;
        source.put(latest, b"new".to_vec()).await?;
        source.put(config, b"cfg".to_vec()).await?;
        run().await;
        assert_eq!(target.get(latest, 3).await?, b"old");
        assert!(target.head(config).await.is_err());

        source.put(&key, b"new".to_vec()).await?;
        source.delete(config).await?;
        run().await;
        assert_eq!(target.get(stamped, 3).await?, b"old");
        assert_eq!(target.get(&key, 3).await?, b"new");
        assert_eq!(target.get(latest, 3).await?, b"old");
        for bytes in [b"cf".as_slice(), b"bad", b"cfg2"] {
            source.put(config, bytes.to_vec()).await?;
            run().await;
            assert!(target.head(config).await.is_err());
            assert_eq!(target.get(latest, 3).await?, b"old");
        }
        source.put(config, b"cfg".to_vec()).await?;
        target.put(config, b"old".to_vec()).await?;
        source.put(latest, b"bad".to_vec()).await?;
        run().await;
        assert_eq!(target.get(stamped, 3).await?, b"old");
        assert_eq!(target.get(config, 3).await?, b"old");
        assert_eq!(target.get(latest, 3).await?, b"old");

        source.put(latest, b"new".to_vec()).await?;
        run().await;
        assert_eq!(target.get(stamped, 3).await?, b"cfg");
        assert_eq!(target.get(config, 3).await?, b"cfg");
        assert_eq!(target.get(latest, 3).await?, b"new");
        Ok(())
    }

    #[test]
    fn resolve_primary_source_key_handles_bare_bucket_and_prefixed_layouts() {
        let sha = "a".repeat(64);
        assert_eq!(resolve_primary_source_key(&sha, &sha), sha);
        assert_eq!(
            resolve_primary_source_key(&sha, &format!("mailblobs/{sha}")),
            sha
        );
        assert_eq!(
            resolve_primary_source_key(&sha, &format!("blobs/{sha}")),
            format!("blobs/{sha}")
        );
    }

    #[test]
    fn resolve_incremental_bare_key_preserves_previous_manifest_layout() {
        let bare = "a".repeat(64);
        let prefixed = "b".repeat(64);
        let fresh = "c".repeat(64);
        let hashes: BTreeSet<String> = [bare.clone(), prefixed.clone()].into_iter().collect();
        let mut prev_keys = BTreeMap::new();
        prev_keys.insert(bare.clone(), bare.clone());

        // Previous manifest recorded bare -> stays bare even if preferred_src is blobs/<sha>.
        assert!(resolve_incremental_bare_key(
            &bare,
            &format!("blobs/{bare}"),
            Some(&hashes),
            Some(&prev_keys)
        ));
        // Previous manifest recorded prefixed (absent from primary_keys) -> stays prefixed.
        assert!(!resolve_incremental_bare_key(
            &prefixed,
            &prefixed,
            Some(&hashes),
            Some(&prev_keys)
        ));
        // Unseen hash falls back to preferred_src.
        assert!(resolve_incremental_bare_key(
            &fresh,
            &fresh,
            Some(&hashes),
            Some(&prev_keys)
        ));
    }

    #[tokio::test]
    async fn engine_retention_fail_and_process_fail_closed() -> Result<(), String> {
        use super::Engine;
        use crate::store::Store;
        use setjoin_pg::{Timeouts, WorkerPool};

        let fast = WorkerPool::from_dsn_with(
            "postgres://u@localhost:1/db",
            1,
            Timeouts {
                pool_wait: Duration::from_millis(20),
                create: Duration::from_millis(20),
                statement: Duration::from_millis(20),
            },
        )
        .unwrap();
        let tmp = std::env::temp_dir().join(format!("setjoin-backup-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let store = Store::driver("posix", "", "", tmp.to_str().unwrap(), "", "").unwrap();
        let signer = super::SigningKey::from_ed25519_seed(&[1; 32]).unwrap();
        let engine = Engine {
            pool: fast,
            direct: DirectDsn::new("host=direct", "host=worker")?,
            primary: store.clone(),
            backup: store,
            index_pins: super::index_pins(&signer, None)?,
            signer,
            replica: None,
            replica_publication: Default::default(),
        };
        assert!(engine.retention_depths().await.is_err());
        assert!(engine.retention().await.is_err());
        let publisher = Publisher::new(TestSession::default());
        assert!(engine
            .fail(&publisher, 1, vec!["err".into()], (0, 0, 0))
            .await
            .is_err());
        let mut replicas = tokio::task::JoinSet::new();
        // Both startup and reconnect must reach the database before waiting for notifications.
        for startup_complete in [false, true] {
            let mut initialized = startup_complete;
            assert!(engine
                .drain_pending(&publisher, &mut initialized, &mut replicas)
                .await
                .is_err());
            assert_eq!(initialized, startup_complete);
        }
        assert!(engine
            .process_inner(1, &publisher, &mut replicas)
            .await
            .is_err());
        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }
}
