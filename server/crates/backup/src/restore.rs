//! First-boot restore engine (port of frozen Go's `internal/restore`, #305): manifest
//! verification, safe-config restore, the single-flight restore job and verified blob copies.
use crate::{digest, store::Store, Object};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use setjoin_pg::{Type, WorkerPool};
use std::collections::{BTreeMap, HashSet};

pub const MAX_METADATA_BYTES: usize = 64 << 20;
/// ASCII of "REST": the single-flight advisory lock key.
const LOCK_KEY: i64 = 0x5245_5354;

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct BlobManifest {
    #[serde(default)]
    pub timestamp: String,
    #[serde(default, rename = "type")]
    pub kind: String,
    pub hashes: Vec<String>,
    pub count: i64,
    pub total_size: i64,
    #[serde(
        default,
        deserialize_with = "unique_primary_keys",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub primary_keys: BTreeMap<String, String>,
}

pub(crate) fn unique_primary_keys<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<BTreeMap<String, String>, D::Error> {
    struct PrimaryKeys;
    impl<'de> serde::de::Visitor<'de> for PrimaryKeys {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a unique primary key per blob hash")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut keys = BTreeMap::new();
            while let Some((hash, key)) = map.next_entry::<String, String>()? {
                if keys.insert(hash, key).is_some() {
                    return Err(serde::de::Error::custom("duplicate primary key for blob"));
                }
            }
            Ok(keys)
        }
    }
    de.deserialize_map(PrimaryKeys)
}

/// Go's `backup.BackupManifest`; field order is the canonical-JSON order the signature covers.
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Index {
    #[serde(default)]
    pub schema_version: i64,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub config_size_bytes: i64,
    #[serde(default)]
    pub config_sha256: String,
    #[serde(deserialize_with = "crate::deserialize_object")]
    pub blob_manifest: BlobManifest,
    pub blob_count: i64,
    pub blob_total_size_bytes: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signing_key_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signing_public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature: String,
}

/// Go's `VerifyEmbeddedManifest`.
pub fn verify_embedded(index: &Index) -> Result<(), String> {
    if index.schema_version == 0
        && index.signature.is_empty()
        && index.signing_public_key.is_empty()
        && index.signing_key_id.is_empty()
    {
        return Ok(()); // legacy backup
    }
    if index.schema_version != 1
        || index.signature.is_empty()
        || index.signing_public_key.is_empty()
        || index.signing_key_id.is_empty()
    {
        return Err("backup manifest signature metadata is incomplete".into());
    }
    let public = STANDARD_NO_PAD
        .decode(&index.signing_public_key)
        .ok()
        .filter(|p| p.len() == 32)
        .ok_or("backup manifest public key is invalid")?;
    if index.signing_key_id != digest(&public) {
        return Err("backup manifest signing key ID mismatch".into());
    }
    let signature = STANDARD_NO_PAD
        .decode(&index.signature)
        .ok()
        .filter(|s| s.len() == 64)
        .ok_or("backup manifest signature encoding is invalid")?;
    let mut unsigned = index.clone();
    unsigned.signature.clear();
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &public)
        .verify(crate::json(&unsigned).as_bytes(), &signature)
        .map_err(|_| "backup manifest signature verification failed".to_string())
}

pub async fn download_manifest(backup: &Store) -> Result<Index, String> {
    let data = backup
        .get("backup-manifest.json", MAX_METADATA_BYTES)
        .await
        .map_err(|e| format!("download backup-manifest.json: {e}"))?;
    let Object(index): Object<Index> =
        serde_json::from_slice(&data).map_err(|e| format!("parse backup-manifest.json: {e}"))?;
    verify_embedded(&index).map_err(|e| format!("verify backup-manifest.json: {e}"))?;
    Ok(index)
}

#[derive(Deserialize)]
struct ConfigEntry {
    value: String,
    encrypted: bool,
}

fn parse_config(data: &[u8]) -> Result<BTreeMap<String, ConfigEntry>, String> {
    // Check the original entries before a map can collapse duplicate keys.
    serde_json::from_slice::<crate::recovery::UniqueConfig>(data)
        .map_err(|_| "parse config.json: invalid protected configuration")?;
    serde_json::from_slice(data).map_err(|e| format!("parse config.json: {e}"))
}

/// Apply only reducer-classified safe configuration; returns how many keys were safe.
pub async fn restore_config(pool: &WorkerPool, backup: &Store) -> Result<i64, String> {
    let data = backup
        .get("config.json", MAX_METADATA_BYTES)
        .await
        .map_err(|e| format!("download config.json: {e}"))?;
    let manifest = download_manifest(backup)
        .await
        .map_err(|e| format!("config restore requires a verifiable backup manifest: {e}"))?;
    if manifest.config_size_bytes != data.len() as i64 || manifest.config_sha256 != digest(&data) {
        return Err("config.json does not match the signed backup manifest".into());
    }
    let config = parse_config(&data)?;
    let mut tx = pool
        .begin_read_write()
        .await
        .map_err(|e| format!("begin config restore: {}", e.message))?;
    let mut applied = 0;
    for (key, entry) in &config {
        let result = tx
            .query(
                "SELECT restore_config_apply($1,$2::jsonb,$3,$4)",
                &[
                    (key, Type::TEXT),
                    (&entry.value, Type::TEXT),
                    (&entry.encrypted, Type::BOOL),
                    (&false, Type::BOOL),
                ],
            )
            .await;
        match result {
            Ok(rows) => {
                if rows
                    .first()
                    .is_some_and(|r| r.get::<_, String>(0) == "safe")
                {
                    applied += 1;
                }
            }
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(format!("restore config key {key:?}: {}", e.message));
            }
        }
    }
    tx.commit()
        .await
        .map_err(|e| format!("commit config restore: {}", e.message))?;
    Ok(applied)
}

pub async fn user_count(pool: &WorkerPool) -> Result<i64, String> {
    let mut tx = pool
        .begin_repeatable_read_only()
        .await
        .map_err(|e| e.message)?;
    let rows = match tx.query("SELECT COUNT(*) FROM users", &[]).await {
        Ok(rows) => rows,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(e.message);
        }
    };
    tx.commit().await.map_err(|e| e.message)?;
    Ok(rows.first().map_or(0, |r| r.get::<_, i64>(0)))
}

pub async fn domain_count(pool: &WorkerPool) -> Result<i64, String> {
    let mut tx = pool
        .begin_repeatable_read_only()
        .await
        .map_err(|e| e.message)?;
    let rows = match tx.query("SELECT COUNT(*) FROM domains", &[]).await {
        Ok(rows) => rows,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(e.message);
        }
    };
    tx.commit().await.map_err(|e| e.message)?;
    Ok(rows.first().map_or(0, |r| r.get::<_, i64>(0)))
}

/// Claim the single restore slot (advisory lock, then one `running` row if none is live).
pub async fn start_job(pool: &WorkerPool, restore_type: &str) -> Result<i64, String> {
    let mut tx = pool
        .begin_read_write()
        .await
        .map_err(|e| format!("begin: {}", e.message))?;
    let claim = async {
        tx.query("SELECT pg_advisory_xact_lock($1)", &[(&LOCK_KEY, Type::INT8)])
            .await
            .map_err(|e| format!("acquire restore lock: {}", e.message))?;
        let rows = tx
            .query(
                "SELECT EXISTS(SELECT 1 FROM restore_jobs WHERE status IN ('pending', 'running'))",
                &[],
            )
            .await
            .map_err(|e| format!("check in-progress: {}", e.message))?;
        if rows.first().is_some_and(|r| r.get::<_, bool>(0)) {
            return Err("a restore is already in progress".to_string());
        }
        let rows = tx
            .query(
                "INSERT INTO restore_jobs (status, restore_type, started_at) VALUES ('running', $1, now()) RETURNING id",
                &[(&restore_type, Type::TEXT)],
            )
            .await
            .map_err(|e| format!("insert restore_jobs: {}", e.message))?;
        Ok(rows[0].get::<_, i64>(0))
    }
    .await;
    match claim {
        Ok(id) => {
            tx.commit()
                .await
                .map_err(|e| format!("commit: {}", e.message))?;
            Ok(id)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

pub async fn finish_job(pool: &WorkerPool, id: i64, error: Option<&str>) -> Result<(), String> {
    let mut tx = pool.begin_read_write().await.map_err(|e| e.message)?;
    let res = match error {
        Some(message) => {
            let log = serde_json::to_string(&[message]).unwrap();
            tx.execute(
                "UPDATE restore_jobs SET status = 'failed', completed_at = now(), error_log = $1::jsonb WHERE id = $2",
                &[(&log, Type::TEXT), (&id, Type::INT8)],
            )
            .await
        }
        None => {
            tx.execute(
                "UPDATE restore_jobs SET status = 'completed', completed_at = now() WHERE id = $1",
                &[(&id, Type::INT8)],
            )
            .await
        }
    };
    match res {
        Ok(_) => tx.commit().await.map_err(|e| e.message),
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e.message)
        }
    }
}

/// A canonical lowercase hex SHA-256: the only shape a blob key may take.
pub fn valid_hash(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Resolves and validates the canonical primary object key for `hash`:
/// only bare `<hash>` or `blobs/<hash>` are permitted (preventing path traversal).
/// Legacy manifests without `primary_keys` default to `blobs/<hash>`.
pub fn primary_key_for_hash(hash: &str, recorded: Option<&str>) -> Result<String, String> {
    if !valid_hash(hash) {
        return Err(format!(
            "blob {hash:?}: not a canonical sha-256 hash \u{2014} rejected"
        ));
    }
    let prefixed = format!("blobs/{hash}");
    match recorded {
        None => Ok(prefixed),
        Some(k) if k == hash => Ok(hash.to_owned()),
        Some(k) if k == prefixed => Ok(prefixed),
        Some(other) => Err(format!(
            "blob {hash}: invalid primary key layout {other:?} \u{2014} rejected"
        )),
    }
}

/// Manifest blobs absent (or corrupt) in `primary`, each verified on fetch and after write.
pub async fn restore_from_manifest(
    primary: &Store,
    backup: &Store,
    manifest: &Index,
) -> (i64, Vec<String>) {
    if let Err(err) = verify_embedded(manifest) {
        return (0, vec![err]);
    }
    let m = &manifest.blob_manifest;
    if m.count != m.hashes.len() as i64 || manifest.blob_count != m.hashes.len() as i64 {
        return (
            0,
            vec!["backup manifest blob counts do not match the hash inventory".into()],
        );
    }
    if m.total_size < 0 || manifest.blob_total_size_bytes != m.total_size {
        return (0, vec!["backup manifest blob byte totals disagree".into()]);
    }
    let mut remaining = m.total_size as u64;
    let mut errors = Vec::new();
    let mut missing: Vec<(String, String)> = Vec::new();
    let mut seen = HashSet::new();
    for h in &m.hashes {
        if !valid_hash(h) {
            errors.push(format!(
                "blob {h:?}: not a canonical sha-256 hash \u{2014} rejected"
            ));
            continue;
        }
        if !seen.insert(h.clone()) {
            errors.push(format!("blob {h}: duplicate manifest entry"));
            continue;
        }
        let primary_key = match primary_key_for_hash(h, m.primary_keys.get(h).map(String::as_str)) {
            Ok(key) => key,
            Err(err) => {
                errors.push(err);
                continue;
            }
        };
        if let Ok(size) = primary.head(&primary_key).await {
            if verify_digest_at(primary, &primary_key, h, size)
                .await
                .is_ok()
            {
                let Some(rest) = remaining.checked_sub(size) else {
                    return (0, vec!["backup manifest blob size mismatch".into()]);
                };
                remaining = rest;
                continue;
            }
        }
        missing.push((h.clone(), primary_key));
    }
    if m.primary_keys.keys().any(|hash| !seen.contains(hash)) {
        errors.push("backup manifest primary key outside the hash inventory".into());
    }
    if !errors.is_empty() {
        return (0, errors);
    }
    restore_checked(primary, backup, &missing, Some(remaining)).await
}

pub async fn restore_missing_blobs(
    primary: &Store,
    backup: &Store,
    hashes: &[String],
) -> (i64, Vec<String>) {
    let items: Vec<(String, String)> = hashes
        .iter()
        .map(|h| (h.clone(), format!("blobs/{h}")))
        .collect();
    restore_missing_blobs_with_keys(primary, backup, &items).await
}

/// Restores each `(hash, primary_key)` from backup's `blobs/<hash>` into `primary_key`
/// (bare `<hash>` or `blobs/<hash>`), verifying SHA-256 + size before and after copy (#551).
pub async fn restore_missing_blobs_with_keys(
    primary: &Store,
    backup: &Store,
    items: &[(String, String)],
) -> (i64, Vec<String>) {
    restore_checked(primary, backup, items, None).await
}

async fn restore_checked(
    primary: &Store,
    backup: &Store,
    items: &[(String, String)],
    mut remaining: Option<u64>,
) -> (i64, Vec<String>) {
    let mut verified = Vec::new();
    let mut errors = Vec::new();
    for (hash, requested_key) in items {
        let primary_key = match primary_key_for_hash(hash, Some(requested_key.as_str())) {
            Ok(key) => key,
            Err(err) => {
                errors.push(err);
                continue;
            }
        };
        let backup_key = format!("blobs/{hash}");
        let size = match backup.head(&backup_key).await {
            Ok(size) => size,
            Err(e) => {
                errors.push(format!("blob {hash}: backup head: {e}"));
                continue;
            }
        };
        if let Err(e) = verify_digest_at(backup, &backup_key, hash, size).await {
            errors.push(format!("blob {hash}: backup verification: {e}"));
            continue;
        }
        if let Some(bytes) = remaining {
            let Some(rest) = bytes.checked_sub(size) else {
                return (0, vec!["backup manifest blob size mismatch".into()]);
            };
            remaining = Some(rest);
        }
        verified.push((hash, primary_key, size));
    }
    if !errors.is_empty() {
        return (0, errors);
    }
    if remaining.is_some_and(|bytes| bytes != 0) {
        return (0, vec!["backup manifest blob size mismatch".into()]);
    }
    let mut restored = 0;
    for (hash, primary_key, size) in verified {
        let backup_key = format!("blobs/{hash}");
        if let Err(e) = primary
            .copy_from_key(backup, &backup_key, &primary_key, size)
            .await
        {
            errors.push(format!("blob {hash}: primary put/read close: {e}"));
            continue;
        }
        if let Err(e) = verify_digest_at(primary, &primary_key, hash, size).await {
            errors.push(format!("blob {hash}: post-write verification: {e}"));
            continue;
        }
        restored += 1;
    }
    (restored, errors)
}

async fn verify_digest_at(store: &Store, key: &str, hash: &str, size: u64) -> Result<(), String> {
    let (got, n) = store.body_digest(key).await?;
    if n != size {
        return Err(format!("size mismatch (expected {size}, got {n})"));
    }
    if got != hash {
        return Err(format!("sha-256 mismatch (got {got})"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_restore_requires_an_explicit_blob_inventory() -> Result<(), String> {
        let empty = serde_json::json!({
            "blob_manifest": {"hashes": [], "count": 0, "total_size": 0},
            "blob_count": 0,
            "blob_total_size_bytes": 0
        });
        let index: Index = serde_json::from_value(empty.clone()).map_err(|e| e.to_string())?;
        verify_embedded(&index)?;
        for (path, field) in [
            ("", "blob_manifest"),
            ("", "blob_count"),
            ("", "blob_total_size_bytes"),
            ("/blob_manifest", "hashes"),
            ("/blob_manifest", "count"),
            ("/blob_manifest", "total_size"),
        ] {
            let mut incomplete = empty.clone();
            let object = incomplete
                .pointer_mut(path)
                .and_then(serde_json::Value::as_object_mut)
                .ok_or("missing fixture object")?;
            assert!(object.remove(field).is_some());
            assert!(
                serde_json::from_value::<Index>(incomplete).is_err(),
                "{field}"
            );
        }
        Ok(())
    }

    #[test]
    fn restore_requires_unambiguous_protected_configuration() -> Result<(), String> {
        let valid = br#"{
            "a":{"value":"1","encrypted":false},
            "b":{"value":"\"text\"","encrypted":true}
        }"#;
        let config = parse_config(valid)?;
        assert!(!config["a"].encrypted);
        assert!(config["b"].encrypted);
        assert_eq!(config["b"].value, r#""text""#);
        for invalid in [
            r#"{"a":["1",false]}"#,
            r#"{"a":{"value":"1"}}"#,
            r#"{"a":{"value":"null","encrypted":true}}"#,
            r#"{"a":{"value":"{}","encrypted":true}}"#,
            r#"{"a":{"value":"1","encrypted":false},"a":{"value":"2","encrypted":false}}"#,
        ] {
            assert!(parse_config(invalid.as_bytes()).is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn restore_round_trip_preserves_bare_and_prefixed_key_layouts() {
        setjoin_tls::install_default_provider();
        let tmp = std::env::temp_dir().join(format!(
            "setjoin-restore-layout-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let primary_dir = tmp.join("primary");
        let backup_dir = tmp.join("backup");
        std::fs::create_dir_all(&primary_dir).expect("create primary dir");
        std::fs::create_dir_all(&backup_dir).expect("create backup dir");

        let primary = Store::driver(
            "posix",
            "",
            "",
            primary_dir.to_str().expect("primary utf8"),
            "",
            "",
        )
        .expect("primary posix store");
        let backup = Store::driver(
            "posix",
            "",
            "",
            backup_dir.to_str().expect("backup utf8"),
            "",
            "",
        )
        .expect("backup posix store");

        let bare_bytes = b"bare mailbox_io raw message bytes".to_vec();
        let bare_hash = digest(&bare_bytes);
        let prefixed_bytes = b"legacy prefixed blob bytes".to_vec();
        let prefixed_hash = digest(&prefixed_bytes);

        // Backup store always stores objects under `blobs/<sha>`.
        backup
            .put(&format!("blobs/{bare_hash}"), bare_bytes.clone())
            .await
            .expect("seed bare blob in backup");
        backup
            .put(&format!("blobs/{prefixed_hash}"), prefixed_bytes.clone())
            .await
            .expect("seed prefixed blob in backup");

        let mut primary_keys = BTreeMap::new();
        primary_keys.insert(bare_hash.clone(), bare_hash.clone());
        let manifest = Index {
            schema_version: 0,
            blob_manifest: BlobManifest {
                timestamp: "20261127T000000Z".into(),
                kind: "incr".into(),
                hashes: vec![bare_hash.clone(), prefixed_hash.clone()],
                count: 2,
                total_size: (bare_bytes.len() + prefixed_bytes.len()) as i64,
                primary_keys,
            },
            blob_count: 2,
            blob_total_size_bytes: (bare_bytes.len() + prefixed_bytes.len()) as i64,
            ..Default::default()
        };

        let (restored, errors) = restore_from_manifest(&primary, &backup, &manifest).await;
        assert!(errors.is_empty(), "unexpected restore errors: {errors:?}");
        assert_eq!(restored, 2);

        // Bare blob must land at `<sha>` (NOT `blobs/<sha>`).
        assert_eq!(
            primary.get(&bare_hash, 1024).await.expect("read bare key"),
            bare_bytes
        );
        assert!(
            primary.head(&format!("blobs/{bare_hash}")).await.is_err(),
            "bare blob must not be written under blobs/ prefix"
        );

        // Prefixed blob must land at `blobs/<sha>` (NOT bare `<sha>`).
        assert_eq!(
            primary
                .get(&format!("blobs/{prefixed_hash}"), 1024)
                .await
                .expect("read prefixed key"),
            prefixed_bytes
        );
        assert!(
            primary.head(&prefixed_hash).await.is_err(),
            "prefixed blob must not be written under bare key"
        );

        // Re-running restore_from_manifest is idempotent (0 missing).
        let (restored_again, errors_again) =
            restore_from_manifest(&primary, &backup, &manifest).await;
        assert!(errors_again.is_empty());
        assert_eq!(restored_again, 0);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn restore_queries_fail_closed_on_unreachable_pool() {
        let pool =
            WorkerPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
        assert!(user_count(&pool).await.is_err());
        assert!(domain_count(&pool).await.is_err());
        assert!(start_job(&pool, "full").await.is_err());
    }
}
