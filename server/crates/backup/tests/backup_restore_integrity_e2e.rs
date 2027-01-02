#![forbid(unsafe_code)]

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use ring::signature::{Ed25519KeyPair, KeyPair};
use setjoin_backup::{
    digest, json,
    recovery::{self, Artifact, Counts, Envelope, ExpectedSet, Keys, Manifest, ProtectedKey},
    restore::{download_manifest, restore_from_manifest, BlobManifest, Index},
    seal_dump,
    store::Store,
    verify_dump, DumpEnvelope, TempFile,
};
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

const DATA: &[u8] = b"abc";
const HASH: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const MAC_KEY: &[u8] = &[17; 32];

struct Workspace(PathBuf);

impl Workspace {
    fn new() -> Self {
        let mut random = [0; 16];
        use ring::rand::{SecureRandom, SystemRandom};
        SystemRandom::new().fill(&mut random).unwrap();
        let root = std::env::temp_dir().join(format!("backup-{}", setjoin_backup::hex(&random)));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        Self(root)
    }

    fn store(&self, name: &str) -> Result<Store, String> {
        let path = self.0.join(name);
        Store::driver("posix", "", "", path.to_str().unwrap(), "", "")
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn empty_dump_requires_explicit_size_even_with_matching_mac() -> Result<(), String> {
    let dump = TempFile::new("backup-integrity-", ".dump")?;
    let key = "archives/database.dump";
    let sidecar = seal_dump(&dump.path, key, MAC_KEY)?;
    verify_dump(&dump.path, key, MAC_KEY, &sidecar)?;
    let mut fields: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&sidecar).map_err(|e| e.to_string())?;
    assert_eq!(fields.remove("sizeBytes"), Some(serde_json::json!(0)));
    assert!(
        verify_dump(&dump.path, key, MAC_KEY, json(&fields).as_bytes())
            .is_err_and(|e| e.contains("missing field `sizeBytes`"))
    );
    Ok(())
}

#[test]
fn dump_rejects_positional_sidecar_with_matching_mac() -> Result<(), String> {
    let dump = TempFile::new("backup-integrity-", ".dump")?;
    let key = "archives/database.dump";
    dump.write(DATA)?;
    let sidecar = seal_dump(&dump.path, key, MAC_KEY)?;
    verify_dump(&dump.path, key, MAC_KEY, &sidecar)?;
    let e: DumpEnvelope = serde_json::from_slice(&sidecar).map_err(|e| e.to_string())?;
    let array = serde_json::json!([
        e.schema,
        e.object_key,
        e.size_bytes,
        e.sha256,
        e.algorithm,
        e.created_at,
        e.hmac_sha256
    ]);
    assert!(
        verify_dump(&dump.path, key, MAC_KEY, json(&array).as_bytes())
            .is_err_and(|e| e.contains("sidecar is not valid"))
    );
    Ok(())
}

#[test]
fn dump_rejects_substitution_truncation_and_rewritten_checksum() -> Result<(), String> {
    let dump = TempFile::new("backup-integrity-", ".dump")?;
    let key = "archives/database.dump";
    dump.write(DATA)?;
    let sidecar = seal_dump(&dump.path, key, MAC_KEY)?;
    verify_dump(&dump.path, key, MAC_KEY, &sidecar)?;
    let mut envelope: DumpEnvelope = serde_json::from_slice(&sidecar).unwrap();
    assert_eq!(envelope.sha256, HASH);
    assert_eq!(envelope.size_bytes, 3);
    assert!(
        verify_dump(&dump.path, "archives/other.dump", MAC_KEY, &sidecar)
            .unwrap_err()
            .contains("sidecar binds")
    );

    for bytes in [b"ab".as_slice(), b"abd"] {
        dump.write(bytes)?;
        assert!(verify_dump(&dump.path, key, MAC_KEY, &sidecar)
            .unwrap_err()
            .contains("size/digest mismatch"));
    }
    envelope.sha256 = digest(b"abd");
    assert!(
        verify_dump(&dump.path, key, MAC_KEY, json(&envelope).as_bytes())
            .unwrap_err()
            .contains("HMAC mismatch")
    );
    Ok(())
}

fn signed_index(primary_key: &str) -> Index {
    let mut index = inventory(primary_key);
    sign(&mut index);
    index
}

fn inventory(primary_key: &str) -> Index {
    Index {
        schema_version: 1,
        blob_count: 1,
        blob_total_size_bytes: 3,
        blob_manifest: BlobManifest {
            kind: "incr".into(),
            hashes: vec![HASH.into()],
            count: 1,
            total_size: 3,
            primary_keys: [(HASH.into(), primary_key.into())].into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

fn fixture_signer() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap()
}

// Exercise the public restore policy without changing the environment of parallel tests.
fn ran_with_fixture_pin(name: &str) -> bool {
    ran_with_pin(name, fixture_signer().public_key().as_ref())
}

fn ran_with_pin(name: &str, public: &[u8]) -> bool {
    let pin = STANDARD_NO_PAD.encode(public);
    if std::env::var("BACKUP_TRUSTED_PUBLIC_KEY").as_deref() == Ok(pin.as_str())
        && std::env::var_os("BACKUP_ALLOW_UNSIGNED_LEGACY").is_none()
    {
        return false;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env("BACKUP_TRUSTED_PUBLIC_KEY", pin)
        .env_remove("BACKUP_ALLOW_UNSIGNED_LEGACY")
        .output()
        .unwrap();
    assert!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed;"),
        "{output:?}"
    );
    true
}

fn sign(index: &mut Index) {
    sign_with(index, &fixture_signer());
}

fn sign_with(index: &mut Index, signer: &Ed25519KeyPair) {
    let public = signer.public_key().as_ref();
    index.signing_public_key = STANDARD_NO_PAD.encode(public);
    index.signing_key_id = digest(public);
    index.signature.clear();
    index.signature = STANDARD_NO_PAD.encode(signer.sign(json(index).as_bytes()));
}

#[tokio::test]
async fn ml_dsa_restore_rechecks_the_pin_and_signed_layout_before_copy() -> Result<(), String> {
    use aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair, ML_DSA_65_SIGNING};
    use setjoin_config_secret::artifact_signing::SigningAlgorithm;

    let signer = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[17; 32]).unwrap();
    let public = signer.public_key().as_ref();
    if ran_with_pin(
        "ml_dsa_restore_rechecks_the_pin_and_signed_layout_before_copy",
        public,
    ) {
        return Ok(());
    }
    let workspace = Workspace::new();
    let backup = workspace.store("backup")?;
    let primary = workspace.store("primary")?;
    let latest = "backup-manifest.json";
    backup.put(&format!("blobs/{HASH}"), DATA.to_vec()).await?;
    let mut index = inventory(HASH);
    index.schema_version = 2;
    index.signing_algorithm = Some(SigningAlgorithm::MlDsa65);
    index.signing_public_key = STANDARD_NO_PAD.encode(public);
    index.signing_key_id = digest(public);
    let mut signature = [0; 3309];
    assert_eq!(
        signer
            .sign(json(&index).as_bytes(), &mut signature)
            .unwrap(),
        3309
    );
    index.signature = STANDARD_NO_PAD.encode(signature);
    let raw = json(&index);
    for replacement in [
        "",
        r#""signing_algorithm":null,"#,
        r#""signing_algorithm":"ml-dsa-44","#,
        r#""signing_algorithm":"ed25519","#,
        r#""signing_algorithm":"ml-dsa-65","signing_algorithm":"ml-dsa-65","#,
        r#""signing_algorithm":"ml-dsa-65","signingAlgorithm":"ed25519","#,
    ] {
        let changed = raw.replace(r#""signing_algorithm":"ml-dsa-65","#, replacement);
        backup.put(latest, changed.into_bytes()).await?;
        assert!(download_manifest(&backup).await.is_err());
    }
    backup.put(latest, raw.into_bytes()).await?;
    let verified = download_manifest(&backup).await?;
    let mut changed = verified.clone();
    changed.blob_manifest.primary_keys.clear();
    for invalid in [changed, signed_index(HASH)] {
        let (count, errors) = restore_from_manifest(&primary, &backup, &invalid).await;
        assert_eq!(count, 0);
        assert_eq!(errors.len(), 1);
        assert!(primary.head(HASH).await.is_err());
        assert!(primary.head(&format!("blobs/{HASH}")).await.is_err());
    }
    for expected in [1, 0] {
        assert_eq!(
            restore_from_manifest(&primary, &backup, &verified).await,
            (expected, vec![])
        );
        assert_eq!(primary.get(HASH, 3).await?, DATA);
    }
    Ok(())
}

#[tokio::test]
async fn signed_inventory_requires_named_fields() -> Result<(), String> {
    let workspace = Workspace::new();
    let backup = workspace.store("backup")?;
    let index = signed_index(HASH);
    let mut raw = serde_json::to_value(&index).map_err(|e| e.to_string())?;
    raw["blob_manifest"] = serde_json::json!(["", "incr", [HASH], 1, 3, {(HASH): HASH}]);
    backup
        .put("backup-manifest.json", json(&raw).into_bytes())
        .await?;
    assert!(download_manifest(&backup)
        .await
        .is_err_and(|e| e.contains("parse backup-manifest.json")));
    Ok(())
}

#[tokio::test]
async fn duplicate_blob_layouts_fail_before_restore_or_recovery_commit() -> Result<(), String> {
    let workspace = Workspace::new();
    let backup = workspace.store("backup")?;
    let mut index = signed_index(HASH);
    index.blob_manifest.timestamp = "20260101T000000Z".into();
    sign(&mut index);
    let entry = format!(r#""{HASH}":"{HASH}""#);
    let duplicate = format!(r#""{HASH}":"blobs/{HASH}",{entry}"#);
    let ambiguous = |raw: String| raw.replacen(&entry, &duplicate, 1);
    backup
        .put("backup-manifest.json", ambiguous(json(&index)).into_bytes())
        .await?;
    assert!(download_manifest(&backup)
        .await
        .err()
        .is_some_and(|e| e.contains("duplicate primary key for blob")));

    backup.put(&format!("blobs/{HASH}"), DATA.to_vec()).await?;
    let id = "00000000-0000-4000-8000-000000000001";
    let mut manifest = commit_set(&backup, id, 1).await?.manifest;
    let marker = format!("recovery-sets/{id}/manifest.json");
    let previous = backup.body_digest(&marker).await?;
    let inventory = ambiguous(json(&index.blob_manifest));
    manifest.blobs = publish(&backup, &manifest.blobs.object_key, inventory.as_bytes()).await?;
    assert_eq!(
        recovery::commit(&backup, manifest, MAC_KEY).await.err(),
        Some("verify blob inventory: invalid blob inventory JSON".into())
    );
    assert_eq!(backup.body_digest(&marker).await?, previous);
    Ok(())
}

#[tokio::test]
async fn restore_rechecks_signature_and_inventory_before_writing() -> Result<(), String> {
    if ran_with_fixture_pin("restore_rechecks_signature_and_inventory_before_writing") {
        return Ok(());
    }
    let workspace = Workspace::new();
    let backup = workspace.store("backup")?;
    let primary = workspace.store("primary")?;
    backup.put(&format!("blobs/{HASH}"), DATA.to_vec()).await?;
    let mut foreign = signed_index(HASH);
    let other = Ed25519KeyPair::from_seed_unchecked(&[43; 32]).unwrap();
    sign_with(&mut foreign, &other);
    let mut changed = signed_index(HASH);
    changed.blob_manifest.primary_keys.clear();
    let mut incomplete = signed_index(HASH);
    incomplete.schema_version = 0;
    incomplete.signature.clear();
    let mut duplicate = signed_index(HASH);
    duplicate.blob_manifest.hashes.push(HASH.into());
    duplicate.blob_manifest.count = 2;
    duplicate.blob_count = 2;
    duplicate.blob_manifest.total_size = 6;
    duplicate.blob_total_size_bytes = 6;
    sign(&mut duplicate);
    let mut orphan = signed_index(HASH);
    orphan
        .blob_manifest
        .primary_keys
        .insert(digest(b"other"), HASH.into());
    sign(&mut orphan);
    for (index, reason) in [
        (foreign, "does not match the trusted key"),
        (changed, "signature verification failed"),
        (incomplete, "signature metadata is incomplete"),
        (duplicate, "duplicate manifest entry"),
        (orphan, "outside the hash inventory"),
        (signed_index(""), "invalid primary key layout"),
        (
            signed_index(&format!(" {HASH}")),
            "invalid primary key layout",
        ),
    ] {
        let (count, errors) = restore_from_manifest(&primary, &backup, &index).await;
        assert_eq!(count, 0);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains(reason), "{errors:?}");
        assert!(!workspace.0.join("primary").exists());
    }
    Ok(())
}

#[tokio::test]
async fn restore_counts_verified_existing_and_missing_bytes_together() -> Result<(), String> {
    if ran_with_fixture_pin("restore_counts_verified_existing_and_missing_bytes_together") {
        return Ok(());
    }
    let workspace = Workspace::new();
    let backup = workspace.store("backup")?;
    let primary = workspace.store("primary")?;
    backup.put(&format!("blobs/{HASH}"), DATA.to_vec()).await?;
    let other = digest(b"x");
    let key = format!("blobs/{other}");
    let mut index = signed_index(HASH);
    index.blob_manifest.hashes.push(other);
    index.blob_manifest.count = 2;
    index.blob_count = 2;
    index.blob_manifest.total_size = 4;
    index.blob_total_size_bytes = 4;
    sign(&mut index);
    backup.put(&key, b"y".to_vec()).await?;
    let (count, errors) = restore_from_manifest(&primary, &backup, &index).await;
    assert_eq!(count, 0);
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("backup verification: sha-256 mismatch"));
    assert!(!workspace.0.join("primary").exists());

    primary.put(&key, b"x".to_vec()).await?;
    for (inner, outer) in [(-1, -1), (4, 3), (0, 0), (3, 3), (5, 5)] {
        let mut bad = index.clone();
        bad.blob_manifest.total_size = inner;
        bad.blob_total_size_bytes = outer;
        sign(&mut bad);
        let (count, errors) = restore_from_manifest(&primary, &backup, &bad).await;
        assert_eq!(count, 0);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].starts_with("backup manifest blob"));
        assert!(primary.head(HASH).await.is_err());
    }
    assert_eq!(
        restore_from_manifest(&primary, &backup, &index).await,
        (1, vec![])
    );
    assert_eq!(primary.get(HASH, 3).await?, DATA);
    Ok(())
}

#[tokio::test]
async fn signed_restore_refuses_corrupt_source_then_repairs_primary_once() -> Result<(), String> {
    if ran_with_fixture_pin("signed_restore_refuses_corrupt_source_then_repairs_primary_once") {
        return Ok(());
    }
    let workspace = Workspace::new();
    let backup = workspace.store("backup")?;
    let primary = workspace.store("primary")?;
    let blob = format!("blobs/{HASH}");
    let latest = "backup-manifest.json";
    backup
        .put(latest, json(&signed_index(HASH)).into_bytes())
        .await?;
    let mut index = download_manifest(&backup).await?;
    primary.put(HASH, b"old".to_vec()).await?;
    backup.put(&blob, b"bad".to_vec()).await?;
    let (count, errors) = restore_from_manifest(&primary, &backup, &index).await;
    assert_eq!(count, 0);
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("backup verification: sha-256 mismatch"));
    assert_eq!(primary.get(HASH, 3).await?, b"old");

    backup.put(&blob, DATA.to_vec()).await?;
    for expected in [1, 0] {
        assert_eq!(
            restore_from_manifest(&primary, &backup, &index).await,
            (expected, vec![])
        );
        assert_eq!(primary.get(HASH, 3).await?, DATA);
    }

    index.blob_manifest.primary_keys.clear();
    backup.put(latest, json(&index).into_bytes()).await?;
    let error = download_manifest(&backup)
        .await
        .err()
        .expect("modified signed layout accepted");
    assert!(error.contains("signature verification failed"));
    Ok(())
}

#[tokio::test]
async fn signed_traversal_and_posix_aliases_cannot_redirect_io() -> Result<(), String> {
    if ran_with_fixture_pin("signed_traversal_and_posix_aliases_cannot_redirect_io") {
        return Ok(());
    }
    let workspace = Workspace::new();
    let backup = workspace.store("backup")?;
    let primary = workspace.store("primary")?;
    let blob = format!("blobs/{HASH}");
    backup.put(&blob, DATA.to_vec()).await?;
    let traversal = format!("blobs/../../../{HASH}");
    let index = signed_index(&traversal);
    backup
        .put("backup-manifest.json", json(&index).into_bytes())
        .await?;
    let verified = download_manifest(&backup).await?;
    let (count, errors) = restore_from_manifest(&primary, &backup, &verified).await;
    assert_eq!(count, 0);
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("invalid primary key layout"));
    assert!(!workspace.0.join("primary").exists());

    let outside = workspace.0.join(HASH);
    fs::write(&outside, b"keep").unwrap();
    primary.put(&blob, DATA.to_vec()).await?;
    for key in [
        traversal.as_str(),
        "..archive",
        "..archive/item",
        "blobs/./item",
        r"blobs\..\item",
        "blobs//item",
    ] {
        assert_eq!(
            primary.put(key, vec![0]).await.unwrap_err(),
            "posix: invalid object key"
        );
        assert_eq!(
            primary.get(key, 4).await.unwrap_err(),
            "posix: invalid object key"
        );
        assert_eq!(
            primary.delete(key).await.unwrap_err(),
            "posix: invalid object key"
        );
    }
    std::fs::create_dir_all(workspace.0.join("primary/bl/bl")).unwrap();
    std::os::unix::fs::symlink(&workspace.0, workspace.0.join("primary/bl/bl/link")).unwrap();
    let alias = format!("bl/link/{HASH}");
    assert!(primary
        .put(&alias, vec![0])
        .await
        .unwrap_err()
        .contains("symbolic links"));
    assert!(primary
        .delete(&alias)
        .await
        .unwrap_err()
        .contains("symbolic links"));
    assert_eq!(fs::read(outside).unwrap(), b"keep");
    assert_eq!(primary.get(&blob, 3).await?, DATA);
    Ok(())
}

#[tokio::test]
async fn posix_copy_checks_staged_bytes_before_replacement() -> Result<(), String> {
    let workspace = Workspace::new();
    let source = workspace.store("source")?;
    let target = workspace.store("target")?;
    let blob = format!("blobs/{HASH}");
    for key in [HASH, blob.as_str()] {
        target.put(key, b"old".to_vec()).await?;
        for (bytes, reason) in [
            (b"ab".as_slice(), "copy source size mismatch"),
            (b"abcd".as_slice(), "copy source size mismatch"),
            (b"abd".as_slice(), "copy source sha-256 mismatch"),
        ] {
            source.put(&blob, bytes.to_vec()).await?;
            assert_eq!(
                target.copy_from_key(&source, &blob, key, 3).await,
                Err(reason.into())
            );
            assert_eq!(target.get(key, 3).await?, b"old");
        }
        source.put(&blob, DATA.to_vec()).await?;
        target.copy_from_key(&source, &blob, key, 3).await?;
        assert_eq!(target.get(key, 3).await?, DATA);
    }
    Ok(())
}

#[tokio::test]
async fn posix_download_checks_source_before_truncating_destination() -> Result<(), String> {
    let workspace = Workspace::new();
    let store = workspace.store("store")?;
    store.put("dir/dump", DATA.to_vec()).await?;
    let stored = workspace.0.join("store/di/dir/dump");
    let alias = workspace.0.join("alias");
    fs::hard_link(&stored, &alias).map_err(|e| e.to_string())?;
    for path in [&stored, &alias] {
        assert_eq!(
            store.get_file("dir/dump", path).await,
            Err("posix: copy destination aliases source".into())
        );
        assert_eq!(store.get("dir/dump", 3).await?, DATA);
    }
    let output = TempFile::new("backup-output-", ".dump")?;
    output.write(b"keep")?;
    assert_eq!(
        store.head("dir").await,
        Err("posix: object is not a regular file".into())
    );
    assert!(store.get_file("dir", &output.path).await.is_err());
    assert_eq!(fs::read(&output.path).map_err(|e| e.to_string())?, b"keep");
    store.get_file("dir/dump", &output.path).await?;
    assert_eq!(fs::read(&output.path).map_err(|e| e.to_string())?, DATA);
    Ok(())
}

#[tokio::test]
async fn posix_transfers_keep_private_file_modes() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let workspace = Workspace::new();
    let store = workspace.store("store")?;
    let input = workspace.0.join("input");
    fs::write(&input, DATA).unwrap();
    fs::set_permissions(&input, fs::Permissions::from_mode(0o644)).unwrap();
    store.put_file("dump", &input).await?;
    let stored = workspace.0.join("store/du/dump");
    let mode = |path: &std::path::Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&stored), 0o600);

    fs::set_permissions(&stored, fs::Permissions::from_mode(0o644)).unwrap();
    let output = TempFile::new("backup-mode-", ".dump")?;
    store.get_file("dump", &output.path).await?;
    assert_eq!(mode(&output.path), 0o600);
    assert_eq!(fs::read(&output.path).unwrap(), DATA);
    Ok(())
}

async fn publish(store: &Store, key: &str, bytes: &[u8]) -> Result<Artifact, String> {
    store.put(key, bytes.to_vec()).await?;
    recovery::artifact(store, key).await
}

async fn commit_set(store: &Store, id: &str, day: u8) -> Result<Envelope, String> {
    let base = format!("recovery-sets/{id}");
    let stamp = format!("202601{day:02}T000000Z");
    let inventory = serde_json::json!({
        "type": "incr", "timestamp": stamp, "hashes": [HASH], "count": 1, "total_size": 3
    });
    let manifest = Manifest {
        version: recovery::MANIFEST_VERSION,
        recovery_set_id: id.into(),
        installation_id: "00000000-0000-4000-8000-000000000003".into(),
        timeline_id: "00000000-0000-4000-8000-000000000004".into(),
        source_release_id: "2026.1".into(),
        schema_version: 1,
        created_at: format!("2026-01-{day:02}T00:00:00Z"),
        expires_at: format!("2026-01-{:02}T00:00:00Z", day + 1),
        database: publish(store, &format!("{base}/database.dump"), b"PGDMP").await?,
        database_restore_list: publish(store, &format!("{base}/database.list"), b"TABLE").await?,
        blobs: publish(
            store,
            &format!("manifests/incr-{stamp}.json"),
            inventory.to_string().as_bytes(),
        )
        .await?,
        configuration: publish(store, &format!("config-{stamp}.json"), b"{}").await?,
        protected_key_evidence: ProtectedKey {
            mode: "external".into(),
            key_id: "config".into(),
            fingerprint: digest(&[23; 32]),
        },
        feature_toggle_sha256: digest(b"{}"),
        counts: Counts {
            blobs: 1,
            blob_bytes: 3,
            ..Default::default()
        },
        representative_ids: Some(vec![format!("blob:{HASH}")]),
    };
    recovery::commit(store, manifest, MAC_KEY).await
}

async fn verify(
    store: &Store,
    registered: &Envelope,
    now: &str,
) -> Result<recovery::VerifiedSet, String> {
    let m = &registered.manifest;
    let expected = ExpectedSet {
        recovery_set_id: &m.recovery_set_id,
        installation_id: &m.installation_id,
        timeline_id: &m.timeline_id,
        source_release_id: &m.source_release_id,
        schema_version: m.schema_version,
        manifest_digest: Some(&registered.manifest_sha256),
    };
    let keys = Keys {
        hmac: MAC_KEY,
        protected_id: "config",
        protected_key: &[23; 32],
    };
    recovery::verify_for_context(store, keys, expected, recovery::instant(now)?).await
}

// Exercise the public recovery boundary after pruning. GFS selection is private to the worker.
#[tokio::test]
async fn expiry_and_inventory_pruning_preserve_the_next_sets_shared_blob() -> Result<(), String> {
    let workspace = Workspace::new();
    let store = workspace.store("backup")?;
    store.put(&format!("blobs/{HASH}"), DATA.to_vec()).await?;
    let old = commit_set(&store, "00000000-0000-4000-8000-000000000001", 1).await?;
    let next = commit_set(&store, "00000000-0000-4000-8000-000000000002", 2).await?;
    let before = "2026-01-01T23:59:59.999999999Z";
    let boundary = "2026-01-02T00:00:00Z";
    let verified = verify(&store, &old, before).await?;
    assert!(verified.check_fresh(recovery::instant(boundary)?).is_err());
    assert_eq!(
        verify(&store, &old, boundary).await.err().as_deref(),
        Some("recovery set is stale")
    );
    assert_eq!(
        verify(&store, &next, before).await.err().as_deref(),
        Some("recovery set is stale")
    );

    let inventory = &old.manifest.blobs.object_key;
    store.delete(inventory).await?;
    store.delete(inventory).await?;
    // Replay the earlier trusted clock to isolate the missing component from expiry.
    assert!(store.head(inventory).await.is_err());
    assert!(verify(&store, &old, before).await.is_err());
    store.delete(&old.manifest.configuration.object_key).await?;
    verify(&store, &next, boundary).await?;
    Ok(())
}

#[tokio::test]
async fn recovery_rejects_positional_records_with_matching_digests() -> Result<(), String> {
    let workspace = Workspace::new();
    let store = workspace.store("backup")?;
    store.put(&format!("blobs/{HASH}"), DATA.to_vec()).await?;
    let id = "00000000-0000-4000-8000-000000000001";
    let set = commit_set(&store, id, 1).await?;
    let marker = format!("recovery-sets/{id}/manifest.json");
    let now = &set.manifest.created_at;
    verify(&store, &set, now).await?;
    let mut raw = serde_json::to_value(&set).map_err(|e| e.to_string())?;
    raw["manifest"]["counts"] = serde_json::json!([1, 3, 0, 0]);
    store.put(&marker, json(&raw).into_bytes()).await?;
    assert_eq!(
        verify(&store, &set, now).await.err().as_deref(),
        Some("invalid recovery set envelope JSON")
    );

    store.put(&marker, json(&set).into_bytes()).await?;
    let previous = store.body_digest(&marker).await?;
    let mut manifest = set.manifest;
    let inventory = json(&serde_json::json!([
        "incr",
        [HASH],
        {},
        1,
        3,
        "20260101T000000Z"
    ]));
    manifest.blobs = publish(&store, &manifest.blobs.object_key, inventory.as_bytes()).await?;
    assert_eq!(
        recovery::commit(&store, manifest, MAC_KEY).await.err(),
        Some("verify blob inventory: invalid blob inventory JSON".into())
    );
    assert_eq!(store.body_digest(&marker).await?, previous);
    Ok(())
}

#[tokio::test]
async fn registered_set_rejects_same_length_dump_replacement() -> Result<(), String> {
    let workspace = Workspace::new();
    let store = workspace.store("backup")?;
    store.put(&format!("blobs/{HASH}"), DATA.to_vec()).await?;
    let set = commit_set(&store, "00000000-0000-4000-8000-000000000001", 1).await?;
    let now = &set.manifest.created_at;
    verify(&store, &set, now).await?;
    let key = &set.manifest.database.object_key;
    store.put(key, b"PGDMX".to_vec()).await?;
    assert_eq!(
        verify(&store, &set, now).await.err(),
        Some(format!("verify {key}: artifact digest mismatch"))
    );
    Ok(())
}
