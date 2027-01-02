use super::{
    index_pins, load_signer, prepare_publication, BlobManifest, Index, SigningAlgorithm,
    SigningKey, MAX_PKCS8_LEN,
};
use crate::{
    digest, json,
    restore::{download_previous_manifest, verify_with_trusted_key},
    TempFile,
};
use aws_lc_rs::signature::{
    Ed25519KeyPair, KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;

#[test]
fn legacy_publication_matches_the_frozen_go_bytes() -> Result<(), String> {
    let key = TempFile::new("backup-ed-", ".key")?;
    key.write(format!("{}\n", "ab".repeat(32)).as_bytes())?;
    let signer = load_signer(&key.path)?;
    let oracle = Ed25519KeyPair::from_seed_unchecked(&[0xab; 32]).unwrap();
    let public = oracle.public_key().as_ref();
    let id = format!("{:x}", Sha256::digest(public));
    let pin = STANDARD_NO_PAD.encode(public);
    let manifest = BlobManifest {
        timestamp: "20260101T000000Z".into(),
        kind: "incr".into(),
        ..Default::default()
    };
    let writes = prepare_publication(manifest, b"{}".to_vec(), &signer)?;
    let message = format!(
        r#"{{"schema_version":1,"timestamp":"20260101T000000Z","config_size_bytes":2,"config_sha256":"{:x}","blob_manifest":{{"timestamp":"20260101T000000Z","type":"incr","hashes":[],"count":0,"total_size":0}},"blob_count":0,"blob_total_size_bytes":0,"signing_key_id":"{id}","signing_public_key":"{pin}"}}"#,
        Sha256::digest(b"{}")
    );
    let signature = STANDARD_NO_PAD.encode(oracle.try_sign(message.as_bytes()).unwrap().as_ref());
    let expected = format!(
        r#"{},"signature":"{signature}"}}"#,
        &message[..message.len() - 1]
    );
    assert_eq!(writes[3].1, expected.as_bytes());
    assert_eq!(writes[4].1, expected.as_bytes());
    let index: Index = serde_json::from_str(&expected).unwrap();
    verify_with_trusted_key(&index, public)
}

#[test]
fn private_key_file_rejects_symlinks_excess_permissions_and_malformed_keys() -> Result<(), String> {
    let key = TempFile::new("backup-key-", ".der")?;
    let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[11; 32]).unwrap();
    let der = pair.to_pkcs8v1().unwrap();
    let bytes: &[u8] = der.as_ref();
    key.write(&bytes[..bytes.len() - 1])?;
    assert!(load_signer(&key.path).is_err());
    key.write(&[0xab; 32])?;
    assert!(load_signer(&key.path).is_err());
    key.write(&[b' '; MAX_PKCS8_LEN + 1])?;
    assert!(load_signer(&key.path).is_err());
    key.write(bytes)?;
    let signer = load_signer(&key.path)?;
    assert_eq!(signer.public_key().as_bytes(), pair.public_key().as_ref());
    assert!(index_pins(&signer, Some("")).is_err());
    assert!(index_pins(&signer, Some(&"!".repeat(43))).is_err());
    let path = key.path.with_extension("link");
    std::os::unix::fs::symlink(&key.path, &path).unwrap();
    let link = TempFile { path };
    assert!(load_signer(&link.path).is_err());
    std::fs::set_permissions(&key.path, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(load_signer(&key.path).is_err());
    Ok(())
}

#[tokio::test]
async fn incremental_rotation_preserves_layout_after_restart() -> Result<(), String> {
    let (_dir, backup, _) = crate::recovery::tests::verified_fixture().await;
    let hash = digest(b"abc");
    let latest = "backup-manifest.json";
    let manifest = BlobManifest {
        timestamp: "20260101T000000Z".into(),
        kind: "incr".into(),
        hashes: vec![hash.clone()],
        count: 1,
        total_size: 3,
        primary_keys: [(hash.clone(), hash.clone())].into(),
    };
    let old = SigningKey::from_ed25519_seed(&[7; 32]).unwrap();
    let old_pin = STANDARD_NO_PAD.encode(old.public_key().as_bytes());
    for (key, data, _) in prepare_publication(manifest, b"{}".to_vec(), &old)? {
        backup.put(&key, data).await?;
    }
    let key = TempFile::new("backup-rotation-", ".der")?;
    let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[12; 32]).unwrap();
    key.write(pair.to_pkcs8v1().unwrap().as_ref())?;
    let signer = load_signer(&key.path)?;
    let pins = index_pins(&signer, Some(&old_pin))?;
    assert!(
        download_previous_manifest(&backup, &index_pins(&signer, None)?)
            .await
            .is_err()
    );
    let mut manifest = download_previous_manifest(&backup, &pins)
        .await?
        .ok_or("previous manifest missing")?
        .blob_manifest;
    assert_eq!(manifest.primary_keys[&hash], hash);
    manifest.timestamp = "20260102T000000Z".into();
    let writes = prepare_publication(manifest, b"{}".to_vec(), &signer)?;
    assert_eq!(writes[3].0, "backup-manifest-20260102T000000Z.json");
    assert_eq!(writes[4].0, latest);
    assert_eq!(writes[3].1, writes[4].1);
    let old_index = backup.get(latest, 8192).await?;
    for (name, data, _) in writes {
        assert_eq!(backup.get(latest, 8192).await?, old_index);
        backup.put(&name, data).await?;
    }
    drop(signer);
    let restarted = load_signer(&key.path)?;
    let current = index_pins(&restarted, None)?;
    for pins in [&pins, &current] {
        let index = download_previous_manifest(&backup, pins)
            .await?
            .ok_or("new manifest missing")?;
        assert_eq!(index.blob_manifest.primary_keys[&hash], hash);
        assert_eq!(index.schema_version, 2);
        assert_eq!(index.signing_algorithm, Some(SigningAlgorithm::MlDsa65));
    }

    let raw = String::from_utf8(backup.get(latest, 8192).await?).unwrap();
    let (message, signature) = raw.rsplit_once(r#","signature":""#).unwrap();
    assert!(message.contains(r#""signing_algorithm":"ml-dsa-65""#));
    let signature = STANDARD_NO_PAD
        .decode(signature.strip_suffix(r#""}"#).unwrap())
        .unwrap();
    assert_eq!(signature.len(), 3309);
    let public = pair.public_key().as_ref();
    UnparsedPublicKey::new(&ML_DSA_65, public)
        .verify(format!("{message}}}").as_bytes(), &signature)
        .unwrap();
    let index: Index = serde_json::from_str(&raw).unwrap();
    verify_with_trusted_key(&index, public)?;
    assert!(verify_with_trusted_key(&index, old.public_key().as_bytes()).is_err());
    assert!(verify_with_trusted_key(&index, &public[..1951]).is_err());
    let other = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[13; 32]).unwrap();
    assert!(verify_with_trusted_key(&index, other.public_key().as_ref()).is_err());

    for (field, value) in [
        ("signing_algorithm", "ed25519".to_string()),
        (
            "signing_public_key",
            STANDARD_NO_PAD.encode(&public[..1951]),
        ),
        ("signing_key_id", digest(b"other key")),
        ("signature", STANDARD_NO_PAD.encode(&signature[..3308])),
        ("signature", STANDARD_NO_PAD.encode([0; 3309])),
        ("config_sha256", digest(b"other config")),
    ] {
        let mut changed = serde_json::to_value(&index).unwrap();
        changed[field] = value.into();
        backup.put(latest, json(&changed).into_bytes()).await?;
        assert!(download_previous_manifest(&backup, &pins).await.is_err());
    }
    Ok(())
}
