use guard_core::GuardCore;
use offline_core::blob::MAX_BLOB_SIZE;
use offline_core::OfflineCore;
use sha2::{Digest, Sha256};
use std::sync::Arc;

fn mail_db_path(dir: &tempfile::TempDir) -> String {
    dir.path().join("mail.db").to_string_lossy().into_owned()
}

fn open_core(dir: &tempfile::TempDir) -> Arc<OfflineCore> {
    let key: [u8; 32] = Sha256::digest(b"test-vault-key").into();
    let guard =
        GuardCore::new_with_key(dir.path().join("guard.db").to_string_lossy().into(), key).unwrap();
    let core = OfflineCore::new(guard);
    core.open_store("mail".into(), mail_db_path(dir), "standard".into())
        .unwrap();
    core.migrate_store("mail".into(), 3).unwrap();
    core
}

fn core() -> (tempfile::TempDir, Arc<OfflineCore>) {
    let dir = tempfile::tempdir().unwrap();
    let core = open_core(&dir);
    (dir, core)
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn raw_disk_bytes(path: &str) -> Vec<u8> {
    let mut disk = std::fs::read(path).unwrap();
    for suffix in ["-wal", "-shm"] {
        if let Ok(extra) = std::fs::read(format!("{path}{suffix}")) {
            disk.extend(extra);
        }
    }
    disk
}

fn assert_marker_absent(path: &str, marker: &[u8]) {
    assert!(
        !raw_disk_bytes(path)
            .windows(marker.len())
            .any(|window| window == marker),
        "blob marker must not appear in raw encrypted mail.db bytes"
    );
}

// ARCH-042 #777 exposes only progress and authenticated append through the
// host. Use the trusted fixture connection to verify encrypted round trips.
fn bytes_on_disk(core: &OfflineCore, sha: &str) -> Vec<u8> {
    let rows = core
        .query(
            "mail".into(),
            "SELECT hex(bytes) AS chunk FROM oc_attachment_chunks WHERE sha256=? ORDER BY offset"
                .into(),
            serde_json::json!([sha]).to_string(),
        )
        .unwrap();
    let chunks: Vec<serde_json::Value> = serde_json::from_str(&rows).unwrap();
    chunks
        .iter()
        .flat_map(|row| hex::decode(row["chunk"].as_str().unwrap()).unwrap())
        .collect()
}

#[test]
fn attachment_enforces_exact_eight_gib_and_chunk_bounds() {
    let (_dir, core) = core();
    let sha = "11".repeat(32);
    assert_eq!(
        core.attachment_offset("mail", &sha, MAX_BLOB_SIZE).unwrap(),
        Some(0)
    );
    for size in [0, MAX_BLOB_SIZE + 1] {
        assert!(core.attachment_offset("mail", &sha, size).is_err());
    }
    assert!(core.attachment_offset("mail", &"F".repeat(64), 8).is_err());
    assert!(core
        .append_attachment("mail", &sha, MAX_BLOB_SIZE, 0, &vec![1; 262145])
        .is_err());
    assert!(core.append_attachment("mail", &sha, 4, 0, &[]).is_err());
    assert!(core
        .append_attachment("mail", &sha, 4, u64::MAX, &[1])
        .is_err());
    assert!(core
        .append_attachment("mail", &sha, 4, 0, b"12345")
        .is_err());
}

#[test]
fn interleaved_attachment_transfers_keep_offsets_independent() {
    let (_dir, core) = core();
    let a = b"alpha transfer";
    let b = b"bravo transfer";
    let sa = digest(a);
    let sb = digest(b);
    assert_eq!(
        core.append_attachment("mail", &sa, 14, 0, &a[..6]).unwrap(),
        6
    );
    assert_eq!(
        core.append_attachment("mail", &sb, 14, 0, &b[..5]).unwrap(),
        5
    );
    assert_eq!(core.attachment_offset("mail", &sa, 14).unwrap(), Some(6));
    assert_eq!(core.attachment_offset("mail", &sb, 14).unwrap(), Some(5));
    assert_eq!(
        core.append_attachment("mail", &sa, 14, 6, &a[6..]).unwrap(),
        14
    );
    assert_eq!(core.attachment_offset("mail", &sa, 14).unwrap(), None);
    assert_eq!(core.attachment_offset("mail", &sb, 14).unwrap(), Some(5));
    assert_eq!(
        core.append_attachment("mail", &sb, 14, 5, &b[5..]).unwrap(),
        14
    );
    assert_eq!(bytes_on_disk(&core, &sa), a);
    assert_eq!(bytes_on_disk(&core, &sb), b);
}

#[test]
fn interrupted_transfer_resumes_and_marker_never_appears_in_database_wal_or_shm() {
    let dir = tempfile::tempdir().unwrap();
    let path = mail_db_path(&dir);
    let marker = b"setjoin-e3-sqlcipher-plaintext-regression-marker-7c5a";
    let sha = digest(marker);
    let size = marker.len() as u64;
    let core = open_core(&dir);
    assert_eq!(
        core.append_attachment("mail", &sha, size, 0, &marker[..10])
            .unwrap(),
        10
    );
    assert_marker_absent(&path, &marker[..10]);
    assert!(bytes_on_disk(&core, &sha).is_empty());
    drop(core);
    let resumed = open_core(&dir);
    assert_eq!(
        resumed.attachment_offset("mail", &sha, size).unwrap(),
        Some(10)
    );
    assert_eq!(
        resumed
            .append_attachment("mail", &sha, size, 10, &marker[10..])
            .unwrap(),
        size
    );
    assert_marker_absent(&path, marker);
    drop(resumed);
    assert_marker_absent(&path, marker);
    let reopened = open_core(&dir);
    assert_marker_absent(&path, marker);
    assert_eq!(
        reopened.attachment_offset("mail", &sha, size).unwrap(),
        None
    );
    assert_eq!(bytes_on_disk(&reopened, &sha), marker);
}

#[test]
fn bounded_stream_roundtrip_resume_and_exact_replay() {
    let (_dir, core) = core();
    let bytes = vec![7u8; 600000];
    let sha = digest(&bytes);
    let append = |offset, part: &[u8]| core.append_attachment("mail", &sha, 600000, offset, part);
    for _ in 0..2 {
        assert_eq!(append(0, &bytes[..262144]).unwrap(), 262144);
    }
    assert!(append(0, b"overlap").is_err());
    assert!(append(300000, &[1]).is_err());
    assert!(core.attachment_offset("mail", &sha, 1).is_err());
    assert_eq!(
        core.attachment_offset("mail", &sha, 600000).unwrap(),
        Some(262144)
    );
    assert_eq!(append(262144, &bytes[262144..524288]).unwrap(), 524288);
    assert_eq!(append(524288, &bytes[524288..]).unwrap(), 600000);
    assert_eq!(append(524288, &bytes[524288..]).unwrap(), 600000);
    assert!(append(524288, b"overlap").is_err());
    assert_eq!(bytes_on_disk(&core, &sha), bytes);
}

#[test]
fn wrong_hash_never_publishes_and_restarts_from_zero() {
    let (_dir, core) = core();
    let sha = digest(b"good");
    core.append_attachment("mail", &sha, 4, 0, b"ba").unwrap();
    assert!(core.append_attachment("mail", &sha, 4, 2, b"d!").is_err());
    assert_eq!(core.attachment_offset("mail", &sha, 4).unwrap(), Some(0));
    assert!(bytes_on_disk(&core, &sha).is_empty());
    core.append_attachment("mail", &sha, 4, 0, b"good").unwrap();
    assert_eq!(bytes_on_disk(&core, &sha), b"good");
}

#[test]
fn failed_last_write_keeps_checkpoint_and_allows_retry() {
    let (_dir, core) = core();
    let sha = digest(b"test");
    core.append_attachment("mail", &sha, 4, 0, b"te").unwrap();
    core.exec(
        "mail".into(),
        "CREATE UNIQUE INDEX fail_publish ON oc_attachment_parts(sha256)".into(),
        "[]".into(),
    )
    .unwrap();
    assert!(core.append_attachment("mail", &sha, 4, 2, b"st").is_err());
    assert_eq!(core.attachment_offset("mail", &sha, 4).unwrap(), Some(2));
    assert!(bytes_on_disk(&core, &sha).is_empty());
    core.exec("mail".into(), "DROP INDEX fail_publish".into(), "[]".into())
        .unwrap();
    core.append_attachment("mail", &sha, 4, 2, b"st").unwrap();
    assert_eq!(bytes_on_disk(&core, &sha), b"test");
}
