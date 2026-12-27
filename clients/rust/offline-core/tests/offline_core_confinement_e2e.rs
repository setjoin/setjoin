#![forbid(unsafe_code)]

use guard_core::GuardCore;
use offline_core::cipher::{sm4_open, sm4_seal};
use offline_core::drive::drive_set_confinement;
use offline_core::{OfflineCore, OfflineError};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{symlink as symlink_dir, symlink as symlink_file};
#[cfg(windows)]
use std::os::windows::fs::{symlink_dir, symlink_file};
use std::path::Path;
use std::sync::Arc;

fn path_string(path: &Path) -> String {
    path.to_str().expect("UTF-8 fixture path").to_owned()
}

fn open_drive(dir: &Path) -> Arc<OfflineCore> {
    let guard = GuardCore::new_with_key(path_string(&dir.join("guard.db")), [42; 32]).unwrap();
    let core = OfflineCore::new(guard);
    core.open_store(
        "drive".into(),
        path_string(&dir.join("drive.db")),
        "standard".into(),
    )
    .unwrap();
    core
}

#[test]
fn drive_refuses_traversal_and_symlinks_even_with_matching_mirror_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let core = open_drive(dir.path());
    let root = dir.path().join("mirror");
    let sibling = dir.path().join("mirror-other");
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::create_dir(&sibling).unwrap();
    let file = root.join("item");
    let bytes = b"one mirrored chunk";
    let hash = hex::encode(Sha256::digest(bytes));
    fs::write(&file, bytes).unwrap();
    fs::write(sibling.join("item"), bytes).unwrap();
    symlink_file(&file, root.join("alias")).unwrap();
    symlink_dir(&sibling, root.join("link")).unwrap();

    core.exec(
        "drive".into(),
        "CREATE TABLE dc_mirror(rel_path TEXT PRIMARY KEY, disk_sha256 TEXT NOT NULL)".into(),
        "[]".into(),
    )
    .unwrap();
    core.exec(
        "drive".into(),
        "INSERT INTO dc_mirror VALUES ('item', ?1), ('alias', ?1), ('link/item', ?1)".into(),
        json!([hash]).to_string(),
    )
    .unwrap();

    // This is the only test in this binary that uses the process-wide import policy.
    drive_set_confinement(vec![path_string(&root)], vec![]);
    for (path, reason) in [
        (root.join("sub/../item"), "traversal"),
        (root.join("../mirror-other/item"), "traversal"),
        (root.join("alias"), "final path component is a symlink"),
        (root.join("link/item"), "outside every trusted import root"),
    ] {
        assert_eq!(fs::read(&path).unwrap(), bytes);
        let err = core
            .drive_import_file("drive".into(), path_string(&path))
            .unwrap_err();
        assert!(
            matches!(&err, OfflineError::Integrity(msg) if msg.contains(reason)),
            "{path:?}: {err}"
        );
        assert!(!core.drive_has_chunk("drive".into(), hash.clone()).unwrap());
    }

    let manifest = core
        .drive_import_file("drive".into(), path_string(&file))
        .unwrap();
    drive_set_confinement(vec![], vec![]);
    assert_eq!(
        serde_json::from_str::<Value>(&manifest).unwrap()["contentSha256"],
        hash
    );
    assert!(core.drive_has_chunk("drive".into(), hash).unwrap());
}

#[test]
fn sm4_rejects_corrupt_ciphertext_tag_and_mismatched_context() {
    let key = [7; 16];
    let nonce = [3; 12];
    let aad = b"item-1";
    let data = b"content spanning more than one block";
    let sealed = sm4_seal(&key, &nonce, data, aad).unwrap();
    assert_eq!(sealed.len(), data.len() + 16);
    assert_eq!(sm4_open(&key, &nonce, &sealed, aad).unwrap(), data);

    for offset in [0, data.len() - 1, data.len(), sealed.len() - 1] {
        let mut damaged = sealed.clone();
        damaged[offset] ^= 1;
        assert!(
            sm4_open(&key, &nonce, &damaged, aad).is_err(),
            "accepted mutation at byte {offset}"
        );
    }
    assert!(sm4_open(&key, &nonce, &sealed[..sealed.len() - 1], aad).is_err());
    assert!(sm4_open(&[8; 16], &nonce, &sealed, aad).is_err());
    assert!(sm4_open(&key, &[4; 12], &sealed, aad).is_err());
    assert!(sm4_open(&key, &nonce, &sealed, b"item-2").is_err());
}

#[test]
fn sm4_enforces_key_nonce_and_minimum_tag_lengths() {
    let key = [5; 16];
    let nonce = [6; 12];
    let tag = sm4_seal(&key, &nonce, b"", b"").unwrap();
    assert_eq!(tag.len(), 16);
    assert!(sm4_open(&key, &nonce, &tag, b"").unwrap().is_empty());
    for len in 0..tag.len() {
        assert!(sm4_open(&key, &nonce, &tag[..len], b"").is_err());
    }
    for len in [0, 15, 17, 32] {
        let invalid = vec![5; len];
        assert!(sm4_seal(&invalid, &nonce, b"", b"").is_err());
        assert!(sm4_open(&invalid, &nonce, &tag, b"").is_err());
    }
    for len in [0, 11, 13, 16] {
        let invalid = vec![6; len];
        assert!(sm4_seal(&key, &invalid, b"", b"").is_err());
        assert!(sm4_open(&key, &invalid, &tag, b"").is_err());
    }
}

fn nodes(core: &OfflineCore) -> Value {
    let rows = core
        .query(
            "drive".into(),
            "SELECT id, parent, version FROM nodes ORDER BY id".into(),
            "[]".into(),
        )
        .unwrap();
    serde_json::from_str(&rows).unwrap()
}

#[test]
fn batch_rolls_back_statement_and_commit_failures_then_persists_retry() {
    let dir = tempfile::tempdir().unwrap();
    let core = open_drive(dir.path());
    core.exec(
        "drive".into(),
        "CREATE TABLE nodes(id INTEGER PRIMARY KEY, parent INTEGER REFERENCES nodes(id)
         DEFERRABLE INITIALLY DEFERRED, version INTEGER NOT NULL)"
            .into(),
        "[]".into(),
    )
    .unwrap();
    core.exec(
        "drive".into(),
        "INSERT INTO nodes VALUES (1, NULL, 0)".into(),
        "[]".into(),
    )
    .unwrap();
    let original = json!([{"id": 1, "parent": null, "version": 0}]);
    assert_eq!(nodes(&core), original);

    let batch = |id: i64, parent: i64| {
        core.transaction_batch(
            "drive".into(),
            json!([
                {"sql": "UPDATE nodes SET version = version + 1 WHERE id = ?1", "params": [1]},
                {"sql": "INSERT INTO nodes VALUES (?1, ?2, 0)", "params": [id, parent]}
            ])
            .to_string(),
            json!({"maxStatements": 2, "maxParamBytes": 512}).to_string(),
        )
    };
    // Duplicate primary key fails during INSERT. Missing parent fails only at COMMIT.
    for (id, parent) in [(1, 1), (2, 99)] {
        assert!(matches!(batch(id, parent), Err(OfflineError::Database(_))));
        assert_eq!(nodes(&core), original);
    }
    assert_eq!(batch(2, 1).unwrap(), 2);
    let committed = json!([
        {"id": 1, "parent": null, "version": 1},
        {"id": 2, "parent": 1, "version": 0}
    ]);
    assert_eq!(nodes(&core), committed);
    drop(core);
    assert_eq!(nodes(&open_drive(dir.path())), committed);
}
