//! P03 (#1061) and per-version delete protection (#1528).
//! Only the reducer test needs a privileged disposable TEST_DB_DSN.

use serde_json::{json, Value};
use setjoin_drive::{
    sql,
    sync_restore_history::{
        plan_restore, FileHead, FileScope, FileState, Origin, Protection, RestoreAction,
        RestoreError, RestorePlan, RestoreRequest, RestoreSource,
    },
};
use sha2::{Digest, Sha256};
use tokio_postgres::{types::ToSql, IsolationLevel, NoTls, Transaction};

const ORIGINAL: &[u8] = b"approved draft";
const EDIT: &[u8] = b"later revision";
const NOW: u64 = 1_800_000_000;
const FILE: FileScope = FileScope {
    tenant_id: 11,
    space_id: 12,
    file_id: 13,
};
const REQUEST: RestoreRequest = RestoreRequest {
    file: FILE,
    source_version_id: 71,
    expected_generation: 4,
};
const HEAD: FileHead = FileHead {
    file: FILE,
    version_id: 42,
    generation: 4,
    state: FileState::Live,
};

fn tagged_source() -> RestoreSource {
    let sha256 = Sha256::digest(ORIGINAL).into();
    RestoreSource {
        file: FILE,
        version_id: REQUEST.source_version_id,
        generation: 2,
        origin: Origin::VersionHistory {
            purge_at_secs: Some(NOW + 1),
        },
        sha256,
        protection: Protection {
            delete_protected: true,
            legal_hold: false,
            worm_until_secs: Some(NOW),
            strong_reference: Some(sha256),
        },
    }
}

#[test]
fn a_later_edit_changes_the_destination_but_preserves_the_protected_source() {
    let source = tagged_source();
    let newer = FileHead {
        version_id: 43,
        generation: 5,
        ..HEAD
    };
    for (head, action) in [
        (HEAD, RestoreAction::AppendRevision),
        (newer, RestoreAction::ConflictBranch),
    ] {
        assert_eq!(
            plan_restore(REQUEST, source, head, ORIGINAL, NOW),
            Ok(RestorePlan {
                source,
                expected_head: head,
                action,
            })
        );
        assert_eq!(
            plan_restore(REQUEST, source, head, EDIT, NOW),
            Err(RestoreError::DigestMismatch)
        );
        assert_eq!(
            plan_restore(REQUEST, source, head, ORIGINAL, NOW + 1),
            Err(RestoreError::Expired)
        );
    }
}

#[test]
fn dpv_still_requires_its_own_reference_when_worm_expires() {
    let mut source = tagged_source();
    for reference in [None, Some(Sha256::digest(EDIT).into())] {
        source.protection.strong_reference = reference;
        assert_eq!(
            plan_restore(REQUEST, source, HEAD, ORIGINAL, NOW),
            Err(RestoreError::InvalidProtectedReference)
        );
    }

    source.protection.strong_reference = None;
    source.protection.delete_protected = false;
    assert_eq!(
        plan_restore(REQUEST, source, HEAD, ORIGINAL, NOW).map(|p| p.action),
        Ok(RestoreAction::AppendRevision)
    );
    source.protection.legal_hold = true;
    assert_eq!(
        plan_restore(REQUEST, source, HEAD, ORIGINAL, NOW),
        Err(RestoreError::InvalidProtectedReference)
    );
}

#[test]
fn identical_protected_bytes_cannot_replace_the_selected_revision() {
    let mut other = tagged_source();
    other.version_id += 1;
    assert_eq!(
        plan_restore(REQUEST, other, HEAD, ORIGINAL, NOW),
        Err(RestoreError::VersionMismatch)
    );
    other = tagged_source();
    other.file.file_id += 1;
    assert_eq!(
        plan_restore(REQUEST, other, HEAD, ORIGINAL, NOW),
        Err(RestoreError::ScopeMismatch)
    );
}

async fn query_json(
    tx: &Transaction<'_>,
    statement: &str,
    params: &[&(dyn ToSql + Sync)],
) -> Value {
    let row = tx.query_one(statement, params).await.unwrap();
    serde_json::from_str(row.get::<_, &str>(0)).unwrap()
}

async fn save(
    tx: &Transaction<'_>,
    actor: i64,
    space: i64,
    file: i64,
    base: Option<i64>,
    bytes: &[u8],
) -> i64 {
    let digest = format!("{:x}", Sha256::digest(bytes));
    let size = i32::try_from(bytes.len()).unwrap();
    tx.query_one(sql::CHUNK_REGISTER.sql, &[&actor, &space, &digest, &size])
        .await
        .unwrap();
    let body = json!({
        "baseVersionId": base,
        "contentSha256": digest,
        "size": size,
        "manifestRaw": [{"sha256": digest, "size": size}],
    })
    .to_string();
    let receipt = query_json(tx, sql::PUT_VERSION.sql, &[&actor, &file, &body]).await;
    assert_eq!(receipt["conflict"], false);
    assert_eq!(receipt["replayed"], false);
    receipt["versionId"].as_i64().unwrap()
}

async fn create_draft(tx: &Transaction<'_>) -> (i64, i64, i64) {
    let actor: i64 = tx
        .query_one(
            "WITH tenant AS (
                 INSERT INTO domains(name, is_local)
                 VALUES ('restore-' || gen_random_uuid()::text || '.test', true)
                 RETURNING id, name
             )
             INSERT INTO users(username, domain_id, email, display_name)
             SELECT 'owner@' || name, id, 'owner@' || name, 'Draft owner' FROM tenant
             RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    tx.query_one(
        "SELECT set_config('app.current_user_id', $1::bigint::text, true)",
        &[&actor],
    )
    .await
    .unwrap();
    // A secure space gives this fixture its own chunk namespace.
    let space: i64 = tx
        .query_one(
            "SELECT drive_space_create($1, 'Drafts', 'secure')",
            &[&actor],
        )
        .await
        .unwrap()
        .get(0);
    let file: i64 = tx
        .query_one(
            "SELECT drive_node_create($1, $2, NULL, 'file', 'draft.txt')",
            &[&actor, &space],
        )
        .await
        .unwrap()
        .get(0);
    (actor, space, file)
}

async fn set_tag(tx: &Transaction<'_>, actor: i64, source: i64, protected: bool) {
    let tag = query_json(
        tx,
        sql::DRIVE_VERSION_SET_DELETE_PROTECTION.sql,
        &[&actor, &source, &protected],
    )
    .await;
    assert_eq!(
        tag,
        json!({
            "versionId": source,
            "deleteProtected": protected,
            "legalHoldActive": false,
            "wormActive": false,
            "effectiveDeleteProtected": protected,
        })
    );
}

async fn purge(tx: &Transaction<'_>, file: i64) -> bool {
    tx.query_one("SELECT drive_node_destroy_hard($1)", &[&file])
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
async fn restoring_and_replaying_a_tagged_revision_preserves_its_manifest_through_purge() {
    let dsn = std::env::var("TEST_DB_DSN").expect("disposable Drive test database");
    let (mut client, connection) = tokio_postgres::connect(&dsn, NoTls).await.unwrap();
    let driver = tokio::spawn(connection);
    let tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .await
        .unwrap();
    let (actor, space, file) = create_draft(&tx).await;
    let source = save(&tx, actor, space, file, None, ORIGINAL).await;
    let base = save(&tx, actor, space, file, Some(source), EDIT).await;
    set_tag(&tx, actor, source, true).await;
    let head = save(&tx, actor, space, file, Some(base), b"newest edit").await;

    let digest = format!("{:x}", Sha256::digest(ORIGINAL));
    let manifest = json!([{"sha256": digest, "size": ORIGINAL.len()}]);
    let original = query_json(&tx, sql::CONTENT_METADATA.sql, &[&actor, &source]).await;
    assert_eq!(original["manifest"].as_array().unwrap().len(), 1);
    assert_eq!(original["manifest"][0]["size"], ORIGINAL.len());
    let mut restored = Vec::new();
    for (parent, conflict) in [(base, true), (head, false)] {
        let request = json!({"sourceVersionId": source, "baseVersionId": parent}).to_string();
        let params: &[&(dyn ToSql + Sync)] = &[&actor, &file, &request];
        let mut response = query_json(&tx, sql::RESTORE_VERSION.sql, params).await;
        assert_eq!(response["_manifest"], manifest);
        let receipt = &response["_result"];
        let id = receipt["versionId"].as_i64().unwrap();
        assert_eq!(receipt["conflict"], conflict);
        if conflict {
            assert!(receipt["branchId"].as_i64().unwrap() > 0);
        } else {
            assert_eq!(receipt.get("branchId"), Some(&Value::Null));
        }
        assert_eq!(receipt["headVersionId"], if conflict { head } else { id });
        assert_eq!(receipt["replayed"], false);
        let copy = query_json(&tx, sql::CONTENT_METADATA.sql, &[&actor, &id]).await;
        assert_eq!(copy["manifest"], original["manifest"]);
        restored.push(id);

        response["_result"]["replayed"] = json!(true);
        assert_eq!(
            query_json(&tx, sql::RESTORE_VERSION.sql, params).await,
            response
        );
    }

    let versions = query_json(&tx, sql::LIST_VERSIONS.sql, &[&actor, &file]).await;
    let rows = versions.as_array().unwrap();
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[0]["id"], restored[1]);
    assert_eq!(rows[1]["id"], restored[0]);
    assert_eq!(rows[4]["id"], source);
    assert_eq!(rows[4]["deleteProtectedBy"], actor);
    assert_eq!(rows[4]["deleteProtected"], true);
    assert_eq!(rows[4]["effectiveDeleteProtected"], true);
    assert_eq!(rows[4]["sha256"], digest);
    assert_eq!(rows[0]["parentVersionId"], head);
    assert_eq!(rows[1]["parentVersionId"], base);
    assert_eq!(rows[1]["conflictOf"], head);
    for row in &rows[..2] {
        assert_eq!(row["sha256"], digest);
        assert_eq!(row["deleteProtected"], false);
    }
    let history = query_json(&tx, sql::FILE_HISTORY.sql, &[&actor, &file, &"{}"]).await;
    let accepted: Vec<_> = history["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "version.accepted")
        .map(|event| event["details"]["versionId"].as_i64().unwrap())
        .collect();
    assert_eq!(accepted, [restored[1], restored[0], head, base, source]);

    // The two copies share the original chunk. Only the tagged version should survive.
    for command in [sql::TRASH_NODE, sql::DESTROY_NODE] {
        tx.query_one(command.sql, &[&actor, &file]).await.unwrap();
    }
    assert!(!purge(&tx, file).await);
    let survivor = tx
        .query_one(
            "SELECT f.head_version_id, v.id, v.delete_protected, vc.chunk_sha256,
                    c.ref_count, s.used_bytes
               FROM drive_spaces s
               JOIN drive_files f ON f.space_id = s.id
               JOIN drive_file_versions v ON v.file_node_id = f.node_id
               LEFT JOIN drive_version_chunks vc ON vc.version_id = v.id AND vc.stream = 'content'
               LEFT JOIN drive_chunks c ON c.scope_key = vc.scope_key AND c.sha256 = vc.chunk_sha256
              WHERE s.owner_user_id = $1 AND s.id = $2 AND f.node_id = $3",
            &[&actor, &space, &file],
        )
        .await
        .unwrap();
    assert_eq!(survivor.get::<_, i64>(0), source);
    assert_eq!(survivor.get::<_, i64>(1), source);
    assert!(survivor.get::<_, bool>(2));
    assert_eq!(survivor.get::<_, &str>(3), digest);
    assert_eq!(survivor.get::<_, i64>(4), 1);
    assert_eq!(survivor.get::<_, i64>(5), ORIGINAL.len() as i64);

    set_tag(&tx, actor, source, false).await;
    assert!(purge(&tx, file).await);
    tx.rollback().await.unwrap();
    drop(client);
    driver.await.unwrap().unwrap();
}
