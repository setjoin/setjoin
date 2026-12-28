//! Drive GC follows scoped version manifests. The mail blob catalog checks
//! live references and retention again when claiming a previously marked key.

use setjoin_blobs::gc::is_bare_sha256;
use sha2::{Digest, Sha256};
use tokio_postgres::{Client, Error, NoTls, Transaction};

#[test]
fn drive_chunk_references_are_separate_from_mail_blob_roots() {
    let manifest: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../config/blob-reference-manifest.json"
    ))
    .unwrap();
    let drive = manifest["separate_storage_plane"].as_array().unwrap();
    let mail = manifest["live_roots"].as_array().unwrap();
    for (table, column) in [
        ("drive_version_chunks", "chunk_sha256"),
        ("drive_chunks", "sha256"),
        ("drive_chunk_gc_queue", "sha256"),
    ] {
        let matches =
            |entry: &serde_json::Value| entry["table"] == table && entry["column"] == column;
        assert!(drive.iter().any(matches), "{table}");
        assert!(!mail.iter().any(matches), "{table}");
    }
}

async fn test_db() -> Option<Client> {
    let Some(dsn) = std::env::var("TEST_DB_DSN")
        .ok()
        .filter(|s| !s.trim().is_empty())
    else {
        if matches!(std::env::var("REQUIRE_DB").as_deref(), Ok("1" | "true")) {
            panic!("REQUIRE_DB requires TEST_DB_DSN");
        }
        eprintln!("CONFORMANCE-SKIP gc_strong_ref_dpv_e2e missing TEST_DB_DSN");
        return None;
    };
    let (client, connection) = tokio_postgres::connect(&dsn, NoTls)
        .await
        .unwrap_or_else(|_| panic!("failed to connect to TEST_DB_DSN"));
    tokio::spawn(connection);
    Some(client)
}

async fn account(tx: &Transaction<'_>) -> Result<(i64, i64), Error> {
    tx.batch_execute("SELECT set_config('app.audit_hmac_key', gen_random_uuid()::text, true)")
        .await?;
    let row = tx
        .query_one(
            "SELECT (a->>'user_id')::bigint, (a->>'mailbox_id')::bigint
             FROM provision_account('owner@gc-' || gen_random_uuid()::text || '.test') AS a",
            &[],
        )
        .await?;
    Ok((row.get(0), row.get(1)))
}

// Each fixture is one 32-byte chunk, so the file and chunk digests coincide.
fn digest() -> String {
    let mut bytes = [0; 32];
    getrandom::getrandom(&mut bytes).unwrap();
    let sha = format!("{:x}", Sha256::digest(bytes));
    assert!(is_bare_sha256(&sha));
    sha
}

struct File {
    node: i64,
    version: i64,
}

async fn upload(tx: &Transaction<'_>, owner: i64, space: i64, sha: &str) -> Result<File, Error> {
    let node: i64 = tx
        .query_one(
            "SELECT drive_node_create($1,$2,NULL,'file','record.bin')",
            &[&owner, &space],
        )
        .await?
        .get(0);
    tx.execute(
        "SELECT drive_chunk_register($1,$2,$3,32)",
        &[&owner, &space, &sha],
    )
    .await?;
    let version = tx
        .query_one(
            "SELECT (drive_file_put_version($1,$2,$3::text,32,NULL,NULL,
                jsonb_build_array(jsonb_build_object('sha256',$3::text,'size',32)),
                NULL,NULL)->>'versionId')::bigint",
            &[&owner, &node, &sha],
        )
        .await?
        .get(0);
    Ok(File { node, version })
}

async fn destroy(tx: &Transaction<'_>, file: &File) -> Result<bool, Error> {
    Ok(tx
        .query_one("SELECT drive_node_destroy_hard($1)", &[&file.node])
        .await?
        .get(0))
}

async fn check_chunk(
    tx: &Transaction<'_>,
    owner: i64,
    scope: &str,
    sha: &str,
    versions: &[i64],
) -> Result<(), Error> {
    let row = tx
        .query_one(
            "SELECT c.ref_count, c.storage_ref, c.retain_until = now() + interval '30 days',
                    EXISTS (SELECT 1 FROM drive_chunk_gc_queue q
                            WHERE q.scope_key=c.scope_key AND q.sha256=c.sha256),
                    ARRAY(SELECT v.id FROM drive_version_chunks vc
                          JOIN drive_file_versions v ON v.id=vc.version_id
                          JOIN drive_nodes n ON n.id=v.file_node_id AND n.space_id=v.space_id
                          WHERE vc.scope_key=c.scope_key AND vc.chunk_sha256=c.sha256
                            AND vc.stream='content' AND vc.ordinal=0
                            AND v.author_user_id=$3 AND v.content_sha256=c.sha256
                            AND n.purged_at IS NOT NULL
                          ORDER BY v.id)
             FROM drive_chunks c WHERE c.scope_key=$1 AND c.sha256=$2",
            &[&scope, &sha, &owner],
        )
        .await?;
    assert_eq!(row.get::<_, i64>(0), versions.len() as i64);
    assert_eq!(row.get::<_, String>(1), format!("drive/{scope}/{sha}"));
    assert_eq!(
        row.get::<_, Option<bool>>(2),
        (scope != "g").then_some(true)
    );
    assert_eq!(
        row.get::<_, bool>(3),
        versions.is_empty(),
        "queued in {scope}"
    );
    assert_eq!(row.get::<_, Vec<i64>>(4), versions);
    Ok(())
}

#[tokio::test]
async fn dpv_and_legal_hold_share_a_chunk_while_worm_pins_its_own_copy() -> Result<(), Error> {
    let Some(mut db) = test_db().await else {
        return Ok(());
    };
    let tx = db.transaction().await?;
    let (owner, _) = account(&tx).await?;
    tx.batch_execute(
        "UPDATE feature_toggles SET enabled=true
         WHERE key IN ('feature.drive','feature.drive_compliance','feature.chat_compliance',
                       'drive.space_creation','chat.channel_creation') AND NOT enabled",
    )
    .await?;
    let regular: i64 = tx
        .query_one(
            "SELECT drive_space_create($1,'Records','regular')",
            &[&owner],
        )
        .await?
        .get(0);
    let channel: i64 = tx
        .query_one(
            "SELECT chat_channel_create($1,gen_random_uuid()::text)",
            &[&owner],
        )
        .await?
        .get(0);
    let chat: i64 = tx
        .query_one("SELECT chat_space_ensure($1,$2)", &[&owner, &channel])
        .await?
        .get(0);
    let gxp: i64 = tx
        .query_one(
            "SELECT drive_space_create($1,'Archive','gxp',false,30,'compliance')",
            &[&owner],
        )
        .await?
        .get(0);
    let sha = digest();
    let tagged = upload(&tx, owner, regular, &sha).await?;
    let held = upload(&tx, owner, chat, &sha).await?;
    let worm = upload(&tx, owner, gxp, &sha).await?;
    let worm_scope = format!("s{gxp}");
    let tag = "SELECT drive_version_set_delete_protection($1,$2,$3)";
    let hold = "SELECT chat_channel_set_hold($1,$2,$3,'records review')";
    tx.execute(tag, &[&owner, &tagged.version, &true]).await?;
    tx.execute(hold, &[&owner, &channel, &true]).await?;
    // Release the tag while WORM is still active on this exact version.
    tx.execute(tag, &[&owner, &worm.version, &true]).await?;
    let cleared = tx
        .query_one(
            r#"SELECT drive_version_set_delete_protection($1,$2,false) @>
                '{"deleteProtected":false,"legalHoldActive":false,
                  "wormActive":true,"effectiveDeleteProtected":true}'::jsonb"#,
            &[&owner, &worm.version],
        )
        .await?;
    assert!(cleared.get::<_, bool>(0));

    for file in [&tagged, &held, &worm] {
        tx.execute("SELECT drive_node_trash($1,$2)", &[&owner, &file.node])
            .await?;
        tx.execute("SELECT drive_node_destroy($1,$2)", &[&owner, &file.node])
            .await?;
        assert!(!destroy(&tx, file).await?);
    }
    check_chunk(&tx, owner, "g", &sha, &[tagged.version, held.version]).await?;
    check_chunk(&tx, owner, &worm_scope, &sha, &[worm.version]).await?;

    tx.execute(tag, &[&owner, &tagged.version, &false]).await?;
    assert!(destroy(&tx, &tagged).await?);
    assert!(!destroy(&tx, &held).await?);
    check_chunk(&tx, owner, "g", &sha, &[held.version]).await?;

    tx.execute(hold, &[&owner, &channel, &false]).await?;
    assert!(destroy(&tx, &held).await?);
    check_chunk(&tx, owner, "g", &sha, &[]).await?;
    assert!(!destroy(&tx, &worm).await?);
    check_chunk(&tx, owner, &worm_scope, &sha, &[worm.version]).await?;
    tx.rollback().await
}

#[tokio::test]
async fn stale_blob_marks_are_rechecked_for_legal_hold_and_worm_at_claim() -> Result<(), Error> {
    let Some(mut db) = test_db().await else {
        return Ok(());
    };
    let tx = db.transaction().await?;
    let (_, mailbox) = account(&tx).await?;
    let held = digest();
    let locked = digest();
    let expired = digest();
    for key in [&held, &locked, &expired] {
        tx.execute(
            "INSERT INTO blobs(sha256,minio_ref,size_bytes,created_at)
             VALUES ($1,'mailblobs/' || $1,32,now() - interval '4 days')",
            &[key],
        )
        .await?;
        tx.execute(
            "INSERT INTO blob_gc_state(blob_sha256,gc_state,last_touched_at,
                                       reclaim_eligible_at,worm_locked_until)
             VALUES ($1,'reclaim_eligible',now() - interval '3 days',now() - interval '2 days',
                     CASE WHEN $1=$2::text THEN now() + interval '1 day'
                          WHEN $1=$3::text THEN now() END)",
            &[key, &locked, &expired],
        )
        .await?;
    }
    tx.execute(
        "INSERT INTO messages(mailbox_id,folder_id,thread_id,imap_uid,
                              message_id,from_addr,raw_ref,held)
         VALUES ($1,get_tag_id('Inbox',$1),'gc',1001,'<held@gc.test>','sender@gc.test',$2,true)",
        &[&mailbox, &held],
    )
    .await?;
    for (key, live, retained, outcome, state) in [
        (&held, true, true, "reactivated", "active"),
        (&locked, false, true, "reactivated", "active"),
        (&expired, false, false, "purging", "purging"),
    ] {
        let roots = tx
            .query_one(
                "SELECT blob_has_live_reference($1), blob_is_held_or_retained($1,0)",
                &[key],
            )
            .await?;
        assert_eq!(roots.get::<_, bool>(0), live);
        assert_eq!(roots.get::<_, bool>(1), retained);
        let claim = tx
            .query_one("SELECT blob_gc_claim_purging($1,1440,1440,0)", &[key])
            .await?;
        assert_eq!(claim.get::<_, String>(0), outcome);
        let row = tx
            .query_one(
                "SELECT gc_state FROM blob_gc_state WHERE blob_sha256=$1",
                &[key],
            )
            .await?;
        assert_eq!(row.get::<_, String>(0), state);
    }
    tx.rollback().await
}
