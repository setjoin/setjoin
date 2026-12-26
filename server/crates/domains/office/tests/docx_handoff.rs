//! P09-W02. Real V013, RLS and Drive rows on the conformance database.
//! Only the content-addressed object store is in memory. See ARCH-046 and
//! sql/tests/office_version_handoff.pg for the independent reducer oracle.
#![forbid(unsafe_code)]

mod support;

use serde_json::json;
use setjoin_conformance::{
    fixture,
    harness::{request_tx, BoxError, Db},
};
use setjoin_office::{
    docx_handoff::{DocxHandoff, DocxReceipt},
    projection, token_hash,
};
use setjoin_office_docx::Document;
use setjoin_pg::{CommandOutcome, Rejection, StatementFailure};
use sha2::{Digest, Sha256};
use std::future::ready;
use support::{package, BODY, MIME};

fn committed(outcome: CommandOutcome<DocxReceipt, StatementFailure>) -> DocxReceipt {
    match outcome {
        CommandOutcome::Committed(receipt) => receipt,
        other => panic!("save failed: {other:?}"),
    }
}

async fn unexpected_upload(_: String, _: &[u8]) -> Result<(), StatementFailure> {
    panic!("replay or refused save tried to publish bytes")
}

#[tokio::test]
async fn pinned_paragraph_race_replay_and_revocation() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("office-docx-v013") else {
        return Ok(());
    };

    let c = db.connect().await?;
    let account = fixture::account(&c, "p09-owner").await?;
    let owner = account.user;
    let editor: i64 = c.query_one(
        "INSERT INTO users(username,domain_id,email,display_name,password_hash)
         SELECT 'peer-'||username,domain_id,'peer-'||email,'P09 peer','x' FROM users WHERE id=$1 RETURNING id",
        &[&owner]).await?.get(0);
    let provider = format!("p09docx{owner}");
    let flags = c.query("SELECT key,enabled FROM feature_toggles WHERE key IN ('feature.drive','feature.office_editing')", &[]).await?;
    // A panic in the exercise must still run owner teardown.
    let result = tokio::spawn(exercise(db, owner, editor, provider.clone())).await;

    // Restore the disposable fixture's previous flags and release its own
    // append-only audit rows using the conformance owner connection.
    for row in flags {
        c.execute(
            "UPDATE feature_toggles SET enabled=$2 WHERE key=$1",
            &[&row.get::<_, String>(0), &row.get::<_, bool>(1)],
        )
        .await?;
    }
    c.execute(
        "DELETE FROM office_save_receipts WHERE provider_id=$1",
        &[&provider],
    )
    .await?;
    c.execute(
        "DELETE FROM office_editor_sessions WHERE provider_id=$1",
        &[&provider],
    )
    .await?;
    let chunks = c
        .query(
            "SELECT DISTINCT vc.scope_key,vc.chunk_sha256 FROM drive_version_chunks vc
         JOIN drive_file_versions v ON v.id=vc.version_id
         JOIN drive_spaces s ON s.id=v.space_id WHERE s.owner_user_id=$1",
            &[&owner],
        )
        .await?;
    c.execute("DELETE FROM drive_nodes WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id=$1)",&[&owner]).await?;
    for row in chunks {
        c.execute(
            "WITH removed AS (
             DELETE FROM drive_chunks WHERE scope_key=$1 AND sha256=$2 AND ref_count=0
             AND NOT EXISTS (SELECT 1 FROM drive_upload_claims WHERE scope_key=$1 AND sha256=$2)
             AND NOT EXISTS (SELECT 1 FROM drive_upload_authorizations WHERE scope_key=$1 AND sha256=$2)
             RETURNING scope_key,sha256)
             DELETE FROM drive_chunk_gc_queue q USING removed r
             WHERE q.scope_key=r.scope_key AND q.sha256=r.sha256",
            &[&row.get::<_,String>(0), &row.get::<_,String>(1)]).await?;
    }
    c.batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
        .await?;
    c.execute("DELETE FROM drive_audit_log WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id=$1)",&[&owner]).await?;
    c.execute(
        "DELETE FROM admin_role_assignments WHERE user_id=$1",
        &[&owner],
    )
    .await?;
    c.execute(
        "DELETE FROM office_provider_health_observations WHERE provider_id=$1",
        &[&provider],
    )
    .await?;
    c.execute(
        "DELETE FROM office_provider_qualifications WHERE provider_id=$1",
        &[&provider],
    )
    .await?;
    c.execute(
        "DELETE FROM office_provider_policies WHERE provider_id=$1",
        &[&provider],
    )
    .await?;
    c.batch_execute("COMMIT").await?;
    c.execute("DELETE FROM drive_spaces WHERE owner_user_id=$1", &[&owner])
        .await?;
    c.execute("DELETE FROM users WHERE id=$1", &[&editor])
        .await?;
    fixture::remove(&c, &account).await?;
    result?
}

async fn exercise(db: Db, owner: i64, editor: i64, provider: String) -> Result<(), BoxError> {
    let c = db.connect().await?;
    let factory = request_tx(db.app_dsn(), 4)?;
    let unchanged = format!("untouched-{owner}");
    let original = package(&BODY.replace("untouched", &unchanged), None);
    let size = original.len() as i32;
    let sha = format!("{:x}", Sha256::digest(&original));
    let manifest = json!([{"size":size,"sha256":sha}]).to_string();

    c.execute(
        "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,1,$1)",
        &[&owner],
    )
    .await?;
    c.execute("UPDATE feature_toggles SET enabled=true WHERE key IN ('feature.drive','feature.office_editing')",&[]).await?;
    let space: i64 = c
        .query_one("SELECT drive_space_create($1,'P09','regular')", &[&owner])
        .await?
        .get(0);
    c.query_one(
        "SELECT drive_member_grant($1,$2,$3,'editor')",
        &[&owner, &space, &editor],
    )
    .await?;
    let node: i64 = c
        .query_one(
            "SELECT drive_node_create($1,$2,NULL,'file','proposal.docx')",
            &[&owner, &space],
        )
        .await?
        .get(0);
    c.query_one(
        "SELECT drive_chunk_register($1,$2,$3,$4)",
        &[&owner, &space, &sha, &size],
    )
    .await?;
    let base:i64 = c.query_one(
            "SELECT (drive_file_put_version($1,$2,$3,$4,$5,NULL,$6::text::jsonb,'original','test')->>'versionId')::bigint",
            &[&owner,&node,&sha,&i64::from(size),&MIME,&manifest]).await?.get(0);

    c.execute(r#"INSERT INTO office_provider_policies(provider_id,enabled,entitlement_state,build_id,config)
          VALUES($1,true,'valid','test-1','{"editorUrl":"https://editor.test/launch","wopiPublicBaseUrl":"https://setjoin.test"}')"#,&[&provider]).await?;
    let qualification:String = c.query_one(r#"INSERT INTO office_provider_qualifications(
          provider_id,provider_generation,config_sha256,status,profile,checks,discovery_fingerprint,route_revision,created_by,expires_at)
          SELECT provider_id,1,config_sha256,'passed','existing-provider',
          '{"discovery":"pass","proof":"pass","editor":"pass","wopiSave":"pass"}',
          repeat('f',64),1,$2,now()+interval '1 hour' FROM office_provider_policies WHERE provider_id=$1 RETURNING id::text"#,
          &[&provider,&owner]).await?.get(0);
    c.execute("UPDATE office_provider_policies SET generation=2,route_state='active_for_scope',active_qualification_id=$2::text::uuid WHERE provider_id=$1",&[&provider,&qualification]).await?;
    c.execute("INSERT INTO office_provider_health_observations(provider_id,provider_generation,state,capacity_state,facts,expires_at) VALUES($1,2,'healthy','available','{}',now()+interval '1 hour')",&[&provider]).await?;

    let a = format!("p09-a-{owner}");
    let b = format!("p09-b-{editor}");
    for (user, token) in [(owner, &a), (editor, &b)] {
        c.query_one(
            "SELECT office_launch_begin($1,$2,$3,$4,'test','p09',$5,3600)",
            &[&user, &node, &base, &provider, &token_hash(token)],
        )
        .await?;
    }
    let pa = projection(&factory, node, &a).await.unwrap();
    let pb = projection(&factory, node, &b).await.unwrap();
    let ua = factory
        .mint_capability_user(pa.actor_user_id().unwrap(), "a@p09.test", "127.0.0.1")
        .await
        .unwrap();
    let ub = factory
        .mint_capability_user(pb.actor_user_id().unwrap(), "b@p09.test", "127.0.0.1")
        .await
        .unwrap();
    let mut da = DocxHandoff::open(&pa, &original).unwrap();
    let mut db = DocxHandoff::open(&pb, &original).unwrap();
    da.set_text(0, None, "owner").unwrap();
    db.set_text(0, None, "editor").unwrap();
    let sa = da.prepare("shared").unwrap();
    let sb = db.prepare("shared").unwrap();
    let mut store_a = Vec::new();
    let mut store_b = Vec::new();
    let (ra, rb) = tokio::join!(
        sa.submit(&factory, &ua, &a, [1; 16], |key, bytes| {
            store_a.push((key, bytes.to_vec()));
            ready(Ok(()))
        }),
        sb.submit(&factory, &ub, &b, [2; 16], |key, bytes| {
            store_b.push((key, bytes.to_vec()));
            ready(Ok(()))
        }),
    );
    let (ra, rb) = (committed(ra), committed(rb));
    assert_ne!(ra.version_id, rb.version_id);
    let (main, branch) = if ra.branch_id.is_none() {
        (&ra, &rb)
    } else {
        (&rb, &ra)
    };
    assert_eq!(main.response_class, "accepted");
    assert_eq!(branch.response_class, "branched");
    assert!(branch.branch_id.is_some());
    let head = projection(&factory, node, &a).await.unwrap();
    assert_eq!(head["versionId"], main.version_id.get());
    for (receipt, author, text, store) in [
        (&ra, owner, "owner", store_a),
        (&rb, editor, "editor", store_b),
    ] {
        assert!(!receipt.replayed);
        let row = c.query_one(
                "SELECT v.author_user_id,v.parent_version_id,v.branch_id,v.content_sha256,ch.storage_ref,v.conflict_of,
                        b.head_version_id FROM drive_file_versions v
                 JOIN drive_version_chunks vc ON vc.version_id=v.id
                 JOIN drive_chunks ch ON ch.scope_key=vc.scope_key AND ch.sha256=vc.chunk_sha256
                 LEFT JOIN drive_file_branches b ON b.id=v.branch_id
                 WHERE v.file_node_id=$1 AND v.id=$2", &[&node,&receipt.version_id.get()]).await?;
        assert_eq!(row.get::<_, i64>(0), author);
        assert_eq!(receipt.author_user_id.get(), author);
        assert_eq!(row.get::<_, i64>(1), base);
        assert_eq!(row.get::<_, Option<i64>>(2), receipt.branch_id);
        assert_eq!(
            row.get::<_, Option<i64>>(5),
            receipt.branch_id.map(|_| main.version_id.get())
        );
        assert_eq!(
            row.get::<_, Option<i64>>(6),
            receipt.branch_id.map(|_| receipt.version_id.get())
        );
        assert_eq!(store.len(), 1);
        let (key, bytes) = &store[0];
        assert_eq!(row.get::<_, String>(4), *key);
        assert_eq!(
            row.get::<_, String>(3),
            format!("{:x}", Sha256::digest(bytes))
        );
        let mut doc = Document::open(bytes).unwrap();
        assert_eq!(doc.paragraphs().unwrap()[0].text(), text);
        assert_eq!(doc.paragraphs().unwrap()[1].text(), unchanged);
        doc.set_paragraph_text(0, "continued").unwrap();
        if receipt.branch_id.is_none() {
            DocxHandoff::open(&head, bytes).unwrap();
        }
    }

    // Lost replies on both refs, same operation key but distinct authors.
    for (save, user, token, receipt) in [(&sa, &ua, &a, &ra), (&sb, &ub, &b, &rb)] {
        let replay = committed(
            save.submit(&factory, user, token, [3; 16], unexpected_upload)
                .await,
        );
        assert_eq!(
            replay,
            DocxReceipt {
                replayed: true,
                ..receipt.clone()
            }
        );
    }
    // V013 would issue another receipt for a Drive-level duplicate.
    for (doc, user, token) in [(&da, &ua, &a), (&db, &ub, &b)] {
        let other_key = doc.prepare("accidental-second-key").unwrap();
        assert!(matches!(
            other_key
                .submit(&factory, user, token, [12; 16], unexpected_upload)
                .await,
            CommandOutcome::RolledBack(Rejection::Body(_))
        ));
    }
    da.set_text(0, None, "different").unwrap();
    let changed = da.prepare("shared").unwrap();
    let mismatch = changed
        .submit(&factory, &ua, &a, [4; 16], unexpected_upload)
        .await;
    assert!(
        matches!(mismatch,CommandOutcome::RolledBack(Rejection::Statement(err)) if err.sqlstate.as_deref()==Some("BZ326"))
    );
    assert!(matches!(
        sa.submit(&factory, &ub, &b, [5; 16], unexpected_upload)
            .await,
        CommandOutcome::RolledBack(_)
    ));
    assert!(matches!(
        sa.submit(&factory, &ua, &b, [6; 16], unexpected_upload)
            .await,
        CommandOutcome::RolledBack(_)
    ));
    let fresh = da.prepare("fresh").unwrap();
    let mut attempted = false;
    let failed = fresh
        .submit(&factory, &ua, &a, [7; 16], |_, _| {
            attempted = true;
            ready(Err(StatementFailure {
                sqlstate: None,
                hint: None,
                message: "storage unavailable".into(),
            }))
        })
        .await;
    assert!(attempted && matches!(failed, CommandOutcome::RolledBack(_)));
    let set_quota = async |quota: Option<i64>| -> Result<(), BoxError> {
        c.batch_execute("BEGIN").await?;
        c.query_one(
            "SELECT set_config('app.current_user_id',$1,true)",
            &[&owner.to_string()],
        )
        .await?;
        c.query_one(
            "SELECT drive_space_set_quota($1,$2,$3)",
            &[&owner, &space, &quota],
        )
        .await?;
        c.batch_execute("COMMIT").await?;
        Ok(())
    };
    set_quota(Some(1)).await?;
    assert!(
        matches!(fresh.submit(&factory,&ua,&a,[8;16],unexpected_upload).await,CommandOutcome::RolledBack(Rejection::Statement(err)) if err.sqlstate.as_deref()==Some("BZ148"))
    );
    set_quota(None).await?;
    c.query_one(
        "SELECT drive_member_revoke($1,$2,$3)",
        &[&owner, &space, &editor],
    )
    .await?;
    for save in [&sb, &db.prepare("revoked").unwrap()] {
        assert!(matches!(
            save.submit(&factory, &ub, &b, [9; 16], unexpected_upload)
                .await,
            CommandOutcome::RolledBack(_)
        ));
    }
    let check = async |versions: i64| {
        let row = c
            .query_one(
                "SELECT
              (SELECT count(*) FROM drive_file_versions WHERE file_node_id=$1),
              (SELECT count(*) FROM office_save_receipts WHERE file_node_id=$1),
              (SELECT count(*) FROM drive_upload_claims WHERE user_id IN ($2,$3)),
              (SELECT count(*) FROM drive_upload_authorizations WHERE target_node_id=$1),
              (SELECT count(*) FROM drive_file_branches WHERE file_node_id=$1),
              (SELECT count(*) FROM drive_chunks WHERE sha256=$4)",
                &[&node, &owner, &editor, &fresh.content_sha256()],
            )
            .await
            .unwrap();
        assert_eq!(
            (0..6).map(|i| row.get::<_, i64>(i)).collect::<Vec<_>>(),
            [versions, versions - 1, 0, 0, 1, 0]
        );
    };
    check(3).await;

    // Node-only ACL author with no membership-based receipt visibility.
    c.execute(
        "UPDATE drive_spaces SET acl_mode='acl' WHERE id=$1",
        &[&space],
    )
    .await?;
    c.query_one("SELECT drive_acl_grant($1,$2,'user',$3,'editor',NULL,'self',NULL,NULL,NULL,'P09',drive_acl_epoch($4),'p09-node-grant')",&[&owner,&node,&editor,&space]).await?;
    let acl = projection(&factory, node, &b).await.unwrap();
    let mut doc =
        DocxHandoff::open(&acl, if main == &ra { sa.bytes() } else { sb.bytes() }).unwrap();
    doc.set_text(0, None, "ACL edit").unwrap();
    let save = doc.prepare("acl-save").unwrap();
    let receipt = committed(
        save.submit(&factory, &ub, &b, [10; 16], |key, bytes| {
            assert_eq!(key, format!("drive/g/{:x}", Sha256::digest(bytes)));
            ready(Ok(()))
        })
        .await,
    );
    assert_eq!(receipt.author_user_id.get(), editor);
    let replay = committed(
        save.submit(&factory, &ub, &b, [11; 16], unexpected_upload)
            .await,
    );
    assert_eq!(
        replay,
        DocxReceipt {
            replayed: true,
            ..receipt
        }
    );
    check(4).await;
    c.execute(
        "UPDATE feature_toggles SET enabled=false WHERE key='feature.office_editing'",
        &[],
    )
    .await?;
    assert!(matches!(
        save.submit(&factory, &ub, &b, [13; 16], unexpected_upload)
            .await,
        CommandOutcome::RolledBack(_)
    ));
    check(4).await;
    Ok(())
}
