use crate::common::BoxError;
use setjoin_conformance::{fixture, harness::Db};
use sha2::{Digest, Sha256};
pub struct Seed {
    pub account: fixture::Account,
    pub token: String,
    pub space: i64,
    pub node: i64,
    pub version: i64,
    pub qualification: String,
    pub launch: serde_json::Value,
}

// SERIAL reserves office1 in the disposable DB. A failed setup or teardown can
// leave the provider behind. Keep FKs active so sessions cascade to launches
// and WOPI locks, and remove qualifications before their synthetic receipts.
async fn reset_provider(c: &tokio_postgres::Client) -> Result<(), BoxError> {
    c.batch_execute(
        "DELETE FROM office_provider_health_observations WHERE provider_id='office1';
         DELETE FROM office_provider_qualifications WHERE provider_id='office1';
         DELETE FROM office_save_receipts WHERE provider_id='office1';
         DELETE FROM office_editor_sessions WHERE provider_id='office1';
         DELETE FROM office_provider_policies WHERE provider_id='office1';",
    )
    .await?;
    Ok(())
}

pub async fn seed(db: &Db) -> Result<(tokio_postgres::Client, Seed), BoxError> {
    let c = db.connect().await?;
    reset_provider(&c).await?;
    let a = fixture::account(&c, "office1-owner").await?;
    let token = format!("office1-fixture-launch-token-{}", a.user);
    let hash = format!("{:x}", Sha256::digest(&token));

    c.execute(
        "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,1,$1)",
        &[&a.user],
    )
    .await?;
    c.batch_execute("UPDATE feature_toggles SET enabled=true WHERE key IN ('feature.drive','feature.office_editing')")
        .await?;
    let space: i64 = c
        .query_one(
            "SELECT drive_space_create($1,'Office1','regular')",
            &[&a.user],
        )
        .await?
        .get(0);
    let node: i64 = c
        .query_one(
            "SELECT drive_node_create($1,$2,NULL,'file','proposal.docx')",
            &[&a.user, &space],
        )
        .await?
        .get(0);
    c.query_one(
        "SELECT drive_chunk_register($1,$2,'84d89877f0d4041efb6bf91a16f0248f2fd573e6af05c19f96bedb9f882f7882',10)",
        &[&a.user, &space],
    )
    .await?;
    let raw: String = c
        .query_one(
            "SELECT drive_file_put_version($1,$2,repeat('a',64),10,'application/octet-stream',NULL,('[{\"sha256\":\"'||'84d89877f0d4041efb6bf91a16f0248f2fd573e6af05c19f96bedb9f882f7882'||'\",\"size\":10}]')::jsonb,'v1','test')::text",
            &[&a.user, &node],
        )
        .await?
        .get(0);
    let version = serde_json::from_str::<serde_json::Value>(&raw)?["versionId"]
        .as_i64()
        .ok_or("version")?;
    c.execute(
        "INSERT INTO office_provider_policies(provider_id,enabled,entitlement_state,build_id,config) VALUES('office1',true,'valid','test-1','{\"editorUrl\":\"https://editor.test/launch\",\"wopiPublicBaseUrl\":\"https://setjoin.test\",\"proofMode\":\"test_disabled\"}')",
        &[],
    )
    .await?;
    let q: String = c
        .query_one("INSERT INTO office_provider_qualifications(provider_id,provider_generation,config_sha256,status,profile,checks,discovery_fingerprint,route_revision,created_by,expires_at) SELECT provider_id,1,config_sha256,'passed','existing-provider','{\"discovery\":\"pass\",\"proof\":\"pass\",\"editor\":\"pass\",\"wopiSave\":\"pass\"}',repeat('f',64),1,$1,now()+interval '1 hour' FROM office_provider_policies WHERE provider_id='office1' RETURNING id::text", &[&a.user])
        .await?
        .get(0);
    c.execute(
        "UPDATE office_provider_policies SET generation=2,route_state='active_for_scope',active_qualification_id=$1::text::uuid WHERE provider_id='office1'",
        &[&q],
    )
    .await?;
    c.batch_execute("INSERT INTO office_provider_health_observations(provider_id,provider_generation,state,capacity_state,facts,expires_at) VALUES('office1',2,'healthy','available','{}',now()+interval '1 hour')")
        .await?;
    let launch_raw: String = c
        .query_one(
            "SELECT office_launch_begin($1,$2,$3,'office1','device1','cohort1',$4,3600)::text",
            &[&a.user, &node, &version, &hash],
        )
        .await?
        .get(0);

    let launch = serde_json::from_str(&launch_raw)?;
    Ok((
        c,
        Seed {
            account: a,
            token,
            space,
            node,
            version,
            qualification: q,
            launch,
        },
    ))
}

pub async fn cleanup_drive_nodes(
    c: &tokio_postgres::Client,
    owner: i64,
    space: i64,
) -> Result<(), BoxError> {
    // Checkouts can pin versions. Cascade from files while the WORM trigger
    // can still join each version to its node and space.
    c.execute(
        "DELETE FROM drive_file_locks l USING drive_spaces s
          WHERE l.space_id=s.id AND s.id=$1 AND s.owner_user_id=$2",
        &[&space, &owner],
    )
    .await?;
    c.execute(
        "DELETE FROM drive_files f USING drive_spaces s
          WHERE f.space_id=s.id AND s.id=$1 AND s.owner_user_id=$2",
        &[&space, &owner],
    )
    .await?;
    c.execute(
        "DELETE FROM drive_nodes n USING drive_spaces s
          WHERE n.space_id=s.id AND s.id=$1 AND s.owner_user_id=$2",
        &[&space, &owner],
    )
    .await?;
    Ok(())
}

pub async fn cleanup(c: &tokio_postgres::Client, seed: &Seed) -> Result<(), BoxError> {
    reset_provider(c).await?;
    let owned_chunks = c
        .query(
            "SELECT scope_key,sha256 FROM drive_chunks t WHERE EXISTS(SELECT 1 FROM drive_upload_claims c WHERE c.scope_key=t.scope_key AND c.sha256=t.sha256 AND c.user_id=$1) OR EXISTS(SELECT 1 FROM drive_version_chunks vc JOIN drive_file_versions v ON v.id=vc.version_id JOIN drive_spaces s ON s.id=v.space_id WHERE vc.scope_key=t.scope_key AND vc.chunk_sha256=t.sha256 AND s.owner_user_id=$1)",
            &[&seed.account.user],
        )
        .await?;
    cleanup_drive_nodes(c, seed.account.user, seed.space).await?;
    c.batch_execute(&format!(
        "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM drive_audit_log WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id={}); COMMIT;",
        seed.account.user
    ))
    .await?;
    c.execute(
        "DELETE FROM drive_spaces WHERE owner_user_id=$1",
        &[&seed.account.user],
    )
    .await?;
    c.batch_execute(&format!(
        "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_role_assignments WHERE user_id={}; COMMIT;",
        seed.account.user
    ))
    .await?;
    c.execute(
        "DELETE FROM drive_upload_claims WHERE user_id=$1",
        &[&seed.account.user],
    )
    .await?;
    for row in owned_chunks {
        let scope: String = row.get(0);
        let sha: String = row.get(1);
        c.execute(
            "DELETE FROM drive_chunk_gc_queue WHERE scope_key=$1 AND sha256=$2",
            &[&scope, &sha],
        )
        .await?;
        c.execute(
            "DELETE FROM drive_chunks WHERE scope_key=$1 AND sha256=$2 AND ref_count=0 AND NOT EXISTS(SELECT 1 FROM drive_upload_claims c WHERE c.scope_key=$1 AND c.sha256=$2)",
            &[&scope, &sha],
        )
        .await?;
    }
    c.batch_execute(&format!(
        "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE user_id={0} OR (action='console.denied' AND before_state->>'actor'='office1+{0}@test'); COMMIT;",
        seed.account.user
    ))
    .await?;
    crate::common::remove_blob_account(c, &seed.account).await?;

    Ok(())
}

pub fn token(user: i64, admin: bool) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let h = URL_SAFE_NO_PAD
        .encode(serde_json::json!({"alg":"ES256","kid":"test-es256-1","typ":"JWT"}).to_string());
    let b = URL_SAFE_NO_PAD.encode(
        serde_json::json!({"uid":user,"email":format!("office1+{user}@test"),"admin":admin,"typ":"access","jti":"office1","fam":"office1","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-10,"exp":now+600})
            .to_string(),
    );
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let sig: p256::ecdsa::Signature = key.sign(format!("{h}.{b}").as_bytes());
    format!("{h}.{b}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

/// Full business-row observation, independently through the owner connection.
/// Rust operation receipts are system metadata, excluded by the foundation rule.
pub async fn snapshot(c: &tokio_postgres::Client, s: &Seed) -> Result<serde_json::Value, BoxError> {
    scoped(c, s.account.user, s.space).await
}
pub async fn scoped(
    c: &tokio_postgres::Client,
    user: i64,
    space: i64,
) -> Result<serde_json::Value, BoxError> {
    let specifications = [
        ("providers", "SELECT to_jsonb(t)::text FROM office_provider_policies t WHERE provider_id='office1' ORDER BY provider_id"),
        (
            "qualifications",
            "SELECT to_jsonb(t)::text FROM office_provider_qualifications t WHERE provider_id='office1' ORDER BY created_at,id",
        ),
        ("health", "SELECT to_jsonb(t)::text FROM office_provider_health_observations t WHERE provider_id='office1' ORDER BY id"),
        ("sessions", "SELECT to_jsonb(t)::text FROM office_editor_sessions t WHERE space_id=$1 ORDER BY id"),
        ("launches", "SELECT to_jsonb(t)::text FROM office_editor_launches t WHERE space_id=$1 ORDER BY id"),
        ("locks", "SELECT to_jsonb(t)::text FROM office_wopi_locks t WHERE space_id=$1 ORDER BY session_id"),
        ("receipts", "SELECT to_jsonb(t)::text FROM office_save_receipts t WHERE space_id=$1 ORDER BY id"),
        ("versions", "SELECT to_jsonb(t)::text FROM drive_file_versions t WHERE space_id=$1 ORDER BY id"),
        (
            "version_chunks",
            "SELECT to_jsonb(vc)::text FROM drive_version_chunks vc JOIN drive_file_versions v ON v.id=vc.version_id WHERE v.space_id=$1 ORDER BY vc.version_id,vc.stream,vc.ordinal",
        ),
        ("files", "SELECT to_jsonb(t)::text FROM drive_files t WHERE space_id=$1 ORDER BY node_id"),
        ("nodes", "SELECT to_jsonb(t)::text FROM drive_nodes t WHERE space_id=$1 ORDER BY id"),
        ("spaces", "SELECT to_jsonb(t)::text FROM drive_spaces t WHERE id=$1"),
        ("changes", "SELECT to_jsonb(t)::text FROM drive_changes t WHERE space_id=$1 ORDER BY seq"),
        ("drive_audit", "SELECT (to_jsonb(t)#-'{after_state,_checksum}')::text FROM drive_audit_log t WHERE space_id=$1 ORDER BY id"),
    ];
    let invalid: i64 = c
        .query_one(
            "SELECT count(*) FROM verify_drive_audit_chain($1) WHERE NOT valid",
            &[&space],
        )
        .await?
        .get(0);
    if invalid != 0 {
        return Err("invalid Drive audit chain".into());
    }
    let mut rows = serde_json::Map::new();
    for (table, sql) in specifications {
        let values = if sql.contains("$1") {
            c.query(sql, &[&space]).await?
        } else {
            c.query(sql, &[]).await?
        };
        let values = values
            .iter()
            .map(|row| serde_json::from_str::<serde_json::Value>(&row.get::<_, String>(0)))
            .collect::<Result<Vec<_>, _>>()?;
        rows.insert(table.into(), values.into());
    }
    let invalid: i64 = c
        .query_one(
            "SELECT count(*) FROM admin_audit_log t CROSS JOIN LATERAL verify_audit_chain(t.id,t.id) v WHERE (t.user_id=$1 OR (t.action='console.denied' AND t.before_state->>'actor'=$2)) AND NOT v.valid",
            &[&user, &format!("office1+{}@test", user)],
        )
        .await?
        .get(0);
    if invalid != 0 {
        return Err("invalid core audit chain".into());
    }
    let audits = c
        .query(
            "SELECT (to_jsonb(t)-'checksum')::text FROM admin_audit_log t WHERE user_id=$1 OR (action='console.denied' AND before_state->>'actor'=$2) ORDER BY id",
            &[&user, &format!("office1+{}@test", user)],
        )
        .await?;
    rows.insert(
        "core_audit".into(),
        audits
            .iter()
            .map(|r| serde_json::from_str::<serde_json::Value>(&r.get::<_, String>(0)).unwrap())
            .collect::<Vec<_>>()
            .into(),
    );
    let claims = c
        .query(
            "SELECT to_jsonb(u)::text FROM drive_upload_claims u WHERE user_id=$1 ORDER BY scope_key,sha256",
            &[&user],
        )
        .await?;
    rows.insert(
        "claims".into(),
        claims
            .iter()
            .map(|r| serde_json::from_str::<serde_json::Value>(&r.get::<_, String>(0)).unwrap())
            .collect::<Vec<_>>()
            .into(),
    );
    let authorizations = c
        .query(
            "SELECT to_jsonb(t)::text FROM drive_upload_authorizations t WHERE user_id=$1 ORDER BY scope_key,sha256,target_node_id",
            &[&user],
        )
        .await?;
    rows.insert(
        "authorizations".into(),
        authorizations
            .iter()
            .map(|r| serde_json::from_str::<serde_json::Value>(&r.get::<_, String>(0)).unwrap())
            .collect::<Vec<_>>()
            .into(),
    );
    let chunks = c
        .query(
            "SELECT (to_jsonb(ch)||jsonb_build_object('ref_count',(SELECT count(*) FROM drive_version_chunks vc JOIN drive_file_versions v ON v.id=vc.version_id WHERE vc.scope_key=ch.scope_key AND vc.chunk_sha256=ch.sha256 AND v.space_id=$2)))::text, ch.ref_count=(SELECT count(*) FROM drive_version_chunks vc WHERE vc.scope_key=ch.scope_key AND vc.chunk_sha256=ch.sha256) FROM drive_chunks ch WHERE EXISTS(SELECT 1 FROM drive_upload_claims u WHERE u.scope_key=ch.scope_key AND u.sha256=ch.sha256 AND u.user_id=$1) OR EXISTS(SELECT 1 FROM drive_version_chunks vc JOIN drive_file_versions v ON v.id=vc.version_id WHERE vc.scope_key=ch.scope_key AND vc.chunk_sha256=ch.sha256 AND v.space_id=$2) ORDER BY scope_key,sha256",
            &[&user, &space],
        )
        .await?;
    if chunks.iter().any(|row| !row.get::<_, bool>(1)) {
        return Err("Drive global chunk refcount differs from its reference rows".into());
    }
    rows.insert(
        "chunks".into(),
        chunks
            .iter()
            .map(|r| serde_json::from_str::<serde_json::Value>(&r.get::<_, String>(0)).unwrap())
            .collect::<Vec<_>>()
            .into(),
    );
    Ok(serde_json::Value::Object(rows))
}

pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
