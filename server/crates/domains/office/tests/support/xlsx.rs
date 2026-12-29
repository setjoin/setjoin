//! Test-only catalog for disposable owner fixtures and independent observations.
//! Application calls use the real TxFactory on DB_APP_DSN.
use setjoin_conformance::harness::BoxError;
use setjoin_sql_catalog::{ColumnSpec, RlsCheck, SqlAuditPosture, SqlContract, SqlScope, Type};
use tokio_postgres::{types::ToSql, GenericClient, Row};

macro_rules! fixtures {
    ($($name:ident ($($param:ident),*) -> [$($column:ident),*] $sql:literal;)*) => {
        $(pub const $name: SqlContract = SqlContract {
            id: concat!("test.xlsx.", stringify!($name)), domain: "office",
            sql: $sql, params: &[$(Type::$param),*],
            columns: &[$(ColumnSpec::unnamed(Type::$column)),*],
            scope: SqlScope::WorkerBypass, rls_check: RlsCheck::PrepareAndExplain,
            audit: SqlAuditPosture::Standard,
        };)*
        const FIXTURES: &[SqlContract] = &[$($name),*];
    }
}

fixtures! {
    SPACE(INT8) -> [INT8] "SELECT drive_space_create($1,'P10','regular')";
    MEMBER(INT8,INT8,INT8) -> [JSONB] "SELECT drive_member_grant($1,$2,$3,'editor')";
    FILE(INT8,INT8) -> [INT8] "SELECT drive_node_create($1,$2,NULL,'file','p10.xlsx')";
    CHUNK(INT8,INT8,TEXT,INT4) -> [VOID] "SELECT drive_chunk_register($1,$2,$3,$4)";
    BASE(INT8,INT8,TEXT,INT8,TEXT) -> [INT8]
        "SELECT (drive_file_put_version($1,$2,$3,$4,$5,NULL,
        jsonb_build_array(jsonb_build_object('sha256',$3,'size',$4)),'v1','p10')->>'versionId')::bigint";
    PROVIDER(TEXT) -> [] "INSERT INTO office_provider_policies(provider_id,enabled,route_state,entitlement_state)
        VALUES($1,true,'active_for_scope','valid')";
    SESSION(INT8,INT8,INT8,TEXT,INT8) -> [TEXT]
        "INSERT INTO office_editor_sessions(space_id,file_node_id,base_version_id,provider_id,cohort_key,lease_expires_at)
         SELECT id,$2,$3,$4,'p10',now()+interval '1 hour' FROM drive_spaces
         WHERE id=$1 AND owner_user_id=$5 RETURNING id::text";
    LAUNCH(TEXT,INT8,TEXT) -> []
        "INSERT INTO office_editor_launches(session_id,space_id,file_node_id,actor_user_id,device_id,action,token_hash,fence_generation,expires_at)
         SELECT s.id,s.space_id,s.file_node_id,m.user_id,'p10','edit_online',$3,s.fence_generation,s.lease_expires_at
         FROM office_editor_sessions s JOIN drive_space_members m ON m.space_id=s.space_id
         WHERE s.id=$1::text::uuid AND m.user_id=$2";
    ADMIN(INT8) -> [] "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,1,$1)";
    ADMIN_SCOPE(INT8) -> [TEXT] "SELECT set_config('app.current_user_id',$1::bigint::text,true)";
    QUOTA(INT8,INT8,INT8) -> [VOID] "SELECT drive_space_set_quota($1,$2,$3)";
    ACL(INT8,INT8) -> [] "UPDATE drive_spaces SET acl_mode='acl' WHERE id=$1 AND owner_user_id=$2";
    NODE_EDITOR(INT8,INT8,INT8,INT8) -> [TEXT]
        "SELECT drive_acl_grant($1,$2,'user',$3,'editor',NULL,'self',NULL,NULL,NULL,
          'P10',drive_acl_epoch($4),'p10-node-grant')::text";
    UPLOADS(INT8,INT8,INT8) -> [INT8,INT8]
        "SELECT (SELECT count(*) FROM drive_upload_claims WHERE user_id=$3),
                (SELECT count(*) FROM drive_upload_authorizations WHERE target_node_id=n.id)
         FROM drive_nodes n JOIN drive_spaces s ON s.id=n.space_id
         WHERE s.owner_user_id=$1 AND n.id=$2";
    FENCE(INT8,TEXT) -> [] "UPDATE office_editor_launches SET fence_generation=fence_generation+1
        WHERE actor_user_id=$1 AND session_id=$2::text::uuid";
    REVOKE(INT8,INT8,INT8) -> [VOID] "SELECT drive_member_revoke($1,$2,$3)";
    STATE(INT8,INT8) -> [TEXT]
        "SELECT jsonb_build_object('head',f.head_version_id,'used',s.used_bytes,
          'versions',(SELECT count(*) FROM drive_file_versions WHERE file_node_id=f.node_id),
          'receipts',(SELECT count(*) FROM office_save_receipts WHERE file_node_id=f.node_id),
          'branches',(SELECT count(*) FROM drive_file_branches WHERE file_node_id=f.node_id),
          'claims',(SELECT count(*) FROM drive_upload_claims WHERE user_id IN
            (SELECT user_id FROM drive_space_members WHERE space_id=s.id)))::text
         FROM drive_files f JOIN drive_spaces s ON s.id=f.space_id
         WHERE f.node_id=$1 AND s.owner_user_id=$2";
    VERSION(INT8,INT8,INT8) -> [TEXT,INT8,TEXT,TEXT,INT8,INT8,INT8,INT8]
        "SELECT v.content_sha256,v.size_bytes,v.content_type,c.storage_ref,v.author_user_id,
          v.parent_version_id,v.branch_id,v.conflict_of
         FROM drive_file_versions v JOIN drive_spaces s ON s.id=v.space_id
         JOIN drive_version_chunks vc ON vc.version_id=v.id AND vc.stream='content'
         JOIN drive_chunks c ON c.scope_key=vc.scope_key AND c.sha256=vc.chunk_sha256
         WHERE v.file_node_id=$1 AND s.owner_user_id=$2 AND v.id=$3";
    DROP_RECEIPTS(INT8) -> [] "DELETE FROM office_save_receipts WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id=$1)";
    DROP_SESSIONS(INT8) -> [] "DELETE FROM office_editor_sessions WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id=$1)";
    DROP_PROVIDER(TEXT) -> [] "DELETE FROM office_provider_policies WHERE provider_id=$1";
    DROP_BRANCHES(INT8) -> [] "DELETE FROM drive_file_branches WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id=$1)";
    CLEAR_HEAD(INT8) -> [] "UPDATE drive_files SET head_version_id=NULL WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id=$1)";
    CLEAR_VERSION_LINKS(INT8) -> [] "UPDATE drive_file_versions SET parent_version_id=NULL, conflict_of=NULL, merged_from_version_id=NULL, branch_id=NULL WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id=$1)";
    DROP_VERSIONS(INT8) -> [] "DELETE FROM drive_file_versions WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id=$1)";
    DROP_NODES(INT8) -> [] "DELETE FROM drive_nodes WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id=$1)";
    AUDIT_CLEANUP(TEXT) -> [TEXT] "SELECT set_config('session_replication_role',$1,true)";
    DROP_AUDIT(INT8) -> [] "DELETE FROM drive_audit_log WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id=$1)";
    DROP_ADMIN(INT8) -> [] "DELETE FROM admin_role_assignments WHERE user_id=$1 AND role_group_id=1 AND granted_by=$1";
    DROP_SPACE(INT8) -> [] "DELETE FROM drive_spaces WHERE owner_user_id=$1";
    DROP_CHUNKS(TEXT_ARRAY) -> []
        "WITH removed AS (DELETE FROM drive_chunks c WHERE scope_key='g' AND sha256=ANY($1) AND ref_count=0
          AND NOT EXISTS (SELECT 1 FROM drive_upload_claims u WHERE u.scope_key=c.scope_key AND u.sha256=c.sha256)
          RETURNING sha256)
         DELETE FROM drive_chunk_gc_queue WHERE scope_key='g' AND sha256 IN (SELECT sha256 FROM removed)";
}

pub async fn run(
    client: &impl GenericClient,
    contract: &SqlContract,
    values: &[&(dyn ToSql + Sync)],
) -> Result<Vec<Row>, BoxError> {
    assert!(FIXTURES.contains(contract));
    assert_eq!(values.len(), contract.params.len());
    let params: Vec<_> = values
        .iter()
        .copied()
        .zip(contract.params.iter().cloned())
        .collect();
    Ok(client.query_typed(contract.sql, &params).await?)
}

pub async fn quota(
    client: &mut tokio_postgres::Client,
    owner: i64,
    space: i64,
    limit: Option<i64>,
) -> Result<(), BoxError> {
    let tx = client.transaction().await?;
    run(&tx, &ADMIN_SCOPE, &[&owner]).await?;
    run(&tx, &QUOTA, &[&owner, &space, &limit]).await?;
    tx.commit().await?;
    Ok(())
}

pub async fn cleanup(
    client: &mut tokio_postgres::Client,
    owner: i64,
    provider: &str,
    hashes: Vec<String>,
) -> Result<(), BoxError> {
    let tx = client.transaction().await?;
    for contract in [
        DROP_RECEIPTS,
        DROP_SESSIONS,
        CLEAR_HEAD,
        CLEAR_VERSION_LINKS,
        DROP_BRANCHES,
        DROP_VERSIONS,
        DROP_NODES,
    ] {
        run(&tx, &contract, &[&owner]).await?;
    }
    run(&tx, &DROP_PROVIDER, &[&provider]).await?;
    // Same append-only audit teardown as conformance::fixture::remove.
    run(&tx, &AUDIT_CLEANUP, &[&"replica"]).await?;
    run(&tx, &DROP_AUDIT, &[&owner]).await?;
    run(&tx, &DROP_ADMIN, &[&owner]).await?;
    run(&tx, &AUDIT_CLEANUP, &[&"origin"]).await?;
    run(&tx, &DROP_SPACE, &[&owner]).await?;
    run(&tx, &DROP_CHUNKS, &[&hashes]).await?;
    tx.commit().await?;
    Ok(())
}
