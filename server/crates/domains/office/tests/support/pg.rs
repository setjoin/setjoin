//! Static fixture contracts for an isolated, schema-loaded TEST_DB_DSN.
//! Only setup and independent assertions use the fixture owner connection.
use std::time::{Duration, Instant};

use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{ActorId, Digest, OperationId},
};
use setjoin_pg::{
    accepted_contract, ColumnSpec, CommandOutcome, RlsCheck, Row, SqlAuditPosture, SqlContract,
    SqlScope, StatementFailure, ToSql, Type,
};

macro_rules! catalog {
    ($($name:ident ($($ty:ident),*) -> $column:ident = $sql:literal;)*) => {
        $(pub const $name: SqlContract = SqlContract {
            id: concat!("office.p11_fixture.",stringify!($name)), domain:"office",
            sql: $sql, params: &[$(Type::$ty),*],
            columns: &[ColumnSpec::unnamed(Type::$column)],
            scope:SqlScope::UserScoped, rls_check:RlsCheck::PrepareAndExplain,
            audit:SqlAuditPosture::Standard,
        };)*
        const FIXTURES: &[SqlContract] = &[$($name),*];
    };
}

catalog! {
    ACCOUNT() -> INT8 = "SELECT mk_account('p11')";
    ACTOR(INT8) -> INT8 = "SELECT user_id FROM account_scope($1)";
    SPACE(INT8) -> INT8 = "SELECT drive_space_create($1,'Presentation handoff','regular')";
    GRANT_EDITOR(INT8,INT8,INT8) -> TEXT = "SELECT drive_member_grant($1,$2,$3,'editor')::text";
    FILE(INT8,INT8) -> INT8 = "SELECT drive_node_create($1,$2,NULL,'file','review.pptx')";
    ORIGINAL(INT8,INT8,TEXT,INT8,TEXT) -> INT8 =
        "SELECT (drive_file_put_version($1,$2,$3,$4,$5,NULL,
            jsonb_build_array(jsonb_build_object('sha256',$3,'size',$4)),'source','fixture')->>'versionId')::bigint";
    // Seed a synthetic active cohort without switching on any global feature.
    SESSION(INT8,INT8,INT8,INT8) -> TEXT =
        "WITH p AS (
            INSERT INTO office_provider_policies(provider_id,enabled,entitlement_state,route_state,updated_by)
            VALUES ('p11-'||$2::bigint,true,'valid','active_for_scope',$1) RETURNING provider_id
         ) INSERT INTO office_editor_sessions(space_id,file_node_id,base_version_id,provider_id,cohort_key,lease_expires_at)
           SELECT $2,$3,$4,p.provider_id,'p11',now()+interval '1 hour' FROM p
           WHERE drive_space_owner($2)=$1 RETURNING id::text";
    LAUNCH(INT8,TEXT,TEXT) -> TEXT =
        "INSERT INTO office_editor_launches(session_id,space_id,file_node_id,actor_user_id,device_id,action,
            token_hash,fence_generation,expires_at)
         SELECT id,space_id,file_node_id,$1,'test-device','edit_online',$3,fence_generation,lease_expires_at
         FROM office_editor_sessions WHERE id=$2::text::uuid
           AND drive_runtime_has_node_capability($1,file_node_id,'modify_content') RETURNING id::text";
    REVOKE(INT8,INT8,INT8) -> VOID = "SELECT drive_member_revoke($1,$2,$3)";
    ACL(INT8,INT8) -> TEXT =
        "UPDATE drive_spaces SET acl_mode='acl' WHERE owner_user_id=$1 AND id=$2 RETURNING acl_mode";
    EXPIRE(INT8,TEXT) -> INT8 =
        "UPDATE office_editor_sessions SET lease_expires_at='2024-06-15'
         WHERE id=$2::text::uuid AND drive_space_owner(space_id)=$1 RETURNING fence_generation";
    FENCE(INT8,TEXT) -> INT8 =
        "UPDATE office_editor_sessions SET fence_generation=fence_generation+1, lease_expires_at=now()+interval '1 hour'
         WHERE id=$2::text::uuid AND drive_space_owner(space_id)=$1 RETURNING fence_generation";
    GRANT_ADMIN(INT8) -> INT8 =
        "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,1,$1) ON CONFLICT DO NOTHING RETURNING user_id";
    QUOTA(INT8,INT8,INT8) -> VOID =
        "SELECT drive_space_set_quota($1,$2,$3)";
    STATE(INT8,INT8,INT8) -> TEXT =
        "SELECT jsonb_build_array(f.head_version_id,s.used_bytes,
             (SELECT count(*) FROM drive_file_versions v WHERE v.file_node_id=f.node_id AND v.space_id=s.id),
             (SELECT count(*) FROM office_save_receipts r WHERE r.file_node_id=f.node_id AND r.space_id=s.id),
             (SELECT count(*) FROM drive_file_branches b WHERE b.file_node_id=f.node_id AND b.space_id=s.id))::text
         FROM drive_spaces s JOIN drive_files f ON f.space_id=s.id
         WHERE s.owner_user_id=$1 AND s.id=$2 AND f.node_id=$3";
    VERSION(INT8,INT8,INT8,INT8) -> TEXT =
        "SELECT jsonb_build_object('author',v.author_user_id,'sha',v.content_sha256,'size',v.size_bytes,
            'type',v.content_type,'parent',v.parent_version_id,'branch',v.branch_id,'class',r.response_class,
            'base',r.expected_base_id,'conflictOf',v.conflict_of,'branchHead',b.head_version_id,
            'refs',(SELECT jsonb_agg(c.storage_ref ORDER BY vc.ordinal)
               FROM drive_version_chunks vc JOIN drive_chunks c ON c.scope_key=vc.scope_key AND c.sha256=vc.chunk_sha256
               WHERE vc.version_id=v.id AND vc.stream='content'))::text
         FROM drive_file_versions v JOIN office_save_receipts r
           ON r.result_version_id=v.id AND r.space_id=v.space_id AND r.file_node_id=v.file_node_id
           AND r.content_sha256=v.content_sha256 AND r.result_branch_id IS NOT DISTINCT FROM v.branch_id
         LEFT JOIN drive_file_branches b ON b.id=v.branch_id AND b.file_node_id=v.file_node_id
         WHERE v.space_id=$2 AND v.file_node_id=$3 AND v.id=$4
           AND drive_runtime_has_node_capability($1,v.file_node_id,'download')";
}

pub fn databases() -> Option<(TxFactory, TxFactory)> {
    let Some(dsn) = std::env::var("TEST_DB_DSN")
        .ok()
        .filter(|s| !s.trim().is_empty())
    else {
        assert_ne!(
            std::env::var("REQUIRE_DB").as_deref(),
            Ok("1"),
            "P11 needs TEST_DB_DSN"
        );
        eprintln!("SETJOIN-PG-DB-SKIP pptx_handoff needs TEST_DB_DSN");
        return None;
    };
    let app = std::env::var("DB_APP_DSN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| dsn.clone());
    let factory = |dsn: &str| setjoin_conformance::harness::request_tx(dsn, 4).unwrap();
    Some((factory(&dsn), factory(&app)))
}

pub async fn user(factory: &TxFactory, id: i64) -> UserPrincipal {
    factory
        .mint_capability_user(ActorId::new(id).unwrap(), "p11@mk.test", "127.0.0.1")
        .await
        .unwrap()
}

pub fn committed<T: std::fmt::Debug>(outcome: CommandOutcome<T, StatementFailure>) -> T {
    match outcome {
        CommandOutcome::Committed(value) => value,
        other => panic!("unexpected result {other:?}"),
    }
}

pub struct Fixture<'a> {
    pub factory: &'a TxFactory,
    pub principal: UserPrincipal,
}

impl Fixture<'_> {
    pub async fn query(&self, contract: &'static SqlContract, args: &[&(dyn ToSql + Sync)]) -> Row {
        assert!(FIXTURES
            .iter()
            .chain(setjoin_office::SQL_CONTRACTS)
            .any(|c| c.id == contract.id));
        let actor = self.principal.user();
        let env = CommandEnvelope {
            operation: OperationId([17; 16]),
            authority: AuthorityKey {
                actor,
                scope: ResourceScope::User(actor),
                generation: self.principal.generation(),
            },
            binding: accepted_contract(),
            payload_digest: Digest([0; 32]),
            command: (),
        };
        let outcome = self
            .factory
            .run_user_write_contract_pipelined(
                &self.principal,
                &env,
                Instant::now() + Duration::from_secs(30),
                contract,
                args,
                Ok,
            )
            .await;
        let mut rows = committed(outcome);
        assert_eq!(rows.len(), 1, "{}", contract.id);
        rows.remove(0)
    }

    pub async fn account(&self) -> i64 {
        let mailbox: i64 = self.query(&ACCOUNT, &[]).await.get(0);
        self.query(&ACTOR, &[&mailbox]).await.get(0)
    }
}
