//! Request-credential reads of org policy metadata. No pooled SET ROLE.
use super::eval::{Context, Policy, Snapshot};
use serde_json::Value;
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_pg::{AppPool, Param, StatementFailure, Type};
use sha2::{Digest, Sha256};

async fn documents(
    pool: &AppPool,
    sql: &'static str,
    params: &[Param<'_>],
) -> Result<Vec<Value>, StatementFailure> {
    pool.run_public_read_pipelined(sql, params)
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(|_| super::invalid()))
        .collect()
}
pub(super) async fn policies(pool: &AppPool) -> Result<Vec<Policy>, StatementFailure> {
    Ok(documents(
        pool,
        "SELECT to_jsonb(p)::text FROM public.ca_runtime_policies p ORDER BY priority ASC",
        &[],
    )
    .await?
    .into_iter()
    .filter(|p| {
        ["conditions", "actions"]
            .iter()
            .all(|k| p[*k].is_null() || p[*k].is_object())
    })
    .map(Policy::from_document)
    .collect())
}
pub(super) async fn locations(pool: &AppPool) -> Result<Vec<Value>, StatementFailure> {
    documents(
        pool,
        "SELECT to_jsonb(l)::text FROM named_locations l WHERE deleted_at IS NULL",
        &[],
    )
    .await
}
pub(super) async fn strengths(pool: &AppPool) -> Result<Vec<Value>, StatementFailure> {
    documents(pool, "SELECT to_jsonb(s)::text FROM auth_strengths s", &[]).await
}
pub async fn break_glass(pool: &AppPool) -> Result<Vec<i64>, StatementFailure> {
    let rows = pool
        .run_public_read_pipelined(
            "SELECT value::text FROM system_config WHERE key='ca_break_glass_user_ids'",
            &[],
        )
        .await?;
    Ok(rows
        .first()
        .and_then(|r| serde_json::from_str::<Vec<i64>>(&r.get::<_, String>(0)).ok())
        .unwrap_or_default())
}
impl Snapshot {
    /// Uncached, read-only simulator snapshot; errors abort the HTTP simulation.
    pub async fn load(pool: &AppPool) -> Result<Self, StatementFailure> {
        Ok(Self {
            policies: policies(pool).await?,
            locations: Some(locations(pool).await?),
            strengths: strengths(pool).await?,
            break_glass: break_glass(pool).await?,
        })
    }
}
/// Resolve CA group and live JIT-active role-group membership (#542).
///
/// Runs `user_group_members` (`V045` `FORCE RLS`) inside `UserTx<ReadOnly>`
/// (`app.current_user_id = user`) via `crate::groups`, fixing the zero-row bug
/// under `setjoin_app`, and filters `admin_role_assignments` by
/// `admin_assignment_active(eligible, activated_until)` so dormant JIT roles
/// are never treated as active in Conditional Access.
pub async fn resolve_scope(
    pool: &AppPool,
    user: i64,
) -> Result<(Vec<i64>, Vec<i64>), StatementFailure> {
    let groups = crate::groups::resolve_ca_groups(pool, user).await?;
    let roles = resolve_active_roles(pool, user).await?;
    Ok((groups, roles))
}

/// Live active, unexpired, JIT-activated role-group IDs for CA evaluation.
pub(crate) async fn resolve_active_roles(
    pool: &AppPool,
    user: i64,
) -> Result<Vec<i64>, StatementFailure> {
    let sql = "SELECT role_group_id FROM admin_role_assignments \
               WHERE user_id = $1 \
                 AND (expires_at IS NULL OR expires_at > now()) \
                 AND admin_assignment_active(eligible, activated_until)";
    let rows = match ActorId::new(user) {
        Ok(actor) => {
            let verified = setjoin_pg::mint::user(setjoin_pg_mint::AUTHORITY, actor, Generation(1));
            pool.run_user_read_pipelined(&verified, sql, &[(&user, Type::INT8)])
                .await?
        }
        Err(_) => {
            pool.run_public_read_pipelined(sql, &[(&user, Type::INT8)])
                .await?
        }
    };
    Ok(rows.iter().map(|r| r.get(0)).collect())
}
/// Go's advisory device tier, with its two user-scoped FORCE-RLS reads.
pub async fn resolve_trust(pool: &AppPool, c: &Context) -> String {
    if c.device_fp.is_empty() || c.user_id <= 0 {
        return "unknown".into();
    }
    let hash = format!("{:x}", Sha256::digest(c.device_fp.as_bytes()));
    let actor = ActorId::new(c.user_id).expect("positive user");
    let verified = setjoin_pg::mint::user(setjoin_pg_mint::AUTHORITY, actor, Generation(1));
    if pool.run_user_read_pipelined(&verified,"SELECT compliance_status='compliant' FROM managed_devices WHERE device_hash=$1 AND user_id=$2",&[(&hash,Type::TEXT),(&c.user_id,Type::INT8)]).await.is_ok_and(|r|r.first().is_some_and(|r|r.get::<_,bool>(0))){return "managed".into();}
    if pool.run_user_read_pipelined(&verified,"SELECT EXISTS(SELECT 1 FROM device_registry WHERE user_id=$1 AND device_hash=$2 AND last_seen>now()-INTERVAL '90 days' AND auth_count>=3)",&[(&c.user_id,Type::INT8),(&hash,Type::TEXT)]).await.is_ok_and(|r|r[0].get::<_,bool>(0)){return "known".into();}
    "unknown".into()
}
pub async fn resolve_geo(pool: &AppPool, country: &str) -> Result<String, StatementFailure> {
    if country.is_empty() {
        return Ok("low".into());
    }
    Ok(pool
        .run_public_read_pipelined(
            "SELECT tier FROM geo_country_tiers WHERE country_code=$1",
            &[(&country, Type::TEXT)],
        )
        .await?
        .first()
        .map_or_else(|| "low".into(), |r| r.get(0)))
}
