use setjoin_conditional_access::policy::eval::{evaluate, Context, Snapshot};
use setjoin_conformance::{
    fixture,
    harness::{BoxError, Db},
};
use setjoin_pg::AppPool;

#[tokio::test]
async fn uncached_policy_snapshot_observes_committed_changes() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("authzgates-policy-store") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "authzgates-store").await?;
    let pool = AppPool::from_dsn(db.app_dsn(), 2)?;
    let result=async{
  owner.execute("INSERT INTO conditional_access_policies(id,priority,name,state,scope_type,scope_target,conditions,actions) VALUES(946001,-405,'authzgates-store','on','user',$1,'{}','{\"grants\":[{\"type\":\"block\"}]}')",&[&a.user.to_string()]).await?;
  let context=Context{user_id:a.user,..Default::default()};
  assert_eq!(evaluate(&Snapshot::load(&pool).await.map_err(|e|e.message)?,&context).decision,"block");
  owner.execute("UPDATE conditional_access_policies SET actions='{\"grants\":[{\"type\":\"allow\"}]}' WHERE id=946001",&[]).await?;
  assert_eq!(evaluate(&Snapshot::load(&pool).await.map_err(|e|e.message)?,&context).decision,"allow");
  Ok::<_,BoxError>(())
 }.await;
    owner
        .execute(
            "DELETE FROM conditional_access_policies WHERE id=946001",
            &[],
        )
        .await?;
    fixture::remove(&owner, &a).await?;
    result
}

#[tokio::test]
async fn live_policy_snapshot_changes_only_after_invalidation() -> Result<(), BoxError> {
    use setjoin_conditional_access::policy::eval::Engine;
    let Some(db) = Db::for_case("authzgates-policy-cache") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "authzgates-cache").await?;
    let pool = AppPool::from_dsn(db.app_dsn(), 2)?;
    let result=async{
  owner.execute("INSERT INTO conditional_access_policies(id,priority,name,state,scope_type,scope_target,conditions,actions) VALUES(946002,-404,'authzgates-cache','on','user',$1,'{}','{\"grants\":[{\"type\":\"block\"}]}')",&[&a.user.to_string()]).await?;
  let engine=Engine::new(pool);let context=Context{user_id:a.user,..Default::default()};
  if engine.evaluate(context.clone()).await.decision!="block"{return Err("initial block missing".into());}
  owner.execute("UPDATE conditional_access_policies SET actions='{\"grants\":[{\"type\":\"allow\"}]}' WHERE id=946002",&[]).await?;
  if engine.evaluate(context.clone()).await.decision!="block"{return Err("cache unexpectedly bypassed".into());}
  engine.invalidate().await;
  if engine.evaluate(context).await.decision!="allow"{return Err("invalidation retained old policy".into());}
  Ok::<_,BoxError>(())
 }.await;
    owner
        .execute(
            "DELETE FROM conditional_access_policies WHERE id=946002",
            &[],
        )
        .await?;
    fixture::remove(&owner, &a).await?;
    result
}

// The runtime reads a schema-qualified view. A transaction-scoped lock faults
// that exact read without renaming relations or changing grants.
pub(super) fn policy_fault_pool(db: &Db) -> Result<AppPool, BoxError> {
    let app = db.app_dsn();
    let sep = if app.contains('?') { "&" } else { "?" };
    Ok(AppPool::from_dsn(
        &format!("{app}{sep}options=-c%20lock_timeout%3D100ms"),
        2,
    )?)
}

#[tokio::test]
async fn cold_policy_failure_obeys_startup_fail_mode_and_break_glass() -> Result<(), BoxError> {
    use setjoin_conditional_access::policy::eval::Engine;
    let Some(db) = Db::for_case("authzgates-fail-mode") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "authzgates-fail-mode").await?;
    let saved:Vec<String>=owner.query("SELECT to_jsonb(c)::text FROM system_config c WHERE key IN ('ca_fail_mode','ca_break_glass_user_ids')",&[]).await?.iter().map(|r|r.get(0)).collect();
    let result = async {
        let pool = policy_fault_pool(&db)?;
        Snapshot::load(&pool).await.map_err(|e| e.message)?;
        let mut blocker = db.connect().await?;
        for (mode, bg, expected) in [("closed", false, "block"), ("open", false, "allow"), ("closed", true, "allow")] {
            owner.execute("UPDATE system_config SET value=$1::text::jsonb WHERE key='ca_fail_mode'", &[&format!("\"{mode}\"")]).await?;
            owner.execute("UPDATE system_config SET value=$1::text::jsonb WHERE key='ca_break_glass_user_ids'", &[&if bg { format!("[{}]", a.user) } else { "[]".into() }]).await?;
            // The deferred system_config guard reads the base table. Finish
            // each update before locking the view and its dependencies.
            let lock = blocker.transaction().await?;
            lock.batch_execute("LOCK TABLE public.ca_runtime_policies IN ACCESS EXCLUSIVE MODE")
                .await?;
            let error = Snapshot::load(&pool).await.err().ok_or("policy read succeeded under lock")?;
            if error.sqlstate.as_deref() != Some("55P03") {
                return Err(format!("expected a lock timeout, got {error:?}").into());
            }
            let engine = Engine::new(pool.clone());
            let r = engine.evaluate(Context { user_id: a.user, ..Default::default() }).await;
            lock.rollback().await?;
            if r.decision != expected {
                return Err(format!("mode={mode} break_glass={bg}: {r:?}").into());
            }
        }
        Ok::<_, BoxError>(())
    }.await;
    owner
        .batch_execute(
            "DELETE FROM system_config WHERE key IN ('ca_fail_mode','ca_break_glass_user_ids')",
        )
        .await?;
    for row in saved {
        owner.execute("INSERT INTO system_config SELECT * FROM jsonb_populate_record(NULL::system_config,$1::text::jsonb)",&[&row]).await?;
    }
    fixture::remove(&owner, &a).await?;
    result
}

#[tokio::test]
async fn missing_locations_fail_closed_even_when_condition_value_is_null() -> Result<(), BoxError> {
    use setjoin_conditional_access::policy::eval::Engine;
    let Some(db) = Db::for_case("authzgates-location-failure") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "authzgates-location").await?;
    let result = async {
        // The base table rejects JSON null. Inject it only for this connection
        // when PostgreSQL serializes this one row of the live projection.
        owner.batch_execute(r#"
            CREATE SCHEMA authzgates_location_fault;
            CREATE FUNCTION authzgates_location_fault.to_jsonb(p public.ca_runtime_policies)
            RETURNS jsonb LANGUAGE sql AS $$
                SELECT CASE WHEN p.id = 946003
                    THEN jsonb_set(pg_catalog.to_jsonb(p), '{conditions,location_in}', 'null'::jsonb)
                    ELSE pg_catalog.to_jsonb(p) END
            $$;
            REVOKE ALL ON FUNCTION authzgates_location_fault.to_jsonb(public.ca_runtime_policies) FROM PUBLIC;
            GRANT USAGE ON SCHEMA authzgates_location_fault TO setjoin_app;
            GRANT EXECUTE ON FUNCTION authzgates_location_fault.to_jsonb(public.ca_runtime_policies) TO setjoin_app;
        "#).await?;
        owner.execute(r#"
            INSERT INTO conditional_access_policies(id,priority,name,state,scope_type,scope_target,conditions,actions)
            VALUES (946003,-407,'first allow','on','user',$1,'{"location_in":1}','{"action":"allow"}'),
                   (946004,-406,'other enforcing policy','on','user',$1,'{"auth_method":"password"}','{"action":"block"}')
        "#, &[&a.user.to_string()]).await?;
        let app = db.app_dsn();
        let sep = if app.contains('?') { "&" } else { "?" };
        let dsn = format!("{app}{sep}options=-csearch_path%3Dauthzgates_location_fault%2Cpublic");
        let pool = AppPool::from_dsn(&dsn, 2)?;
        let ctx = Context {
            user_id: a.user,
            auth_method: "jwt_bearer".into(),
            ..Default::default()
        };
        let snapshot = Snapshot::load(&pool).await.map_err(|e| e.message)?;
        let rule = snapshot.policies.iter().find(|p| p.0["id"] == 946003).ok_or("missing allow")?;
        if rule.0["conditions"].get("location_in") != Some(&serde_json::Value::Null)
            || evaluate(&snapshot, &ctx).policy_id != 946003 {
            return Err("null location control must allow".into());
        }
        owner.batch_execute("CREATE TABLE authzgates_location_fault.named_locations(id bigint);
            GRANT SELECT ON authzgates_location_fault.named_locations TO setjoin_app;").await?;
        Ok::<_, BoxError>(Engine::new(pool).evaluate(ctx).await)
    }.await;
    owner
        .batch_execute(
            "DROP SCHEMA IF EXISTS authzgates_location_fault CASCADE;
        DELETE FROM conditional_access_policies WHERE id IN (946003,946004)",
        )
        .await?;
    fixture::remove(&owner, &a).await?;
    let actual = result?;
    assert_eq!(
        (actual.decision.as_str(), actual.reason.as_str()),
        ("block", "eval error (fail closed)")
    );
    Ok(())
}
