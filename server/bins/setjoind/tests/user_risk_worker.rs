//! The scheduled scoring worker processes active accounts only when enabled.
//! A transition into high risk sends one session notification.
mod common;
use common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_pg::WorkerPool;
use setjoin_worker_adapters::user_risk_worker::UserRisk;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn user_risk_seed_plus_one_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("user-risk") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let mut accounts = vec![];
    for label in [
        "risk-velocity",
        "risk-travel",
        "risk-high",
        "risk-old",
        "risk-quiet",
    ] {
        accounts.push((
            fixture::account(&owner, &format!("gofree-{label}")).await?,
            label,
        ));
    }
    let users: Vec<(i64, &str)> = accounts.iter().map(|(a, l)| (a.user, *l)).collect();
    let toggle: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.user_risk'",
            &[],
        )
        .await?
        .map(|r| r.get(0));
    let emails: Vec<String> = {
        let mut out = vec![];
        for (a, _) in &accounts {
            out.push(
                owner
                    .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
                    .await?
                    .get(0),
            );
        }
        out
    };
    let seed = |email: &str, outcome: &str, country: Option<&str>, age: &str| {
        format!(
            "INSERT INTO auth_attempts(source_ip,target_username,outcome,geo_country,occurred_at) VALUES('203.0.113.5','{email}','{outcome}',{},now()-interval '{age}')",
            country.map_or("NULL".to_string(), |c| format!("'{c}'"))
        )
    };
    let mut statements = vec![];
    for n in 0..6 {
        statements.push(seed(
            &emails[0],
            "failure",
            None,
            &format!("{} minutes", 5 + n),
        ));
    }
    statements.push(seed(&emails[1], "success", Some("US"), "50 minutes"));
    statements.push(seed(&emails[1], "success", Some("DE"), "20 minutes"));
    for n in 0..6 {
        statements.push(seed(
            &emails[2],
            "failure",
            None,
            &format!("{} minutes", 5 + n),
        ));
    }
    statements.push(seed(&emails[2], "success", Some("US"), "50 minutes"));
    statements.push(seed(&emails[2], "success", Some("DE"), "20 minutes"));
    for n in 0..8 {
        statements.push(seed(
            &emails[3],
            "failure",
            None,
            &format!("{} hours", 30 + n),
        ));
    }
    statements.push(seed(&emails[4], "failure", None, "10 minutes"));
    owner.batch_execute(&statements.join(";")).await?;
    owner
        .execute(
            "DELETE FROM user_risk WHERE user_id=ANY($1)",
            &[&users.iter().map(|u| u.0).collect::<Vec<i64>>()],
        )
        .await?;
    let ids: Vec<_> = users.iter().map(|u| u.0).collect();
    let mut notices = db.listen("session_revoke").await?;
    let result=async {
        let worker=UserRisk::new(WorkerPool::from_dsn(db.worker_dsn(),2)?);
        for phase in 0..3{
            let enabled=phase!=0;
            owner.execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.user_risk',$1) ON CONFLICT(key) DO UPDATE SET enabled=EXCLUDED.enabled",&[&enabled]).await?;
            worker.tick().await?;
            let rows=owner.query("SELECT user_id,score::int,level,signals::text,remediated_at IS NULL,to_jsonb(updated_at)::text FROM user_risk WHERE user_id=ANY($1)",&[&ids]).await?;
            assert!(owner.query("SELECT id FROM session_revocations WHERE user_id=ANY($1)",&[&ids]).await?.is_empty());
            let notifications=notices.drain(&owner).await?;
            if !enabled{
                assert!(rows.is_empty() && notifications.is_empty());
                continue;
            }
            assert_eq!(rows.len(),4);
            for (user,label) in &users{
                let row=rows.iter().find(|row|row.get::<_,i64>(0)==*user);
                if *label=="risk-old"{
                    assert!(row.is_none());
                    continue;
                }
                let row=row.expect("active account must be scored");
                let (score,level,signals)=match *label{
                    "risk-velocity"=>(50,"low",json!(["failed_auth_velocity"])),
                    "risk-travel"=>(60,"medium",json!(["impossible_travel"])),
                    "risk-high"=>(100,"high",json!(["failed_auth_velocity","impossible_travel"])),
                    "risk-quiet"=>(0,"none",json!([])),
                    _=>unreachable!(),
                };
                assert_eq!(row.get::<_,i32>(1),score);
                assert_eq!(row.get::<_,&str>(2),level);
                assert_eq!(serde_json::from_str::<Value>(row.get(3))?,signals);
                assert!(row.get::<_,bool>(4));
                if *label=="risk-high" && phase==1 {
                    assert_eq!(notifications.len(),1);
                    let sent=serde_json::from_str::<Value>(&notifications[0])?;
                    let at=serde_json::from_str::<Value>(row.get(5))?;
                    assert_eq!(sent,json!({"user_id":user,"scope":"all","not_before":at,"reason":"risk_spike"}));
                }
            }
            if phase==2 {assert!(notifications.is_empty(),"unchanged risk must not re-notify");}
        }
        Ok::<_,BoxError>(())
    }.await;
    owner
        .execute("DELETE FROM user_risk WHERE user_id=ANY($1)", &[&ids])
        .await?;
    owner
        .batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM session_revocations WHERE user_id IN ({}); DELETE FROM admin_audit_log WHERE target_type='user_risk' AND target_id IN ({0}); COMMIT;", ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",")))
        .await?;
    for email in &emails {
        owner
            .execute(
                "DELETE FROM auth_attempts WHERE target_username=$1",
                &[email],
            )
            .await?;
    }
    match toggle {
        Some(on) => {
            owner
                .execute(
                    "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.user_risk'",
                    &[&on],
                )
                .await?;
        }
        None => {
            owner
                .execute(
                    "DELETE FROM feature_toggles WHERE key='feature.user_risk'",
                    &[],
                )
                .await?;
        }
    }
    for (account, _) in &accounts {
        common::remove_blob_account(&owner, account).await?;
    }
    result
}
