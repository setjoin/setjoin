//! ARCH-039 requires the human approver's current authority at execution.
//! The gateway has no listener here. A cached preflight cannot settle a claim.
use super::{gateway, seed, stage_action, Proposal};
use crate::{common, host_fixture};
use hmac::{Hmac, Mac};
use reqwest::{RequestBuilder, Response};
use serde_json::{json, Value};
use setjoin_config_secret::{seal_column, CryptoProfile};
use setjoin_conformance::harness::{BoxError, Db};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_postgres::{Client, Transaction};

pub(super) const MASTER: [u8; 32] = [0x2a; 32];
const DEVICE_SECRET: &[u8] = &[0x64; 32];
const APPROVE: &str = r#"{"decision":"approve"}"#;

#[tokio::test]
async fn mailbox_approval_rechecks_current_policy() -> Result<(), BoxError> {
    policy_race("mail_trash").await
}

#[tokio::test]
async fn worker_approval_rechecks_current_policy() -> Result<(), BoxError> {
    policy_race("mail_send").await
}

async fn blocked_backend(
    observer: &Client,
    blocker: i32,
    statement: &str,
) -> Result<i32, BoxError> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(row) = observer
                .query_opt(
                    "SELECT pid FROM pg_stat_activity WHERE datname=current_database()
                   AND wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)) AND query LIKE $2",
                    &[&blocker, &statement],
                )
                .await?
            {
                return Ok::<i32, tokio_postgres::Error>(row.get(0));
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .map_err(|_| format!("approval barrier timed out waiting for {statement}"))?
    .map_err(Into::into)
}

async fn fenced_writer(writer: &mut Client) -> Result<Transaction<'_>, BoxError> {
    let tx = writer.transaction().await?;
    tx.batch_execute("SELECT public.admin_authority_fence()")
        .await?;
    Ok(tx)
}

// Keep the mutation invisible to HTTP admission. Release it only after the
// executing connection has reached the authorization fence.
async fn after_admission(
    owner: &Client,
    writer: Transaction<'_>,
    request: RequestBuilder,
    commit: bool,
    mail: bool,
) -> Result<Response, BoxError> {
    let blocker: i32 = writer
        .query_one("SELECT pg_backend_pid()", &[])
        .await?
        .get(0);
    let response = request.send();
    tokio::pin!(response);
    let pid = tokio::select! {
        pid = blocked_backend(owner, blocker, "%agent_pending_action_execution_policy%") => pid?,
        early = &mut response => return Err(format!("approval returned before policy check: {}", early?.status()).into()),
    };
    let role: String = owner
        .query_one(
            "SELECT usename::text FROM pg_stat_activity WHERE pid=$1",
            &[&pid],
        )
        .await?
        .get(0);
    assert_eq!(
        role,
        if mail {
            "setjoin_worker"
        } else {
            "setjoin_app"
        }
    );
    if commit {
        writer.commit().await?;
    } else {
        writer.rollback().await?;
    }
    Ok(response.await?)
}

impl Proposal {
    async fn denied_after(
        &self,
        owner: &Client,
        writer: Transaction<'_>,
        request: RequestBuilder,
    ) -> Result<(), BoxError> {
        let response = after_admission(owner, writer, request, true, self.mail).await?;
        assert_eq!(response.status(), 403);
        assert!(!response.headers().contains_key("x-operation-id"));
        let problem = response.json::<Value>().await?;
        assert_eq!(problem["code"], "forbidden");
        assert_eq!(
            problem["detail"],
            "approval denied by current access policy"
        );
        self.check(owner, false).await
    }

    fn with_proof(
        &self,
        request: RequestBuilder,
        device: i64,
        nonce: &str,
    ) -> Result<RequestBuilder, BoxError> {
        let ts = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let hash = format!("{:x}", Sha256::digest(APPROVE));
        let uri = format!("/api/v1/agent/confirm/{}", self.id);
        let mut mac =
            Hmac::<Sha256>::new_from_slice(DEVICE_SECRET).map_err(|_| "invalid test key")?;
        mac.update(format!("{device}:{ts}:POST:{uri}:{hash}:{nonce}").as_bytes());
        Ok(request
            .header("x-device-id", device.to_string())
            .header("x-device-timestamp", ts.to_string())
            .header("x-device-nonce", nonce)
            .header("x-device-body-sha256", hash)
            .header(
                "x-device-hmac",
                format!("{:x}", mac.finalize().into_bytes()),
            ))
    }
}

async fn independent_heartbeat(db: &Db, action: &Proposal, grant: &str) -> Result<(), BoxError> {
    let mut other = db.connect().await?;
    let heartbeat = other.transaction().await?;
    heartbeat
        .execute(
            "INSERT INTO user_devices(user_id,device_name,platform,fingerprint_hash)
             VALUES ($1,'other heartbeat','web',decode(repeat('b',64),'hex'))",
            &[&action.bob],
        )
        .await?;
    assert_eq!(
        heartbeat
            .execute(
                "UPDATE user_devices SET last_seen_at=clock_timestamp()
                 WHERE user_id=$1 AND device_name='other heartbeat'",
                &[&action.bob],
            )
            .await?,
        1
    );
    let mut app = super::super::db_connect(db.app_dsn()).await;
    let context = json!({
        "grant_id": grant, "device_id": null, "device_hash": "", "country": "",
        "session_device_hash": "a".repeat(64)
    })
    .to_string();
    let no_actor = app
        .query_one(
            "SELECT public.agent_pending_action_execution_policy($1,$2::text::uuid,$3::text::jsonb)::text",
            &[&action.alice, &action.id, &context],
        )
        .await
        .unwrap_err();
    assert_eq!(
        no_actor.code(),
        Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
    );
    assert_eq!(no_actor.as_db_error().unwrap().message(), "Forbidden");
    let read = app.transaction().await?;
    read.batch_execute("SET LOCAL lock_timeout='2s'").await?;
    read.query_one(
        "SELECT set_config('app.current_user_id',$1,true)",
        &[&action.alice.to_string()],
    )
    .await?;
    let observed: String = read
        .query_one(
            "SELECT public.agent_pending_action_execution_policy(
                $1,$2::text::uuid,$3::text::jsonb)::text",
            &[&action.alice, &action.id, &context],
        )
        .await?
        .get(0);
    let observed: Value = serde_json::from_str(&observed)?;
    assert_eq!(observed["device_trust_enforcement"], true);
    assert_eq!(observed["session_revoked"], false);
    read.rollback().await?;
    heartbeat.rollback().await?;
    Ok(())
}

async fn policy_race(tool: &str) -> Result<(), BoxError> {
    let _guard = host_fixture::AGENT_E2E_LOCK.lock().await;
    setjoin_tls::install_default_provider();
    let db = Db::for_case(tool).ok_or("database required")?;
    let owner = db.connect().await?;
    let baseline = owner
        .query_one(
            "SELECT jsonb_object_agg(key, enabled)::text,
            (SELECT value::text FROM system_config WHERE key='ca_break_glass_user_ids')
           FROM feature_toggles WHERE key IN ('feature.agent_access','feature.conditional_access',
             'feature.device_lockdown','feature.device_trust_enforcement','feature.user_risk')",
            &[],
        )
        .await?;
    let (alice, bob, grant) = seed(&db, &owner).await?;
    owner.execute(
        "UPDATE system_config SET value=jsonb_build_array($1::bigint) WHERE key='ca_break_glass_user_ids'",
        &[&bob],
    ).await?;
    owner.batch_execute(
        "UPDATE feature_toggles SET enabled=false WHERE key IN
           ('feature.conditional_access','feature.device_lockdown','feature.device_trust_enforcement','feature.user_risk')"
    ).await?;
    let policy: i64 = owner.query_one(
        r#"INSERT INTO conditional_access_policies(priority,name,state,scope_type,scope_target,actions)
           VALUES (-7790,'Agent block','on','user',$1,'{"action":"block"}') RETURNING id"#,
        &[&alice.to_string()]
    ).await?.get(0);
    let result = run_race(&db, &owner, tool, alice, bob, &grant, policy).await;
    owner
        .execute(
            "DELETE FROM conditional_access_policies WHERE id=$1",
            &[&policy],
        )
        .await?;
    owner
        .execute(
            "UPDATE system_config SET value=$1::text::jsonb WHERE key='ca_break_glass_user_ids'",
            &[&baseline.get::<_, String>(1)],
        )
        .await?;
    owner
        .execute(
            "UPDATE feature_toggles t SET enabled=f.value::boolean
           FROM jsonb_each_text($1::text::jsonb) f WHERE t.key=f.key",
            &[&baseline.get::<_, String>(0)],
        )
        .await?;
    result
}

async fn run_race(
    db: &Db,
    owner: &Client,
    tool: &str,
    alice: i64,
    bob: i64,
    grant: &str,
    policy: i64,
) -> Result<(), BoxError> {
    let mut writer = db.connect().await?;
    let base = gateway(db, db.app_dsn(), db.worker_dsn()).await?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;
    let token = |acr: &str| {
        common::recovery_token_with(alice, json!({"email":"alice779@example.test","acr":acr}))
    };
    let low = token("aal1");
    let high = token("aal2");
    let approve_at = |base: &str, action: &Proposal, jwt: &str| {
        client
            .post(format!("{base}/confirm/{}", action.id))
            .bearer_auth(jwt)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json")
            .body(APPROVE)
    };
    let approve = |action: &Proposal, jwt: &str| approve_at(&base, action, jwt);
    let first = stage_action(owner, alice, bob, grant, tool, &format!("Toggle {grant}")).await?;
    let foreign =
        common::recovery_token_with(bob, json!({"email":"bob779@example.test","acr":"aal2"}));
    assert_eq!(approve(&first, &foreign).send().await?.status(), 404);
    let invalid = approve(&first, &low)
        .body(r#"{"decision":"approve","acr":"aal2"}"#)
        .send()
        .await?;
    assert_eq!(invalid.status(), 400);
    assert_eq!(invalid.json::<Value>().await?["code"], "invalid_json");
    first.check(owner, false).await?;
    let tx = fenced_writer(&mut writer).await?;
    tx.batch_execute(
        "UPDATE feature_toggles SET enabled=true WHERE key='feature.conditional_access'",
    )
    .await?;
    first.denied_after(owner, tx, approve(&first, &low)).await?;

    const REPORT: &str = "UPDATE conditional_access_policies SET state='report_only' WHERE id=$1";
    const PROMOTE: &str = "UPDATE conditional_access_policies SET state='on' WHERE id=$1";
    owner.execute(REPORT, &[&policy]).await?;
    let tx = fenced_writer(&mut writer).await?;
    tx.execute(PROMOTE, &[&policy]).await?;
    first.denied_after(owner, tx, approve(&first, &low)).await?;

    // The allow policy wins until the administrator moves the block ahead of it.
    let allow: i64 = owner.query_one(
        r#"INSERT INTO conditional_access_policies(priority,name,state,scope_type,scope_target,actions)
           VALUES (-7791,'Agent allow','on','user',$1,'{"action":"allow"}') RETURNING id"#,
        &[&alice.to_string()]
    ).await?.get(0);
    let tx = fenced_writer(&mut writer).await?;
    tx.execute(
        "UPDATE conditional_access_policies SET priority=-7792 WHERE id=$1",
        &[&policy],
    )
    .await?;
    first.denied_after(owner, tx, approve(&first, &low)).await?;
    owner
        .execute(
            "DELETE FROM conditional_access_policies WHERE id=$1",
            &[&allow],
        )
        .await?;

    let group = policy + 779_000;
    owner
        .execute(
            "UPDATE conditional_access_policies SET scope_type='group',scope_target=$2 WHERE id=$1",
            &[&policy, &group.to_string()],
        )
        .await?;
    let tx = fenced_writer(&mut writer).await?;
    tx.execute(
        "INSERT INTO user_group_members(user_id,group_id) VALUES($1,$2)",
        &[&alice, &group],
    )
    .await?;
    first.denied_after(owner, tx, approve(&first, &low)).await?;
    owner
        .execute(
            "DELETE FROM user_group_members WHERE user_id=$1 AND group_id=$2",
            &[&alice, &group],
        )
        .await?;

    owner.execute(REPORT, &[&policy]).await?;
    let tx = fenced_writer(&mut writer).await?;
    tx.execute(
        r#"UPDATE conditional_access_policies SET scope_type='user',scope_target=$2,state='on',
           actions='{"grants":[{"type":"require_acr","acr":"aal2"}]}' WHERE id=$1"#,
        &[&policy, &alice.to_string()],
    )
    .await?;
    first.denied_after(owner, tx, approve(&first, &low)).await?;
    assert_eq!(approve(&first, &high).send().await?.status(), 200);
    assert_eq!(approve(&first, &high).send().await?.status(), 409);
    first.check(owner, true).await?;

    let second = stage_action(owner, alice, bob, grant, tool, &format!("Device {grant}")).await?;
    owner.execute(
        r#"UPDATE conditional_access_policies SET state='report_only', actions='{"action":"block"}' WHERE id=$1"#,
        &[&policy],
    ).await?;
    let tx = fenced_writer(&mut writer).await?;
    tx.batch_execute(
        "UPDATE feature_toggles SET enabled=true WHERE key='feature.device_trust_enforcement'",
    )
    .await?;
    second
        .denied_after(owner, tx, approve(&second, &high))
        .await?;
    independent_heartbeat(db, &second, grant).await?;

    // The JWT carries the fingerprint text that native discovery registers.
    // A plain writer makes the approval wait on the actual trust row.
    for wipe in [false, true] {
        let label = if wipe { "wipe" } else { "revocation" };
        let fp = format!("{:x}", Sha256::digest(format!("{label}-{grant}")));
        let device_id: i64 = owner
            .query_one(
                "SELECT public.offline_device_register(id,$2,'desktop') FROM mailboxes
                 WHERE user_id=$1 AND is_primary",
                &[&alice, &fp],
            )
            .await?
            .get(0);
        let update = "UPDATE user_devices SET wipe_requested=$3,
                offline_approval=CASE WHEN $4 THEN 'revoked' ELSE 'approved' END
            WHERE user_id=$1 AND id=$2 AND fingerprint_hash=sha256(convert_to($5,'UTF8'))";
        let clear: &[&(dyn tokio_postgres::types::ToSql + Sync)] =
            &[&alice, &device_id, &false, &false, &fp];
        assert_eq!(owner.execute(update, clear).await?, 1);
        let signed = common::recovery_token_with(
            alice,
            json!({"email":"alice779@example.test","acr":"aal2",
                "device":{"id":fp,"trust_tier":"compliant","wipe_requested":false}}),
        );
        let action =
            stage_action(owner, alice, bob, grant, tool, &format!("{label} {grant}")).await?;
        let admitted = gateway(db, db.app_dsn(), db.worker_dsn()).await?;
        let tx = writer.transaction().await?;
        assert_eq!(
            tx.execute(update, &[&alice, &device_id, &wipe, &!wipe, &fp])
                .await?,
            1
        );
        action
            .denied_after(owner, tx, approve_at(&admitted, &action, &signed))
            .await?;
        let blocked = gateway(db, db.app_dsn(), db.worker_dsn()).await?;
        let rejected = approve_at(&blocked, &action, &signed).send().await?;
        assert_eq!(rejected.status(), 403);
        assert!(!rejected.headers().contains_key("x-operation-id"));
        assert!(rejected
            .text()
            .await?
            .contains("device's access has been revoked"));
        action.check(owner, false).await?;
        assert_eq!(owner.execute(update, clear).await?, 1);
        let retry = gateway(db, db.app_dsn(), db.worker_dsn()).await?;
        let tx = writer.transaction().await?;
        assert_eq!(
            tx.execute(update, &[&alice, &device_id, &wipe, &!wipe, &fp])
                .await?,
            1
        );
        let response = after_admission(
            owner,
            tx,
            approve_at(&retry, &action, &signed),
            false,
            action.mail,
        )
        .await?;
        assert_eq!(response.status(), 200);
        assert_eq!(
            approve_at(&retry, &action, &signed).send().await?.status(),
            409
        );
        action.check(owner, true).await?;
    }
    owner
        .batch_execute(
            "UPDATE feature_toggles SET enabled=false WHERE key='feature.device_trust_enforcement'",
        )
        .await?;

    let tx = fenced_writer(&mut writer).await?;
    tx.batch_execute("UPDATE feature_toggles SET enabled=true WHERE key='feature.device_lockdown'")
        .await?;
    second
        .denied_after(owner, tx, approve(&second, &high))
        .await?;

    let sealed = seal_column(DEVICE_SECRET, &MASTER, CryptoProfile::Standard)?;
    let device: i64 = owner.query_one(
        "INSERT INTO devices(user_id,fingerprint,hmac_secret_enc,hmac_secret_key_id,enroll_state)
         VALUES($1,$2,$3,'v1','approved') RETURNING id",
        &[&alice,&grant,&sealed]
    ).await?.get(0);
    let signed = |nonce: &str| second.with_proof(approve(&second, &high), device, nonce);
    let tx = fenced_writer(&mut writer).await?;
    tx.execute(
        "UPDATE devices SET enroll_state='revoked', revoked_at=now() WHERE id=$1 AND user_id=$2",
        &[&device, &alice],
    )
    .await?;
    let proof = signed("before-revocation")?;
    let replay = proof
        .try_clone()
        .ok_or("approval proof must be replayable in the test")?;
    second.denied_after(owner, tx, proof).await?;
    owner.execute(
        "UPDATE devices SET enroll_state='approved', revoked_at=NULL WHERE id=$1 AND user_id=$2",
        &[&device, &alice],
    ).await?;
    let replay = replay.send().await?;
    assert_eq!(replay.status(), 403);
    assert_eq!(replay.json::<Value>().await?["code"], "BZ095");
    second.check(owner, false).await?;

    // Rollback leaves only a report-only block. The same signed request must
    // finish without consuming its single-use proof a second time.
    let tx = fenced_writer(&mut writer).await?;
    tx.execute(PROMOTE, &[&policy]).await?;
    let response = after_admission(owner, tx, signed("fresh-proof")?, false, second.mail).await?;
    assert_eq!(response.status(), 200);
    second.check(owner, true).await?;
    owner
        .execute(
            "DELETE FROM devices WHERE id=$1 AND user_id=$2",
            &[&device, &alice],
        )
        .await?;
    owner
        .batch_execute(
            "UPDATE feature_toggles SET enabled=false WHERE key='feature.device_lockdown'",
        )
        .await?;

    owner
        .batch_execute("UPDATE feature_toggles SET enabled=true WHERE key='feature.user_risk'")
        .await?;
    owner
        .execute(
            r#"UPDATE conditional_access_policies SET state='on',
           actions='{"action":"require_risk_remediation"}' WHERE id=$1"#,
            &[&policy],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO user_risk(user_id,score,level) VALUES($1,10,'low')
        ON CONFLICT(user_id) DO UPDATE SET score=10, level='low', signals='[]'",
            &[&alice],
        )
        .await?;
    let risk = stage_action(owner, alice, bob, grant, tool, &format!("Risk {grant}")).await?;
    let risk_gate = gateway(db, db.app_dsn(), db.worker_dsn()).await?;
    let tx = writer.transaction().await?;
    assert_eq!(
        tx.execute(
            "UPDATE user_risk SET level='high',score=90 WHERE user_id=$1",
            &[&alice]
        )
        .await?,
        1
    );
    risk.denied_after(owner, tx, approve_at(&risk_gate, &risk, &high))
        .await?;
    owner
        .batch_execute("UPDATE feature_toggles SET enabled=false WHERE key='feature.user_risk'")
        .await?;
    assert_eq!(
        approve_at(&risk_gate, &risk, &high).send().await?.status(),
        200
    );
    risk.check(owner, true).await?;
    owner
        .execute("DELETE FROM user_risk WHERE user_id=$1", &[&alice])
        .await?;
    owner
        .execute(
            r#"UPDATE conditional_access_policies SET state='report_only',
           actions='{"action":"block"}' WHERE id=$1"#,
            &[&policy],
        )
        .await?;

    let last = stage_action(owner, alice, bob, grant, tool, &format!("Reverse {grant}")).await?;
    approval_first(db, owner, policy, approve(&last, &high)).await?;
    last.check(owner, true).await?;

    // V001 strength 3 requires AAL2 and a completed combination. The issuer's
    // mfa_oracle and push_oracle use the same otp AMR for TOTP and backup codes.
    let signed = |acr: &str, amr: &[&str]| {
        common::recovery_token_with(
            alice,
            json!({"email":"alice779@example.test","auth_method":"password","acr":acr,"amr":amr}),
        )
    };
    let push = ["mfa", "pwd", "swk", "user"];
    let insufficient = [
        ("ACR alone", high),
        ("password", signed("aal2", &["pwd"])),
        ("user without swk", signed("aal2", &["mfa", "pwd", "user"])),
        ("swk without user", signed("aal2", &["mfa", "pwd", "swk"])),
        ("backup code", signed("aal2", &["mfa", "otp", "pwd"])),
        ("low ACR", signed("aal1", &push)),
    ];
    for (kind, agent) in [
        ("web", "Mozilla/5.0 (X11; Linux x86_64)"),
        ("mobile", "Mozilla/5.0 (Android) Mobile"),
    ] {
        owner
            .execute(
                r#"UPDATE conditional_access_policies SET state='report_only',
                    conditions=jsonb_build_object('client_type',$2::text),
                    actions='{"grants":[{"type":"require_strength","strength_id":3}]}'
                   WHERE id=$1"#,
                &[&policy, &kind],
            )
            .await?;
        let late = gateway(db, db.app_dsn(), db.worker_dsn()).await?;
        let subject = format!("Promoted strength {kind} {grant}");
        let action = stage_action(owner, alice, bob, grant, tool, &subject).await?;
        let retry = |jwt: &str| approve_at(&late, &action, jwt).header("user-agent", agent);
        for (_, jwt) in &insufficient {
            let tx = fenced_writer(&mut writer).await?;
            tx.execute(PROMOTE, &[&policy]).await?;
            action.denied_after(owner, tx, retry(jwt)).await?;
            owner.execute(REPORT, &[&policy]).await?;
        }
        let tx = fenced_writer(&mut writer).await?;
        tx.execute(PROMOTE, &[&policy]).await?;
        let request = retry(&signed("aal2", &push));
        let response = after_admission(owner, tx, request, true, action.mail).await?;
        assert_eq!(response.status(), 200, "{kind} after promotion");
        action.check(owner, true).await?;

        // Start with the promoted policy in the HTTP engine's first snapshot.
        let active = gateway(db, db.app_dsn(), db.worker_dsn()).await?;
        let subject = format!("Active strength {kind} {grant}");
        let action = stage_action(owner, alice, bob, grant, tool, &subject).await?;
        let retry = |jwt: &str| approve_at(&active, &action, jwt).header("user-agent", agent);
        for (case, jwt) in &insufficient {
            let response = retry(jwt).send().await?;
            assert_eq!(response.status(), 401, "{kind} {case}");
            assert!(!response.headers().contains_key("x-operation-id"));
            assert_eq!(response.json::<Value>().await?["title"], "step_up_required");
            action.check(owner, false).await?;
        }
        let response = retry(&signed("aal2", &push)).send().await?;
        assert_eq!(response.status(), 200, "{kind} at admission");
        action.check(owner, true).await?;
    }

    // The database lookup at HTTP admission must use the canonical ISO code.
    // A 403 at execution would be too late to deliver the step-up challenge.
    let mut bytes = include_bytes!("../../../../tests/conformance/authzgates/us.mmdb").to_vec();
    let offset = bytes
        .windows(2)
        .position(|v| v == b"US")
        .ok_or("missing fixture code")?;
    bytes[offset..offset + 2].copy_from_slice(b"bY");
    let geo = setjoin_authz::geoip::CountryDb::from_bytes(bytes, false, "")?;
    assert_eq!(geo.country("203.0.113.5".parse()?), "bY");
    owner
        .execute(
            r#"UPDATE conditional_access_policies SET state='on',
           conditions='{"geo_risk_tier":"high"}',
           actions='{"grants":[{"type":"require_acr","acr":"aal2"}]}' WHERE id=$1"#,
            &[&policy],
        )
        .await?;
    let country = super::gateway_with_geo(db, db.app_dsn(), db.worker_dsn(), Some(geo)).await?;
    let action = stage_action(owner, alice, bob, grant, tool, &format!("Country {grant}")).await?;
    let request =
        |jwt: &str| approve_at(&country, &action, jwt).header("x-forwarded-for", "203.0.113.5");
    let response = request(&low).send().await?;
    assert_eq!(response.status(), 401);
    assert_eq!(response.json::<Value>().await?["title"], "step_up_required");
    action.check(owner, false).await?;
    assert_eq!(request(&token("aal2")).send().await?.status(), 200);
    action.check(owner, true).await
}

// Invert the order. Pause the claim at receipt insertion, observe a real
// policy writer waiting on that claim, then let both transactions finish.
async fn approval_first(
    db: &Db,
    owner: &Client,
    policy: i64,
    request: RequestBuilder,
) -> Result<(), BoxError> {
    let mut blocker = db.connect().await?;
    let writer = db.connect().await?;
    let hold = blocker.transaction().await?;
    hold.batch_execute("LOCK TABLE public.rust_operation_receipts IN SHARE MODE")
        .await?;
    let blocker_pid: i32 = hold.query_one("SELECT pg_backend_pid()", &[]).await?.get(0);
    let response = request.send();
    tokio::pin!(response);
    let approval_pid = tokio::select! {
        pid = blocked_backend(owner, blocker_pid, "%agent_pending_action_claim_and_execute%") => pid?,
        early = &mut response => return Err(format!("claim did not reach receipt: {}", early?.status()).into()),
    };
    let params: [&(dyn tokio_postgres::types::ToSql + Sync); 1] = [&policy];
    let change = writer.execute(
        "UPDATE conditional_access_policies SET state='on' WHERE id=$1",
        &params,
    );
    tokio::pin!(change);
    tokio::select! {
        pid = blocked_backend(owner, approval_pid, "%UPDATE conditional_access_policies%") => {pid?;},
        early = &mut change => return Err(format!("promotion passed an uncommitted claim: {} rows", early?).into()),
    }
    hold.commit().await?;
    assert_eq!(response.await?.status(), 200);
    assert_eq!(change.await?, 1);
    Ok(())
}
