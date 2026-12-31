//! Exercise the real policy and lifecycle locks using independent backends.
use super::SERIAL;
use crate::common::BoxError;
use futures_util::FutureExt;
use setjoin_conformance::harness::Db;
use std::{panic::AssertUnwindSafe, time::Duration};
use tokio::time::timeout;
use tokio_postgres::{Client, NoTls};

const SETUP: &str = "
  INSERT INTO domains(id,name,is_local) OVERRIDING SYSTEM VALUE VALUES (97900,'approval-race.test',true);
  INSERT INTO users(id,username,domain_id,email,display_name,enabled) OVERRIDING SYSTEM VALUE VALUES
    (97910,'race-owner',97900,'owner@approval-race.test','Race Owner',true),
    (97911,'race-reviewer',97900,'reviewer@approval-race.test','Race Reviewer',true);
  INSERT INTO mailboxes(id,user_id,domain_id,email,display_name,type,is_primary) OVERRIDING SYSTEM VALUE VALUES
    (97920,97910,97900,'owner@approval-race.test','Race Owner','personal',true),
    (97921,97911,97900,'reviewer@approval-race.test','Race Reviewer','personal',true);
  INSERT INTO admin_role_groups(id,name,permissions) OVERRIDING SYSTEM VALUE
  VALUES (97925,'race-reviewer',ARRAY['approvals.manage']);
  INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES (97911,97925,97911);
  INSERT INTO approval_requests(id,consumer_type,requester_user_id,subject,payload,approver_kind,approver_ref,expires_at)
  SELECT n,'guest.invite',97910,'race-' || n,jsonb_build_object(),'user',97911,now()+interval '1 hour'
  FROM generate_series(97931,97933) n;
";

const BEGIN: &str = "BEGIN;
    SET LOCAL app.current_user_id='97911';
    SELECT set_config('app.audit_hmac_key',repeat('22',32),true);
    SET LOCAL statement_timeout='15s'";

const CREATE: &str = "SELECT rust_approval_policy_create(97911,
    jsonb_build_object('consumerType','guest.invite','name',$1::text,'conditions',jsonb_build_object(),
        'approverSpec',jsonb_build_object('kind','manager')),NULL)";
const REORDER: &str = "SELECT rust_approval_policy_reorder(97911,
    jsonb_build_object('consumerType','guest.invite','orderedIds',
        (SELECT jsonb_agg(id ORDER BY priority DESC) FROM approval_policies WHERE consumer_type='guest.invite')),NULL)";

async fn pid(client: &Client) -> Result<i32, BoxError> {
    Ok(client
        .query_one("SELECT pg_backend_pid()", &[])
        .await?
        .try_get(0)?)
}

/// Poll the actual blocker relationship. Early completion, a different
/// blocker, and timeout all fail the test before the lock is released.
async fn contend(
    observer: &Client,
    holder: &Client,
    contender: &Client,
    sql: &str,
    finish: &str,
    expected: Result<&str, &str>,
) -> Result<(), BoxError> {
    contender.batch_execute(BEGIN).await?;
    let blocking = pid(holder).await?;
    let waiting = pid(contender).await?;
    assert_ne!(blocking, waiting);
    let query = contender.query_one(sql, &[]);
    tokio::pin!(query);
    let wait = async {
        const IS_BLOCKED: &str = "SELECT EXISTS (
            SELECT FROM pg_stat_activity WHERE datname=current_database()
              AND pid=$1 AND wait_event_type='Lock' AND $2=ANY(pg_blocking_pids(pid)))";
        loop {
            let locked: bool = observer
                .query_one(IS_BLOCKED, &[&waiting, &blocking])
                .await?
                .try_get(0)?;
            if locked {
                return Ok::<_, BoxError>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        early = &mut query => {
            return Err(format!("approval statement finished before lock wait: {sql}: {early:?}").into());
        }
        result = timeout(Duration::from_secs(8), wait) => result??,
    }
    holder.batch_execute(finish).await?;
    match expected {
        Ok(value) => {
            let row = query.await?;
            assert_eq!(row.try_get::<_, &str>(0)?, value);
            contender.batch_execute("COMMIT").await?;
        }
        Err(code) => {
            let error = query.await.unwrap_err();
            assert_eq!(error.code().map(|c| c.code()), Some(code), "{error:?}");
            contender.batch_execute("ROLLBACK").await?;
        }
    }
    Ok(())
}

async fn exercise(db: &Db, owner: &Client, generation: i64, floor: i64) -> Result<(), BoxError> {
    let first = db.connect_command().await?;
    let second = db.connect_command().await?;
    for app in [&first, &second] {
        assert!(app
            .query_one("SELECT current_user='setjoin_app'", &[])
            .await?
            .get::<_, bool>(0));
    }
    let (worker, connection) = tokio_postgres::connect(db.worker_dsn(), NoTls).await?;
    tokio::spawn(connection);
    assert!(worker
        .query_one("SELECT current_user='setjoin_worker'", &[])
        .await?
        .get::<_, bool>(0));

    first.batch_execute(BEGIN).await?;
    first
        .query_one(
            "SELECT status FROM guest_invite_approval_decide(97931,97911,'deny','committed')",
            &[],
        )
        .await?;
    let isolated: bool = owner.query_one(
        "SELECT status='pending' AND revision=1
        AND NOT EXISTS (SELECT FROM admin_audit_log WHERE target_type='approval_request' AND target_id=97931)
        AND NOT EXISTS (SELECT FROM notify_intents WHERE id>$1 AND channel='approval_decided')
        FROM approval_requests WHERE id=97931",
        &[&floor],
    ).await?.get(0);
    assert!(isolated);
    contend(
        owner,
        &first,
        &second,
        "SELECT status FROM guest_invite_approval_decide(97931,97911,'approve',NULL)",
        "COMMIT",
        Err("BZ108"),
    )
    .await?;

    first.batch_execute(BEGIN).await?;
    first
        .query_one(
            "SELECT status FROM guest_invite_approval_decide(97932,97911,'deny','rolled back')",
            &[],
        )
        .await?;
    contend(
        owner,
        &first,
        &second,
        "SELECT status FROM guest_invite_approval_decide(97932,97911,'deny','replacement')",
        "ROLLBACK",
        Ok("denied"),
    )
    .await?;

    first.batch_execute(BEGIN).await?;
    let expired = first
        .execute(
            "UPDATE approval_requests SET expires_at=clock_timestamp()
          WHERE id=97933 AND approver_ref=97911",
            &[],
        )
        .await?;
    assert_eq!(expired, 1);
    contend(
        owner,
        &first,
        &second,
        "SELECT status FROM guest_invite_approval_decide(97933,97911,'deny',NULL)",
        "COMMIT",
        Err("BZ108"),
    )
    .await?;

    first.batch_execute(BEGIN).await?;
    first
        .query_one(
            "SELECT id FROM approval_requests WHERE id=97933 AND approver_ref=97911 FOR UPDATE",
            &[],
        )
        .await?;
    worker.batch_execute("BEGIN").await?;
    let skipped = timeout(
        Duration::from_secs(3),
        worker.query_one("SELECT approval_expire_due()", &[]),
    )
    .await??;
    assert_eq!(skipped.get::<_, i32>(0), 0);
    worker.batch_execute("COMMIT").await?;
    first.batch_execute("ROLLBACK").await?;

    first.batch_execute(BEGIN).await?;
    first.query_one(CREATE, &[&"first"]).await?;
    contend(
        owner,
        &first,
        &second,
        "SELECT (rust_approval_policy_create(97911,
          jsonb_build_object('consumerType','guest.invite','name','second','conditions',jsonb_build_object(),
            'approverSpec',jsonb_build_object('kind','manager')),NULL)>0)::text",
        "COMMIT",
        Ok("true"),
    ).await?;

    first.batch_execute(BEGIN).await?;
    let third: i64 = first.query_one(CREATE, &[&"third"]).await?.get(0);
    contend(owner, &first, &second, REORDER, "COMMIT", Err("BZ040")).await?;
    first.batch_execute(BEGIN).await?;
    let removed: i64 = first
        .query_one(
            "SELECT rust_approval_policy_delete(97911,$1,NULL)",
            &[&third],
        )
        .await?
        .get(0);
    assert_eq!(removed, 1);
    contend(owner, &first, &second, REORDER, "COMMIT", Err("BZ040")).await?;

    let revoker = db.connect().await?;
    revoker.batch_execute("BEGIN").await?;
    assert_eq!(
        revoker
            .execute(
                "DELETE FROM admin_role_assignments WHERE role_group_id=97925 AND user_id=97911",
                &[]
            )
            .await?,
        1
    );
    contend(
        owner,
        &revoker,
        &second,
        "SELECT rust_approval_policy_delete(97911,(SELECT id FROM approval_policies
           WHERE consumer_type='guest.invite' AND name='first'),NULL)",
        "COMMIT",
        Err("42501"),
    )
    .await?;

    let state = owner.query_one(
        "SELECT
        (SELECT count(*) FROM approval_requests WHERE id IN (97931,97932) AND status='denied'
           AND revision=2 AND decided_by_user_id=97911
           AND decision_comment=CASE id WHEN 97931 THEN 'committed' ELSE 'replacement' END),
        (SELECT status='pending' AND revision=2 AND expires_at<=clock_timestamp() FROM approval_requests WHERE id=97933),
        (SELECT array_agg(target_id ORDER BY target_id) FROM admin_audit_log
           WHERE target_type='approval_request' AND action='approval_denied' AND user_id=97911),
        (SELECT array_agg(name::text ORDER BY priority) FROM approval_policies WHERE consumer_type='guest.invite'),
        (SELECT generation FROM approval_policy_generations WHERE consumer_type='guest.invite'),
        (SELECT array_agg(action::text ORDER BY id) FROM admin_audit_log WHERE user_id=97911 AND target_type='approval_policy')",
        &[],
    ).await?;
    assert_eq!(state.get::<_, i64>(0), 2);
    assert!(state.get::<_, bool>(1));
    assert_eq!(state.get::<_, Vec<i64>>(2), [97931, 97932]);
    assert_eq!(state.get::<_, Vec<String>>(3), ["first", "second"]);
    assert_eq!(state.get::<_, i64>(4), generation + 4);
    assert_eq!(
        state.get::<_, Vec<String>>(5),
        [
            "approval_policy_create",
            "approval_policy_create",
            "approval_policy_create",
            "approval_policy_delete"
        ]
    );
    let intents = owner
        .query(
            "SELECT channel,payload FROM notify_intents WHERE id>$1
        AND channel IN ('approval_decided','approval_policy_changed') ORDER BY id",
            &[&floor],
        )
        .await?;
    let mut expected = vec![];
    for id in [97931, 97932] {
        expected.push((
            "approval_decided",
            serde_json::json!({"request_id":id,"status":"denied"}),
        ));
    }
    for (index, action) in ["create", "create", "create", "delete"]
        .into_iter()
        .enumerate()
    {
        expected.push((
            "approval_policy_changed",
            serde_json::json!({
                "consumer_type": "guest.invite",
                "action": action,
                "generation": generation + index as i64 + 1
            }),
        ));
    }
    assert_eq!(intents.len(), expected.len());
    for (row, (channel, payload)) in intents.iter().zip(expected) {
        assert_eq!(row.get::<_, &str>(0), channel);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(row.get(1))?,
            payload
        );
    }
    Ok(())
}

#[tokio::test]
async fn decisions_expiry_policy_order_and_revocation_serialize() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("approval-races").ok_or("database required")?;
    let owner = db.connect().await?;
    let baseline = owner
        .query_one(
            "SELECT generation,(SELECT coalesce(max(id),0) FROM notify_intents),
        (SELECT count(*) FROM approval_policies WHERE consumer_type='guest.invite')
        FROM approval_policy_generations WHERE consumer_type='guest.invite'",
            &[],
        )
        .await?;
    let generation: i64 = baseline.get(0);
    let floor: i64 = baseline.get(1);
    assert_eq!(
        baseline.get::<_, i64>(2),
        0,
        "requires an empty guest policy set"
    );
    owner.batch_execute(SETUP).await?;
    let result = AssertUnwindSafe(exercise(&db, &owner, generation, floor))
        .catch_unwind()
        .await;
    owner.batch_execute("BEGIN; SET LOCAL session_replication_role=replica;
        DELETE FROM admin_audit_log WHERE user_id=97911 AND target_type IN ('approval_policy','approval_request');
        SET LOCAL session_replication_role=origin;
        DELETE FROM approval_requests WHERE id BETWEEN 97931 AND 97933 AND approver_ref=97911;
        DELETE FROM approval_policies WHERE consumer_type='guest.invite' AND name IN ('first','second','third');
        DELETE FROM admin_role_assignments WHERE user_id=97911 AND role_group_id=97925;
        DELETE FROM admin_role_groups WHERE id=97925;
        DELETE FROM mailboxes WHERE domain_id=97900 AND id IN (97920,97921);
        DELETE FROM users WHERE domain_id=97900 AND id IN (97910,97911);
        DELETE FROM domains WHERE id=97900").await?;
    owner.execute(
        "UPDATE approval_policy_generations SET generation=$1 WHERE consumer_type='guest.invite'",
        &[&generation],
    ).await?;
    owner
        .execute(
            "DELETE FROM notify_intents WHERE id>$1 AND CASE channel
          WHEN 'approval_decided' THEN payload::jsonb->>'request_id' IN ('97931','97932','97933')
          WHEN 'approval_policy_changed' THEN payload::jsonb->>'consumer_type'='guest.invite'
             AND (payload::jsonb->>'generation')::bigint BETWEEN $2::bigint+1 AND $2::bigint+4
          ELSE false END",
            &[&floor, &generation],
        )
        .await?;
    owner.batch_execute("COMMIT").await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

async fn share_state(owner: &Client, floor: i64) -> Result<serde_json::Value, BoxError> {
    let row = owner.query_one(
        "SELECT jsonb_build_object(
           'request',to_jsonb(r),
           'seq',s.change_seq,
           'grant',(SELECT jsonb_build_array(user_id,role,granted_by) FROM drive_space_members
                    WHERE space_id=s.id),
           'journal',(SELECT jsonb_build_array(seq,op) FROM drive_changes WHERE space_id=s.id),
           'audit',(SELECT jsonb_build_array(user_id,action) FROM admin_audit_log
                    WHERE target_type='approval_request' AND target_id=r.id AND user_id=r.approver_ref),
           'drive_audit',(SELECT jsonb_build_array(user_id,action,target_id) FROM drive_audit_log
                          WHERE space_id=s.id),
           'decision',(SELECT payload::jsonb FROM notify_intents
                       WHERE id>$1 AND CASE WHEN channel='approval_decided' THEN payload::jsonb->>'request_id'='97949' END),
           'drive',(SELECT payload::jsonb FROM notify_intents
                    WHERE id>$1 AND CASE WHEN channel='drive' THEN payload::jsonb->>'spaceId'='97948' END),
           'sync',(SELECT payload FROM notify_intents
                   WHERE id>$1 AND channel='sync' AND payload LIKE 'space:97948:%')
         )::text
         FROM approval_requests r JOIN drive_spaces s ON s.owner_user_id=r.requester_user_id
         WHERE r.id=97949 AND r.requester_user_id=97941 AND r.approver_ref=97942 AND s.id=97948
           AND r.expires_at>clock_timestamp()",
        &[&floor],
    ).await?;
    Ok(serde_json::from_str(row.get(0))?)
}

// The approval workflow requires the signed deadline to hold at the decision write.
#[tokio::test]
async fn signed_share_expires_while_waiting_for_drive_tree() -> Result<(), BoxError> {
    use crate::common::{admin_cases, approval_admin, approvals::sign_claims, full, send};
    use serde_json::json;

    let _serial = SERIAL.lock().await;
    let db = Db::for_case("approval-share-expiry").ok_or("database required")?;
    let owner = db.connect().await?;
    let floor: i64 = owner
        .query_one("SELECT coalesce(max(id),0) FROM notify_intents", &[])
        .await?
        .get(0);
    let (addr, server) = approval_admin::serve(&db).await?;
    owner.batch_execute(
        "INSERT INTO domains(id,name,is_local) OVERRIDING SYSTEM VALUE
           VALUES (97940,'share-expiry.test',true);
         INSERT INTO users(id,username,domain_id,email,display_name,enabled) OVERRIDING SYSTEM VALUE VALUES
           (97941,'share-owner',97940,'owner@share-expiry.test','Owner',true),
           (97942,'share-reviewer',97940,'reviewer@share-expiry.test','Reviewer',true),
           (97943,'share-grantee',97940,'grantee@share-expiry.test','Grantee',true);
         INSERT INTO mailboxes(id,user_id,domain_id,email,display_name,type,is_primary) OVERRIDING SYSTEM VALUE
           SELECT id+3,id,domain_id,email,display_name,'personal',true FROM users
           WHERE domain_id=97940 AND id IN (97941,97942,97943);
         INSERT INTO drive_spaces(id,name,owner_user_id) OVERRIDING SYSTEM VALUE
           VALUES (97948,'Signed share',97941);
         INSERT INTO approval_requests(id,consumer_type,requester_user_id,subject,payload,
                                       approver_kind,approver_ref,expires_at,domain_id)
           VALUES (97949,'drive.share',97941,'Share review',
                   jsonb_build_object('space_id',97948,'grantee',97943,'role','viewer'),
                   'user',97942,clock_timestamp()+interval '1 hour',97940)"
    ).await?;
    let result = AssertUnwindSafe(async {
        let post = async |expiry: i64| -> Result<String, BoxError> {
            let claims = json!({"v":1,"p":"approval-email","r":97949,"a":97942,"d":"approve",
                                "e":expiry,"consumer":"drive.share","revision":1});
            let token = sign_claims(&claims.to_string(), "active");
            let request = hyper::Request::post(format!("/approvals/email/{token}"))
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("x-request-id", admin_cases::REQUEST)
                .body(full(""))?;
            let reply = admin_cases::Reply::read(send(addr, request).await).await?;
            assert_eq!(reply.status, 200);
            let html = String::from_utf8(reply.bytes)?;
            assert!(!html.contains(&token));
            Ok(html)
        };

        let pending = share_state(&owner, floor).await?;
        assert_eq!(pending["request"]["status"], "pending");
        assert_eq!(pending["request"]["revision"], 1);
        assert_eq!(pending["seq"], 0);
        for key in [
            "grant",
            "journal",
            "audit",
            "drive_audit",
            "decision",
            "drive",
            "sync",
        ] {
            assert_eq!(pending[key], serde_json::Value::Null, "{key}");
        }

        let mut holder = db.connect().await?;
        let tree = holder.transaction().await?;
        tree.query_one("SELECT drive_tree_lock(97948)", &[]).await?;
        // Leave room on both sides of the cutoff within the pool's 2s statement timeout.
        const DEADLINE: &str =
            "SELECT pg_backend_pid(),ceil(extract(epoch FROM clock_timestamp())+0.6)::bigint";
        let clock = tree.query_one(DEADLINE, &[]).await?;
        let blocker: i32 = clock.get(0);
        let expiry: i64 = clock.get(1);
        let blocked = post(expiry);
        tokio::pin!(blocked);
        let wait = async {
            const OBSERVE: &str = "SELECT
                    (SELECT pid FROM pg_stat_activity WHERE datname=current_database()
                     AND usename='setjoin_app' AND wait_event_type='Lock' AND wait_event='advisory'
                     AND $1=ANY(pg_blocking_pids(pid))),
                    extract(epoch FROM clock_timestamp()) >= $2::bigint";
            let mut waiter = None;
            loop {
                let row = owner.query_one(OBSERVE, &[&blocker, &expiry]).await?;
                let pid: Option<i32> = row.get(0);
                let expired: bool = row.get(1);
                if waiter.is_some() {
                    assert_eq!(
                        pid, waiter,
                        "POST stopped waiting before the tree lock was released"
                    );
                    if expired {
                        return Ok::<_, BoxError>(());
                    }
                } else {
                    assert!(
                        !expired,
                        "signed deadline passed before observing the tree wait"
                    );
                    waiter = pid;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            _ = &mut blocked => return Err(BoxError::from("POST finished before tree release")),
            result = timeout(Duration::from_secs(5), wait) => result??,
        }
        tree.commit().await?;
        let inactive = timeout(Duration::from_secs(5), blocked).await??;
        assert!(inactive.contains("This approval is no longer active"));
        assert!(!inactive.contains("Decision recorded"));
        assert_eq!(share_state(&owner, floor).await?, pending);

        let fresh = expiry + 60;
        let success = post(fresh).await?;
        assert!(success.contains("You have <strong>approved</strong> this request."));
        let applied = share_state(&owner, floor).await?;
        assert_eq!(applied["request"]["status"], "applied");
        assert_eq!(applied["request"]["revision"], 2);
        assert_eq!(applied["request"]["decided_by_user_id"], 97942);
        assert_eq!(applied["grant"], json!([97943, "viewer", 97941]));
        assert_eq!(applied["seq"], 1);
        assert_eq!(applied["journal"], json!([1, "member"]));
        assert_eq!(applied["audit"], json!([97942, "approval_approved"]));
        assert_eq!(
            applied["drive_audit"],
            json!([97942, "share.approved", 97943])
        );
        assert_eq!(
            applied["decision"],
            json!({"request_id":97949,"status":"approved"})
        );
        assert_eq!(applied["drive"], json!({"spaceId":97948,"seq":1}));
        assert_eq!(applied["sync"], "space:97948:1");
        let replay = post(fresh).await?;
        assert!(replay.contains("This approval is no longer active"));
        assert_eq!(share_state(&owner, floor).await?, applied);
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    server.abort();
    owner.batch_execute(
        "BEGIN; SET LOCAL session_replication_role=replica;
         DELETE FROM admin_audit_log WHERE user_id=97942 AND target_type='approval_request' AND target_id=97949;
         DELETE FROM drive_audit_log WHERE space_id=97948 AND user_id=97942;
         SET LOCAL session_replication_role=origin;
         DELETE FROM approval_requests WHERE id=97949 AND requester_user_id=97941;
         DELETE FROM drive_spaces WHERE id=97948 AND owner_user_id=97941;
         DELETE FROM mailboxes WHERE domain_id=97940 AND id IN (97944,97945,97946);
         DELETE FROM users WHERE domain_id=97940 AND id IN (97941,97942,97943);
         DELETE FROM domains WHERE id=97940"
    ).await?;
    owner
        .execute(
            "DELETE FROM notify_intents WHERE id>$1 AND CASE channel
           WHEN 'approval_decided' THEN payload::jsonb->>'request_id'='97949'
           WHEN 'drive' THEN payload::jsonb->>'spaceId'='97948'
           WHEN 'sync' THEN payload LIKE 'space:97948:%'
           ELSE false END",
            &[&floor],
        )
        .await?;
    owner.batch_execute("COMMIT").await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}
