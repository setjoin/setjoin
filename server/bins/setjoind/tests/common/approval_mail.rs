//! Approval effects at the actual worker transaction boundary. Each test uses a
//! fresh mail domain. Messages never leave the disposable PostgreSQL queue.
use crate::common::{
    self, admin_cases as admin, approval_admin,
    commit::{commit_cut_proxy, CommitCut},
    BoxError,
};
use serde_json::{json, Value};
use setjoin_conformance::{fixture, harness::Db};
use std::net::SocketAddr;
use tokio_postgres::Client;

async fn decide(
    addr: SocketAddr,
    user: i64,
    id: i64,
    decision: &str,
) -> Result<admin::Reply, BoxError> {
    admin::Reply::read(
        common::send(
            addr,
            hyper::Request::post(format!("/api/me/approvals/{id}/decide"))
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header(
                    "authorization",
                    format!("Bearer {}", common::recovery_token(user)),
                )
                .header("content-type", "application/json")
                .header("x-request-id", admin::REQUEST)
                .body(common::full(json!({"decision":decision}).to_string()))?,
        )
        .await,
    )
    .await
}

async fn assert_state(owner: &Client, id: i64, status: &str) -> Result<(), BoxError> {
    let row=owner.query_one("SELECT status,revision,(SELECT count(*) FROM admin_audit_log WHERE target_id=$1 AND target_type='approval_request' AND action IN ('approval_approved','approval_denied','approval_applied')) FROM approval_requests WHERE id=$1",&[&id]).await?;
    assert_eq!(row.get::<_, String>(0), status);
    assert_eq!(
        row.get::<_, i64>(1),
        if status == "pending" { 1 } else { 2 }
    );
    assert_eq!(
        row.get::<_, i64>(2),
        match status {
            "applied" => 2,
            "denied" => 1,
            _ => 0,
        }
    );
    Ok(())
}

async fn receipt(
    owner: &Client,
    before: &std::collections::BTreeSet<String>,
    command: &str,
) -> Result<String, BoxError> {
    let delta: Vec<_> = approval_admin::receipt_ids(owner)
        .await?
        .difference(before)
        .cloned()
        .collect();
    assert_eq!(delta.len(), 1);
    let recorded:String=owner.query_one("SELECT command FROM rust_operation_receipts WHERE family='mail' AND operation_id=$1::text::uuid",&[&delta[0]]).await?.get(0);
    assert_eq!(recorded, command);
    Ok(delta[0].replace('-', ""))
}

async fn cleanup(owner: &Client, ids: &[i64], receipts: &[String]) -> Result<(), BoxError> {
    owner
        .execute("DELETE FROM approval_requests WHERE id=ANY($1)", &[&ids])
        .await?;
    owner
        .batch_execute("BEGIN;SET LOCAL session_replication_role=replica")
        .await?;
    owner.execute("DELETE FROM admin_audit_log WHERE target_id=ANY($1) AND target_type='approval_request'",&[&ids]).await?;
    owner.batch_execute("COMMIT").await?;
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='mail' AND replace(operation_id::text,'-','')=ANY($1)",&[&receipts]).await?;
    Ok(())
}

pub async fn external() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("approval-held-send") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let sender = fixture::account(&owner, "hold-sender").await?;
    let reviewer = fixture::account(&owner, "hold-reviewer").await?;
    owner
        .execute(
            "SELECT set_config('app.audit_hmac_key',$1,false)",
            &[&"22".repeat(32)],
        )
        .await?;
    let enabled: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='approval.mail_external'",
            &[],
        )
        .await?
        .get(0);
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=true WHERE key='approval.mail_external'",
            &[],
        )
        .await?;
    let policy:i64=owner.query_one(r#"INSERT INTO approval_policies(consumer_type,name,enabled,priority,conditions,requires_approval,approver_spec)
        VALUES ('mail.external_send','External test',true,50,'{"recipient_domain":"approval-outside.test"}',true,jsonb_build_object('kind','named','user_id',$1::bigint)) RETURNING id"#,&[&reviewer.user]).await?.get(0);
    let (addr, server) = approval_admin::serve(&db).await?;
    let mut ids = vec![];
    let mut receipts = vec![];
    let result = async {
        let held = async |reference: &str| -> Result<i64, BoxError> {
            let parked: Option<i64> = owner
                .query_one(
                    r#"SELECT send(user_id,id,$2,$2,email,
                '[{"email":"external@approval-outside.test"}]'::jsonb,'[]'::jsonb,'[]'::jsonb,
                'HoldReview',NULL,NULL,'Held content',NULL,100,FALSE,NULL)
                FROM mailboxes WHERE id=$1 AND user_id=$3"#,
                    &[&sender.mailbox, &reference, &sender.user],
                )
                .await?
                .get(0);
            assert!(parked.is_none());
            Ok(owner.query_one("SELECT id FROM approval_requests WHERE requester_user_id=$1 AND approver_ref=$2 AND status='pending' AND policy_id=$3",&[&sender.user,&reviewer.user,&policy]).await?.get(0))
        };
        let delivery = async || -> Result<(i64, i64, i32), BoxError> {
            let row=owner.query_one("SELECT (SELECT count(*) FROM messages WHERE mailbox_id=$1 AND message_id IN ('hold-approve','hold-deny')),
                (SELECT count(*) FROM outbound_queue_hot WHERE mailbox_id=$1 AND raw_ref IN ('hold-approve','hold-deny')),
                sending_sent_today FROM mailboxes WHERE id=$1",&[&sender.mailbox]).await?;
            Ok((row.get(0), row.get(1), row.get(2)))
        };
        let before = approval_admin::receipt_ids(&owner).await?;
        let id = held("hold-deny").await?;
        ids.push(id);
        let deny = decide(addr, reviewer.user, id, "deny").await?;
        deny.expect(200, &json!({"status":"denied"}))?;
        assert_state(&owner, id, "denied").await?;
        assert_eq!(delivery().await?, (0, 0, 0));
        assert_eq!(before, approval_admin::receipt_ids(&owner).await?);
        let id = held("hold-approve").await?;
        ids.push(id);
        let mut events = db.listen("approval_decided").await?;
        let block:i64=owner.query_one("INSERT INTO dlp_policies(domain_id,name,enabled,priority,action,keywords,applies_to_all) VALUES($1,'Held sender test',true,-10,'block',ARRAY['HoldReview'],true) RETURNING id",&[&sender.domain]).await?.get(0);
        let refused = decide(addr, reviewer.user, id, "approve").await?;
        owner
            .execute(
                "DELETE FROM dlp_policies WHERE id=$1 AND domain_id=$2",
                &[&block, &sender.domain],
            )
            .await?;
        assert_eq!(refused.status, 403);
        assert_eq!(refused.json()?["detail"], "message blocked by policy");
        assert_state(&owner, id, "pending").await?;
        assert_eq!(delivery().await?, (0, 0, 0));
        assert_eq!(before, approval_admin::receipt_ids(&owner).await?);
        assert!(events.drain(&owner).await?.is_empty());

        // Suppressing a marker simulates an affected-row count of zero. A
        // successful reducer status must still be rolled back in this case.
        let schema = format!("approval_marker_{}", sender.user);
        owner.batch_execute(&format!("CREATE SCHEMA {schema};
            CREATE FUNCTION {schema}.suppress() RETURNS trigger LANGUAGE plpgsql AS $f$
            BEGIN IF NEW.family='mail' AND NEW.command='external_send' THEN RETURN NULL; END IF; RETURN NEW; END;
            $f$;
            CREATE TRIGGER {schema} BEFORE INSERT ON rust_operation_receipts FOR EACH ROW EXECUTE FUNCTION {schema}.suppress();")).await?;
        let refused = decide(addr, reviewer.user, id, "approve").await;
        owner
            .batch_execute(&format!(
                "DROP TRIGGER {schema} ON rust_operation_receipts; DROP SCHEMA {schema} CASCADE"
            ))
            .await?;
        assert_eq!(refused?.status, 500);
        assert_state(&owner, id, "pending").await?;
        assert_eq!(delivery().await?, (0, 0, 0));
        assert_eq!(before, approval_admin::receipt_ids(&owner).await?);
        assert!(events.drain(&owner).await?.is_empty());
        decide(addr, reviewer.user, id, "approve")
            .await?
            .expect(200, &json!({"status":"applied"}))?;
        assert_eq!(
            decide(addr, reviewer.user, id, "approve").await?.status,
            409
        );
        receipts.push(receipt(&owner, &before, "external_send").await?);
        assert_state(&owner, id, "applied").await?;
        assert_eq!(delivery().await?, (1, 1, 1));
        assert_eq!(events.drain(&owner).await?.len(), 1);
        Ok::<_, BoxError>(())
    }.await;
    server.abort();
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='approval.mail_external'",
            &[&enabled],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM outbound_queue_hot WHERE mailbox_id=$1",
            &[&sender.mailbox],
        )
        .await?;
    cleanup(&owner, &ids, &receipts).await?;
    owner
        .execute("DELETE FROM approval_policies WHERE id=$1", &[&policy])
        .await?;
    common::remove_blob_account(&owner, &sender).await?;
    common::remove_blob_account(&owner, &reviewer).await?;
    result
}

pub async fn moderation() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("approval-moderation") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let member = fixture::account(&owner, "moderated-member").await?;
    let reviewer = fixture::account(&owner, "moderated-reviewer").await?;
    let full = fixture::account(&owner, "moderated-full").await?;
    owner
        .execute(
            "UPDATE mailboxes SET quota_bytes=used_bytes+1 WHERE id=$1",
            &[&full.mailbox],
        )
        .await?;
    owner
        .execute(
            "SELECT set_config('app.audit_hmac_key',$1,false)",
            &[&"22".repeat(32)],
        )
        .await?;
    let group_row=owner.query_one("INSERT INTO mailboxes(domain_id,email,display_name,type,is_primary)
        SELECT id,'review-group@'||name,'Review group','personal',false FROM domains WHERE id=$1 RETURNING id,email",&[&reviewer.domain]).await?;
    let mailbox: i64 = group_row.get(0);
    let email: String = group_row.get(1);
    let group:i64=owner.query_one("INSERT INTO distribution_groups(mailbox_id,moderated,allow_external_senders,moderator_mailbox_id) VALUES($1,true,true,$2) RETURNING id",&[&mailbox,&reviewer.mailbox]).await?.get(0);
    owner
        .execute(
            "INSERT INTO distribution_group_members(group_id,mailbox_id) VALUES($1,$2)",
            &[&group, &member.mailbox],
        )
        .await?;
    let mut ids = vec![];
    let mut receipts = vec![];
    let result = async {
        let mut created = db.listen("approval_created").await?;
        let mut decided = db.listen("approval_decided").await?;
        for (label, cut) in [
            ("deny", None),
            ("approve", None),
            ("race", None),
            ("approve", Some(CommitCut::BeforeCommit)),
            ("approve", Some(CommitCut::AfterCommit)),
        ] {
            let reference = format!("moderated-{}-{}", group, ids.len());
            let params=json!({"p_raw_ref":reference,"p_message_id":reference,"p_from_addr":"sender@outside.test",
                "p_from_name":"Sender","p_rcpt_addr":email,"p_to_addrs":[],"p_cc_addrs":[],"p_bcc_addrs":[],
                "p_subject":"Moderated subject","p_body_text":"Held content","p_size_bytes":100,
                "p_has_attachments":false,"p_spf_result":"pass","p_dkim_result":"pass","p_dmarc_result":"pass",
                "p_spam_score":3.7,"p_spam_headers":[],"p_is_external":true,"p_sender_display_name":"Sender",
                "p_is_name_spoof":false,"p_depth":0,"p_smime_status":"valid","p_smime_signer_email":"sender@outside.test",
                "p_smime_signer_cn":"Sender","p_smime_issuer_cn":"Test CA"}).to_string();
            let id: i64 = owner
                .query_one(
                    "SELECT group_moderation_hold($1,'sender@outside.test',$2,
                jsonb_build_object('mail_from','sender@outside.test','rcpt_to',$3::text),
                $4::text::jsonb||jsonb_build_object('p_sent_at',clock_timestamp()))",
                    &[&group, &reference, &email, &params],
                )
                .await?
                .get(0);
            ids.push(id);
            let notices = created.drain(&owner).await?;
            assert_eq!(notices.len(), 1);
            assert_eq!(
                serde_json::from_str::<Value>(&notices[0])?,
                json!({"consumer_type":"mail.group_moderation","request_id":id})
            );
            let notification = setjoin_approvals::notify::ApprovalNotify::new(
                db.worker_dsn().to_owned(),
                setjoin_approvals::email::LinkKey::derive(&[0x42; 32])?,
                "https://mail.test".into(),
            );
            notification.tick(&notices[0]).await?;
            let text: String = owner
                .query_one(
                    "SELECT body_text FROM messages WHERE mailbox_id=$1 AND raw_ref=$2",
                    &[
                        &reviewer.mailbox,
                        &format!("system:approval-notify:{id}:{}", reviewer.user),
                    ],
                )
                .await?
                .get(0);
            let approve = text
                .lines()
                .find_map(|line| line.strip_prefix("Approve: https://mail.test"))
                .ok_or("missing delivered approve action")?;
            let deny = text
                .lines()
                .find_map(|line| line.strip_prefix("Deny: https://mail.test"))
                .ok_or("missing delivered deny action")?;
            let (worker, proxy) = if let Some(point) = cut {
                let (dsn, task) = commit_cut_proxy(db.worker_dsn(), point).await;
                (dsn, Some(task))
            } else {
                (db.worker_dsn().to_owned(), None)
            };
            let (address, server) = approval_admin::serve_as(db.app_dsn(), &worker).await?;
            let click = async |address: SocketAddr,
                               link: &str,
                               method: &str|
                   -> Result<admin::Reply, BoxError> {
                admin::Reply::read(
                    common::send(
                        address,
                        hyper::Request::builder()
                            .method(method)
                            .uri(link)
                            .header("host", "mail.test")
                            .header("origin", "http://mail.test")
                            .header("x-request-id", admin::REQUEST)
                            .body(common::full(""))?,
                    )
                    .await,
                )
                .await
            };
            let link = if label == "approve" { approve } else { deny };
            let consent = click(address, link, "GET").await?;
            assert_eq!(consent.status, 200);
            assert!(std::str::from_utf8(&consent.bytes)?.contains("Moderate post"));
            assert_state(&owner, id, "pending").await?;
            let before = approval_admin::receipt_ids(&owner).await?;
            if label == "approve" && cut.is_none() {
                owner.execute("DELETE FROM distribution_group_members WHERE group_id=$1 AND mailbox_id=$2",
                    &[&group,&member.mailbox]).await?;
                for failed in [None, Some(full.mailbox)] {
                    if let Some(mailbox) = failed {
                        owner.execute("INSERT INTO distribution_group_members(group_id,mailbox_id) VALUES($1,$2)",
                            &[&group,&mailbox]).await?;
                    }
                    let api = decide(address, reviewer.user, id, "approve").await?;
                    assert_eq!(api.status, 503);
                    let problem = api.json()?;
                    assert_eq!(problem["code"], "BZ333");
                    assert_eq!(problem["retryable"], true);
                    assert_eq!(problem["detail"], "group delivery failed");
                    assert!(!api.headers.contains_key("x-operation-id"));
                    let rejected = click(address, approve, "POST").await?;
                    assert_eq!(rejected.status, 503);
                    assert!(std::str::from_utf8(&rejected.bytes)?.contains("Please try again"));
                    assert!(!rejected.headers.contains_key("x-operation-id"));
                    assert_state(&owner,id,"pending").await?;
                    owner.query_one("SELECT 1 FROM held_inbound_messages WHERE approval_request_id=$1 AND group_id=$2",
                        &[&id,&group]).await?;
                    assert!(decided.drain(&owner).await?.is_empty());
                    assert_eq!(approval_admin::receipt_ids(&owner).await?, before);
                }
                // Keep the over-quota member in the group for the successful retry.
                owner.execute("INSERT INTO distribution_group_members(group_id,mailbox_id) VALUES($1,$2)",
                    &[&group,&member.mailbox]).await?;
            }
            let (reply, approved) = if label == "race" {
                let (peer, second) = approval_admin::serve(&db).await?;
                let mut locker = db.connect().await?;
                let lock = locker.transaction().await?;
                lock.query_one(
                    "SELECT id FROM approval_requests WHERE id=$1 AND approver_ref=$2 FOR UPDATE",
                    &[&id, &reviewer.user],
                )
                .await?;
                let release = async {
                    for _ in 0..100 {
                        let waiting:i64=owner.query_one("SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()
                            AND wait_event_type='Lock' AND query LIKE 'SELECT r.subject FROM approval_requests r%'",&[]).await?.get(0);
                        if waiting == 2 {
                            lock.commit().await?;
                            return Ok::<_, BoxError>(());
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                    lock.rollback().await?;
                    Err("two reviewers did not reach the approval lock".into())
                };
                let (yes, no, released) = tokio::join!(
                    click(address, approve, "POST"),
                    click(peer, deny, "POST"),
                    release
                );
                second.abort();
                released?;
                let (yes, no) = (yes?, no?);
                assert_eq!((yes.status, no.status), (200, 200));
                let approved = std::str::from_utf8(&yes.bytes)?.contains("Decision recorded");
                let (winner, loser) = if approved { (yes, no) } else { (no, yes) };
                assert!(std::str::from_utf8(&loser.bytes)?.contains("no longer active"));
                (winner, approved)
            } else {
                (click(address, link, "POST").await?, label == "approve")
            };
            if let Some(handle) = proxy {
                assert_eq!(
                    Some(tokio::time::timeout(std::time::Duration::from_secs(3), handle).await???),
                    cut
                );
                assert_eq!(reply.status, 503);
                assert!(!std::str::from_utf8(&reply.bytes)?.contains(link));
                assert!(reply.headers.contains_key("x-operation-id"));
            } else {
                assert_eq!(reply.status, 200);
                assert!(std::str::from_utf8(&reply.bytes)?.contains("Decision recorded"));
                assert!(!reply.headers.contains_key("x-operation-id"));
                let opposite =
                    click(address, if approved { deny } else { approve }, "POST").await?;
                assert_eq!(opposite.status, 200);
                assert!(std::str::from_utf8(&opposite.bytes)?.contains("no longer active"));
            }
            server.abort();
            let committed = cut != Some(CommitCut::BeforeCommit);
            let delivery = committed && approved;
            assert_state(
                &owner,
                id,
                if delivery {
                    "applied"
                } else if committed {
                    "denied"
                } else {
                    "pending"
                },
            )
            .await?;
            let held=owner.query("SELECT 1 FROM held_inbound_messages WHERE group_id=$1 AND approval_request_id=$2",&[&group,&id]).await?;
            assert_eq!(held.len(), usize::from(!committed));
            let arrivals=owner.query("SELECT dmarc_result,smime_status,smime_signer_email FROM messages WHERE mailbox_id=$1 AND raw_ref=$2",&[&member.mailbox,&reference]).await?;
            assert_eq!(arrivals.len(), usize::from(delivery));
            assert!(owner.query("SELECT 1 FROM messages WHERE mailbox_id=$1 AND raw_ref=$2",
                &[&full.mailbox,&reference]).await?.is_empty());
            if delivery {
                let marker = receipt(&owner, &before, "group_moderation").await?;
                if cut.is_some() {
                    assert_eq!(reply.headers["x-operation-id"].to_str()?, marker)
                }
                receipts.push(marker);
                assert_eq!(arrivals[0].get::<_, String>(0), "pass");
                assert_eq!(arrivals[0].get::<_, String>(1), "valid");
                assert_eq!(arrivals[0].get::<_, String>(2), "sender@outside.test");
            } else {
                assert_eq!(approval_admin::receipt_ids(&owner).await?, before);
            }
            assert_eq!(decided.drain(&owner).await?.len(), usize::from(committed));
        }
        Ok::<_, BoxError>(())
    }.await;
    owner
        .execute(
            "DELETE FROM held_inbound_messages WHERE group_id=$1",
            &[&group],
        )
        .await?;
    cleanup(&owner, &ids, &receipts).await?;
    owner
        .execute(
            "DELETE FROM distribution_group_members WHERE group_id=$1",
            &[&group],
        )
        .await?;
    owner
        .execute("DELETE FROM distribution_groups WHERE id=$1", &[&group])
        .await?;
    owner
        .execute("DELETE FROM mailboxes WHERE id=$1", &[&mailbox])
        .await?;
    common::remove_blob_account(&owner, &full).await?;
    common::remove_blob_account(&owner, &member).await?;
    common::remove_blob_account(&owner, &reviewer).await?;
    result
}
