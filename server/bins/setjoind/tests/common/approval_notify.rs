//! Verify a committed approval_created event through the notification listener.
use super::{admin_cases as admin, BoxError};
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture, harness::Db};
pub async fn run() -> Result<(), BoxError> {
    run_case("success").await
}
pub async fn run_case(kind: &str) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("approval-notify") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "appr1-notify-requester").await?;
    let b = fixture::account(&owner, "appr1-notify-approver").await?;
    owner
        .execute(
            "UPDATE domains SET name='fixture-appr1-notify.test' WHERE id=$1",
            &[&b.domain],
        )
        .await?;
    owner.execute("UPDATE users SET email='approver@fixture-appr1-notify.test',username='approver@fixture-appr1-notify.test' WHERE id=$1",&[&b.user]).await?;
    owner
        .execute(
            "UPDATE mailboxes SET email='approver@fixture-appr1-notify.test' WHERE id=$1",
            &[&b.mailbox],
        )
        .await?;
    let id:i64=owner.query_one("INSERT INTO approval_requests(consumer_type,requester_user_id,subject,payload,approver_kind,approver_ref,created_at,expires_at,domain_id) VALUES('mail.external_send',$1,'Message <notify>','{}','user',$2,'2026-10-01T12:00:00Z','2099-11-01T12:00:00Z',$3) RETURNING id",&[&a.user,&b.user,&a.domain]).await?.get(0);
    let role = if kind == "role-group" {
        let group: i64 = owner
            .query_one(
                "INSERT INTO admin_role_groups(name,permissions) VALUES($1,'{}') RETURNING id",
                &[&format!("appr1-notify-{}", b.user)],
            )
            .await?
            .get(0);
        owner.execute("INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,expires_at) VALUES($1,$3,$1,now()-interval '1 hour'),($2,$3,$1,NULL)",&[&a.user,&b.user,&group]).await?;
        owner.execute("UPDATE approval_requests SET approver_kind='role_group',approver_ref=$2 WHERE id=$1",&[&id,&group]).await?;
        Some(group)
    } else {
        None
    };
    if kind == "fractional-expiry" {
        owner.execute("UPDATE approval_requests SET expires_at=expires_at+interval '0.875 seconds' WHERE id=$1",&[&id]).await?;
    }
    if kind == "expired" {
        owner.execute("UPDATE approval_requests SET created_at=now()-interval '2 days', expires_at=now()-interval '1 day' WHERE id=$1",&[&id]).await?;
    } else if kind == "resolved" {
        owner.execute("UPDATE approval_requests SET status='denied',decided_at=now(),decided_by_user_id=$2 WHERE id=$1",&[&id,&b.user]).await?;
    } else if kind == "account-disabled" {
        owner
            .execute("UPDATE users SET enabled=false WHERE id=$1", &[&b.user])
            .await?;
    } else if kind == "self" {
        owner
            .execute(
                "UPDATE approval_requests SET requester_user_id=$2 WHERE id=$1",
                &[&id, &b.user],
            )
            .await?;
    } else if kind == "mailbox-disabled" {
        owner
            .execute(
                "UPDATE mailboxes SET enabled=false WHERE id=$1",
                &[&b.mailbox],
            )
            .await?;
    }
    let result = async {
        let window = admin::Window::open(&db, &owner).await?;
        let sender_before = state(&owner, a.mailbox).await?;
        let before = state(&owner, b.mailbox).await?;
        let expected_modseq = before["email"].as_i64().unwrap_or(0) + 2;
        let payload = if kind == "folded-rbac" {
            json!({"request_id":id,"CONSUMER_TYPE":"rbac.jit_activation"}).to_string()
        } else if kind == "malformed" {
            "bad".into()
        } else {
            json!({"request_id":id,"consumer_type":match kind {"rbac"=>"rbac.jit_activation","mismatched"=>"drive.share","guest"=>"guest.invite",_=>"mail.external_send"}}).to_string()
        };
        let skipped = matches!(
            kind,
            "off"
                | "rbac"
                | "malformed"
                | "folded-rbac"
                | "mismatched"
                | "expired"
                | "resolved"
                | "account-disabled"
                | "mailbox-disabled"
                | "self"
                | "guest"
        );
        let mut task = None;
        if kind != "off" {
            let direct = format!(
                "{}{}application_name=fixture-appr1-approval-listener",
                db.direct,
                if db.direct.contains('?') { "&" } else { "?" }
            );
            let worker = setjoin_approvals::notify::ApprovalNotify::new(
                db.worker
                    .clone()
                    .ok_or("approval delivery requires DB_WORKER_DSN")?,
                setjoin_approvals::email::LinkKey::derive(&[0x42; 32])?,
                "https://mail.test".into(),
            );
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let handle = tokio::spawn(worker.run_until(direct, async move {
                let _ = stopped.await;
            }));
            task = Some((stop, handle));
            let mut ready = false;
            for _ in 0..100 {
                ready=owner.query_one("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND application_name='fixture-appr1-approval-listener' AND query LIKE 'LISTEN%')",&[]).await?.get(0);
                if ready {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            if !ready {
                return Err("approval listener did not become ready".into());
            }
        }
        let mut created = db.listen("approval_created").await?;
        owner
            .execute("SELECT app_notify('approval_created',$1)", &[&payload])
            .await?;
        assert_eq!(created.drain(&owner).await?, [payload]);
        let raw_ref = format!("system:approval-notify:{id}:{}", b.user);
        let mut rows = vec![];
        for attempt in 0..100 {
            rows = owner
                .query(
                    "SELECT id,to_jsonb(m)::text FROM messages m WHERE mailbox_id=$1 AND raw_ref=$2",
                    &[&b.mailbox, &raw_ref],
                )
                .await?;
            if !rows.is_empty() || (skipped && attempt >= 5) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        if let Some((stop, handle)) = task {
            let _ = stop.send(());
            tokio::time::timeout(std::time::Duration::from_secs(3), handle).await??;
        }

        if rows.len() != usize::from(!skipped) {
            return Err("incorrect notification count".into());
        }
        let mut expected = before;
        if let Some(row) = rows.first() {
            let message: Value = serde_json::from_str(&row.get::<_, String>(1))?;
            let object = row.get::<_, i64>(0);
            let message_id = message["message_id"].as_str().ok_or("message id")?;
            let start = format!("approval-{id}-{}-", b.user);
            let nonce = message_id
                .strip_prefix(&start)
                .and_then(|s| s.strip_suffix("@setjoin"))
                .ok_or("notification message id")?
                .parse::<u128>()?;
            if nonce == 0 || object <= 0 {
                return Err("notification identity".into());
            }
            let link = |verdict| {
                format!(
                    "https://mail.test/approvals/email/{}",
                    super::approvals::sign_email(
                        id,
                        b.user,
                        verdict,
                        4097217600,
                        if matches!(kind, "role-group" | "fractional-expiry") {
                            2
                        } else {
                            1
                        }
                    )
                )
            };
            let text=format!("You have an approval request pending action.\n\nRequest: Message <notify>\n\nApprove: {}\n\nDeny: {}\n\nThis link expires at Sun, 01 Nov 2099 12:00:00 UTC.",link("approve"),link("deny"));
            let html = message["body_html"].as_str().ok_or("missing HTML")?;
            check_notification(html, &link("approve"), &link("deny"))?;
            let mut wanted = json!({"id":object,"raw_ref":raw_ref,"mailbox_id":b.mailbox,"folder_id":b.inbox,"thread_id":message_id,"message_id":message_id,
              "sent_at":window.timestamp(&message["sent_at"]).await?,"received_at":window.timestamp(&message["received_at"]).await?,
              "from_addr":"noreply@fixture-appr1-notify.test","from_name":"SetJoin Approvals","to_addrs":[{"email":"approver@fixture-appr1-notify.test","name":""}],
              "bcc_addrs":[],"cc_addrs":[],"categories":[],"subject":"Approval required: Message <notify>","body_text":text,"body_html":html,"size_bytes":text.len()+html.len(),
              "in_reply_to":"","references_hdr":"","imap_uid":3,"imap_modseq":expected_modseq,"is_first_time":true,"priority":0,
              "dkim_result":"none","dmarc_result":"none","spf_result":"none","spam_headers":{},"spam_score":0});
            for k in [
                "is_answered",
                "is_deleted",
                "is_draft",
                "is_external",
                "is_flagged",
                "is_name_spoof",
                "is_read",
                "delivery_receipt_requested",
                "has_attachments",
                "held",
                "read_receipt_requested",
            ] {
                wanted[k] = json!(false);
            }
            for k in [
                "reply_parent_id",
                "reply_parent_received_at",
                "submission_handed_off",
                "imap_append_message_id",
                "imap_internal_date",
                "imap_internal_zone",
                "sender_addr",
                "crypto_type",
                "deleted_at",
                "dkim_domain",
                "dkim_selector",
                "flag_due_at",
                "flag_reminder_at",
                "list_id",
                "list_unsubscribe",
                "pinned_at",
                "reply_to",
                "scheduled_at",
                "sender_display_name",
                "sensitivity",
                "smime_issuer_cn",
                "smime_signer_cn",
                "smime_signer_email",
                "smime_status",
                "vote_options",
                "vote_response",
            ] {
                wanted[k] = Value::Null;
            }
            for k in ["body_tsv", "subject_tsv", "from_tsv"] {
                if message[k].as_str().is_none_or(str::is_empty) {
                    return Err(format!("missing {k}").into());
                }
                wanted[k] = message[k].clone();
            }
            check::same("delivered notice", &wanted, &message)?;
            for k in ["email", "tag"] {
                expected[k] = json!(expected[k].as_i64().ok_or("mailbox state")? + 1);
            }
            let inbox = check::row_mut(&mut expected["tags"], "name", &json!("Inbox"))?;
            for k in ["total", "unread"] {
                inbox[k] = json!(inbox[k].as_i64().ok_or("inbox count")? + 1);
            }
            expected["journal"] =
                json!([{"datatype":"email","op":"created","state_seq":expected["email"]}]);
        }
        check::same("notice state", &expected, &state(&owner, b.mailbox).await?)?;
        check::same(
            "requester state",
            &sender_before,
            &state(&owner, a.mailbox).await?,
        )?;
        window.collect().await?.verify(&[], &[])?;
        if matches!(kind, "success" | "role-group") {
            let delivered: Value = serde_json::from_str(rows[0].get(1))?;
            let link = delivered["body_text"]
                .as_str()
                .and_then(|s| {
                    s.lines()
                        .find_map(|s| s.strip_prefix("Deny: https://mail.test"))
                })
                .ok_or("missing action link")?;
            let receipts = super::approval_admin::receipt_ids(&owner).await?;
            let (address, server) = super::approval_admin::serve(&db).await?;
            let open = async |method: &str| -> Result<admin::Reply, BoxError> {
                admin::Reply::read(
                    super::send(
                        address,
                        hyper::Request::builder()
                            .method(method)
                            .uri(link)
                            .header("host", "mail.test")
                            .header("origin", "http://mail.test")
                            .header("x-request-id", admin::REQUEST)
                            .body(super::full(""))?,
                    )
                    .await,
                )
                .await
            };
            let get = open("GET").await?;
            assert_eq!(get.status, 200);
            assert!(std::str::from_utf8(&get.bytes)?.contains("Message &lt;notify&gt;"));
            if let Some(group) = role {
                owner.execute("UPDATE admin_role_assignments SET expires_at=clock_timestamp() WHERE role_group_id=$1 AND user_id=$2",&[&group,&b.user]).await?;
            }
            let mut decided = db.listen("approval_decided").await?;
            let decision = admin::Window::open(&db, &owner).await?;
            for attempt in 0..2 {
                let reply = open("POST").await?;
                assert_eq!(reply.status, 200);
                let page = std::str::from_utf8(&reply.bytes)?;
                let inactive = role.is_some() || attempt > 0;
                assert_eq!(page.contains("no longer active"), inactive);
                assert_eq!(page.contains("Decision recorded"), !inactive);
            }
            server.abort();
            let decision = decision.collect().await?;
            let events = decided.drain(&owner).await?;
            let status = owner
                .query_one(
                    "SELECT status,revision FROM approval_requests WHERE id=$1",
                    &[&id],
                )
                .await?;
            assert_eq!(status.get::<_, i64>(1), 2);
            if role.is_some() {
                decision.verify(&[], &[])?;
                assert!(events.is_empty());
                assert_eq!(status.get::<_, String>(0), "pending");
            } else {
                assert_eq!(status.get::<_, String>(0), "denied");
                decision.verify(
                    &[admin::audit(
                        b.user,
                        "approval_denied",
                        "approval_request",
                        id,
                    )],
                    &[],
                )?;
                assert_eq!(events.len(), 1);
                assert_eq!(
                    serde_json::from_str::<Value>(&events[0])?,
                    json!({"request_id":id,"status":"denied"})
                );
            }
            assert_eq!(receipts, super::approval_admin::receipt_ids(&owner).await?);
        }
        Ok::<_, BoxError>(())
    }.await;
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE target_type='approval_request' AND target_id={id}; COMMIT;")).await?;
    owner
        .execute("DELETE FROM approval_requests WHERE id=$1", &[&id])
        .await?;
    if let Some(role) = role {
        owner.execute("UPDATE admin_role_assignments SET expires_at=now()-interval '1 hour' WHERE role_group_id=$1",&[&role]).await?;
        owner
            .execute(
                "DELETE FROM admin_role_assignments WHERE role_group_id=$1",
                &[&role],
            )
            .await?;
        owner
            .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
            .await?;
    }
    super::remove_blob_account(&owner, &a).await?;
    super::remove_blob_account(&owner, &b).await?;
    result
}
async fn state(c: &tokio_postgres::Client, mailbox: i64) -> Result<Value, BoxError> {
    let r=c.query_one("SELECT jsonb_build_object('email',jmap_email_state,'tag',jmap_tag_state,'thread',jmap_thread_state,'mailbox',jmap_mailbox_state,'journal',(SELECT jsonb_agg(jsonb_build_object('datatype',datatype,'state_seq',state_seq,'op',op) ORDER BY datatype,state_seq) FROM jmap_changes_journal WHERE mailbox_id=$1),'tags',(SELECT jsonb_agg(jsonb_build_object('name',name,'total',total_count,'unread',unread_count) ORDER BY name) FROM tags WHERE mailbox_id=$1))::text FROM mailboxes WHERE id=$1",&[&mailbox]).await?;
    Ok(serde_json::from_str(&r.get::<_, String>(0))?)
}

pub fn check_notification(html: &str, approve: &str, deny: &str) -> Result<(), BoxError> {
    if html.matches("https://mail.test/approvals/email/").count() != 2
        || !html.contains("Message &lt;notify&gt;")
        || !html.contains("Sun, 01 Nov 2099 12:00:00 UTC")
    {
        return Err("approval message contents".into());
    }
    let document = scraper::Html::parse_document(html);
    let selector = scraper::Selector::parse("a").map_err(|_| "invalid link selector")?;
    let mut links = document.select(&selector);
    for (label, url) in [("Approve", approve), ("Deny", deny)] {
        let link = links.next().ok_or("missing approval action")?;
        if link.text().collect::<String>().trim() != label || link.value().attr("href") != Some(url)
        {
            return Err("approval action has the wrong label or destination".into());
        }
    }
    if links.next().is_some() {
        return Err("extra approval action".into());
    }
    Ok(())
}
