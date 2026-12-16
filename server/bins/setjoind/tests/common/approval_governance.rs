//! Live policy permissions, strict input handling and request visibility.
use crate::common::{self, admin_cases as admin, approval_admin, BoxError};
use serde_json::json;
use setjoin_conformance::{fixture, harness::Db};
use std::net::SocketAddr;
use tokio_postgres::Client;

const POLICIES: &str = "/api/admin/approval-policies";
const REORDER: &str = "/api/admin/approval-policies/reorder";
const AUDIT: &str = "/api/admin/approval-requests/audit";
const CREATE: &str = r#"{"name":"Review","consumerType":"mail.external_send","conditions":{"external":true},"approverSpec":{"kind":"manager","fallback":[{"kind":"named","user_id":1}]}}"#;

async fn call(
    addr: SocketAddr,
    user: i64,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<admin::Reply, BoxError> {
    let response = common::send(
        addr,
        hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("x-request-id", admin::REQUEST)
            .header(
                "authorization",
                format!("Bearer {}", approval_admin::admin_token(user)),
            )
            .header("content-type", "application/json")
            .body(common::full(body.to_vec()))?,
    )
    .await;
    let reply = admin::Reply::read(response).await?;
    assert!(!reply.headers.contains_key("x-operation-id"));
    Ok(reply)
}

async fn grant(owner: &Client, user: i64) -> Result<i64, BoxError> {
    let role:i64=owner.query_one("INSERT INTO admin_role_groups(name,permissions) VALUES($1,ARRAY['approvals.manage']) RETURNING id",&[&format!("approval-authority-{user}")]).await?.get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&user, &role],
        )
        .await?;
    Ok(role)
}

async fn revoke(owner: &Client, user: i64, role: i64) -> Result<(), BoxError> {
    owner.execute("UPDATE admin_role_assignments SET expires_at=clock_timestamp() WHERE role_group_id=$1 AND user_id=$2",&[&role,&user]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=$1 AND user_id=$2",
            &[&role, &user],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
        .await?;
    Ok(())
}

async fn state(owner: &Client) -> Result<String, BoxError> {
    Ok(owner.query_one("SELECT jsonb_build_array(
        (SELECT jsonb_agg(to_jsonb(p) ORDER BY p.id) FROM approval_policies p),
        (SELECT jsonb_agg(to_jsonb(g) ORDER BY g.consumer_type) FROM approval_policy_generations g))::text",&[]).await?.get(0))
}

pub async fn check_policy_inputs() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("approval-policy-input") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let actor = fixture::account(&owner, "approval-policy-input").await?;
    let role = grant(&owner, actor.user).await?;
    let ids=owner.query(r#"INSERT INTO approval_policies(consumer_type,name,priority,enabled,conditions,approver_spec)
            VALUES('mail.external_send','Review',1,true,'{}','{"kind":"default_admin"}'),
                  ('mail.external_send','Disabled',2,false,'{}','{"kind":"default_admin"}'),
                  ('guest.invite','Invitations',1,true,'{}','{"kind":"default_admin"}'),
                  ('identity.transition','Protected',10,false,'{}','{"kind":"default_admin"}')
            RETURNING id"#,&[]).await?.into_iter().map(|row|row.get::<_,i64>(0)).collect::<Vec<_>>();
    let first = ids[0];
    let path = format!("{POLICIES}/{first}");
    let target:i64=owner.query_one("INSERT INTO approval_requests(consumer_type,requester_user_id,subject,payload,policy_id,approver_kind,approver_ref,expires_at,domain_id) VALUES('mail.external_send',$1,'Linked policy','{}',$2,'user',$1,now()+interval '1 day',$3) RETURNING id",&[&actor.user,&first,&actor.domain]).await?.get(0);
    let (addr, server) = approval_admin::serve(&db).await?;
    let result = async {
        let window = admin::Window::open(&db, &owner).await?;
        let before = state(&owner).await?;
        let receipts = approval_admin::receipt_ids(&owner).await?;
        let mut changed = db.listen("approval_policy_changed").await?;
        let all = call(addr, actor.user, "GET", POLICIES, b"").await?;
        assert_eq!(all.status, 200);
        let listed = all.json()?;
        let listed = listed.as_array().ok_or("policy list")?;
        for id in &ids[..3] {
            assert!(listed.iter().any(|entry| entry["id"] == *id))
        }
        assert!(listed.iter().all(|entry| matches!(
            entry["consumerType"].as_str(),
            Some(
                "mail.external_send"
                    | "mail.group_moderation"
                    | "rbac.jit_activation"
                    | "drive.export"
                    | "drive.share"
                    | "guest.invite"
            )
        )));
        for body in [
            CREATE.replace(r#""name":"Review""#, r#""name":"  ""#),
            CREATE.replace(
                r#""external":true"#,
                r#""external":true,"\u0065xternal":false"#,
            ),
            CREATE.replace(r#""external":true"#, r#""external":null"#),
            CREATE.replace(r#""external":true"#, r#""recipient_domain":""#),
            CREATE.replace(r#""external":true"#, r#""space_id":2"#),
            CREATE.replace(r#""external":true"#, r#""unknown":true"#),
            CREATE.replace(r#""user_id":1"#, r#""user_id":1,"\u0075ser_id":2"#),
            CREATE.replace(r#""user_id":1"#, r#""user_id":1,"extra":false"#),
            CREATE.replace(r#""user_id":1"#, r#""user_id":null"#),
            CREATE.replace(r#""user_id":1"#, r#""user_id":0"#),
            CREATE.replace(r#""user_id":1"#, r#""user_id":1.0"#),
            CREATE.replace(r#""user_id":1"#, r#""user_id":1e0"#),
            CREATE.replace("mail.external_send", "identity.transition"),
            CREATE.replace("mail.external_send", "drive.access"),
            CREATE.replace("mail.external_send", "mailbox.purge"),
            CREATE.replace("mail.external_send", "system_upgrade"),
            CREATE.replace("mail.external_send", "hr.leave"),
            CREATE.replace("mail.external_send", "hr.expense"),
            CREATE
                .replace("mail.external_send", "drive.share")
                .replace(r#""external":true"#, "")
                .replace(r#""kind":"named","user_id":1"#, r#""kind":"skip""#),
        ] {
            assert_eq!(
                call(addr, actor.user, "POST", POLICIES, body.as_bytes())
                    .await?
                    .status,
                400
            );
        }
        assert_eq!(
            call(addr, actor.user, "POST", POLICIES, b"{\"name\":\"\xff\"}")
                .await?
                .status,
            400
        );
        for body in [
            "{}",
            r#"{"name":null}"#,
            r#"{"name":" "}"#,
            r#"{"enabled":null}"#,
            r#"{"requiresApproval":null}"#,
            r#"{"approverSpec":null}"#,
            r#"{"conditions":null}"#,
            r#"{"conditions":{"space_id":123}}"#,
            r#"{"priority":2}"#,
            r#"{"id":1}"#,
            r#"{"consumerType":"guest.invite"}"#,
            r#"{"approverSpec":{"kind":"skip"}}"#,
            r#"{"approverSpec":{"kind":"role_group","role_group_id":-2}}"#,
        ] {
            assert_eq!(
                call(addr, actor.user, "PUT", &path, body.as_bytes())
                    .await?
                    .status,
                400
            );
        }
        for order in [
            json!([]),
            json!([first]),
            json!([first, first]),
            json!([first, 0]),
            json!([first, null]),
            json!([first, ids[2]]),
            json!([first, ids[1], ids[2]]),
            json!([first, ids[3] + 100_000]),
        ] {
            let body = json!({"consumerType":"mail.external_send","orderedIds":order}).to_string();
            assert_eq!(
                call(addr, actor.user, "POST", REORDER, body.as_bytes())
                    .await?
                    .status,
                400
            );
        }
        assert_eq!(
            call(addr, actor.user, "DELETE", &path, b"{}").await?.status,
            400
        );
        assert_eq!(
            call(addr, actor.user, "DELETE", &path, b"").await?.status,
            409
        );
        assert_eq!(
            call(
                addr,
                actor.user,
                "DELETE",
                &format!("{POLICIES}/{}", ids[3]),
                b""
            )
            .await?
            .status,
            404
        );
        assert_eq!(state(&owner).await?, before);
        assert_eq!(approval_admin::receipt_ids(&owner).await?, receipts);
        window.collect().await?.verify(&[], &[])?;
        assert!(changed.drain(&owner).await?.is_empty());
        Ok::<_, BoxError>(())
    }
    .await;
    server.abort();
    owner
        .execute("DELETE FROM approval_requests WHERE id=$1", &[&target])
        .await?;
    owner
        .execute("DELETE FROM approval_policies WHERE id=ANY($1)", &[&ids])
        .await?;
    revoke(&owner, actor.user, role).await?;
    common::remove_blob_account(&owner, &actor).await?;
    result
}

pub async fn check_permissions() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("approval-authority") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let actor = fixture::account(&owner, "approval-admin").await?;
    let other = fixture::account(&owner, "approval-other").await?;
    let role = grant(&owner, actor.user).await?;
    let unrelated = grant_unrelated(&owner, actor.user).await?;
    let mut ids = vec![];
    for (kind, domain) in [
        ("guest.invite", actor.domain),
        ("guest.invite", other.domain),
        ("identity.transition", other.domain),
        ("mailbox.purge", other.domain),
    ] {
        let id:i64=owner.query_one("INSERT INTO approval_requests(consumer_type,requester_user_id,subject,payload,approver_kind,approver_ref,expires_at,domain_id)
            VALUES($1,$2,$1,'{}','user',$3,now()+interval '1 day',$4) RETURNING id",&[&kind,&other.user,&actor.user,&domain]).await?.get(0);
        ids.push(id);
    }
    let (addr, server) = approval_admin::serve(&db).await?;
    let mut audits = vec![];
    let result = async {
        let receipts = approval_admin::receipt_ids(&owner).await?;
        let before = state(&owner).await?;
        let mut changed = db.listen("approval_policy_changed").await?;
        let mut decided = db.listen("approval_decided").await?;
        let queue = call(addr, actor.user, "GET", "/api/me/approvals", b"")
            .await?
            .json()?;
        let pending = queue["pendingForMe"].as_array().ok_or("pendingForMe")?;
        assert_eq!(pending.len(), 2);
        assert!(pending
            .iter()
            .all(|entry| entry["consumerType"] == "guest.invite"));
        for id in &ids[2..] {
            let review = call(
                addr,
                actor.user,
                "POST",
                &format!("/api/me/approvals/{id}/decide"),
                br#"{"decision":"deny"}"#,
            )
            .await?;
            assert_eq!(review.status, 404);
            let cancel = call(
                addr,
                other.user,
                "POST",
                &format!("/api/me/approvals/{id}/cancel"),
                b"",
            )
            .await?;
            assert_eq!(cancel.status, 404);
        }
        let attempt = async || -> Result<i64, BoxError> {
            let window = admin::Window::open(&db, &owner).await?;
            let reply = call(addr, actor.user, "POST", POLICIES, CREATE.as_bytes()).await?;
            assert_eq!(reply.status, 403);
            let window = window.collect().await?;
            window.verify(
                &[admin::denied(
                    "/admin/approval-policies",
                    "approvals.manage",
                )],
                &[],
            )?;
            Ok(window.audits[0]["id"].as_i64().ok_or("denial audit")?)
        };
        owner.execute("UPDATE admin_role_assignments SET domain_override=$1 WHERE role_group_id=$2 AND user_id=$3",&[&actor.domain,&role,&actor.user]).await?;
        let audit = call(addr, actor.user, "GET", AUDIT, b"").await?;
        assert_eq!(audit.status, 200);
        let rows = audit.json()?;
        let rows = rows.as_array().ok_or("audit list")?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], ids[0]);
        audits.push(attempt().await?);
        for scope in ["ou", "set"] {
            owner.execute("UPDATE admin_role_assignments SET domain_override=NULL,scope_type=$1,scope_id=88 WHERE role_group_id=$2 AND user_id=$3",&[&scope,&role,&actor.user]).await?;
            audits.push(attempt().await?);
        }
        owner.execute("UPDATE admin_role_assignments SET scope_type=NULL,scope_id=NULL WHERE role_group_id=$1 AND user_id=$2",&[&role,&actor.user]).await?;
        owner
            .execute(
                "UPDATE admin_role_groups SET permissions=ARRAY['approvals.view'] WHERE id=$1",
                &[&role],
            )
            .await?;
        audits.push(attempt().await?);
        owner
            .execute(
                "UPDATE admin_role_groups SET permissions=ARRAY['approvals.manage'] WHERE id=$1",
                &[&role],
            )
            .await?;
        owner.execute("UPDATE admin_role_assignments SET expires_at=clock_timestamp() WHERE role_group_id=$1 AND user_id=$2",&[&role,&actor.user]).await?;
        audits.push(attempt().await?);
        assert_eq!(state(&owner).await?, before);
        assert_eq!(approval_admin::receipt_ids(&owner).await?, receipts);
        assert!(changed.drain(&owner).await?.is_empty());
        assert!(decided.drain(&owner).await?.is_empty());
        assert_eq!(owner.query("SELECT id FROM approval_requests WHERE id=ANY($1) AND status='pending' AND revision=1",&[&ids]).await?.len(),ids.len());
        Ok::<_, BoxError>(())
    }.await;
    server.abort();
    owner
        .batch_execute("BEGIN;SET LOCAL session_replication_role=replica")
        .await?;
    owner
        .execute(
            "DELETE FROM admin_audit_log WHERE id=ANY($1) AND action='console.denied'",
            &[&audits],
        )
        .await?;
    owner.batch_execute("COMMIT").await?;
    owner
        .execute("DELETE FROM approval_requests WHERE id=ANY($1)", &[&ids])
        .await?;
    revoke(&owner, actor.user, role).await?;
    revoke(&owner, actor.user, unrelated).await?;
    common::remove_blob_account(&owner, &actor).await?;
    common::remove_blob_account(&owner, &other).await?;
    result
}

async fn grant_unrelated(owner: &Client, user: i64) -> Result<i64, BoxError> {
    let role:i64=owner.query_one("INSERT INTO admin_role_groups(name,permissions) VALUES($1,ARRAY['users.read']) RETURNING id",&[&format!("unrelated-{user}")]).await?.get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&user, &role],
        )
        .await?;
    Ok(role)
}
