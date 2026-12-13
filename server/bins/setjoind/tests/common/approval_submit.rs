//! HR submission through the same user approval handler.
use super::{admin_cases as admin, full, send, BoxError};
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture, harness::Db};
pub async fn run(kind: &str) -> Result<(), BoxError> {
    let kind = kind.strip_suffix("-qualified").unwrap_or(kind);
    let Some(db) = Db::for_case("approval-submit") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "appr1-hr-requester").await?;
    let b = fixture::account(&owner, "appr1-hr-approver").await?;
    let role:i64=owner.query_one("INSERT INTO admin_role_groups(name,permissions) VALUES($1,ARRAY['approvals.manage']) RETURNING id",&[&format!("appr1-hr-{}",a.user)]).await?.get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&a.user, &role],
        )
        .await?;
    let policy:i64=owner.query_one("INSERT INTO approval_policies(consumer_type,name,enabled,priority,conditions,requires_approval,approver_spec) VALUES('hr.leave',$1,true,1,'{}',true,$2::text::jsonb) RETURNING id",&[&format!("appr1-hr-{}",a.user),&json!({"kind":"named","user_id":b.user}).to_string()]).await?.get(0);
    let toggle: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='approval.hr_leave'",
            &[],
        )
        .await?
        .get(0);
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=true WHERE key='approval.hr_leave'",
            &[],
        )
        .await?;
    let receipts = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F10'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();
    let caller = if kind == "foreign" { &b } else { &a };
    let body = if kind == "invalid" {
        r#"{"kind":"hr.leave","form":{}}"#.to_string()
    } else {
        json!({"kind":"hr.leave","form":{"leave_type":"annual","start_date":"2026-11-01","end_date":"2026-11-02","days":2,"reason":"Trip <two>"}}).to_string()
    };
    let body = if kind == "claimed-identity" {
        let mut input: Value = serde_json::from_str(&body)?;
        input["requester_user_id"] = json!(b.user);
        input.to_string()
    } else {
        body
    };
    let mut request_ids: Vec<i64> = vec![];
    let mut audit_ids: Vec<i64> = vec![];
    let result=async{

        let (addr, server) = super::approval_admin::serve(&db).await?;
        let mut expected = vec![];
        for _ in 0..=usize::from(kind == "repeat") {
            let mut listener = db.listen("approval_created").await?;
            let window = admin::Window::open(&db, &owner).await?;
            let response = send(
                addr,
                hyper::Request::post("/api/me/approvals/hr")
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header(
                        "authorization",
                        format!("Bearer {}", super::recovery_token(caller.user)),
                    )
                    .header("x-request-id", admin::REQUEST)
                    .body(full(body.clone()))?,
            )
            .await;

            let reply = admin::Reply::read(response).await?;
            let window = window.collect().await?;
            let mut actual = vec![];
            for row in owner.query("SELECT to_jsonb(r)::text,expires_at>created_at FROM approval_requests r WHERE requester_user_id=ANY($1) ORDER BY id",&[&vec![a.user,b.user]]).await?{
              if !row.get::<_,bool>(1){return Err("invalid approval expiry".into());}
              actual.push(serde_json::from_str::<Value>(&row.get::<_,String>(0))?);
          }
            let mut events = vec![];
            for payload in listener.drain(&owner).await? {
                events.push(serde_json::from_str::<Value>(&payload)?);
            }
            let mut notices = vec![];
            let mut audits = vec![];
            if kind=="claimed-identity"{
                reply.problem(&check::problem(400,"/me/approvals/hr","invalid JSON"))?;
            }else if kind == "invalid" {
                reply.problem(&admin::reducer(
                    400,
                    "/me/approvals/hr",
                    "BZ124",
                    "invalid leave_type",
                ))?;
            } else {
                let id = reply.json()?["id"]
                    .as_i64()
                    .filter(|id| *id > 0 && !request_ids.contains(id))
                    .ok_or("new approval id")?;
                request_ids.push(id);
                reply.expect(201, &json!({"id":id}))?;
                let saved = actual.last().ok_or("new approval")?;
                let created = window.timestamp(&saved["created_at"]).await?;
                let subject = "Leave: annual 2026-11-01 → 2026-11-02 (2d)";
                let payload = json!({"days":2,"start_date":"2026-11-01","end_date":"2026-11-02","leave_type":"annual","reason":"Trip <two>"});
                expected.push(json!({"id":id,"consumer_type":"hr.leave","created_at":created,"expires_at":saved["expires_at"],"domain_id":caller.domain,
                  "approver_kind":"user","approver_ref":b.user,"decision_comment":null,"decided_at":null,"decided_by_user_id":null,
                  "subject":subject,"status":"pending","requester_user_id":caller.user,"policy_id":policy,"payload":payload}));
                let mut entry = admin::audit(caller.user, "approval_created", "approval_request", id);
                entry["after_state"] = json!({"consumer_type":"hr.leave","subject":subject});
                audits.push(entry);
                notices.push(json!({"consumer_type":"hr.leave","request_id":id}));
            }
            check::same("approvals", &json!(expected), &json!(actual))?;
            check::same("approval created events", &json!(notices), &json!(events))?;
            window.verify(&audits, &[])?;
        }
        server.abort();
        Ok::<_, BoxError>(())
 }.await;
    for row in owner.query("SELECT id FROM admin_audit_log WHERE target_type='approval_request' AND target_id=ANY($1)",&[&request_ids]).await?{audit_ids.push(row.get(0));}
    owner
        .execute(
            "DELETE FROM approval_requests WHERE requester_user_id=ANY($1)",
            &[&vec![a.user, b.user]],
        )
        .await?;
    owner
        .execute("DELETE FROM approval_policies WHERE id=$1", &[&policy])
        .await?;
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
        .await?;
    owner
        .execute(
            "DELETE FROM admin_audit_log WHERE id=ANY($1)",
            &[&audit_ids],
        )
        .await?;
    owner.batch_execute("COMMIT").await?;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='approval.hr_leave'",
            &[&toggle],
        )
        .await?;
    owner.execute("UPDATE admin_role_assignments SET expires_at=now()-interval '1 second' WHERE role_group_id=$1",&[&role]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=$1",
            &[&role],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
        .await?;
    for row in owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F10'",
            &[],
        )
        .await?
    {
        let id: String = row.get(0);
        if !receipts.contains(&id) {
            owner
                .execute(
                    "DELETE FROM rust_operation_receipts WHERE operation_id=$1::text::uuid",
                    &[&id],
                )
                .await?;
        }
    }
    super::remove_blob_account(&owner, &a).await?;
    super::remove_blob_account(&owner, &b).await?;
    result
}
