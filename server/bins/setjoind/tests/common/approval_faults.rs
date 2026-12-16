//! Query and result faults are local to one synthetic app/worker connection.
//! The cancellation wrapper executes the real reducer before corrupting its
//! projection, so an empty audit proves the write itself was rolled back.
use crate::common::{self, admin_cases as admin, approval_admin, BoxError};
use setjoin_conformance::{fixture, harness::Db};

fn scoped(base: &str, schema: &str) -> String {
    if base.starts_with("postgres://") || base.starts_with("postgresql://") {
        let sep = if base.contains('?') { "&" } else { "?" };
        format!("{base}{sep}options=-csearch_path%3D{schema}%2Cpublic")
    } else {
        format!("{base} options='-csearch_path={schema},public'")
    }
}

pub async fn projections() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("approval-projections") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let reviewer = fixture::account(&owner, "approval-fault-reviewer").await?;
    let sender = fixture::account(&owner, "approval-fault-sender").await?;
    let schema = format!("approval_projection_{}", reviewer.user);
    let rows=owner.query("INSERT INTO approval_requests(consumer_type,requester_user_id,subject,payload,approver_kind,approver_ref,created_at,expires_at,domain_id)
        VALUES('mail.external_send',$1,'first row','{}','user',$2,clock_timestamp()-interval '1 day',to_timestamp(4097217600),$3),
              ('mail.external_send',$1,'bad row','{}','user',$2,clock_timestamp(),to_timestamp(4097217600),$3),
              ('mail.external_send',$2,'my request','{}','user',$1,clock_timestamp(),to_timestamp(4097217600),$4)
        RETURNING id",&[&sender.user,&reviewer.user,&sender.domain,&reviewer.domain]).await?;
    let ids: Vec<i64> = rows.iter().map(|row| row.get(0)).collect();
    let (bad, mine) = (ids[1], ids[2]);
    owner.batch_execute(&format!("BEGIN;
        CREATE SCHEMA {schema};
        GRANT USAGE ON SCHEMA {schema} TO setjoin_app,setjoin_worker;
        CREATE SEQUENCE {schema}.writes;
        GRANT USAGE ON ALL SEQUENCES IN SCHEMA {schema} TO setjoin_app,setjoin_worker;
        CREATE TABLE {schema}.fault(mode text);
        INSERT INTO {schema}.fault VALUES('none');
        GRANT SELECT ON {schema}.fault TO setjoin_app,setjoin_worker;
        CREATE FUNCTION {schema}.project(id bigint, value text) RETURNS text LANGUAGE plpgsql STABLE AS $f$
        DECLARE mode text;
        BEGIN
            SELECT f.mode INTO mode FROM {schema}.fault f;
            IF mode='late' AND id={bad} THEN RETURN NULL; END IF;
            IF mode='second' AND id={mine} AND position('ORDER BY created_at DESC' in current_query())>0 THEN RAISE EXCEPTION 'private projection failure'; END IF;
            RETURN value;
        END; $f$;
        CREATE VIEW {schema}.approval_requests WITH (security_invoker=true) AS
            SELECT r.id,r.consumer_type,r.requester_user_id,{schema}.project(r.id,r.subject) AS subject,
                   r.payload,r.status,r.approver_kind,r.approver_ref,r.created_at,r.expires_at,r.decided_at,
                   r.decided_by_user_id,r.decision_comment,r.revision,r.domain_id
              FROM public.approval_requests r WHERE r.id IN ({},{bad},{mine});
        GRANT SELECT,UPDATE ON {schema}.approval_requests TO setjoin_app,setjoin_worker;
        CREATE FUNCTION {schema}.approval_request_cancel(bigint,bigint) RETURNS SETOF text LANGUAGE plpgsql VOLATILE AS $f$
        DECLARE mode text; status text;
        BEGIN
            SELECT f.mode INTO mode FROM {schema}.fault f;
            SELECT public.approval_request_cancel($1,$2) INTO status;
            PERFORM nextval('{schema}.writes');
            IF mode='null' THEN RETURN NEXT NULL::text;
            ELSIF mode='extra' THEN RETURN NEXT status; RETURN NEXT status;
            ELSIF mode='wrong' THEN RETURN NEXT 'applied'::text;
            END IF;
            RETURN;
        END; $f$;
        COMMIT;",ids[0])).await?;
    let app = scoped(db.app_dsn(), &schema);
    let worker = scoped(db.worker_dsn(), &schema);
    let (address, server) = approval_admin::serve_as(&app, &worker).await?;
    let result = async {
        let window = admin::Window::open(&db, &owner).await?;
        let mut decisions = db.listen("approval_decided").await?;
        let receipts = approval_admin::receipt_ids(&owner).await?;
        let request = async |method: &str, path: &str| -> Result<admin::Reply, BoxError> {
            admin::Reply::read(
                common::send(
                    address,
                    hyper::Request::builder()
                        .method(method)
                        .uri(path)
                        .header("host", "mail.test")
                        .header("origin", "http://mail.test")
                        .header("x-request-id", admin::REQUEST)
                        .header(
                            "authorization",
                            format!("Bearer {}", common::recovery_token(reviewer.user)),
                        )
                        .body(common::full(""))?,
                )
                .await,
            )
            .await
        };
        let check = |reply: &admin::Reply| -> Result<(), BoxError> {
            assert_eq!(reply.status, 500);
            let safe = std::str::from_utf8(&reply.bytes)?;
            assert!(
                !safe.contains("first row")
                    && !safe.contains("private projection failure")
                    && !safe.contains("pendingForMe")
            );
            assert!(!reply.headers.contains_key("x-operation-id"));
            Ok(())
        };
        let list = request("GET", "/api/me/approvals").await?;
        assert_eq!(list.status, 200);
        let list = list.json()?;
        assert_eq!(list["pendingForMe"][0]["subject"], "first row");
        assert_eq!(list["pendingForMe"][1]["id"], bad);
        assert_eq!(list["myRequests"][0]["id"], mine);
        owner
            .execute(&format!("UPDATE {schema}.fault SET mode='late'"), &[])
            .await?;
        check(&request("GET", "/api/me/approvals").await?)?;
        let token = common::approvals::sign_email(bad, reviewer.user, "deny", 4097217600, 1);
        let path = format!("/approvals/email/{token}");
        for method in ["GET", "POST"] {
            let response = request(method, &path).await?;
            check(&response)?;
            assert!(!std::str::from_utf8(&response.bytes)?.contains(&token));
        }
        let notifier = setjoin_approvals::notify::ApprovalNotify::new(
            worker,
            setjoin_approvals::email::LinkKey::derive(&[0x42; 32])?,
            "https://mail.test".into(),
        );
        let event =
            serde_json::json!({"request_id":bad,"consumer_type":"mail.external_send"}).to_string();
        assert!(notifier.tick(&event).await.is_err());
        assert!(owner
            .query(
                "SELECT id FROM messages WHERE mailbox_id=$1 AND raw_ref=$2",
                &[
                    &reviewer.mailbox,
                    &format!("system:approval-notify:{bad}:{}", reviewer.user)
                ]
            )
            .await?
            .is_empty());
        owner
            .execute(&format!("UPDATE {schema}.fault SET mode='second'"), &[])
            .await?;
        check(&request("GET", "/api/me/approvals").await?)?;
        for mode in ["missing", "null", "extra", "wrong"] {
            owner
                .execute(&format!("UPDATE {schema}.fault SET mode=$1"), &[&mode])
                .await?;
            check(&request("POST", &format!("/api/me/approvals/{mine}/cancel")).await?)?;
        }
        let calls: i64 = owner
            .query_one(&format!("SELECT last_value FROM {schema}.writes"), &[])
            .await?
            .get(0);
        assert_eq!(calls, 4);
        assert_eq!(owner.query("SELECT id FROM approval_requests WHERE id=ANY($1) AND status='pending' AND revision=1",&[&ids]).await?.len(),3);
        window.collect().await?.verify(&[], &[])?;
        assert!(decisions.drain(&owner).await?.is_empty());
        assert_eq!(receipts, approval_admin::receipt_ids(&owner).await?);
        // A later request still succeeds on the same live server.
        let next = request("GET", "/api/me/approvals").await?;
        assert_eq!(next.status, 200);
        assert_eq!(
            next.json()?["pendingForMe"]
                .as_array()
                .ok_or("pending list")?
                .len(),
            2
        );
        Ok::<_, BoxError>(())
    }.await;
    server.abort();
    owner
        .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await?;
    owner
        .execute("DELETE FROM approval_requests WHERE id=ANY($1)", &[&ids])
        .await?;
    common::remove_blob_account(&owner, &sender).await?;
    common::remove_blob_account(&owner, &reviewer).await?;
    result
}
