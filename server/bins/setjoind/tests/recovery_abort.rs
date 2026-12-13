//! Abort is observed at HTTP, PostgreSQL and S3 boundaries.
use crate::{
    common,
    f16_http::Server,
    recovery_fixture::{self, Attempt, Reply},
    recovery_objects::{Op, Storage},
};
use hyper::Request;
use serde_json::json;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::recovery::RecoveryRoute;

#[tokio::test]
async fn abort_marks_the_session_and_items_and_removes_quarantine_objects(
) -> Result<(), common::BoxError> {
    run_case("success").await
}

#[tokio::test]
async fn foreign_abort_preserves_the_upload_and_reports_failure() -> Result<(), common::BoxError> {
    run_case("foreign").await
}

#[tokio::test]
async fn invalid_abort_identifier_does_not_touch_the_upload() -> Result<(), common::BoxError> {
    run_case("invalid").await
}

#[tokio::test]
async fn terminal_upload_cannot_be_aborted() -> Result<(), common::BoxError> {
    run_case("terminal").await
}

#[tokio::test]
async fn repeated_abort_preserves_first_audit_and_terminal_state() -> Result<(), common::BoxError> {
    run_case("repeat").await
}

async fn run_case(case: &str) -> Result<(), common::BoxError> {
    let _serial = common::recovery::SERIAL.lock().await;
    let Some(db) = Db::for_case("recovery-abort") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "blobs1-abort").await?;
    let foreign = fixture::account(&owner, "blobs1-abort-foreign").await?;
    let ids = owner
        .query_one(
            "SELECT gen_random_uuid()::text,gen_random_uuid()::text",
            &[],
        )
        .await?;
    let incident: String = ids.get(0);
    let session: String = ids.get(1);
    let key = format!(
        "recovery-quarantine/{incident}/{session}/{}/0-{}",
        "a".repeat(64),
        "b".repeat(64)
    );
    let result = async {
        owner
            .execute(
                "INSERT INTO mail_recovery_incidents (id,installation_id,minimum_timeline,\
                 maximum_timeline,reason,opened_by,step_up_binding,expires_at,\
                 idempotency_key) VALUES ($1::text::uuid,gen_random_uuid(),1,1,'test abort',\
                 $2,decode(repeat('aa',32),'hex'),now()+interval '1 day',gen_random_uuid())",
                &[&incident, &account.user],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO mail_recovery_upload_sessions (id,incident_id,mailbox_id,\
                 uploading_user_id,device_id,artifact_identity,lineage_sha256,\
                 raw_mime_sha256,eligibility,declared_size,total_declared_size,receipt,\
                 consented_at,expires_at,idempotency_key) VALUES ($1::text::uuid,\
                 $2::text::uuid,$3,$4,gen_random_uuid(),decode(repeat('aa',32),'hex'),\
                 decode(repeat('bb',32),'hex'),decode(repeat('cc',32),'hex'),'received',1,1,\
                 '{}',now(),now()+interval '1 day',gen_random_uuid())",
                &[&session, &incident, &account.mailbox, &account.user],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO mail_recovery_upload_items(session_id,item_id,role,sha256,\
                 declared_size) VALUES ($1::text::uuid,'raw','raw',decode(repeat('aa',32),\
                 'hex'),1)",
                &[&session],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO mail_recovery_upload_chunks(session_id,item_id,start_offset,\
                 size_bytes,sha256,object_key) VALUES ($1::text::uuid,'raw',0,1,\
                 decode(repeat('bb',32),'hex'),$2)",
                &[&session, &key],
            )
            .await?;
        if case == "terminal" {
            owner
                .execute(
                    "UPDATE mail_recovery_upload_sessions SET status='deduplicated',\
                 terminal_reason='already_present' WHERE id=$1::text::uuid AND \
                 uploading_user_id=$2",
                    &[&session, &account.user],
                )
                .await?;
        }

        let storage = Storage::new("eu-central-1", Some((&key, b"x"))).await;
        common::assert_native_route(16, "DELETE", "/recovery/uploads/{sessionId}");
        let server = Server::start(RecoveryRoute(
            recovery_fixture::commands(&db, storage.address).await?,
        ))
        .await?;
        let caller = if case == "foreign" {
            foreign.user
        } else {
            account.user
        };
        let target = if case == "invalid" {
            "not-a-uuid"
        } else {
            &session
        };
        const ID: &str = "recovery-abort";
        let attempts = if case == "repeat" { 2 } else { 1 };
        for iteration in 0..attempts {
            let mut attempt = Attempt::open(&db, &owner, &[&account, &foreign]).await?;
            let response = common::send(
                server.address,
                Request::delete(format!("/api/recovery/uploads/{target}"))
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("x-request-id", ID)
                    .header(
                        "authorization",
                        format!("Bearer {}", common::recovery_token(caller)),
                    )
                    .body(common::full(""))?,
            )
            .await;

            match case {
                "foreign" | "invalid" | "terminal" => {
                    let reply = match case {
                        "foreign" => Reply::Problem(500, "recovery upload abort failed"),
                        "invalid" => Reply::Problem(400, "invalid recovery identifier"),
                        _ => Reply::Denied("BZ002", format!("/recovery/uploads/{session}")),
                    };
                    reply.check(ID, response).await?;
                    storage.check(&[], Some((&key, b"x")))?;
                }
                "success" | "repeat" => {
                    Reply::Empty.check(ID, response).await?;
                    if iteration == 0 {
                        let rows = attempt.rows().await?;
                        let updated = attempt
                            .generated(&rows["sessions"][0]["updated_at"])
                            .await?;
                        attempt.expected["sessions"][0]["status"] = json!("aborted");
                        attempt.expected["sessions"][0]["terminal_reason"] =
                            json!("user_cancelled");
                        attempt.expected["sessions"][0]["updated_at"] = updated;
                        attempt.expected["items"][0]["status"] = json!("aborted");
                        attempt.audit(account.user,"mail_recovery_upload_abort","mail_recovery_incident",
                                json!({"incidentId":incident,"sessionId":session,"mailboxId":account.mailbox.to_string()}));
                    }
                    storage.check(&[Op::Delete(key.clone())], None)?;
                }
                _ => return Err("unknown abort case".into()),
            }

            attempt.check().await?;
        }
        Ok::<_, common::BoxError>(())
    }.await;
    recovery_fixture::cleanup(&owner, &incident, &account, &foreign).await?;
    result
}
