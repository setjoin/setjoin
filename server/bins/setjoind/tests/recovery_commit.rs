//! Reassembly and verification are observed through HTTP, DB and S3 state.
use crate::{
    common,
    f16_http::Server,
    recovery_fixture::{self, Attempt, Reply},
    recovery_objects::Storage,
};
use hyper::Request;
use serde_json::json;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::recovery::RecoveryRoute;
use sha2::{Digest, Sha256};

#[tokio::test]
async fn complete_recovery_item_is_verified_and_promoted() -> Result<(), common::BoxError> {
    run_case("success").await
}

#[tokio::test]
async fn foreign_user_cannot_commit_another_recovery_item() -> Result<(), common::BoxError> {
    run_case("foreign").await
}

#[tokio::test]
async fn invalid_commit_identifier_does_not_read_or_write_objects() -> Result<(), common::BoxError>
{
    run_case("invalid").await
}

#[tokio::test]
async fn repeated_item_commit_reuses_the_verified_object_without_rewriting(
) -> Result<(), common::BoxError> {
    run_case("repeat").await
}

async fn run_case(case: &str) -> Result<(), common::BoxError> {
    let _serial = common::recovery::SERIAL.lock().await;
    let Some(db) = Db::for_case("recovery-commit") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "blobs1-commit").await?;
    let foreign = fixture::account(&owner, "blobs1-commit-foreign").await?;
    let ids = owner
        .query_one(
            "SELECT gen_random_uuid()::text,gen_random_uuid()::text",
            &[],
        )
        .await?;
    let incident: String = ids.get(0);
    let session: String = ids.get(1);
    let digest = format!("{:x}", Sha256::digest(b"x"));
    let key = format!(
        "recovery-quarantine/{incident}/{session}/{:x}/0-{digest}",
        Sha256::digest(b"raw")
    );
    let result = async {
        owner
            .execute(
                "INSERT INTO mail_recovery_incidents(id,installation_id,minimum_timeline,\
                 maximum_timeline,reason,opened_by,step_up_binding,expires_at,\
                 idempotency_key) VALUES($1::text::uuid,gen_random_uuid(),1,1,'test commit',\
                 $2,decode(repeat('aa',32),'hex'),now()+interval '1 day',gen_random_uuid())",
                &[&incident, &account.user],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO mail_recovery_upload_sessions(id,incident_id,mailbox_id,\
                 uploading_user_id,device_id,artifact_identity,lineage_sha256,\
                 raw_mime_sha256,eligibility,declared_size,total_declared_size,next_offset,\
                 receipt,consented_at,expires_at,idempotency_key) VALUES($1::text::uuid,\
                 $2::text::uuid,$3,$4,gen_random_uuid(),decode(repeat('aa',32),'hex'),\
                 decode(repeat('bb',32),'hex'),decode($5,'hex'),'received',1,1,1,'{}',now(),\
                 now()+interval '1 day',gen_random_uuid())",
                &[
                    &session,
                    &incident,
                    &account.mailbox,
                    &account.user,
                    &digest,
                ],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO mail_recovery_upload_items(session_id,item_id,role,sha256,\
                 declared_size,next_offset) VALUES($1::text::uuid,'raw','raw',decode($2,\
                 'hex'),1,1)",
                &[&session, &digest],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO mail_recovery_upload_chunks(session_id,item_id,start_offset,\
                 size_bytes,sha256,object_key) VALUES($1::text::uuid,'raw',0,1,decode($2,\
                 'hex'),$3)",
                &[&session, &digest, &key],
            )
            .await?;

        let storage = Storage::new("us-east-1", Some((&key, b"x"))).await;
        common::assert_native_route(
            16,
            "POST",
            "/recovery/uploads/{sessionId}/items/{itemId}/commit",
        );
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
        const ID: &str = "recovery-commit";
        let attempts = if case == "repeat" { 2 } else { 1 };
        for iteration in 0..attempts {
            let mut attempt = Attempt::open(&db, &owner, &[&account, &foreign]).await?;
            let response = common::send(
                server.address,
                Request::post(format!("/api/recovery/uploads/{target}/items/raw/commit"))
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
                "foreign" | "invalid" => {
                    let detail = if case == "foreign" {
                        "mail recovery operation failed"
                    } else {
                        "invalid recovery identifier"
                    };
                    Reply::Problem(400, detail).check(ID, response).await?;
                    storage.check(&[], Some((&key, b"x")))?;
                }
                "success" | "repeat" => {
                    Reply::Json(200,json!({"itemId":"raw","status":"verified","objectRef":digest,"replayed":iteration==1}))
                            .check(ID,response).await?;
                    if iteration == 0 {
                        attempt.expected["items"][0]["status"] = json!("verified");
                        attempt.expected["items"][0]["object_ref"] = json!(digest);
                        storage.committed(&key, &digest)?;
                    } else {
                        storage.check(&[], Some((&digest, b"x")))?;
                    }
                }
                _ => return Err("unknown commit case".into()),
            }

            attempt.check().await?;
        }
        Ok::<_, common::BoxError>(())
    }.await;
    recovery_fixture::cleanup(&owner, &incident, &account, &foreign).await?;
    result
}
