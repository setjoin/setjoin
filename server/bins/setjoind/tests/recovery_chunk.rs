//! Exact chunk uploads are observed at HTTP, PostgreSQL and the S3 API.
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
use sha2::{Digest, Sha256};

#[tokio::test]
async fn owned_recovery_chunk_advances_exactly_one_offset() -> Result<(), common::BoxError> {
    run_case("success").await
}

#[tokio::test]
async fn foreign_user_cannot_write_the_recovery_session() -> Result<(), common::BoxError> {
    run_case("foreign").await
}

#[tokio::test]
async fn invalid_chunk_range_does_not_write_storage_or_offsets() -> Result<(), common::BoxError> {
    run_case("invalid").await
}

#[tokio::test]
async fn identical_chunk_replay_does_not_advance_twice_or_rewrite_storage(
) -> Result<(), common::BoxError> {
    run_case("repeat").await
}

async fn run_case(case: &str) -> Result<(), common::BoxError> {
    let _serial = common::recovery::SERIAL.lock().await;
    let Some(db) = Db::for_case("recovery-chunk") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "blobs1-chunk").await?;
    let foreign = fixture::account(&owner, "blobs1-chunk-foreign").await?;
    let ids = owner
        .query_one(
            "SELECT gen_random_uuid()::text,gen_random_uuid()::text",
            &[],
        )
        .await?;
    let incident: String = ids.get(0);
    let session: String = ids.get(1);
    let key = format!(
        "recovery-quarantine/{incident}/{session}/{:x}/0-{:x}",
        Sha256::digest(b"raw"),
        Sha256::digest(b"x")
    );
    let result = async {
        owner
            .execute(
                "INSERT INTO mail_recovery_incidents(id,installation_id,minimum_timeline,\
                 maximum_timeline,reason,opened_by,step_up_binding,expires_at,\
                 idempotency_key) VALUES($1::text::uuid,gen_random_uuid(),1,1,'test chunk',\
                 $2,decode(repeat('aa',32),'hex'),now()+interval '1 day',gen_random_uuid())",
                &[&incident, &account.user],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO mail_recovery_upload_sessions(id,incident_id,mailbox_id,\
                 uploading_user_id,device_id,artifact_identity,lineage_sha256,\
                 raw_mime_sha256,eligibility,declared_size,total_declared_size,receipt,\
                 consented_at,expires_at,idempotency_key) VALUES($1::text::uuid,\
                 $2::text::uuid,$3,$4,gen_random_uuid(),decode(repeat('aa',32),'hex'),\
                 decode(repeat('bb',32),'hex'),decode(repeat('cc',32),'hex'),'received',1,1,\
                 '{}',now(),now()+interval '1 day',gen_random_uuid())",
                &[&session, &incident, &account.mailbox, &account.user],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO mail_recovery_upload_items(session_id,item_id,role,sha256,\
                 declared_size) VALUES($1::text::uuid,'raw','raw',decode(repeat('aa',32),\
                 'hex'),1)",
                &[&session],
            )
            .await?;

        let storage = Storage::new("us-east-1", None).await;
        common::assert_native_route(16, "PUT", "/recovery/uploads/{sessionId}/items/{itemId}");
        let server = Server::start(RecoveryRoute(
            recovery_fixture::commands(&db, storage.address).await?,
        ))
        .await?;
        let caller = if case == "foreign" {
            foreign.user
        } else {
            account.user
        };

        const ID: &str = "recovery-chunk";
        let attempts = if case == "repeat" { 2 } else { 1 };
        for iteration in 0..attempts {
            let mut attempt = Attempt::open(&db, &owner, &[&account, &foreign]).await?;
            let response = common::send(
                server.address,
                Request::put(format!("/api/recovery/uploads/{session}/items/raw"))
                    .header(
                        "content-range",
                        if case == "invalid" {
                            "bytes 1-0/1"
                        } else {
                            "bytes 0-0/1"
                        },
                    )
                    .header("content-type", "application/octet-stream")
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("x-request-id", ID)
                    .header(
                        "authorization",
                        format!("Bearer {}", common::recovery_token(caller)),
                    )
                    .body(common::full("x"))?,
            )
            .await;

            match case {
                "invalid" | "foreign" => {
                    Reply::Problem(400, "mail recovery operation failed")
                        .check(ID, response)
                        .await?;
                    storage.check(&[], None)?;
                }
                "success" | "repeat" => {
                    Reply::Empty.check(ID, response).await?;
                    if iteration == 0 {
                        let after = attempt.rows().await?;
                        let created = attempt.generated(&after["chunks"][0]["created_at"]).await?;
                        attempt.expected["sessions"][0]["next_offset"] = json!(1);
                        attempt.expected["sessions"][0]["updated_at"] = created.clone();
                        attempt.expected["items"][0]["next_offset"] = json!(1);
                        attempt.expected["chunks"] = json!([{"session_id":session,"item_id":"raw","start_offset":0,
                                "size_bytes":1,"sha256":format!("\\x{:x}",Sha256::digest(b"x")),
                                "object_key":key,"created_at":created}]);
                        storage.check(
                            &[Op::Put(
                                key.clone(),
                                "application/octet-stream".into(),
                                b"x".to_vec(),
                            )],
                            Some((&key, b"x")),
                        )?;
                    } else {
                        storage.check(&[], Some((&key, b"x")))?;
                    }
                }
                _ => return Err("unknown chunk case".into()),
            }

            attempt.check().await?;
        }
        Ok::<_, common::BoxError>(())
    }.await;
    recovery_fixture::cleanup(&owner, &incident, &account, &foreign).await?;
    result
}
