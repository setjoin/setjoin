//! Consent is compared through HTTP and committed PostgreSQL effects.
use crate::{
    common,
    f16_http::Server,
    recovery_fixture::{self, Attempt, Reply},
};
use hyper::Request;
use serde_json::json;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::recovery::RecoveryRoute;

#[tokio::test]
async fn affected_user_consents_to_a_verified_fork() -> Result<(), common::BoxError> {
    run_case("success").await
}

#[tokio::test]
async fn foreign_user_cannot_consent_to_the_fork() -> Result<(), common::BoxError> {
    run_case("foreign").await
}

#[tokio::test]
async fn invalid_fork_identifier_does_not_consent() -> Result<(), common::BoxError> {
    run_case("invalid").await
}

#[tokio::test]
async fn repeated_fork_consent_preserves_the_first_consent_and_audit(
) -> Result<(), common::BoxError> {
    run_case("repeat").await
}

#[tokio::test]
async fn fork_request_rejects_ambiguous_device_fields() -> Result<(), common::BoxError> {
    run_case("duplicate").await
}

async fn run_case(case: &str) -> Result<(), common::BoxError> {
    let _serial = common::recovery::SERIAL.lock().await;
    let Some(db) = Db::for_case("recovery-fork") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "blobs1-fork").await?;
    let foreign = fixture::account(&owner, "blobs1-fork-foreign").await?;
    let ids = owner
        .query_one(
            "SELECT gen_random_uuid()::text,gen_random_uuid()::text,\
             gen_random_uuid()::text,gen_random_uuid()::text",
            &[],
        )
        .await?;
    let incident: String = ids.get(0);
    let session: String = ids.get(1);
    let artifact: String = ids.get(2);
    let device: String = ids.get(3);
    let result = async {
        owner
            .execute(
                "INSERT INTO mail_recovery_incidents(id,installation_id,minimum_timeline,\
                 maximum_timeline,reason,opened_by,step_up_binding,expires_at,\
                 idempotency_key) VALUES($1::text::uuid,gen_random_uuid(),1,1,'test fork',$2,\
                 decode(repeat('aa',32),'hex'),now()+interval '1 day',gen_random_uuid())",
                &[&incident, &account.user],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO mail_recovery_upload_sessions(id,incident_id,mailbox_id,\
                 uploading_user_id,device_id,artifact_identity,lineage_sha256,\
                 raw_mime_sha256,eligibility,declared_size,total_declared_size,receipt,\
                 consented_at,expires_at,idempotency_key,status) VALUES($1::text::uuid,\
                 $2::text::uuid,$3,$4,$5::text::uuid,decode(repeat('aa',32),'hex'),\
                 decode(repeat('bb',32),'hex'),decode(repeat('cc',32),'hex'),'received',1,1,\
                 '{}',now(),now()+interval '1 day',gen_random_uuid(),'quarantined')",
                &[
                    &session,
                    &incident,
                    &account.mailbox,
                    &account.user,
                    &device,
                ],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO mail_recovery_upload_items(session_id,item_id,role,sha256,\
                 declared_size,next_offset,status,object_ref) VALUES($1::text::uuid,'raw',\
                 'raw',decode(repeat('cc',32),'hex'),1,1,'verified',repeat('c',64))",
                &[&session],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO mail_recovery_quarantine_artifacts(id,session_id,incident_id,\
                 mailbox_id,uploading_user_id,device_id,artifact_identity,lineage_sha256,\
                 raw_mime_sha256,raw_mime_size,raw_ref,receipt,signed_timeline,\
                 signed_boot_epoch,parsed_headers,blob_inventory,malware_status,status) \
                 VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,$4,$5,$6::text::uuid,\
                 decode(repeat('aa',32),'hex'),decode(repeat('bb',32),'hex'),\
                 decode(repeat('cc',32),'hex'),1,repeat('c',64),'{}',1,gen_random_uuid(),\
                 '{}','[]','clean','fork_conflict')",
                &[
                    &artifact,
                    &session,
                    &incident,
                    &account.mailbox,
                    &account.user,
                    &device,
                ],
            )
            .await?;

        let storage = crate::recovery_objects::Storage::new("us-east-1", None).await;
        let endpoint = storage.address;
        common::assert_native_route(16, "POST", "/recovery/artifacts/{id}/fork-consent");
        let server = Server::start(RecoveryRoute(
            recovery_fixture::commands(&db, endpoint).await?,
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
            &artifact
        };
        let path = format!("/recovery/artifacts/{target}/fork-consent");
        let body = match case {
            "duplicate" => format!("{{\"deviceId\":\"invalid\",\"DEVICEID\":\"{device}\"}}"),
            "repeated" => format!("{{\"deviceId\":\"{device}\",\"device\\u0049d\":\"{device}\"}}"),
            "array" => json!([device]).to_string(),
            "unknown" => json!({"deviceId":device,"additional":true}).to_string(),
            "unpaired" => r#"{"deviceId":"\ud800"}"#.into(),
            "wrapped" => json!({"deviceId":format!("x{device}x")}).to_string(),
            "compact" => json!({"deviceId":device.replace('-',"")}).to_string(),
            "null" => r#"{"deviceId":null}"#.into(),
            "success" | "foreign" | "invalid" | "repeat" => json!({"deviceId":device}).to_string(),
            _ => return Err("unknown consent case".into()),
        };
        const ID: &str = "recovery-fork";
        let attempts = if case == "repeat" { 2 } else { 1 };
        for iteration in 0..attempts {
            let mut attempt = Attempt::open(&db, &owner, &[&account, &foreign]).await?;
            let response = common::send(
                server.address,
                Request::post(format!("/api{path}"))
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", "application/json")
                    .header("x-request-id", ID)
                    .header(
                        "authorization",
                        format!("Bearer {}", common::recovery_token(caller)),
                    )
                    .body(common::full(body.clone()))?,
            )
            .await;
            let reply = match case {
                "foreign" => Reply::Denied("BZ003", path.clone()),
                "invalid" => Reply::Problem(400, "invalid recovery identifier"),
                "wrapped" => Reply::Problem(400, "invalid recovery device id"),
                "duplicate" | "repeated" | "array" | "null" | "unknown" | "unpaired" => {
                    Reply::Problem(400, "invalid recovery request")
                }
                "success" | "repeat" | "compact" => {
                    if iteration == 0 {
                        let rows = attempt.rows().await?;
                        let stamp = attempt
                            .generated(&rows["artifacts"][0]["fork_consented_at"])
                            .await?;
                        attempt.expected["artifacts"][0]["fork_consented_at"] = stamp;
                        attempt.expected["artifacts"][0]["fork_consented_by"] = json!(account.user);
                        attempt.audit(account.user,"mail_recovery_fork_consent","mail_recovery_artifact",
                                json!({"quarantineId":artifact,"mailboxId":account.mailbox.to_string(),"deviceId":device}));
                    }
                    Reply::Json(
                        200,
                        json!({"id":artifact,"consentedAt":attempt.expected["artifacts"][0]["fork_consented_at"],
                            "replayed":iteration==1}),
                    )
                }
                _ => return Err("unhandled consent".into()),
            };
            reply.check(ID, response).await?;
            attempt.check().await?;
            storage.check(&[], None)?;
        }
        Ok::<_, common::BoxError>(())
    }.await;
    recovery_fixture::cleanup(&owner, &incident, &account, &foreign).await?;
    result
}

#[tokio::test]
async fn fork_consent_rejects_duplicate_decoded_device_ids() -> Result<(), common::BoxError> {
    run_case("repeated").await
}

#[tokio::test]
async fn fork_consent_requires_a_named_device() -> Result<(), common::BoxError> {
    run_case("array").await
}

#[tokio::test]
async fn fork_consent_rejects_a_null_device() -> Result<(), common::BoxError> {
    run_case("null").await
}

#[tokio::test]
async fn fork_consent_rejects_unknown_fields() -> Result<(), common::BoxError> {
    run_case("unknown").await
}

#[tokio::test]
async fn fork_consent_rejects_unpaired_utf16_escapes() -> Result<(), common::BoxError> {
    run_case("unpaired").await
}

#[tokio::test]
async fn fork_consent_rejects_arbitrary_device_uuid_wrappers() -> Result<(), common::BoxError> {
    run_case("wrapped").await
}

#[tokio::test]
async fn fork_consent_canonicalizes_a_compact_device_uuid() -> Result<(), common::BoxError> {
    run_case("compact").await
}
