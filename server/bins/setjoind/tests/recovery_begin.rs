//! Signed intake receipt and atomic reservation at the HTTP seam.
use crate::{
    common,
    f16_http::Server,
    recovery_fixture::{self, Attempt, Reply},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::{
    recovery::RecoveryCommands,
    recovery_begin::{BeginRoute, ReceiptKeys},
};
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[tokio::test]
async fn signed_recovery_offer_reserves_the_owned_inventory() -> Result<(), common::BoxError> {
    run_case("success").await
}

async fn run_case(case: &str) -> Result<(), common::BoxError> {
    let _serial = common::recovery::SERIAL.lock().await;
    let Some(db) = Db::for_case("recovery-begin") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "blobs1-begin").await?;
    let foreign = fixture::account(&owner, "blobs1-begin-foreign").await?;
    let ids = owner
        .query_one(
            "SELECT gen_random_uuid()::text,gen_random_uuid()::text,\
             gen_random_uuid()::text,gen_random_uuid()::text,gen_random_uuid()::text,\
             gen_random_uuid()::text",
            &[],
        )
        .await?;
    let incident: String = ids.get(0);
    let session: String = ids.get(1);
    let installation: String = ids.get(2);
    let device: String = ids.get(3);
    let idem: String = ids.get(4);
    let boot: String = ids.get(5);
    let result = async {
        owner
            .execute(
                "INSERT INTO mail_recovery_incidents(id,installation_id,minimum_timeline,\
                 maximum_timeline,reason,opened_by,step_up_binding,expires_at,\
                 idempotency_key) VALUES($1::text::uuid,$2::text::uuid,1,1,'blobs1 begin',$3,\
                 decode(repeat('aa',32),'hex'),now()+interval '1 hour',gen_random_uuid())",
                &[&incident, &installation, &a.user],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO mail_recovery_incident_accounts(incident_id,mailbox_id,\
                 evidence_token_sha256) VALUES($1::text::uuid,$2,decode(repeat('aa',32),\
                 'hex'))",
                &[&incident, &a.mailbox],
            )
            .await?;
        let now = jiff::Timestamp::now()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        let hash = "aa".repeat(32);
        let claims = json!({
            "v": 1,
            "installationId": installation,
            "accountId": a.mailbox.to_string(),
            "originalMessageId": "blobs1-original",
            "eligibility": "received",
            "rawMimeSha256": hash,
            "rawMimeSize": "1",
            "blobs": [],
            "timelineGeneration": "1",
            "stateWatermark": "0",
            "bootEpoch": boot,
            "issuedAt": now,
            "keyId": "blobs1-test-continuity"
        });
        let mut canonical = String::from("{");
        for (i, k) in [
            "v",
            "installationId",
            "accountId",
            "originalMessageId",
            "eligibility",
            "rawMimeSha256",
            "rawMimeSize",
            "blobs",
            "timelineGeneration",
            "stateWatermark",
            "bootEpoch",
            "issuedAt",
            "keyId",
        ]
        .iter()
        .enumerate()
        {
            if i > 0 {
                canonical.push(',');
            }
            canonical.push_str(&format!(
                "{}:{}",
                serde_json::to_string(k)?,
                if *k == "blobs" {
                    "null".into()
                } else {
                    claims[*k].to_string()
                }
            ));
        }
        canonical.push('}');
        let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[0x22; 32])
            .map_err(|_| "test Ed25519 key")?;
        let signature = URL_SAFE_NO_PAD.encode(key.sign(canonical.as_bytes()).as_ref());
        let receipt = json!({"claims":claims,"signature":signature});
        let artifact = format!(
            "{:x}",
            Sha256::digest(format!(
                "v1\0{installation}\0{}\0blobs1-original\0{hash}",
                a.mailbox
            ))
        );
        let valid = json!({
            "sessionId": if case == "invalid" { "invalid" } else { &session },
            "incidentId": incident,
            "accountId": a.mailbox.to_string(),
            "deviceId": device,
            "artifactIdentity": artifact,
            "eligibility": "received",
            "receipt": receipt,
            "inventory": [{"itemId":"raw","role":"raw","sha256":hash,"size":"1"}],
            "consentedAt": now,
            "idempotencyKey": idem
        }).to_string();

        let body = match case {
            "mixed-case" => valid.replace("\"sessionId\"", "\"SeSsIoNiD\""),
            "duplicate-null" => valid.replace(
                &format!("\"sessionId\":\"{session}\""),
                &format!(
                    "\"SESSIONID\":\"invalid\",\"sEsSiOnId\":\"{session}\",\"sessionid\":null"
                ),
            ),
            "duplicate-id" => valid.replacen("{", &format!("{{\"sessionId\":\"{session}\","), 1),
            "nested-duplicate" => valid.replace("\"claims\":{", r#""claims":{"v":1,"#),
            "null-id" => valid.replace(
                &format!("\"sessionId\":\"{session}\""),
                "\"sessionId\":null",
            ),
            "array-claims" | "array-blob" | "array-item" => {
                let mut document: Value = serde_json::from_str(&valid)?;
                match case {
                    "array-claims" => document["receipt"]["claims"] = json!([]),
                    "array-blob" => {
                        document["receipt"]["claims"]["blobs"] = json!([["blob", hash, "1"]])
                    }
                    _ => document["inventory"][0] = json!(["raw", "raw", hash, "1"]),
                }
                document.to_string()
            }
            "trailing" => format!("{valid} {{}}"),
            "oversized" => format!("{valid}{}", " ".repeat(1 << 20)),
            "success" | "invalid" | "repeat" | "foreign" => valid,
            _ => return Err("unknown recovery begin case".into()),
        };
        let storage = crate::recovery_objects::Storage::new("us-east-1", None).await;
        let endpoint = storage.address;
        use ring::signature::KeyPair;
        let route = BeginRoute(
            recovery_fixture::commands(&db, endpoint).await?,
            Some(Arc::new(ReceiptKeys::single(
                "blobs1-test-continuity",
                key.public_key().as_ref().to_vec(),
            ))),
        );
        common::assert_native_route(16, "POST", "/recovery/uploads");
        let server = Server::start(route).await?;
        let caller = if case == "foreign" {
            foreign.user
        } else {
            a.user
        };
        const ID: &str = "recovery-begin";
        let attempts = if case == "repeat" { 2 } else { 1 };
        for iteration in 0..attempts {
            let mut attempt = Attempt::open(&db, &owner, &[&a, &foreign]).await?;
            let response = common::send(
                server.address,
                Request::post("/api/recovery/uploads")
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("idempotency-key", &idem)
                    .header("x-request-id", ID)
                    .header("content-type", "application/json")
                    .header(
                        "authorization",
                        format!("Bearer {}", common::recovery_token(caller)),
                    )
                    .body(common::full(body.clone()))?,
            )
            .await;
            let reply = match case {
                "foreign" => Reply::Denied("BZ003", "/recovery/uploads".into()),
                "invalid" => Reply::Problem(400, "invalid recovery upload identity"),
                "trailing" => {
                    Reply::Problem(400, "recovery request must contain exactly one JSON object")
                }
                "mixed-case" | "duplicate-null" | "duplicate-id" | "nested-duplicate"
                | "array-item" | "array-claims" | "array-blob" | "oversized" | "null-id" => {
                    Reply::Problem(400, "invalid recovery request")
                }
                "success" | "repeat" => {
                    let expiry = attempt.expected["incidents"][0]["expires_at"].clone();
                    if iteration == 0 {
                        let rows = attempt.rows().await?;
                        let created = attempt
                            .generated(&rows["sessions"][0]["created_at"])
                            .await?;
                        let lineage = format!(
                            "{:x}",
                            Sha256::digest(format!(
                                "lineage-v1\0{installation}\0{}\0blobs1-original",
                                a.mailbox
                            ))
                        );
                        attempt.expected["sessions"] = json!([{
                            "id":session, "incident_id":incident, "mailbox_id":a.mailbox,
                            "uploading_user_id":a.user,
                            "device_id":device, "artifact_identity":format!("\\x{artifact}"),
                            "lineage_sha256":format!("\\x{lineage}"),
                            "raw_mime_sha256":format!("\\x{hash}"), "eligibility":"received",
                            "declared_size":1, "total_declared_size":1,
                            "receipt":receipt, "next_offset":0, "status":"uploading",
                            "consented_at":now.replace('Z',"+00:00"),
                            "expires_at":expiry, "idempotency_key":idem, "created_at":created,
                            "updated_at":created, "terminal_reason":null
                        }]);
                        attempt.expected["items"] = json!([{"session_id":session,"item_id":"raw","role":"raw",
                        "sha256":format!("\\x{hash}"), "declared_size":1, "next_offset":0,
                        "status":"uploading", "object_ref":null}]);
                        attempt.audit(a.user,"mail_recovery_upload_consent","mail_recovery_incident",
                        json!({"incidentId":incident,"mailboxId":a.mailbox.to_string(),"deviceId":device,
                            "artifactIdentity":artifact,"declaredBytes":"1"}));
                    }
                    Reply::Json(
                        201,
                        json!({"sessionId":session,"status":"uploading","expiresAt":expiry,
                    "items":[{"itemId":"raw", "nextOffset":"0", "size":"1",
                    "status":"uploading"}], "replayed":iteration==1}),
                    )
                }
                _ => return Err("unhandled offer".into()),
            };
            reply.check(ID, response).await?;
            attempt.check().await?;
            storage.check(&[], None)?;
        }
        Ok::<_, common::BoxError>(())
    }.await;
    recovery_fixture::cleanup(&owner, &incident, &a, &foreign).await?;
    result
}

#[tokio::test]
async fn signed_offer_cannot_reserve_another_users_mailbox() -> Result<(), common::BoxError> {
    run_case("foreign").await
}

#[tokio::test]
async fn invalid_offer_identity_creates_no_reservation() -> Result<(), common::BoxError> {
    run_case("invalid").await
}

#[tokio::test]
async fn repeated_offer_reuses_the_reservation_without_second_audit() -> Result<(), common::BoxError>
{
    run_case("repeat").await
}

#[tokio::test]
async fn offer_field_names_are_case_sensitive() -> Result<(), common::BoxError> {
    run_case("mixed-case").await
}

#[tokio::test]
async fn offer_rejects_conflicting_names_and_null() -> Result<(), common::BoxError> {
    run_case("duplicate-null").await
}

#[tokio::test]
async fn recovery_fails_closed_when_denylist_missing_or_unloaded() -> Result<(), common::BoxError> {
    let _serial = common::recovery::SERIAL.lock().await;
    let Some(db) = Db::for_case("recovery-denylist-fail-closed-762") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "rec-deny-762").await?;
    crate::common::assert_native_route(16, "POST", "/recovery/uploads");

    let app = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4)?;
    let worker = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4)?;
    for denylist in [
        None,
        Some(Arc::new(
            setjoin_authz::session_denylist::SessionDenylist::new(worker.admin_pool()),
        )),
    ] {
        let route = BeginRoute(
            Arc::new(RecoveryCommands {
                tx_factory: common::tx_factory_with(&app, &worker),
                exec: app.clone(),
                worker_exec: worker.clone(),
                keys: common::recovery_keys(),
                issuer: "mailserver".into(),
                denylist,
                control_plane_ready: true,
                store: None,
            }),
            None,
        );
        let server = Server::start(route).await?;
        let state = Attempt::open(&db, &owner, &[&a]).await?;
        const ID: &str = "recovery-unavailable";
        let response = common::send(
            server.address,
            Request::post("/api/recovery/uploads")
                .header("x-request-id", ID)
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("content-type", "application/json")
                .header(
                    "authorization",
                    format!("Bearer {}", common::recovery_token(a.user)),
                )
                .body(common::full("{}"))?,
        )
        .await;
        Reply::SessionUnavailable.check(ID, response).await?;
        state.check().await?;
    }

    common::remove_blob_account(&owner, &a).await?;
    Ok(())
}

#[tokio::test]
async fn duplicate_session_id_cannot_reserve_inventory() -> Result<(), common::BoxError> {
    run_case("duplicate-id").await
}

#[tokio::test]
async fn offer_rejects_a_null_session_id() -> Result<(), common::BoxError> {
    run_case("null-id").await
}

#[tokio::test]
async fn receipt_claims_must_be_unique() -> Result<(), common::BoxError> {
    run_case("nested-duplicate").await
}

#[tokio::test]
async fn inventory_items_require_named_fields() -> Result<(), common::BoxError> {
    run_case("array-item").await
}

#[tokio::test]
async fn offer_must_be_a_single_document() -> Result<(), common::BoxError> {
    run_case("trailing").await
}

#[tokio::test]
async fn oversized_offer_reserves_nothing() -> Result<(), common::BoxError> {
    run_case("oversized").await
}

#[tokio::test]
async fn signed_claims_require_named_fields() -> Result<(), common::BoxError> {
    run_case("array-claims").await
}

#[tokio::test]
async fn receipt_blob_digests_require_named_fields() -> Result<(), common::BoxError> {
    run_case("array-blob").await
}
