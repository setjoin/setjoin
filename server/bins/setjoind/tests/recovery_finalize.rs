//! Full finalization effects plus independently framed ClamAV and S3 peers.
use crate::{
    common,
    f16_http::Server,
    recovery_fixture::{self, Attempt, Reply},
    recovery_objects::{Op, Storage},
};
use common::BoxError;
use hyper::Request;
use serde_json::json;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::recovery_finalize::{ClamAV, FinalizeRoute};
use sha2::{Digest, Sha256};
use std::sync::Arc;

const RAW: &str = concat!(
    "From: Sender <sender@example.test>\r\n",
    "To: recipient@example.test\r\n",
    "Subject: recovered message\r\n",
    "Message-ID: <blobs1-recovered@example.test>\r\n",
    "Date: Fri, 30 Oct 2026 12:00:00 +0000\r\n",
    "Content-Type: text/plain; charset=utf-8\r\n",
    "\r\n",
    "Recovered body\r\n",
    "\r\n",
    "Second paragraph.\r\n",
);

#[tokio::test]
async fn verified_raw_message_is_scanned_and_quarantined() -> Result<(), BoxError> {
    run_case("success").await
}

async fn run_case(case: &str) -> Result<(), BoxError> {
    let _serial = common::recovery::SERIAL.lock().await;
    let Some(db) = Db::for_case("recovery-finalize") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "blobs1-finalize").await?;
    let foreign = fixture::account(&owner, "blobs1-finalize-foreign").await?;
    let ids = owner
        .query_one(
            "SELECT gen_random_uuid()::text,gen_random_uuid()::text,\
             gen_random_uuid()::text,gen_random_uuid()::text",
            &[],
        )
        .await?;
    let incident: String = ids.get(0);
    let session: String = ids.get(1);
    let device: String = ids.get(2);
    let boot: String = ids.get(3);
    let hash = format!("{:x}", Sha256::digest(RAW));
    let identity = format!("{:x}", Sha256::digest(&session));
    let lineage = format!("{:x}", Sha256::digest(format!("{session}:lineage")));

    let result = async {
        owner
            .execute(
                "INSERT INTO mail_recovery_incidents(id,installation_id,minimum_timeline,\
                 maximum_timeline,reason,opened_by,step_up_binding,expires_at,\
                 idempotency_key) VALUES($1::text::uuid,gen_random_uuid(),1,1,'blobs1 \
                 finalize',$2,decode(repeat('aa',32),'hex'),now()+interval '1 hour',\
                 gen_random_uuid())",
                &[&incident, &a.user],
            )
            .await?;
        let receipt = json!({"claims":{"timelineGeneration":"1","bootEpoch":boot}});
        owner
            .execute(
                "INSERT INTO mail_recovery_upload_sessions(id,incident_id,mailbox_id,\
                 uploading_user_id,device_id,artifact_identity,lineage_sha256,\
                 raw_mime_sha256,eligibility,declared_size,total_declared_size,receipt,\
                 consented_at,expires_at,idempotency_key) VALUES($1::text::uuid,\
                 $2::text::uuid,$3,$4,$5::text::uuid,decode($6,'hex'),decode($7,'hex'),\
                 decode($8,'hex'),'received',$9,$9,$10::text::jsonb,now(),now()+interval '1 \
                 hour',gen_random_uuid())",
                &[
                    &session,
                    &incident,
                    &a.mailbox,
                    &a.user,
                    &device,
                    &identity,
                    &lineage,
                    &hash,
                    &(RAW.len() as i64),
                    &receipt.to_string(),
                ],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO mail_recovery_upload_items(session_id,item_id,role,sha256,\
                 declared_size,next_offset,object_ref,status) VALUES($1::text::uuid,'raw',\
                 'raw',decode($2,'hex'),$3,$3,$2,'verified')",
                &[&session, &hash, &(RAW.len() as i64)],
            )
            .await?;

        let (clamd_address, mut scans) = scanner().await?;
        let storage = Storage::new("us-east-1", Some((&hash, RAW.as_bytes()))).await;
        let route = FinalizeRoute(
            recovery_fixture::commands(&db, storage.address).await?,
            Some(Arc::new(ClamAV::new(clamd_address.to_string()))),
        );
        common::assert_native_route(16, "POST", "/recovery/uploads/{sessionId}/finalize");
        let server = Server::start(route).await?;
        let caller = if case == "foreign" {
            foreign.user
        } else {
            a.user
        };
        let target = if case == "invalid" {
            "invalid"
        } else {
            &session
        };
        const ID: &str = "recovery-finalize";
        let attempts = if case == "repeat" { 2 } else { 1 };
        for iteration in 0..attempts {
            let mut attempt = Attempt::open(&db, &owner, &[&a, &foreign]).await?;
            let response = common::send(
                server.address,
                Request::post(format!("/api/recovery/uploads/{target}/finalize"))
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
            let mut reads = Vec::new();
            let reply = match case {
                "foreign" => Reply::Problem(400, "mail recovery operation failed"),
                "invalid" => Reply::Problem(400, "invalid recovery identifier"),
                "success" | "repeat" => {
                    if iteration == 0 {
                        reads.push(Op::Read(hash.clone()));
                        let frames = scans
                            .try_recv()
                            .map_err(|_| "no ClamAV scan before finalization")?;
                        if frames != vec![RAW.as_bytes().to_vec()] {
                            return Err("incorrect ClamAV frame sequence".into());
                        }
                        let rows = attempt.rows().await?;
                        let created = attempt
                            .generated(&rows["artifacts"][0]["created_at"])
                            .await?;
                        let id = rows["artifacts"][0]["id"].as_str().ok_or("no artifact")?;
                        if setjoin_contracts::ids::parse_nonzero_uuid(id).as_deref() != Some(id)
                            || id == session
                            || id == incident
                        {
                            return Err("invalid quarantine identifier".into());
                        }
                        attempt.expected["sessions"][0]["updated_at"] = created.clone();
                        attempt.expected["sessions"][0]["status"] = json!("quarantined");
                        attempt.expected["artifacts"] = json!([{
                            "id":id, "session_id":session, "incident_id":incident,
                            "mailbox_id":a.mailbox,
                            "uploading_user_id":a.user, "device_id":device,
                            "artifact_identity":format!("\\x{identity}"),
                            "lineage_sha256":format!("\\x{lineage}"),
                            "raw_mime_sha256":format!("\\x{hash}"),
                            "raw_mime_size":RAW.len(), "raw_ref":hash, "receipt":receipt,
                            "signed_timeline":1, "signed_boot_epoch":boot,
                            "parsed_headers":{
                                "messageId":"<blobs1-recovered@example.test>",
                                "subject":"recovered message",
                                "fromAddr":"sender@example.test", "fromName":"Sender",
                                "toAddrs":[{"email":"recipient@example.test"}],
                                "ccAddrs":[],"bccAddrs":[],"inReplyTo":"","references":"",
                                "bodyText":"Recovered body\r\n\r\nSecond paragraph.","bodyHtml":"",
                                "receivedAt":"2026-10-30T12:00:00Z","eligibility":"received"
                            },
                            "blob_inventory":[], "malware_status":"clean",
                            "status":"quarantined", "rejection_reason":null,
                            "fork_consented_by":null, "fork_consented_at":null,
                            "created_at":created, "terminal_at":null
                        }]);
                        attempt.audit(
                            a.user,
                            "mail_recovery_artifact_offer",
                            "mail_recovery_incident",
                            json!({
                                "incidentId":incident,
                                "mailboxId":a.mailbox.to_string(),
                                "artifactIdentity":identity,
                                "status":"quarantined"
                            }),
                        );
                        attempt.event(json!({"incident_id":incident,"status":"quarantined"}));
                    }
                    Reply::Json(
                        201,
                        json!({"id":attempt.expected["artifacts"][0]["id"],"status":"quarantined","replayed":iteration==1}),
                    )
                }
                _ => return Err("unknown finalize case".into()),
            };
            reply.check(ID, response).await?;
            if scans.try_recv().is_ok() {
                return Err("unexpected ClamAV request".into());
            }
            storage.check(&reads, Some((&hash, RAW.as_bytes())))?;
            attempt.check().await?;
        }
        Ok::<_, BoxError>(())
    }.await;
    recovery_fixture::cleanup(&owner, &incident, &a, &foreign).await?;
    result
}

async fn scanner() -> Result<
    (
        std::net::SocketAddr,
        tokio::sync::mpsc::UnboundedReceiver<Vec<Vec<u8>>>,
    ),
    BoxError,
> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let clamd = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = clamd.local_addr()?;
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((stream, _)) = clamd.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                loop {
                    let mut command = String::new();
                    if stream.read_line(&mut command).await.unwrap_or(0) == 0 {
                        break;
                    }
                    if command != "nINSTREAM\n" {
                        return;
                    }
                    let mut frames = Vec::new();
                    loop {
                        let size = stream.read_u32().await.unwrap() as usize;
                        if size == 0 {
                            break;
                        }
                        if size > 4096 {
                            return;
                        }
                        let mut frame = vec![0; size];
                        stream.read_exact(&mut frame).await.unwrap();
                        frames.push(frame);
                    }
                    if tx.send(frames).is_err()
                        || stream.get_mut().write_all(b"stream: OK\n").await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    Ok((addr, rx))
}

#[tokio::test]
async fn foreign_caller_cannot_finalize_another_upload() -> Result<(), BoxError> {
    run_case("foreign").await
}

#[tokio::test]
async fn invalid_finalize_identifier_does_not_read_or_scan() -> Result<(), BoxError> {
    run_case("invalid").await
}

#[tokio::test]
async fn repeated_finalize_reuses_artifact_without_scan_or_audit() -> Result<(), BoxError> {
    run_case("repeat").await
}
