//! One actual deletion sweep, including per-project retries and receipt checks.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};
fn hash(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn signer() -> Result<setjoin_mailboxes::exchange_artifact::ReceiptSigner, BoxError> {
    Ok(
        setjoin_mailboxes::exchange_artifact::ReceiptSigner::from_pkcs8(
            &[
                &[
                    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04,
                    0x22, 0x04, 0x20,
                ][..],
                &[0x22; 32],
            ]
            .concat(),
            "blobs1-test-continuity",
        )?,
    )
}

struct Deletion {
    id: i64,
    project: i64,
    actor: i64,
    run: Option<i64>,
    artifacts: Vec<Value>,
    subject: String,
}

fn receipt(fx: &Fx, v: &Value, request: &Deletion) -> Result<String, BoxError> {
    let cl = &v["receipt"]["claims"];
    let project = request.project;
    let tenant = if project == fx.pa {
        fx.a.domain
    } else {
        fx.b.domain
    };
    let receipt_id = hash(artifact::receipt_bytes(cl, true)?.as_bytes());
    let issued = cl["issuedAt"].as_str().ok_or("issuedAt")?;
    if issued.len() != 20
        || !issued.ends_with('Z')
        || jiff::Timestamp::now()
            .duration_since(issued.parse::<jiff::Timestamp>()?)
            .as_secs()
            .abs()
            > 120
    {
        return Err("receipt time".into());
    }
    let expected = json!({"schemaVersion":"setjoin.exchange.receipt/v1","receiptId":receipt_id,"kind":"deletion",
        "subjectSha256":request.subject,"installationId":fx.installation,"tenantId":tenant,"projectId":project,
        "keyId":"blobs1-test-continuity","issuedAt":issued,"disposition":"backup_expiry_pending"});
    check::same("signed deletion claims", &expected, cl)?;
    let pubkey = Ed25519KeyPair::from_seed_unchecked(&[0x22; 32]).map_err(|_| "key")?;
    let sig = URL_SAFE_NO_PAD.decode(v["receipt"]["signature"].as_str().ok_or("signature")?)?;
    UnparsedPublicKey::new(&ED25519, pubkey.public_key())
        .verify(artifact::receipt_bytes(cl, false)?.as_bytes(), &sig)
        .map_err(|_| "signature")?;
    if v["signature"]
        != format!(
            "\\x{}",
            sig.iter().map(|b| format!("{b:02x}")).collect::<String>()
        )
    {
        return Err("receipt metadata".into());
    }
    check::same(
        "deletion receipt",
        &json!({"claims":expected,"algorithm":"ed25519","signature":URL_SAFE_NO_PAD.encode(sig)}),
        &v["receipt"],
    )?;
    Ok(receipt_id)
}

fn finalized(fx: &Fx, request: &Deletion, e: &mut state::Effects) -> Result<(), BoxError> {
    let actor = request.actor;
    let project = request.project;
    let id = request.id;
    let v = check::row_mut(
        &mut e.actual["receipts"],
        "subject_digest",
        &json!(request.subject),
    )?
    .clone();
    let rid = v["id"]
        .as_i64()
        .filter(|n| *n > 0)
        .ok_or("receipt row id")?;
    let receipt_id = receipt(fx, &v, request)?;
    e.add("receipts",&json!({"id":rid,"run_id":request.run,"kind":"deletion","subject_digest":request.subject,
        "receipt":v["receipt"],"signature_algorithm":"ed25519","signing_key_id":"blobs1-test-continuity",
        "signature":v["signature"],"created_by":actor,"created_at":e.time.check(&v["created_at"])?}))?;
    let at = e
        .time
        .check(&check::row_mut(&mut e.actual["deletions"], "id", &json!(id))?["updated_at"])?;
    let deletion = check::row_mut(&mut e.expected["deletions"], "id", &json!(id))?;
    deletion["updated_at"] = at.clone();
    deletion["state"] = json!("backup_pending");
    for a in &request.artifacts {
        let artifact = check::row_mut(&mut e.expected["artifacts"], "id", &a["id"])?;
        artifact["disposition"] = json!("backup_expiry_pending");
        artifact["deleted_at"] = at.clone();
        e.add("tombstones",&json!({"artifact_digest":a["sha256"],"run_id":a["runId"],"disposition":"backup_expiry_pending",
            "requested_by":actor,"receipt_id":format!("{receipt_id}-{}",a["id"]),"created_at":v["created_at"]}))?;
    }
    e.audit_write(
        actor,
        "delete.active_store",
        "project",
        project,
        &json!({"requestId":id,"receiptId":rid,"disposition":"backup_expiry_pending"}),
        Some("retention expired"),
    );
    e.events
        .push(json!({"event":"deletion.backup_pending","projectId":project,"requestId":id}));
    Ok(())
}

pub async fn run(kind: &str) -> Result<(), BoxError> {
    let _lock = SERIAL.lock().await;
    let Some(db) = Db::for_case("exchange-deletion-worker") else {
        return Ok(());
    };
    let c = db.connect().await?;
    let fx = Fx::build(&c, "bundle", "success").await?;
    let start = state::audit_start(&c).await?;
    let result = exercise(&db, &c, &fx, kind).await;
    fx.remove(&c).await?;
    c.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{start}; COMMIT;")).await?;
    result
}

async fn exercise(
    db: &Db,
    c: &tokio_postgres::Client,
    fx: &Fx,
    kind: &str,
) -> Result<(), BoxError> {
    let s3 = fake_s3::DriveS3::start().await;
    let mut requests = vec![];
    for (n, (project, run, actor)) in [(fx.pa, fx.ra, fx.a.user), (fx.pb, fx.rb, fx.b.user)]
        .into_iter()
        .enumerate()
    {
        let mut artifacts = vec![];
        if kind != "empty" {
            for j in 0..2 {
                let key = format!("exchange-fixture/{project}/{run}/{j}");
                s3.put(&key, b"opaque encrypted artifact", 0);
                if kind == "fail-delete" && n == 0 && j == 0 {
                    s3.flaky_delete(&key, 1);
                }
                let id:i64=c.query_one("INSERT INTO exchange_assessment_artifacts(run_id,kind,object_key,sha256,crypto_profile,key_id) VALUES ($1,'bundle',$2,$3,'standard','db-encryption-key:v1') RETURNING id",&[&run,&key,&format!("{n}{j}{}","a".repeat(62))]).await?.get(0);
                artifacts.push((id, run, key, format!("{n}{j}{}", "a".repeat(62))));
            }
        }
        let scope = if kind == "artifact" {
            "artifact"
        } else if kind == "run" {
            "run"
        } else {
            "project"
        };
        let artifact = if scope == "artifact" {
            Some(artifacts[0].0)
        } else {
            None
        };
        let run_id = if scope == "project" { None } else { Some(run) };
        let id:i64=c.query_one("INSERT INTO exchange_assessment_deletion_requests(project_id,run_id,artifact_id,scope,reason,requested_by) VALUES ($1,$2,$3,$4,'retention expired',$5) RETURNING id",&[&project,&run_id,&artifact,&scope,&actor]).await?.get(0);
        let artifacts: Vec<Value> = artifacts
            .iter()
            .filter(|(id, _, _, _)| artifact.is_none_or(|a| a == *id))
            .map(|(id, run, key, sha)| json!({"id":id,"runId":run,"objectKey":key,"sha256":sha}))
            .collect();
        // json! map is sorted: encode the signed field order explicitly, including each artifact.
        let a = artifacts
            .iter()
            .map(|a| {
                format!(
                    "{{\"id\":{},\"runId\":{},\"objectKey\":{},\"sha256\":{}}}",
                    a["id"], a["runId"], a["objectKey"], a["sha256"]
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let subject=format!("{{\"requestId\":{id},\"projectId\":{project},\"scope\":\"{scope}\",\"artifacts\":[{a}]}}");
        requests.push(Deletion {
            id,
            project,
            actor,
            run: run_id,
            artifacts,
            subject: hash(subject.as_bytes()),
        });
    }
    if kind == "feature-off" {
        c.execute("UPDATE feature_toggles SET enabled=false WHERE key='feature.exchange_replacement_assessment'",&[]).await?;
    }

    let pool = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 2)?
        .with_audit_keys("22".repeat(32), String::new());
    let store = std::sync::Arc::new(setjoin_worker_adapters::recovery_worker::S3Store::new(
        &format!("http://{}", s3.addr),
        "mailblobs",
        "test-access",
        "test-secret",
    )?);

    let worker = setjoin_http_adapters::exchange_deletion::DeletionWorker::new(
        pool,
        store,
        std::sync::Arc::new(signer()?),
    );
    let mut remaining = s3.keys();
    // A failed delete must not block the second project. The retry processes
    // just the pending request. A final idle tick must not duplicate anything.
    for tick in 0..if kind == "fail-delete" { 3 } else { 2 } {
        let watch = state::Watch::start(db, c, fx).await?;
        worker.tick().await;
        let mut e = watch.finish(c, fx).await?;
        let mut io = vec![];
        for (index, req) in requests.iter().enumerate() {
            if tick > 0 && !(tick == 1 && kind == "fail-delete" && index == 0) {
                continue;
            }
            let failed = kind == "fail-delete" && tick == 0 && index == 0;
            for artifact in &req.artifacts {
                let key = artifact["objectKey"].as_str().ok_or("object key")?;
                io.push(json!({"method":"DELETE","path":format!("/mailblobs/{key}")}));
                if failed {
                    break;
                }
                remaining.retain(|k| k != key);
            }
            if !failed {
                finalized(fx, req, &mut e)?;
            }
        }
        e.expected["tombstones"]
            .as_array_mut()
            .ok_or("tombstones")?
            .sort_by_key(|r| {
                (
                    r["run_id"].as_i64(),
                    r["artifact_digest"].as_str().map(str::to_owned),
                )
            });
        check::same("delete order", &json!(io), &json!(s3.take_log()))?;
        check::same("remaining objects", &json!(remaining), &json!(s3.keys()))?;
        watch.verify(c, e).await?;
    }
    Ok::<_, BoxError>(())
}
