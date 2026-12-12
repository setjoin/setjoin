//! Real PUT requests through the gateway, receipt-backed reducer and S3 client.
use crate::{
    common::{self, BoxError},
    f16_download::route,
    f16_http::{json_rows, Server, Window},
    f16_storage::{Op, Storage},
};
use hyper::Request;
use jiff::{SignedDuration, Timestamp};
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_worker_adapters::recovery_worker::S3Store;
use sha2::{Digest, Sha256};
use std::{ffi::OsString, sync::Arc};
use tokio_postgres::Client;

const REQUEST_ID: &str = "blob-upload";

#[derive(Clone, Copy, PartialEq)]
enum Case {
    Success,
    Repeat,
    Foreign,
    Governance,
    Compliance,
    Refused,
    Invalid,
    Mismatch,
    OverQuota,
    BadPolicy,
}

impl Case {
    fn mode(self) -> Option<&'static str> {
        match self {
            Self::Governance | Self::Refused => Some("governance"),
            Self::Compliance => Some("compliance"),
            _ => None,
        }
    }

    fn response(self) -> (u16, &'static [u8]) {
        match self {
            Self::Invalid => (400, b"invalid blob ID\n"),
            Self::Mismatch => (400, b"sha256 mismatch\n"),
            Self::OverQuota => (413, b"storage quota exceeded\n"),
            Self::BadPolicy => (500, b"upload failed\n"),
            _ => (201, b""),
        }
    }
}

/// The real HTTP path reads the deployment policy from the environment.
/// Scope changes to this serialized test, including on early returns.
struct Policy(Vec<(&'static str, Option<OsString>)>);
impl Policy {
    fn install(case: Case) -> Self {
        let mut original = Vec::new();
        for (key, value) in [
            (
                "WORM_MODE",
                match case {
                    Case::BadPolicy => "invalid",
                    Case::OverQuota => "governance", // rollback must cancel the pending arm
                    _ => case.mode().unwrap_or(""),
                },
            ),
            ("WORM_RETENTION_DAYS", "30"),
            (
                "BLOB_USER_QUOTA_BYTES",
                if case == Case::OverQuota { "1" } else { "0" },
            ),
        ] {
            original.push((key, std::env::var_os(key)));
            std::env::set_var(key, value);
        }
        Self(original)
    }
}
impl Drop for Policy {
    fn drop(&mut self) {
        for (key, value) in &self.0 {
            if let Some(old) = value {
                std::env::set_var(key, old)
            } else {
                std::env::remove_var(key)
            }
        }
    }
}

async fn accounting(owner: &Client, users: &[i64], hashes: &[String]) -> Result<Value, BoxError> {
    let mut rows = json!({});
    for (table, field) in [
        ("blobs", "sha256"),
        ("blob_gc_state", "blob_sha256"),
        ("work_items", "payload->>'sha256'"),
    ] {
        let sql = format!("SELECT to_jsonb(t)::text FROM {table} t WHERE {field}=ANY($1)");
        rows[table] = json!(json_rows(owner, &sql, &[&hashes]).await?);
    }
    for table in ["blob_user_charges", "blob_user_usage"] {
        let sql = format!("SELECT to_jsonb(t)::text FROM {table} t WHERE user_id=ANY($1)");
        rows[table] = json!(json_rows(owner, &sql, &[&users]).await?);
    }
    Ok(rows)
}

fn storage_effects(
    storage: &Storage,
    case: Case,
    hash: &str,
    bytes: &[u8],
    first: bool,
    start: Timestamp,
) -> Result<Option<String>, BoxError> {
    if matches!(case, Case::Invalid | Case::BadPolicy) {
        storage.check(&[], None)?;
        return Ok(None);
    }
    let promoted = case.response().0 == 201;
    let stage = storage.temp_key("tmp/blob-upload/")?;
    let mut expected = vec![Op::Put(stage.clone(), "text/plain".into(), bytes.to_vec())];
    if promoted {
        expected.push(Op::Copy(stage.clone(), hash.to_owned()));
    }
    storage.expect_cleanup(&mut expected, &stage, first)?;
    let mut retention = None;
    if let Some(mode) = case.mode() {
        let events = storage.events();
        let Some(Op::Retention(_, xml)) = events.get(expected.len()) else {
            return Err("missing object lock".into());
        };
        let prefix = format!(
            "<Retention xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <Mode>{}</Mode><RetainUntilDate>",
            mode.to_ascii_uppercase(),
        );
        let until = xml
            .strip_prefix(&prefix)
            .and_then(|v| v.strip_suffix("</RetainUntilDate></Retention>"))
            .ok_or("wrong object lock mode or retention XML")?;
        let armed = until.parse::<Timestamp>()? - SignedDuration::from_secs(30 * 86_400);
        if armed < start || armed > Timestamp::now() {
            return Err("wrong retention horizon".into());
        }
        // A retried policy must use the same mode and expiry on every attempt.
        for _ in 0..if case == Case::Refused { 10 } else { 1 } {
            expected.push(Op::Retention(hash.into(), xml.clone()));
        }
        retention = Some(until.to_owned());
    }
    storage.check(&expected, promoted.then_some((hash, bytes)))?;
    Ok(retention)
}

/// The worker must be able to pick this item up immediately. The same date
/// must occur in the failed S3 request, the payload and its idempotency key.
async fn pending_retry(
    owner: &Client,
    window: &Window,
    row: &Value,
    hash: &str,
    until: &str,
) -> Result<Value, BoxError> {
    let id = row["id"]
        .as_i64()
        .filter(|i| *i > 0)
        .ok_or("invalid WORM work id")?;
    let created = window.generated(owner, &row["created_at"]).await?;
    let scheduled = window.generated(owner, &row["run_at"]).await?;
    let updated = window.generated(owner, &row["updated_at"]).await?;
    Ok(json!({
        "id":id, "kind":"blob.worm_arm", "idempotency_key":format!("blob.worm_arm:{hash}:{until}"),
        "payload":{"sha256":hash,"object_key":hash,"mode":"governance","retain_days":30,
                   "retain_until":until,"version_id":null},
        "status":"pending","attempts":0,"max_attempts":20,"priority":0,
        "lease_expires_at":null,"locked_by":null,"claim_generation":0,"last_error":null,
        "run_at":scheduled,"created_at":created,"updated_at":updated
    }))
}

struct Charge<'a> {
    user: i64,
    hash: &'a str,
    size: usize,
    until: Option<&'a str>,
    retry: bool,
}

impl Charge<'_> {
    async fn check(
        &self,
        owner: &Client,
        window: &Window,
        rows: &Value,
    ) -> Result<Option<Value>, BoxError> {
        let hash = self.hash;
        let created = window
            .generated(owner, &rows["blobs"][0]["created_at"])
            .await?;
        let charged = window
            .generated(owner, &rows["blob_user_charges"][0]["charged_at"])
            .await?;
        let mut touched = created.clone();
        let mut locked = Value::Null;
        let mut audit = None;
        let mut jobs = Vec::new();
        if let Some(until) = self.until {
            if self.retry {
                jobs.push(pending_retry(owner, window, &rows["work_items"][0], hash, until).await?);
            } else {
                let stamp = owner
                    .query_one("SELECT to_jsonb($1::text::timestamptz) #>> '{}'", &[&until])
                    .await?;
                locked = json!(stamp.get::<_, &str>(0));
                touched = window
                    .generated(owner, &rows["blob_gc_state"][0]["last_touched_at"])
                    .await?;
                audit = Some(json!({
                    "user_id":null,"ip":null,"action":"blob_gc_worm_lock_armed",
                    "target_type":"blob","target_id":null,"before_state":null,
                    "after_state":{"sha256":hash, "worm_locked_until":locked,
                    "reason":"worm_put_apply"},
                    "notes":"Recorded S3 Object Lock WORM retention horizon in blob_gc_state"
                }));
            }
        }
        let expected = json!({
            "blobs":[{"sha256":hash,"minio_ref":format!("mailblobs/{hash}"),
                      "size_bytes":self.size,"content_type":"text/plain","created_at":created}],
            "blob_user_charges":[{"user_id":self.user, "blob_sha256":hash,
            "size_bytes":self.size, "charged_at":charged}],
            "blob_user_usage":[{"user_id":self.user, "charged_bytes":self.size,
            "updated_at":created}],
            "blob_gc_state":[{"blob_sha256":hash,"gc_state":"active","last_touched_at":touched,
                              "reclaim_eligible_at":null,"purging_at":null,"retain_until":null,
                              "worm_locked_until":locked}],
            "work_items":jobs,
        });
        check::same("after upload", &expected, rows)?;
        Ok(audit)
    }
}

async fn run_case(case: Case) -> Result<(), BoxError> {
    let _serial = common::recovery::SERIAL.lock().await;
    let Some(db) = Db::for_case("blob-upload") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "blobs1-put").await?;
    let foreign = fixture::account(&owner, "blobs1-put-foreign").await?;
    let users = [account.user, foreign.user];
    let bytes = if matches!(case, Case::Success | Case::Governance | Case::Refused) {
        "blobs1 uploaded payload"
    } else {
        "blobs1 uploaded payload!"
    };
    let hash = format!("{:x}", Sha256::digest(bytes));
    let target = match case {
        Case::Invalid => "invalid".to_owned(),
        Case::Mismatch => format!("{:x}", Sha256::digest("different bytes")),
        _ => hash.clone(),
    };
    let hashes = [hash.clone(), target.clone()];
    let _policy = Policy::install(case);
    let result = async {
        let storage = if case == Case::Refused {
            Storage::configured("us-east-1", None, true).await
        } else {
            Storage::new("us-east-1", None).await
        };
        let store = Arc::new(S3Store::new(
            &format!("http://{}", storage.address),
            "mailblobs",
            "test-access",
            "test-secret",
        )?);
        common::assert_native_route(16, "PUT", "/blobs/{sha256}");
        let server = Server::start(route(&db, store, db.worker_dsn())?).await?;
        let mut before = accounting(&owner, &users, &hashes).await?;
        check::same(
            "empty upload fixture",
            &json!({
                "blobs":[], "blob_user_charges":[], "blob_user_usage":[], "blob_gc_state":[],
                "work_items":[]
            }),
            &before,
        )?;
        let attempts = if matches!(case, Case::Repeat | Case::Foreign) {
            2
        } else {
            1
        };
        for iteration in 0..attempts {
            let first = iteration == 0;
            let actor = if case == Case::Foreign && !first {
                foreign.user
            } else {
                account.user
            };
            let window = Window::open(&db, &owner, &[&account, &foreign]).await?;
            let mut work = db.listen("work").await?;
            let request = Request::put(format!("/api/blobs/{target}"))
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("x-request-id", REQUEST_ID)
                .header("content-type", "text/plain")
                .header(
                    "authorization",
                    format!("Bearer {}", common::recovery_token(actor)),
                )
                .body(common::full(bytes))?;
            let start = Timestamp::now();
            let response = common::send(server.address, request).await;
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            let body = common::body_bytes(response).await;
            let (expected, raw) = case.response();
            let media = (!raw.is_empty()).then_some("text/plain; charset=utf-8");
            check::reply(status, &headers, &body, expected, media)?;
            check::api_headers(&headers, REQUEST_ID, &[])?;
            if body.as_ref() != raw {
                return Err("wrong upload response body".into());
            }
            let retention = storage_effects(&storage, case, &hash, bytes.as_bytes(), first, start)?;
            let rows = accounting(&owner, &users, &hashes).await?;
            let audit = if first && expected == 201 {
                let charge = Charge {
                    user: account.user,
                    hash: &hash,
                    size: bytes.len(),
                    until: retention.as_deref(),
                    retry: case == Case::Refused,
                };
                charge.check(&owner, &window, &rows).await?
            } else {
                // A second caller may deduplicate but never acquire a charge.
                // A failed upload must leave neither charges nor durable intents.
                check::same("preserved upload state", &before, &rows)?;
                None
            };
            let wakeups: Vec<_> = if case == Case::Refused {
                vec!["blob.worm_arm"]
            } else {
                vec![]
            };
            if work.drain(&owner).await? != wakeups {
                return Err("wrong worker notifications".into());
            }
            window.check(&owner, audit).await?;
            before = rows;
        }
        Ok::<_, BoxError>(())
    }
    .await;
    owner
        .execute(
            "DELETE FROM work_items WHERE kind='blob.worm_arm' AND \
             payload->>'sha256'=$1",
            &[&hash],
        )
        .await?;
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
        .await?;
    owner
        .execute(
            "DELETE FROM admin_audit_log WHERE action='blob_gc_worm_lock_armed' \
        AND user_id IS NULL AND after_state->>'sha256'=$1",
            &[&hash],
        )
        .await?;
    owner.batch_execute("COMMIT").await?;
    owner
        .execute("DELETE FROM blobs WHERE sha256=$1", &[&hash])
        .await?;
    common::remove_blob_account(&owner, &account).await?;
    common::remove_blob_account(&owner, &foreign).await?;
    result
}

#[tokio::test]
async fn upload_accounts_and_promotes_verified_bytes() -> Result<(), BoxError> {
    run_case(Case::Success).await
}

#[tokio::test]
async fn repeated_upload_does_not_charge_again() -> Result<(), BoxError> {
    run_case(Case::Repeat).await
}

#[tokio::test]
async fn another_user_can_deduplicate_without_taking_the_charge() -> Result<(), BoxError> {
    run_case(Case::Foreign).await
}

#[tokio::test]
async fn worm_upload_applies_retention_to_the_canonical_key() -> Result<(), BoxError> {
    run_case(Case::Governance).await
}

#[tokio::test]
async fn worm_retention_failure_is_not_fatal() -> Result<(), BoxError> {
    run_case(Case::Refused).await
}

#[tokio::test]
async fn invalid_hash_does_not_upload_or_charge() -> Result<(), BoxError> {
    run_case(Case::Invalid).await
}

#[tokio::test]
async fn worm_compliance_upload_applies_retention_to_the_canonical_key() -> Result<(), BoxError> {
    run_case(Case::Compliance).await
}

#[tokio::test]
async fn wrong_digest_removes_staging_without_charge() -> Result<(), BoxError> {
    run_case(Case::Mismatch).await
}

#[tokio::test]
async fn quota_rollback_cancels_retention_and_discards_staging() -> Result<(), BoxError> {
    run_case(Case::OverQuota).await
}

#[tokio::test]
async fn invalid_retention_policy_fails_before_storage() -> Result<(), BoxError> {
    run_case(Case::BadPolicy).await
}
