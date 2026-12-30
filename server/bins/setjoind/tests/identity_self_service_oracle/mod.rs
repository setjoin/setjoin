use crate::admin_cases as admin;
mod projection;
mod response;
mod state;
use crate::common::{self, BoxError};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::{BoxFuture, TrustedProxies};
use setjoind::{Config, Gateway, RouteTable};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

struct PublicFixture;
impl setjoin_admin_adapters::identity_self_service::HostResolver for PublicFixture {
    fn resolve(&self, _host: String) -> BoxFuture<Option<Vec<std::net::IpAddr>>> {
        Box::pin(async { Some(vec!["93.184.216.34".parse().unwrap()]) })
    }
}

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn snapshot(
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    b: &fixture::Account,
    action: &str,
) -> Result<Value, BoxError> {
    let rows=c.query("SELECT jsonb_build_object('id',id,'user_id',user_id,'name',name,'label',label,'token_hash',token_hash,'revoked',revoked_at IS NOT NULL,'expires',expires_at IS NOT NULL,'last_used',last_used_at IS NOT NULL)::text FROM app_passwords WHERE user_id=ANY($1) ORDER BY id", &[&vec![a.user,b.user]]).await?;
    let mut value = json!({"app_passwords":rows.iter().map(|r|serde_json::from_str::<Value>(&r.get::<_,String>(0))).collect::<Result<Vec<_>,_>>()?});
    if action.starts_with("migration-") {
        let rows = c
            .query(
                "SELECT to_jsonb(j)::text FROM migration_jobs j WHERE user_id=ANY($1) ORDER BY id",
                &[&vec![a.user, b.user]],
            )
            .await?;
        value["migration_jobs"] = json!(rows
            .iter()
            .map(|r| serde_json::from_str::<Value>(&r.get::<_, String>(0)))
            .collect::<Result<Vec<_>, _>>()?);
    }
    if action == "migration-delete" {
        let rows=c.query("SELECT to_jsonb(s)::text FROM migration_source_instances s JOIN migration_jobs j ON j.id=s.job_id WHERE j.user_id=ANY($1) ORDER BY s.id",&[&vec![a.user,b.user]]).await?;
        value["migration_source_instances"] = json!(rows
            .iter()
            .map(|r| serde_json::from_str::<Value>(&r.get::<_, String>(0)))
            .collect::<Result<Vec<_>, _>>()?);
    }
    if action.starts_with("cert-") || action.starts_with("recipient-") {
        for (key,sql) in [
            ("user_smime_certs","SELECT to_jsonb(s)::text FROM user_smime_certs s WHERE user_id=ANY($1) ORDER BY id"),
            ("recipient_smime_certs","SELECT to_jsonb(s)::text FROM recipient_smime_certs s WHERE owner_user_id=ANY($1) ORDER BY id"),
        ] {
            value[key]=json!(c.query(sql,&[&vec![a.user,b.user]]).await?.iter().map(|r|serde_json::from_str::<Value>(&r.get::<_,String>(0))).collect::<Result<Vec<_>,_>>()?);
        }
    }
    if action.starts_with("hook-") {
        let rows=c.query("SELECT to_jsonb(w)::text FROM webhook_subscriptions w WHERE user_id=ANY($1) ORDER BY id",&[&vec![a.user,b.user]]).await?;
        value["webhook_subscriptions"] = json!(rows
            .iter()
            .map(|r| serde_json::from_str::<Value>(&r.get::<_, String>(0)))
            .collect::<Result<Vec<_>, _>>()?);
    }
    if action == "tips" {
        for (key,sql,owners) in [
            ("preferences","SELECT jsonb_build_object('user_id',id,'external_sender_warning',external_sender_warning)::text FROM users WHERE id=ANY($1) ORDER BY id",vec![a.user,b.user]),
            ("vacation_settings","SELECT to_jsonb(v)::text FROM vacation_settings v WHERE mailbox_id=ANY($1) ORDER BY mailbox_id",vec![a.mailbox,b.mailbox]),
            ("mailbox_delegates","SELECT to_jsonb(d)::text FROM mailbox_delegates d WHERE user_id=ANY($1) ORDER BY mailbox_id,user_id,permission",vec![a.user,b.user]),
        ] {
            value[key]=json!(c.query(sql,&[&owners]).await?.iter().map(|r|serde_json::from_str::<Value>(&r.get::<_,String>(0))).collect::<Result<Vec<_>,_>>()?);
        }
    }
    if action == "receipt" {
        for (key,sql,owners) in [
            ("messages","SELECT jsonb_build_object('message_id',id,'mailbox_id',mailbox_id,'is_read',is_read,'message_header_id',message_id,'subject',subject,'from_addr',from_addr,'received_at',received_at)::text FROM messages WHERE mailbox_id=ANY($1) AND message_id IN ('<idlogin4-receipt-a@source.test>','<idlogin4-receipt-b@source.test>') ORDER BY mailbox_id,id",vec![a.mailbox,b.mailbox]),
            ("mailbox_states","SELECT jsonb_build_object('mailbox_id',id,'jmap_email_state',jmap_email_state)::text FROM mailboxes WHERE id=ANY($1) ORDER BY id",vec![a.mailbox,b.mailbox]),
            ("read_receipts","SELECT (to_jsonb(r)-'id')::text FROM read_receipts r JOIN messages m ON m.id=r.message_id AND m.received_at=r.received_at WHERE m.mailbox_id=ANY($1) ORDER BY r.message_id,r.recipient_email",vec![a.mailbox,b.mailbox]),
            ("outbound_queue","SELECT (to_jsonb(o)-'id')::text FROM outbound_queue o WHERE EXISTS(SELECT 1 FROM messages m WHERE m.mailbox_id=ANY($1) AND o.message_id LIKE '<mdn-'||m.id::text||'-%@mailserver>') ORDER BY o.message_id",vec![a.mailbox,b.mailbox]),
            ("receipt_policies","SELECT (to_jsonb(p)-'id')::text FROM user_notification_prefs p WHERE user_id=ANY($1) ORDER BY user_id,device_fingerprint NULLS FIRST",vec![a.user,b.user]),
        ] {
            value[key]=json!(c.query(sql,&[&owners]).await?.iter().map(|r|serde_json::from_str::<Value>(&r.get::<_,String>(0))).collect::<Result<Vec<_>,_>>()?);
        }
    }
    Ok(value)
}

// Normalize only a validated DB-transaction clock, never arbitrary MIME bytes.
async fn validate_mdn(
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    message: i64,
    started: std::time::SystemTime,
    value: &Value,
) -> Result<(String, String), BoxError> {
    if value["status"] != "sent" {
        return Err("expected consented MDN".into());
    }
    let mdn = value["mdnMessageId"].as_str().ok_or("missing MDN ID")?;
    let prefix = format!("<mdn-{message}-");
    let clock = mdn
        .strip_prefix(&prefix)
        .and_then(|s| s.strip_suffix("@mailserver>"))
        .ok_or("MDN ID lost its owned message identity")?;
    let (seconds, fraction) = clock
        .split_once('.')
        .ok_or("MDN clock is not PostgreSQL epoch text")?;
    let seconds_value = seconds.parse::<u64>()?;
    if seconds != seconds_value.to_string()
        || fraction.len() != 6
        || !fraction.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("noncanonical MDN clock".into());
    }
    let nanos = format!("{fraction}000").parse::<u32>()?;
    let when = std::time::UNIX_EPOCH
        .checked_add(std::time::Duration::new(seconds_value, nanos))
        .ok_or("MDN clock out of range")?;
    let row = c
        .query_one(
            "SELECT clock_timestamp(),to_char($1::timestamptz,'Dy, DD Mon YYYY HH24:MI:SS +0000')",
            &[&when],
        )
        .await?;
    let finished: std::time::SystemTime = row.get(0);
    let date: String = row.get(1);
    if when < started || when > finished {
        return Err("MDN clock outside the request".into());
    }
    let original = c
        .query_one(
            "SELECT from_addr,message_id FROM messages WHERE id=$1 AND mailbox_id=$2",
            &[&message, &a.mailbox],
        )
        .await?;
    let sender: String = original.get(0);
    let original_id: String = original.get(1);
    let queued=c.query("SELECT from_addr,rcpt_addrs,raw_ref,status,queued_at=$2::timestamptz AND next_attempt_at=$2::timestamptz FROM outbound_queue WHERE message_id=$1",&[&mdn,&when]).await?;
    if queued.len() != 1 {
        return Err("MDN did not publish exactly one queue row".into());
    }
    let queue = &queued[0];
    let mime: String = queue.get(2);
    if queue.get::<_, String>(0) != "x@test"
        || queue.get::<_, Vec<String>>(1) != vec![sender.clone()]
        || queue.get::<_, String>(3) != "pending"
        || !queue.get::<_, bool>(4)
    {
        return Err("MDN queue identity/status/clock mismatch".into());
    }
    for field in [
        "From: x@test\r\n".to_string(),
        format!("To: {sender}\r\n"),
        format!("Message-ID: {mdn}\r\n"),
        format!("Date: {date}\r\n"),
        format!("Original-Message-ID: {original_id}\r\n"),
        format!("Your message was displayed on {date}\r\n"),
    ] {
        if !mime.contains(&field) {
            return Err(format!("MDN omitted validated MIME field {field:?}").into());
        }
    }
    let receipts=c.query("SELECT r.read_at=$3::timestamptz,r.recipient_email FROM read_receipts r JOIN messages m ON m.id=r.message_id AND m.received_at=r.received_at WHERE r.message_id=$1 AND m.mailbox_id=$2",&[&message,&a.mailbox,&when]).await?;
    if receipts.len() != 1
        || !receipts[0].get::<_, bool>(0)
        || receipts[0].get::<_, String>(1) != "x@test"
    {
        return Err("MDN receipt is absent or not atomic with its queue row".into());
    }
    Ok((mdn.to_owned(), date))
}
fn access_token(action: &str, kind: &str, user: i64) -> String {
    if action == "org" && kind == "live-deny" {
        common::recovery_token_with(user, json!({"admin":true,"perms":["users.read"]}))
    } else if action == "org" && kind != "no-permission" {
        common::recovery_token_with(user, json!({"perms":["users.read"]}))
    } else {
        common::recovery_token(user)
    }
}

async fn validate_hook(
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    value: &Value,
    started: std::time::SystemTime,
) -> Result<(i64, String), BoxError> {
    let secret = value["secret"]
        .as_str()
        .ok_or("missing one-time webhook secret")?;
    if secret.len() != 64
        || !secret
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid webhook secret format".into());
    }
    let id = value["id"].as_i64().ok_or("missing webhook id")?;
    let row=c.query_one("SELECT secret,secret_enc,secret_key_id,created_at >= $2::timestamptz AND updated_at >= $2::timestamptz AND created_at <= clock_timestamp() AND updated_at <= clock_timestamp(),secret_enc::text FROM webhook_subscriptions WHERE id=$1 AND user_id=$3",&[&id,&started,&a.user]).await?;
    let sealed: Vec<u8> = row.try_get(1)?;
    let key: String = row.try_get(2)?;
    let codec = setjoin_platform::webhook_secret::SecretCodec::new(
        b"self-service-local-test-envelopes",
        setjoin_config_secret::CryptoProfile::parse(""),
    );
    if row.try_get::<_, Option<String>>(0)?.is_some()
        || key != "v1"
        || !row.try_get::<_, bool>(3)?
        || codec.open(&sealed, &key)? != secret
    {
        return Err("webhook secret is not sealed under the acknowledged owner/clock/key".into());
    }
    let cipher_text: String = row.try_get(4)?;
    Ok((id, cipher_text))
}
fn cert_upload_body(kind: &str, own: bool) -> Result<String, BoxError> {
    if kind == "invalid-input" {
        return Ok("{not-multipart".into());
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("../../tests/conformance/identity-self-service/fixtures");
    let mut cert = if kind == "invalid-cert" {
        "not a certificate".into()
    } else {
        std::fs::read_to_string(dir.join(match kind {
            "expired" => "expired.pem",
            "no-email" => "no-email.pem",
            "sign-only" => "sign-only.pem",
            "ec" => "ec.pem",
            _ => "recipient.pem",
        }))?
    };
    if kind == "mislabeled" {
        cert = cert.replace("CERTIFICATE", "OTHER BLOCK");
    }
    let key = if kind == "invalid-key" {
        "not a private key".into()
    } else {
        std::fs::read_to_string(if kind == "mismatched-key" {
            dir.join("ec-key.pem")
        } else {
            root.join("../../crates/protocols/smtp/oracle/auth-fixture/rsa.pem")
        })?
    };
    let label = if kind == "oversize" {
        "X".repeat(((if own { 5 } else { 2 }) << 20) + 1)
    } else if matches!(kind, "default-label" | "replace-blank") {
        " \t ".into()
    } else {
        " Desk <&> ".into()
    };
    let mut body = format!(
        "--identity-form\r\nContent-Disposition: form-data; name=\"label\"\r\n\r\n{label}\r\n"
    );
    for (name, text) in [("cert", cert), ("key", key)] {
        if (!own && name == "key")
            || (kind == "missing-cert" && name == "cert")
            || (kind == "missing-key" && name == "key")
        {
            continue;
        }
        body.push_str(&format!("--identity-form\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{name}.pem\"\r\nContent-Type: application/x-pem-file\r\n\r\n{text}\r\n"));
    }
    body.push_str("--identity-form--\r\n");
    Ok(body)
}

async fn validate_recipient(
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    started: std::time::SystemTime,
    kind: &str,
    prior: Option<std::time::SystemTime>,
) -> Result<i64, BoxError> {
    let mut pem = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/conformance/identity-self-service/fixtures/recipient.pem"),
    )?;
    if kind == "mislabeled" {
        pem = pem.replace("CERTIFICATE", "OTHER BLOCK");
    }
    let der = setjoin_mail_security::smime::first_pem_bytes(pem.as_bytes())
        .ok_or("recipient fixture DER")?;
    let fingerprint = format!("{:x}", Sha256::digest(&der));
    let rows=c.query("SELECT id,cert_pem,label,source,first_seen,last_seen,clock_timestamp(),not_before='2026-10-01'::timestamptz AND not_after='2095-10-01'::timestamptz FROM recipient_smime_certs WHERE owner_user_id=$1 AND email='person@example.net' AND fingerprint=$2",&[&a.user,&fingerprint]).await?;
    if rows.len() != 1 {
        return Err("recipient upsert missing or duplicated owned fingerprint".into());
    }
    let row = &rows[0];
    let first: std::time::SystemTime = row.get(4);
    let last: std::time::SystemTime = row.get(5);
    let end: std::time::SystemTime = row.get(6);
    let label = if kind == "replace-blank" {
        "recipient-a"
    } else {
        "Desk <&>"
    };
    if row.get::<_, String>(1) != pem
        || row.get::<_, String>(2) != label
        || row.get::<_, String>(3) != "imported"
        || !row.get::<_, bool>(7)
        || last < started
        || last > end
        || prior.map_or(first < started || first > end, |p| first != p)
    {
        return Err("recipient upsert lost PEM/label/source/dates or transaction clocks".into());
    }
    Ok(row.get(0))
}

struct StoredCert {
    id: i64,
    envelope: String,
}
async fn validate_key(
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    started: std::time::SystemTime,
    kind: &str,
    prior: Option<std::time::SystemTime>,
) -> Result<StoredCert, BoxError> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let expected = std::fs::read_to_string(root.join(if kind == "mismatched-key" {
        "../../tests/conformance/identity-self-service/fixtures/ec-key.pem"
    } else {
        "../../crates/protocols/smtp/oracle/auth-fixture/rsa.pem"
    }))?;
    let label = match kind {
        "query-label" => "Query <&>",
        "default-label" => "default",
        _ => "Desk <&>",
    };
    let root_key = "22".repeat(32);
    let row=c.query_one("SELECT id,pgp_sym_decrypt(private_key_enc::bytea,$2),private_key_enc::text,created_at,clock_timestamp(),is_default FROM user_smime_certs WHERE user_id=$1 AND label=$3",&[&a.user,&root_key,&label]).await?;
    let created: std::time::SystemTime = row.try_get(3)?;
    let finished: std::time::SystemTime = row.try_get(4)?;
    let clock = prior.map_or(created >= started && created <= finished, |old| {
        created == old
    });
    if row.try_get::<_, String>(1)? != expected
        || !clock
        || row.try_get::<_, bool>(5)? != (kind != "second-cert")
    {
        return Err(
            "S/MIME key/owner/creation clock/default differs from acknowledged upload".into(),
        );
    }
    let cipher: String = row.try_get(2)?;
    Ok(StoredCert {
        id: row.try_get(0)?,
        envelope: cipher,
    })
}

const EWS_URL: &str = "https://ews.example.test/EWS/Exchange.asmx";

fn migration_ews_body(label: &str) -> String {
    // The worker rejects a mail-only selection before connecting.
    json!({
        "sourceType": "ews",
        "config": {
            "serverURL": EWS_URL,
            "username": "owned-user",
            "password": if label == "ews-missing-creds" { "" } else { "owned-password" },
            "impersonateAs": if label == "ews-impersonation" { "foreign@example.net" } else { "" },
            "includeMail": label == "ews"
        }
    })
    .to_string()
}

const UPLOAD_ICS: &str = "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n";
const UPLOAD_VCF: &str = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Fixture\r\nEND:VCARD\r\n";
fn migration_upload_body(kind: &str) -> String {
    if matches!(kind, "bad-form" | "cross-tenant") {
        return "{not multipart".into();
    }
    if kind == "no-file" {
        return "--identity-form\r\nContent-Disposition: form-data; name=\"ics\"\r\n\r\nnot a file\r\n--identity-form--\r\n".into();
    }
    let mut body = String::new();
    for (name, data) in [("ics", UPLOAD_ICS), ("vcf", UPLOAD_VCF)] {
        if (kind == "vcf-only" && name == "ics")
            || (matches!(kind, "empty-file" | "ics-only" | "oversize") && name == "vcf")
        {
            continue;
        }
        let data = if kind == "empty-file" {
            String::new()
        } else if kind == "oversize" {
            "x".repeat((64 << 20) + 1)
        } else {
            data.to_owned()
        };
        body.push_str(&format!("--identity-form\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"data.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n{data}\r\n"));
    }
    body.push_str("--identity-form--\r\n");
    body
}
#[derive(Default)]
struct UploadStore {
    attempts: Vec<Value>,
    objects: std::collections::BTreeMap<String, Value>,
    errors: Vec<String>,
}
impl UploadStore {
    fn snapshot(&self) -> Result<Value, BoxError> {
        if !self.errors.is_empty() {
            return Err(self.errors.join("; ").into());
        }
        Ok(json!({"attempts":self.attempts,"objects":self.objects}))
    }
}

async fn settle_job(
    c: &tokio_postgres::Client,
    job: i64,
    user: i64,
    runner: Option<&setjoin_admin_adapters::migration::Runner>,
    accept_paused: bool,
) -> Result<(), BoxError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let phase: String = c
            .query_one(
                "SELECT status FROM migration_jobs WHERE id=$1 AND user_id=$2",
                &[&job, &user],
            )
            .await?
            .get(0);
        if (matches!(phase.as_str(), "completed" | "failed" | "cancelled")
            || (accept_paused && phase == "paused"))
            && runner.is_none_or(|r| !r.orchestrator.is_running(job))
        {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!("migration {job} failed to settle: {phase}").into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

// Hold the owner row until each real request has reached its lock. Two uploads
// queue in a known order so that the second must observe the first commit.
async fn queued_certificate_writes(
    db: &Db,
    observer: &tokio_postgres::Client,
    user: i64,
    address: std::net::SocketAddr,
    first: Request<common::TestBody>,
    second: Option<Request<common::TestBody>>,
) -> Result<(admin::Reply, Option<admin::Reply>), BoxError> {
    use tokio::time::{sleep, timeout, Duration};
    async fn waiter(c: &tokio_postgres::Client, blockers: &[i32]) -> Result<i32, BoxError> {
        timeout(Duration::from_secs(5), async {
            loop {
                let row = c
                    .query_opt(
                        "SELECT pid FROM pg_stat_activity WHERE datname=current_database()
                     AND pid<>ALL($1::int[]) AND pg_blocking_pids(pid) && $1::int[]",
                        &[&blockers],
                    )
                    .await?;
                if let Some(row) = row {
                    return Ok(row.try_get(0)?);
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .map_err(|_| "certificate mutation did not wait for its owner")?
    }

    let mut barrier = db.connect().await?;
    let tx = barrier.transaction().await?;
    let pid: i32 = tx
        .query_one(
            "SELECT pg_backend_pid() FROM users WHERE id=$1 FOR NO KEY UPDATE",
            &[&user],
        )
        .await?
        .try_get(0)?;
    let first = common::send(address, first);
    tokio::pin!(first);
    let blockers = [pid];
    let waiting = tokio::select! {
        _ = &mut first => return Err("certificate mutation bypassed the account lock".into()),
        pid = waiter(observer, &blockers) => pid?,
    };
    let Some(second) = second else {
        tx.commit().await?;
        return Ok((admin::Reply::read(first.await).await?, None));
    };
    let second = common::send(address, second);
    tokio::pin!(second);
    let blockers = [pid, waiting];
    tokio::select! {
        _ = &mut first => return Err("first upload lost the account lock".into()),
        _ = &mut second => return Err("second upload bypassed the account lock".into()),
        pid = waiter(observer, &blockers) => { pid?; },
    }
    tx.commit().await?;
    let (one, two) = tokio::join!(first, second);
    Ok((
        admin::Reply::read(one).await?,
        Some(admin::Reply::read(two).await?),
    ))
}

pub async fn run(action: &str, kind: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let projected = action == "migration-status" && kind.starts_with("projection-");
    let kind = if projected {
        kind.trim_start_matches("projection-")
    } else {
        kind
    };
    let native_auth_denial = kind == "revoked-no-mailbox";
    let commit_cut = match kind {
        "commit-before" => Some(common::commit::CommitCut::BeforeCommit),
        "commit-after" => Some(common::commit::CommitCut::AfterCommit),
        _ => None,
    };
    let label = kind;
    let tls_variant = label.starts_with("tls-");
    let label = label.strip_prefix("tls-").unwrap_or(label);
    let Some(db) = Db::for_case("identity-self-service") else {
        return Ok(());
    };
    let c = db.connect().await?;

    let privilege_fault = matches!(
        action,
        "app-create"
            | "app-revoke"
            | "hook-create"
            | "hook-list"
            | "hook-delete"
            | "cert-list"
            | "cert-upload"
            | "cert-delete"
            | "cert-default"
            | "recipient-list"
            | "recipient-upload"
            | "recipient-delete"
            | "migration-status"
            | "migration-delete"
            | "migration-start"
            | "migration-resume"
            | "migration-cancel"
            | "migration-pause"
            | "migration-upload"
    ) && kind == "db-error"
        || (action == "hook-create" && kind == "count-error")
        || (action == "cert-delete" && kind == "promote-error")
        || (action == "cert-default" && kind == "update-error");
    let fault_privilege = match action {
        "hook-create" if kind == "count-error" => "SELECT",
        "app-revoke" => "UPDATE",
        "hook-list" | "cert-list" | "recipient-list" | "migration-status" | "migration-resume"
        | "migration-cancel" | "migration-pause" | "migration-upload" => "SELECT",
        "hook-delete" | "recipient-delete" | "migration-delete" => "DELETE",
        "cert-default" => {
            if kind == "update-error" {
                "UPDATE"
            } else {
                "SELECT"
            }
        }
        "cert-delete" => {
            if kind == "promote-error" {
                "UPDATE"
            } else {
                "DELETE"
            }
        }
        _ => "INSERT",
    };
    let fault_table = if action.starts_with("migration-") {
        "migration_jobs"
    } else if action.starts_with("recipient-") {
        "recipient_smime_certs"
    } else if action.starts_with("hook-") {
        "webhook_subscriptions"
    } else if action.starts_with("cert-") {
        "user_smime_certs"
    } else {
        "app_passwords"
    };
    if privilege_fault {
        let granted: bool = c
            .query_one(
                "SELECT has_table_privilege('setjoin_app',$1,$2)",
                &[&fault_table, &fault_privilege],
            )
            .await?
            .get(0);
        if !granted || db.app.is_none() {
            return Err(
                "privilege fault needs the configured app role with its original INSERT grant"
                    .into(),
            );
        }
    }
    let a = fixture::account(&c, "idlogin4-a").await?;
    let b = fixture::account(&c, "idlogin4-b").await?;
    let mut policy_ids = Vec::<i64>::new();
    let toggle_fault =
        (action == "dlp" && kind == "toggle-off") || (action == "tips" && kind == "feature-off");
    let toggle_key = if action == "tips" {
        "feature.external_sender_warn"
    } else {
        "feature.dlp"
    };
    let toggle_original = if toggle_fault {
        c.query_opt(
            "SELECT enabled FROM feature_toggles WHERE key=$1",
            &[&toggle_key],
        )
        .await?
        .map(|r| r.get::<_, bool>(0))
    } else {
        None
    };
    let tips_fault = action == "tips" && label == "db-error";
    if tips_fault {
        c.batch_execute(
            "ALTER FUNCTION recipients_ooo_status(bigint,jsonb) RENAME TO fixture_unavailable_ooo",
        )
        .await?;
    }
    let chart_fault = action == "org" && label == "db-error";
    if chart_fault {
        c.batch_execute(
            "ALTER FUNCTION org_chart_managers(bigint) RENAME TO fixture_unavailable_managers",
        )
        .await?;
    }
    let result=async {

        let mut ids = vec![];
        let mut message_ids = vec![];
        if action.starts_with("migration-") {
            for (account, job_label, status, date) in [
                (&a, "migration-a", "failed", "2026-10-01T10:00:00Z"),
                (&b, "migration-b", "cancelled", "2026-10-01T11:00:00Z"),
                (
                    &a,
                    "migration-completed",
                    "completed",
                    "2026-10-01T12:00:00Z",
                ),
            ] {
                let id:i64=c.query_one("INSERT INTO migration_jobs(user_id,source_type,source_config_enc,target_mailbox_id,conflict_strategy,status,progress,error_log,created_at,started_at,completed_at) VALUES($1,'imap',decode('49444c4f47494e342d68696464656e','hex'),$2,'skip',$3,'{\"z\":2,\"a_long\":1}'::jsonb,'[{\"message\":\"finished <&>\",\"code\":7}]'::jsonb,$4::text::timestamptz,$4::text::timestamptz,$4::text::timestamptz) RETURNING id",&[&account.user,&account.mailbox,&status,&date]).await?.get(0);
                ids.push((id, job_label));
            }
        }
        if projected {
            projection::arrange(&c, &a, &b, label, &ids).await?;
        }
        if action == "migration-delete" {
            for (job_label, status, date) in [
                ("migration-fetching", "fetching", "2026-10-01T13:00:00Z"),
                ("migration-cancelled", "cancelled", "2026-10-01T14:00:00Z"),
            ] {
                if status == "fetching" && label != "success" {
                    continue;
                }
                let id:i64=c.query_one("INSERT INTO migration_jobs(user_id,source_type,target_mailbox_id,status,created_at) VALUES($1,'ics',$2,$3,$4::text::timestamptz) RETURNING id",&[&a.user,&a.mailbox,&status,&date]).await?.get(0);
                ids.push((id, job_label));
            }
            for (index, job) in [(1, ids[0].0), (2, ids[1].0)] {
                let uuid = format!("49400000-0000-4000-8000-{index:012}");
                c.execute("INSERT INTO migration_source_instances(id,job_id,source_type,source_mailbox_key,selector_digest,created_at,updated_at) VALUES($1::text::uuid,$2,'imap',$3,$4,'2026-10-01','2026-10-01')",&[&uuid,&job,&format!("idlogin4-history-{index}"),&"11".repeat(32)]).await?;
            }
        }
        if action == "migration-delete" && label == "empty" {
            c.execute("DELETE FROM migration_jobs WHERE user_id=$1 AND status IN ('completed','cancelled','failed')",&[&a.user]).await?;
        }
        if action == "migration-status" {
            if label == "empty" {
                c.execute("DELETE FROM migration_jobs WHERE user_id=$1", &[&a.user])
                    .await?;
            }
            if label == "completed-only" {
                c.execute(
                    "UPDATE migration_jobs SET status='completed' WHERE user_id=$1",
                    &[&a.user],
                )
                .await?;
            }
            if label == "null-dates" {
                c.execute(
                    "UPDATE migration_jobs SET started_at=NULL,completed_at=NULL WHERE user_id=$1",
                    &[&a.user],
                )
                .await?;
            }
        }
        if action.starts_with("cert-") {
            let cert = std::fs::read_to_string(
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../tests/conformance/identity-self-service/fixtures/recipient.pem"),
            )?;
            for (account, cert_label) in [(&a, "cert-a"), (&b, "cert-b")] {
                if action == "cert-upload"
                    && account.user == a.user
                    && !matches!(label, "second-cert" | "replace")
                {
                    continue;
                }
                let id:i64=c.query_one("INSERT INTO user_smime_certs(user_id,label,cert_pem,is_default,created_at) VALUES($1,$2,$3,true,'2026-10-01T10:00:00Z') RETURNING id",&[&account.user,&cert_label,&cert]).await?.get(0);
                ids.push((id, cert_label));
            }
        }
        if action.starts_with("recipient-") {
            let pem = std::fs::read_to_string(
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../tests/conformance/identity-self-service/fixtures/recipient.pem"),
            )?;
            let der = setjoin_mail_security::smime::first_pem_bytes(pem.as_bytes())
                .ok_or("recipient fixture DER")?;
            let fingerprint = format!("{:x}", Sha256::digest(&der));
            for (account, cert_label) in [(&a, "recipient-a"), (&b, "recipient-b")] {
                if action == "recipient-upload"
                    && account.user == a.user
                    && !matches!(label, "replace" | "replace-blank")
                {
                    continue;
                }
                let id:i64=c.query_one("INSERT INTO recipient_smime_certs(owner_user_id,email,cert_pem,fingerprint,not_before,not_after,source,label,first_seen,last_seen) VALUES($1,'person@example.net',$2,$3,'2026-10-01','2095-10-01','harvested',$4,'2026-10-01T10:00:00Z','2026-10-01T11:00:00Z') RETURNING id",&[&account.user,&pem,&fingerprint,&cert_label]).await?.get(0);
                ids.push((id, cert_label));
            }
        }
        if (action == "cert-delete" && label != "no-survivor") || action == "cert-default" {
            let id:i64=c.query_one("INSERT INTO user_smime_certs(user_id,label,cert_pem,is_default,created_at) SELECT $1,'survivor',cert_pem,false,'2026-10-01T11:00:00Z' FROM user_smime_certs WHERE user_id=$1 LIMIT 1 RETURNING id",&[&a.user]).await?.get(0);
            ids.push((id, "cert-survivor"));
        }
        if action.starts_with("hook-") {
            for (account, label) in [(&a, "hook-a"), (&b, "hook-b")] {
                let id:i64=c.query_one("INSERT INTO webhook_subscriptions(user_id,url,secret,event_types,scope,created_at,updated_at) VALUES($1,$2,'fixture-secret-not-returned','[\"mail.received\"]'::jsonb,'self','2026-10-01T10:00:00Z','2026-10-01T10:00:00Z') RETURNING id",&[&account.user,&format!("https://example.net/{label}")]).await?.get(0);
                ids.push((id, label));
            }
        }
        if action == "hook-create" && label == "cap" {
            // hook-a already exists: 19 more bring the caller to Go's cap of 20.
            for n in 0..19 {
                let url = format!("https://example.net/hook-cap-{n}");
                let id:i64=c.query_one("INSERT INTO webhook_subscriptions(user_id,url,secret,event_types,scope,created_at,updated_at) VALUES($1,$2,'fixture-secret-not-returned','[\"mail.received\"]'::jsonb,'self','2026-10-01T10:00:00Z','2026-10-01T10:00:00Z') RETURNING id",&[&a.user,&url]).await?.get(0);
                ids.push((id, "hook-cap"));
            }
        }
        if action == "cert-upload" && label == "replace" {
            c.execute(
                "UPDATE user_smime_certs SET label='Desk <&>' WHERE user_id=$1",
                &[&a.user],
            )
            .await?;
        }
        if action == "cert-list" {
            if label == "empty" {
                c.execute("DELETE FROM user_smime_certs WHERE user_id=$1", &[&a.user])
                    .await?;
            }
            if label == "invalid-cert" {
                c.execute(
                    "UPDATE user_smime_certs SET cert_pem='invalid stored PEM' WHERE user_id=$1",
                    &[&a.user],
                )
                .await?;
            }
            if label == "long-label" {
                c.execute(
                    "UPDATE user_smime_certs SET label=$2 WHERE user_id=$1",
                    &[&a.user, &"<&>".repeat(800)],
                )
                .await?;
            }
        }
        if action == "recipient-list" {
            if label == "empty" {
                c.execute(
                    "DELETE FROM recipient_smime_certs WHERE owner_user_id=$1",
                    &[&a.user],
                )
                .await?;
            }
            if matches!(label, "sign-only" | "ec" | "invalid-cert") {
                let pem = if label == "invalid-cert" {
                    "invalid stored certificate".into()
                } else {
                    std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
                        "../../tests/conformance/identity-self-service/fixtures/{label}.pem"
                    )))?
                };
                c.execute(
                    "UPDATE recipient_smime_certs SET cert_pem=$2 WHERE owner_user_id=$1",
                    &[&a.user, &pem],
                )
                .await?;
            }
            if label == "no-dates" {
                c.execute("UPDATE recipient_smime_certs SET not_before=NULL,not_after='0001-01-01' WHERE owner_user_id=$1",&[&a.user]).await?;
            }
            if label == "empty-label" {
                c.execute(
                    "UPDATE recipient_smime_certs SET label=NULL WHERE owner_user_id=$1",
                    &[&a.user],
                )
                .await?;
            }
        }
        if action == "receipt" {
            for (account, which, label) in [(&a, "a", "message-a"), (&b, "b", "message-b")] {
                let header = format!("<idlogin4-receipt-{which}@source.test>");
                let message:i64=c.query_one("INSERT INTO messages(mailbox_id,folder_id,message_id,subject,from_addr,size_bytes,thread_id,raw_ref,received_at,is_read) VALUES($1,$2,$3,'IDLOGIN4 receipt','sender@source.test',10,$3,'receipt-original','2026-10-01T10:00:00Z',false) RETURNING id",&[&account.mailbox,&account.inbox,&header]).await?.get(0);
                message_ids.push(message);
                ids.push((message, label));
            }
        }
        if action.starts_with("app-") || action == "dlp" {
            for (account, label) in [(&a, "app-a"), (&b, "app-b")] {
                let id:i64=c.query_one("INSERT INTO app_passwords(user_id,name,label,token_hash,created_at) VALUES($1,$2,'fixture',$3,'2026-10-01T10:00:00Z') RETURNING id", &[&account.user,&label,&format!("seed-{label}")]).await?.get(0);
                ids.push((id, label));
            }
        }
        if action == "app-list" && label == "timestamps" {
            c.execute("UPDATE app_passwords SET created_at='2026-10-01T10:00:00.123400Z',last_used_at='2026-10-01T10:15:00.450000Z',expires_at='2026-10-01T12:00:00Z' WHERE id=$1 AND user_id=$2",&[&ids[0].0,&a.user]).await?;
        }
        if action == "app-create" && label == "cap" {
            for label in [
                "cap-0", "cap-1", "cap-2", "cap-3", "cap-4", "cap-5", "cap-6", "cap-7", "cap-8",
            ] {
                let id:i64=c.query_one("INSERT INTO app_passwords(user_id,name,label,token_hash,created_at) VALUES($1,$2,'fixture',$3,'2026-10-01T10:00:00Z') RETURNING id",&[&a.user,&label,&format!("seed-{label}")]).await?.get(0);
                ids.push((id, label));
            }
        }
        if action == "org" && matches!(label, "managers" | "reports") {
            c.execute(
                "UPDATE users SET domain_id=$1 WHERE id=$2",
                &[&a.domain, &b.user],
            )
            .await?;
            c.execute(
                "UPDATE mailboxes SET domain_id=$1 WHERE id=$2 AND user_id=$3",
                &[&a.domain, &b.mailbox, &b.user],
            )
            .await?;
            let (manager, report) = if label == "reports" {
                (a.user, b.user)
            } else {
                (b.user, a.user)
            };
            c.execute(
                "UPDATE users SET manager_id=$1 WHERE id=$2",
                &[&manager, &report],
            )
            .await?;
        }
        if action == "org" && label == "unicode-profile" {
            c.execute("UPDATE users SET display_name=$1,first_name='Ada',last_name='L',job_title='Engineer' WHERE id=$2",&[&"Lead <&> 中文\u{2028}line",&a.user]).await?;
        }
        if action == "dlp" && matches!(label, "violation" | "foreign-policy" | "db-error") {
            let domain = if label == "foreign-policy" {
                b.domain
            } else {
                a.domain
            };
            let regex = if label == "db-error" { "[" } else { "Hello" };
            let id:i64=c.query_one("INSERT INTO dlp_policies(domain_id,name,priority,regex_patterns) VALUES($1,'IDLOGIN4 policy',-999,$2) RETURNING id",&[&domain,&vec![regex]]).await?.get(0);
            policy_ids.push(id);
            ids.push((id, "dlp-policy"));
        }
        if toggle_fault {
            c.execute("INSERT INTO feature_toggles(key,enabled) VALUES($1,false) ON CONFLICT(key) DO UPDATE SET enabled=false",&[&toggle_key]).await?;
        }
        if action == "receipt" && matches!(label, "policy-never" | "policy-always") {
            let policy = if label == "policy-never" {
                "never"
            } else {
                "always"
            };
            c.execute(
                "DELETE FROM user_notification_prefs WHERE user_id=$1 AND device_fingerprint IS NULL",
                &[&a.user],
            )
            .await?;
            c.execute(
                "INSERT INTO user_notification_prefs(user_id,read_receipt_policy) VALUES($1,$2)",
                &[&a.user, &policy],
            )
            .await?;
        }
        if action == "tips" && label == "preference-off" {
            c.execute(
                "UPDATE users SET external_sender_warning=false WHERE id=$1",
                &[&a.user],
            )
            .await?;
        }
        if action == "tips" && matches!(label, "ooo" | "ooo-indefinite") {
            let indefinite = label == "ooo-indefinite";
            c.execute("INSERT INTO vacation_settings(mailbox_id,enabled,subject,body_text,end_date) VALUES($1,true,'IDLOGIN4 private subject','IDLOGIN4 private reply',CASE WHEN $2 THEN NULL::date ELSE '2099-12-31'::date END) ON CONFLICT(mailbox_id) DO UPDATE SET enabled=true,subject=excluded.subject,body_text=excluded.body_text,end_date=excluded.end_date",&[&a.mailbox,&indefinite]).await?;
        }
        if action == "tips" && matches!(label, "delegate" | "wrong-delegate") {
            let delegate = if label == "delegate" { a.user } else { b.user };
            c.execute("INSERT INTO mailbox_delegates(mailbox_id,user_id,permission,granted_by) VALUES($1,$2,'send_as',$3)",&[&b.mailbox,&delegate,&b.user]).await?;
        }
        let imap = if action == "migration-test-imap" {
            let bind = "127.0.0.1:0";
            let fake =
                crate::fake_imap::FakeImap::start(bind, "owned-user", "owned-password", vec![]).await?;
            Some(fake)
        } else {
            None
        };
        let pattern = match action {
            "migration-test-imap" => "/auth/me/migration/test-imap",
            "migration-upload" => "/auth/me/migration/upload",
            "migration-pause" => "/auth/me/migration/pause",
            "migration-cancel" => "/auth/me/migration/cancel",
            "migration-resume" => "/auth/me/migration/resume",
            "migration-status" | "migration-delete" | "migration-start" => "/auth/me/migration",
            "recipient-list" | "recipient-upload" => "/auth/me/smime/recipient-certs",
            "recipient-delete" => "/auth/me/smime/recipient-certs/{id}",
            "app-revoke" => "/auth/me/app-passwords/{id}",
            "dlp" => "/auth/me/dlp-check",
            "org" => "/auth/me/org-chart",
            "tips" => "/auth/me/mailtips",
            "receipt" => "/auth/me/read-receipt",
            "hook-list" | "hook-create" => "/auth/me/webhooks",
            "hook-delete" => "/auth/me/webhooks/{id}",
            "cert-list" | "cert-upload" => "/auth/me/smime/certs",
            "cert-delete" => "/auth/me/smime/certs/{id}",
            "cert-default" => "/auth/me/smime/certs/{id}/default",
            _ => "/auth/me/app-passwords",
        };
        let (method,path,body)=match action {
                "migration-test-imap"=>("POST",pattern.into(),match label {
                    "invalid-input"=>r#"{"port":"wrong"}"#.into(),
                    "null-body"=>"null".into(),
                    "folded-body"=>format!(r#"{{"HOST":"11.249.49.1","port":{},"TLS_MODE":"none","credentials":{{"USERNAME":"owned-user"}},"CREDENTIALS":{{"PASSWORD":"owned-password"}},"private_hosts":["caller"],"PRIVATE_HOSTS":null}} trailing ignored"#,imap.as_ref().unwrap().address.port()),
                    _=>{
                        let mut input=json!({"host":match label {"loopback"=>"127.0.0.1","link-local"=>"169.254.169.254","ipv6-loopback"=>"::1","no-host"=>"",_=>"11.249.49.1"},"port":imap.as_ref().unwrap().address.port(),"tls_mode":if tls_variant {"tls"}else{"none"},"credentials":{"username":"owned-user","password":if label=="bad-password" {"wrong-password"}else{"owned-password"}}});
                        if label=="private-policy" {input["private_hosts"]=json!(["11.249.49.1"]);}
                        if label=="private-cidr" {input["private_cidrs"]=json!(["0.0.0.0/0"]);}
                        if label=="cross-tenant" {input["user_id"]=json!(b.user);input["mailbox_id"]=json!(b.mailbox);}
                        input.to_string()
                    }
                }),
                "migration-upload"=>("POST",format!("{pattern}?job_id={}",match label {"invalid-input"=>"bad".into(),"cross-tenant"=>ids[1].0.to_string(),"missing"=>"9223372036854775807".into(),"overflow"=>"9223372036854775808".into(),_=>ids[0].0.to_string()}),migration_upload_body(label)),
                "migration-cancel"|"migration-pause"=>("POST",pattern.into(),if label=="invalid-input" {"{not-json".into()}else if label=="cross-tenant" {json!({"user_id":b.user,"job_id":ids[1].0}).to_string()}else{String::new()}),
                "migration-resume"=>("POST",pattern.into(),if label=="invalid-input" {"{not-json".into()}else{String::new()}),
                "migration-start"=>("POST",pattern.into(),match label {
                    "invalid-input"=>"{not-json".into(),
                    "cross-tenant"=>json!({"sourceType":"ics","targets":[{"sourceEmail":"source@example.net","targetEmail":c.query_one("SELECT email FROM users WHERE id=$1",&[&b.user]).await?.get::<_,String>(0)}]}).to_string(),
                    "folded-imap"=>r#"{"SourceType":"imap","IMAPCONFIG":{"HOST":"127.0.0.1","CREDENTIALS":{"USERNAME":"owned-user"},"private_hosts":["private-source"]},"imapConfig":{"tls_mode":"none","credentials":{"password":"owned-password"},"private_hosts":null}}"#.into(),
                    "imap"|"private-policy"|"no-host"=>json!({"sourceType":"imap","imapConfig":{"host":if label=="no-host" {""}else{"127.0.0.1"},"tls_mode":"none","credentials":{"username":"owned-user","password":"owned-password"},"private_hosts":if label=="private-policy" {vec!["private-source"]}else{vec![]}}}).to_string(),
                    "ews-no-config"=>r#"{"sourceType":"ews"}"#.into(),
                    "ews-null-config"=>r#"{"sourceType":"ews","config":null}"#.into(),
                    "ews-bad-config"=>r#"{"sourceType":"ews","config":[]}"#.into(),
                    "ews" | "ews-missing-creds" | "ews-impersonation" => migration_ews_body(label),
                    "m365"=>r#"{"sourceType":"m365"}"#.into(),
                    "invalid-strategy"=>r#"{"sourceType":"ics","conflictStrategy":"invalid"}"#.into(),
                    "unknown-source"=>r#"{"sourceType":"unknown"}"#.into(),
                    _=>r#"{"sourceType":"ics"}"#.into(),
                }),
                "migration-delete"=>("DELETE",if label=="cross-tenant" {format!("{pattern}?userId={}",b.user)}else{pattern.into()},if label=="invalid-input" {"{not-json".into()}else{String::new()}),
                "migration-status"=>("GET",if label=="cross-tenant" {format!("{pattern}?userId={}",b.user)}else{pattern.into()},if label=="invalid-input" {"{not-json".into()}else{String::new()}),
                "recipient-delete"=>("DELETE",format!("/auth/me/smime/recipient-certs/{}",match label {"invalid-input"=>"bad".into(),"overflow"=>"9223372036854775808".into(),"missing"=>"9223372036854775807".into(),"cross-tenant"=>ids[1].0.to_string(),_=>ids[0].0.to_string()}),String::new()),
                "recipient-upload"=>("POST",if label=="cross-tenant" {format!("{pattern}?userId={}",b.user)}else{pattern.into()},cert_upload_body(label,false)?),
                "recipient-list"=>("GET",if label=="cross-tenant" {format!("{pattern}?userId={}",b.user)}else{pattern.into()},if label=="invalid-input" {"{not-json".into()}else{String::new()}),
                "cert-default"=>("POST",format!("/auth/me/smime/certs/{}/default",match label {"invalid-input"=>"bad".into(),"overflow"=>"9223372036854775808".into(),"missing"=>"9223372036854775807".into(),"cross-tenant"=>ids[1].0.to_string(),_=>ids[2].0.to_string()}),String::new()),
                "cert-delete"=>("DELETE",format!("/auth/me/smime/certs/{}",match label {"invalid-input"=>"bad".into(),"overflow"=>"9223372036854775808".into(),"missing"=>"9223372036854775807".into(),"cross-tenant"=>ids[1].0.to_string(),"non-default"=>ids[2].0.to_string(),_=>ids[0].0.to_string()}),String::new()),
                "cert-upload"=>("POST",match label {"cross-tenant"=>format!("{pattern}?userId={}",b.user),"query-label"=>format!("{pattern}?label=Query%20%3C%26%3E"),"bad-query"=>format!("{pattern}?label=%zz"),_=>pattern.to_owned()},cert_upload_body(label,true)?),
                "cert-list"=>("GET",if label=="cross-tenant" {format!("{pattern}?userId={}",b.user)}else{pattern.to_owned()},if label=="invalid-input" {"{not-json".into()}else{String::new()}),
                "hook-delete"=>("DELETE",format!("/auth/me/webhooks/{}",match label {"invalid-input"=>"bad".to_owned(),"overflow"=>"9223372036854775808".to_owned(),"cross-tenant"=>ids[1].0.to_string(),_=>ids[0].0.to_string()}),String::new()),
                "hook-list"=>("GET",if label=="cross-tenant" {format!("{pattern}?userId={}",b.user)}else{pattern.to_owned()},if label=="invalid-input" {"{not-json".into()}else{String::new()}),
                "hook-create"=>("POST",pattern.to_owned(),match label {
                    "invalid-input"=>r#"{"url":"https://example.net/new-hook","eventTypes":"wrong"}"#.into(),
                    "null-body"=>"null".into(),
                    "null-events"=>r#"{"url":"https://example.net/new-hook","eventTypes":["mail.received"],"eventTypes":null}"#.into(),
                    "folded-body"=>r#"{"URL":"https://example.net/new-hook","EVENTTYPES":["mail.received"],"Scope":null} trailing ignored"#.into(),
                    "null-item"=>r#"{"url":"https://example.net/new-hook","eventTypes":[null]}"#.into(),
    "cross-tenant"=>json!({"url":"https://example.net/new-hook","eventTypes":["mail.received"],"scope":"self","userId":b.user,"user_id":b.user,"mailbox_id":b.mailbox}).to_string(),
    _=>json!({"url":if label=="unsafe-url" {"http://127.0.0.1/internal"}else{"https://example.net/new-hook"},"eventTypes":match label {"unknown-event"=>vec!["unknown"],"duplicate-event"=>vec!["mail.received","mail.received"],_=>vec!["mail.received"]},"scope":if label=="bad-scope" {"organization"}else{"self"}}).to_string(),
                }),
                "app-list"=>("GET", if label=="cross-tenant" { format!("/auth/me/app-passwords?userId={}",b.user) } else {if label=="encoded-path" {"/auth/m%65/app-passwords"} else {"/auth/me/app-passwords"}.to_owned()}, if label=="invalid-input"{"{not-json".to_owned()}else{String::new()}),
                "app-create"=>("POST","/auth/me/app-passwords".to_owned(), match label {
                    "invalid-input"=>"{}".to_owned(),
    "duplicate"=>r#"{"name":"first","name":"last"}"#.into(),
    "folded"=>r#"{"Name":"first"}"#.into(),
    "trailing"=>r#"{"name":"first"} true"#.into(),
                    "control-escapes"=>json!({"name":"Desk\u{0008}\u{000c} literal\\b","label":"desk"}).to_string(),
                    "cross-tenant"=>json!({"name":"Desktop <&>","label":"desk","user_id":b.user,"mailbox_id":b.mailbox}).to_string(),
                    _=>r#"{"name":"Desktop <&>","label":"desk"}"#.to_owned(),
                }),
                "app-revoke"=>("DELETE",format!("/auth/me/app-passwords/{}",match label {"invalid-input"=>"bad".to_owned(),"cross-tenant"=>ids[1].0.to_string(),_=>ids[0].0.to_string()}),String::new()),
                "dlp"=>("POST",pattern.to_owned(),match label {
                    "invalid-input"|"toggle-off"=>r#"{"recipients":"wrong"}"#.to_owned(),
                    "cross-tenant"=>json!({"recipients":["outside@example.net"],"subject":"Hello","bodyText":"Plain draft","user_id":b.user,"mailbox_id":b.mailbox}).to_string(),
                    _=>r#"{"recipients":["outside@example.net"],"subject":"Hello","bodyText":"Plain draft"}"#.to_owned(),
                }),
                "org"=>("GET",match label {
                    "cross-tenant"=>format!("{pattern}?userId={}",b.user),
                    "invalid-input"=>format!("{pattern}?userId=bad"),
                    "newline-id"=>format!("{pattern}?userId=%0A{}",a.user),
                    "no-permission"|"live-deny"=>format!("{pattern}?userId={}",a.user),
                    "prefix-id"=>format!("{pattern}?userId={}tail",a.user),
                    _=>pattern.to_owned(),
                },String::new()),
                "tips"=>("GET",match label {
                    "cross-tenant"|"delegate"|"wrong-delegate"=>{
                        let email:String=c.query_one("SELECT email FROM mailboxes WHERE id=$1 AND user_id=$2",&[&b.mailbox,&b.user]).await?.get(0);
                        format!("{pattern}?userId={}&from={email}",b.user)
                    },
                    "invalid-input"=>format!("{pattern}?recipients=%zz"),
                    "large-audience"=>format!("{pattern}?recipients={}",(0..26).map(|i|format!("rcpt{i:02}@EXAMPLE.NET")).collect::<Vec<_>>().join(",")),
                    "ooo"|"ooo-indefinite"=>{
                        let email:String=c.query_one("SELECT email FROM mailboxes WHERE id=$1 AND user_id=$2",&[&a.mailbox,&a.user]).await?.get(0);
                        format!("{pattern}?recipients={email}")
                    },
                    "self-from"=>format!("{pattern}?from=x@test"),
                    _=>format!("{pattern}?recipients=outside@EXAMPLE.NET"),
                },if label=="invalid-input" {"{not-json".into()}else{String::new()}),
                "receipt"=>("POST",pattern.to_owned(),match label {
                    "invalid-body"=>r#"{"messageId":12}"#.into(),
                    "null-body"=>"null".into(),
                    _=>json!({"messageId":match label {"cross-tenant"=>message_ids[1].to_string(),"invalid-input"=>"bad".to_owned(),"overflow"=>"9223372036854775808".to_owned(),_=>message_ids[0].to_string()},"consent":matches!(label,"send"|"repeat"|"policy-never")}).to_string(),
                }),
                _=>return Err(format!("unknown action {action}").into()),
            };
        let body = if label == "array" {
            match action {
                "hook-create" => r#"["https://example.net/new-hook",["mail.received"],"self"]"#,
                "app-create" => r#"["Desktop","desk"]"#,
                "dlp" => r#"[["outside@example.net"],"Hello","Plain draft",""]"#,
                "receipt" => r#"["1",true]"#,
                "migration-test-imap" | "migration-start" => "[]",
                _ => return Err("unhandled array input".into()),
            }
            .to_owned()
        } else {
            body
        };
        let content_type = if matches!(
            action,
            "cert-upload" | "recipient-upload" | "migration-upload"
        ) {
            "multipart/form-data; boundary=identity-form"
        } else {
            "application/json"
        };
        let gated = matches!(action, "migration-cancel" | "migration-pause")
            && matches!(label, "success" | "invalid-input" | "repeat");
        let uploading = action == "migration-upload";
        let denied_suffix = match label {
            "store-error" => "/ics",
            "store-vcf-error" => "/vcf",
            _ => "",
        };
        let upload_store = std::sync::Arc::new(std::sync::Mutex::new(UploadStore::default()));
        let reached = std::sync::Arc::new(tokio::sync::Notify::new());
        let released = std::sync::Arc::new(tokio::sync::Notify::new());
        let s3=common::fake_upstream({
                let reached=reached.clone();let released=released.clone();let upload_store=upload_store.clone();
                move |r| {let reached=reached.clone();let released=released.clone();let upload_store=upload_store.clone();async move {
                    if (gated || uploading) && r.uri().query().is_some_and(|q|q.starts_with("location")) {
                        return Response::new(common::full("<LocationConstraint xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">us-east-1</LocationConstraint>"));
                    }
                    if uploading && r.method()==hyper::Method::PUT {
                        use http_body_util::BodyExt;
                        let (parts,body)=r.into_parts();
                        let request=hyper::Request::from_parts(parts,());
                        let denied=!denied_suffix.is_empty() && request.uri().path().ends_with(denied_suffix);
                        let result=match body.collect().await {
                            Ok(body)=>common::s3::observe(&request,&body.to_bytes()),
                            Err(error)=>Err(error.to_string()),
                        };
                        let mut state=upload_store.lock().unwrap();
                        match result {
                            Ok(observed)=>{
                                let uri=observed["uri"].as_str().unwrap().to_owned();
                                if !denied {state.objects.insert(uri,observed["body"].clone());}
                                state.attempts.push(json!({"method":observed["method"],"uri":observed["uri"],"body":observed["body"],"signature_valid":true}));
                            }
                            Err(error)=>state.errors.push(error),
                        }
                        if denied {return Response::builder().status(403).body(common::full("<Error><Code>AccessDenied</Code><Message>fixture denied</Message></Error>")).unwrap();}
                        return Response::builder().header("etag","\"d41d8cd98f00b204e9800998ecf8427e\"").body(common::full("")).unwrap();
                    }
                    if gated && r.method()==hyper::Method::GET && r.uri().path().contains("/migration/upload/") {
                        reached.notify_one();released.notified().await;
                    }
                    Response::new(common::full(""))
                }}
            }).await;
        if native_auth_denial {
            c.execute("INSERT INTO session_revocations(user_id,scope,reason,not_before,expires_at) VALUES($1,'all','idlogin4 fixture',now()+interval '1 hour',now()+interval '2 hours')",&[&a.user]).await?;
        }
        if action == "migration-start" {
            if label == "no-primary" {
                let error = c
                    .execute(
                        "UPDATE mailboxes SET is_primary=false WHERE id=$1 AND user_id=$2",
                        &[&a.mailbox, &a.user],
                    )
                    .await
                    .err()
                    .ok_or("primary invariant accepted an impossible no-primary fixture")?;
                if error.code().map(|v| v.code()) != Some("BZ014") {
                    return Err(error.into());
                }
                if !c
                    .query_one(
                        "SELECT is_primary FROM mailboxes WHERE id=$1 AND user_id=$2",
                        &[&a.mailbox, &a.user],
                    )
                    .await?
                    .get::<_, bool>(0)
                {
                    return Err("rejected no-primary mutation changed the mailbox".into());
                }
            }
            if matches!(label, "no-mailbox" | "revoked-no-mailbox") {
                c.execute(
                    "UPDATE mailboxes SET user_id=NULL,is_primary=false WHERE id=$1 AND user_id=$2",
                    &[&a.mailbox, &a.user],
                )
                .await?;
            }
        }

        if action.starts_with("migration-")
            && action != "migration-start"
            && matches!(label, "no-mailbox" | "revoked-no-mailbox")
        {
            c.execute(
                "UPDATE mailboxes SET user_id=NULL,is_primary=false WHERE id=$1 AND user_id=$2",
                &[&a.mailbox, &a.user],
            )
            .await?;
        }

        if action == "migration-delete" {
            if label == "success" {
                let expected = ids
                    .iter()
                    .find(|(_, name)| *name == "migration-fetching")
                    .ok_or("fetching startup fixture")?
                    .0;
                let row = c
                    .query_one("SELECT migration_recover_stuck()::text", &[])
                    .await?;
                let recovered: Value = serde_json::from_str(&row.get::<_, String>(0))?;
                if recovered["ids"] != json!([expected]) {
                    return Err("startup recovery touched an unexpected fixture job".into());
                }
            } else if label != "success" {
                // New command cases start from post-startup active state.
                let id:i64=c.query_one("INSERT INTO migration_jobs(user_id,source_type,target_mailbox_id,status,created_at) VALUES($1,'ics',$2,'paused','2026-10-01T13:00:00Z') RETURNING id",&[&a.user,&a.mailbox]).await?.get(0);
                ids.push((id, "migration-paused"));
            }
        }
        if action == "migration-resume" {
            for (account, name) in [(&a, "migration-resume-a"), (&b, "migration-resume-b")] {
                if account.user == a.user && matches!(label, "cross-tenant" | "empty") {
                    continue;
                }
                let job:i64=c.query_one("INSERT INTO migration_jobs(user_id,source_type,target_mailbox_id,status,created_at) VALUES($1,'ics',$2,'paused','2026-10-01T13:00:00Z') RETURNING id",&[&account.user,&account.mailbox]).await?.get(0);
                ids.push((job, name));
            }
        }
        if matches!(action, "migration-cancel" | "migration-pause") {
            let phase = if action == "migration-pause" {
                "fetching"
            } else {
                "paused"
            };
            let stale_cancel = action == "migration-cancel" && label == "stale";
            let peer_phase = if stale_cancel { "importing" } else { phase };
            let job:i64=c.query_one("INSERT INTO migration_jobs(user_id,source_type,target_mailbox_id,status,created_at) VALUES($1,'ics',$2,$3,'2026-10-01T13:00:00Z') RETURNING id",&[&b.user,&b.mailbox,&peer_phase]).await?.get(0);
            ids.push((job, "migration-control-b"));
            if matches!(label, "stale" | "db-error") {
                let own_job:i64=c.query_one("INSERT INTO migration_jobs(user_id,source_type,target_mailbox_id,status,created_at) VALUES($1,'ics',$2,$3,'2026-10-01T13:00:00Z') RETURNING id",&[&a.user,&a.mailbox,&phase]).await?.get(0);
                ids.push((own_job, "migration-control-a"));
                if stale_cancel {
                    let row = c
                        .query_one("SELECT migration_recover_stuck()::text", &[])
                        .await?;
                    let recovered: Value = serde_json::from_str(&row.get::<_, String>(0))?;
                    if recovered["ids"] != json!([job]) {
                        return Err("control startup recovery touched an unexpected job".into());
                    }
                    let status: String = c
                        .query_one(
                            "SELECT status FROM migration_jobs WHERE id=$1 AND user_id=$2",
                            &[&own_job, &a.user],
                        )
                        .await?
                        .get(0);
                    if status != "paused" {
                        return Err("startup recovery changed the paused job".into());
                    }
                }
            }
        }
        if action == "migration-start" && label == "cap" {
            let active:i64=c.query_one("INSERT INTO migration_jobs(user_id,source_type,target_mailbox_id,status,created_at) VALUES($1,'ics',$2,'pending','2026-10-01T13:00:00Z') RETURNING id",&[&a.user,&a.mailbox]).await?.get(0);
            ids.push((active, "migration-active"));
        }

        let mut cut_task = None;
        let request_dsn = if let Some(cut) = commit_cut {
            let (dsn, task) =
                common::commit::commit_cut_proxy(db.app.as_deref().unwrap_or(&db.dsn), cut).await;
            cut_task = Some(task);
            dsn
        } else {
            db.app.as_deref().unwrap_or(&db.dsn).to_owned()
        };
        let dialer = if let Some(fake) = &imap {
            let local = fake.address;
            setjoin_admin_adapters::migration_runner::Dialer::custom(
                |host| {
                    Box::pin(async move {
                        host.parse::<std::net::IpAddr>()
                            .map(|ip| vec![ip])
                            .map_err(|error| error.to_string())
                    })
                },
                move |origin| {
                    Box::pin(async move {
                        if origin.port() != local.port() {
                            return Err("unexpected fixture origin".into());
                        }
                        let stream = tokio::net::TcpStream::connect(local)
                            .await
                            .map_err(|error| error.to_string())?;
                        Ok(Box::new(stream)
                            as Box<
                                dyn setjoin_admin_adapters::migration_runner::imap::Io,
                            >)
                    })
                },
            )
        } else {
            setjoin_admin_adapters::migration_runner::Dialer::system()
        };
        let migration_runner = if matches!(
            action,
            "migration-start"
                | "migration-resume"
                | "migration-cancel"
                | "migration-pause"
                | "migration-upload"
                | "migration-test-imap"
        ) {
            Some(setjoin_admin_adapters::migration::Runner {
                orchestrator: setjoin_admin_adapters::migration_runner::Orchestrator::new(
                    setjoin_admin_adapters::migration_runner::Config {
                        db: setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4)
                            .map_err(|e| e.0)?
                            .with_audit_keys("22".repeat(32), String::new()),
                        store: std::sync::Arc::new(
                            setjoin_worker_adapters::blob_store::S3Store::new(
                                &format!("http://{s3}"),
                                "mailblobs",
                                "test-access",
                                "test-secret",
                            )?,
                        ),
                        root: "22".repeat(32),
                        dialer,
                        dispatcher: None,
                    },
                ),
                worker: common::patient_worker(db.worker_dsn(), 4)?
                    .with_audit_keys("22".repeat(32), String::new()),
            })
        } else {
            None
        };
        let routes = RouteTable::default().with({
            let __tx_app =
                common::patient_exec(&request_dsn, 4)?.with_audit_keys("22".repeat(32), String::new());
            let __tx_worker = common::patient_worker(db.worker_dsn(), 4)?;
            setjoin_admin_adapters::identity_self_service::IdentitySelfServiceRoute {
                tx_factory: crate::common::tx_factory_with(&__tx_app, &__tx_worker),
                exec: __tx_app,
                worker: __tx_worker,
                keys: std::sync::Arc::new(common::recovery_keys()),
                issuer: "mailserver".into(),
                webhook_codec: setjoin_platform::webhook_secret::SecretCodec::new(
                    b"self-service-local-test-envelopes",
                    setjoin_config_secret::CryptoProfile::parse(""),
                ),
                migration_runner: migration_runner.clone(),
                webhook_resolver: std::sync::Arc::new(PublicFixture),
            }
        });
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            routes,
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let control_job = if gated {
            let token = access_token("migration-start", label, a.user);
            let response = common::send(
                address,
                Request::builder()
                    .method("POST")
                    .uri("/auth/me/migration")
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("authorization", format!("Bearer {token}"))
                    .body(common::full(r#"{"sourceType":"ics"}"#))?,
            )
            .await;
            if response.status() != 201 {
                return Err("control fixture migration not admitted".into());
            }
            let value: Value = serde_json::from_slice(&common::body_bytes(response).await)?;
            let job = value["id"].as_i64().ok_or("control fixture job id")?;
            ids.push((job, "migration-control-a"));
            tokio::time::timeout(std::time::Duration::from_secs(10), reached.notified())
                .await
                .map_err(|_| "migration never reached its object-store boundary")?;
            Some(job)
        } else {
            None
        };
        let (method, path) = if projected {
            projection::request(label, b.user)
        } else {
            (method, path)
        };
        if privilege_fault {
            c.batch_execute(&format!(
                "REVOKE {fault_privilege} ON {fault_table} FROM setjoin_app"
            ))
            .await?;
        }

        let emails: [String; 2] = c
            .query_one(
                "SELECT a.email,b.email FROM users a,users b WHERE a.id=$1 AND b.id=$2",
                &[&a.user, &b.user],
            )
            .await
            .map(|row| [row.get(0), row.get(1)])?;
        let mut last_secret = None;
        let mut legacy_length = None;
        for round in 0..=usize::from(label == "repeat" || (projected && label == "head")) {
            let again = round == 1;
            let prior = crate::common::operation_receipts(&c).await?;
            let window = admin::Window::open(&db, &c).await?;
            let mut before = snapshot(&c, &a, &b, action).await?;
            let org_before = if action == "org" {
                Some(c.query_one("SELECT jsonb_agg(jsonb_build_object('id',id,'display_name',display_name,'first_name',first_name,'last_name',last_name,'job_title',job_title,'manager_id',manager_id,'department_id',department_id,'avatar_sha256',avatar_sha256) ORDER BY id)::text FROM users WHERE id=ANY($1)",&[&vec![a.user,b.user]]).await?.get::<_,String>(0))
            } else {
                None
            };
            let dlp_before = if action == "dlp" {
                Some(c.query_one("SELECT COALESCE(jsonb_agg(to_jsonb(v) ORDER BY id),'[]'::jsonb)::text FROM dlp_violations v WHERE mailbox_id=ANY($1)",&[&vec![a.mailbox,b.mailbox]]).await?.get::<_,String>(0))
            } else {
                None
            };
            let started: std::time::SystemTime =
                c.query_one("SELECT clock_timestamp()", &[]).await?.get(0);
            let mut config = db.listen("config_changed").await?;
            let mut state = db.listen("state_change").await?;
            let mut critical = db.listen("critical_events").await?;
            let token = access_token(action, label, a.user);
            let mut wire_body = body.as_bytes().to_vec();
            if matches!(action, "cert-upload" | "recipient-upload") && label == "invalid-utf8" {
                let at = wire_body
                    .windows(4)
                    .position(|v| v == b"Desk")
                    .ok_or("UTF8 label marker")?;
                wire_body[at] = 0xff;
            }
            let mut outgoing = Request::builder()
                    .method(method)
                    .uri(if projected && label == "head" && !again { "/auth/me/migration" } else { path.as_str() })
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", content_type)
                    .header("x-request-id", admin::REQUEST)
                    .header("authorization", format!("Bearer {token}"))
                    .body(common::full(wire_body))?;
            if projected && label == "anonymous" {
                outgoing.headers_mut().remove(hyper::header::AUTHORIZATION);
            }
            let (reply, second_upload) = match (action, label) {
                ("cert-upload", "concurrent-first") => {
                    let mut first = Request::post("/auth/me/smime/certs?label=Query%20%3C%26%3E")
                        .body(common::full(cert_upload_body("query-label", true)?))?;
                    *first.headers_mut() = outgoing.headers().clone();
                    queued_certificate_writes(&db, &c, a.user, address, first, Some(outgoing)).await?
                }
                ("cert-default" | "cert-delete", "owner-lock") => {
                    queued_certificate_writes(&db, &c, a.user, address, outgoing, None).await?
                }
                _ => (admin::Reply::read(common::send(address, outgoing).await).await?, None),
            };
            let status = reply.status;
            if !again {
                if let Some(job) = control_job {
                    released.notify_one();
                    settle_job(
                        &c,
                        job,
                        a.user,
                        migration_runner.as_ref(),
                        action == "migration-pause",
                    )
                    .await?;
                }
            }
            if action == "migration-resume" && (status == 202) {
                let job = ids
                    .iter()
                    .find(|(_, name)| *name == "migration-resume-a")
                    .ok_or("owned paused fixture")?
                    .0;
                settle_job(&c, job, a.user, migration_runner.as_ref(), false).await?;
            }
            if action == "migration-start" && (status == 201) {
                let response: Value = reply.json()?;
                let job = response["id"]
                    .as_i64()
                    .ok_or("started migration omitted id")?;
                if response["status"] != "pending" {
                    return Err("start did not project pending admission".into());
                }
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                loop {
                    let row=c.query_one("SELECT status,target_mailbox_id,source_type,conflict_strategy,created_at >= $3::timestamptz AND created_at <= clock_timestamp() FROM migration_jobs WHERE id=$1 AND user_id=$2",&[&job,&a.user,&started]).await?;
                    if row.get::<_, i64>(1) != a.mailbox
                        || row.get::<_, String>(2)
                            != match label {
                                "imap" | "folded-imap" => "imap",
                                "ews" => "ews",
                                "unknown-source" => "unknown",
                                _ => "ics",
                            }
                        || row.get::<_, String>(3) != "skip"
                        || !row.get::<_, bool>(4)
                    {
                        return Err("started job lost actor mailbox/source/strategy/clock".into());
                    }
                    if let Some(bytes) = c
                        .query_one(
                            "SELECT source_config_enc FROM migration_jobs WHERE id=$1 AND user_id=$2",
                            &[&job, &a.user],
                        )
                        .await?
                        .get::<_, Option<Vec<u8>>>(0)
                    {
                        let codec =
                            setjoin_mailboxes::migration::derive_key(&"22".repeat(32), "migration")
                                .ok_or("migration fixture root")?;
                        let opened = setjoin_mailboxes::migration::open(&bytes, &codec)
                            .ok_or("invalid migration envelope")?;
                        let config: Value = serde_json::from_slice(&opened)?;
                        let source = if label == "ews" { "ews" } else { "imap" };
                        if config["self_service"] != true
                            || config["source_type"] != source
                            || config["use_global_auth"] != false
                        {
                            return Err("migration config lost verified self-service provenance".into());
                        }
                        let inner = &config[source];
                        if source == "imap" {
                            if inner["host"] != "127.0.0.1"
                                || inner["tls_mode"] != "none"
                                || inner["credentials"]["username"] != "owned-user"
                                || inner["credentials"]["password"] != "owned-password"
                            {
                                return Err(
                                    "IMAP sealed config differs from submitted credentials".into()
                                );
                            }
                        } else if inner["serverURL"] != EWS_URL
                            || inner["username"] != "owned-user"
                            || inner["password"] != "owned-password"
                            || inner["includeMail"] != true
                            || inner["includeCalendar"] != false
                            || inner["includeContacts"] != false
                        {
                            return Err("EWS sealed config differs from submitted request".into());
                        }
                    }
                    let phase: String = row.get(0);
                    if matches!(phase.as_str(), "completed" | "failed" | "cancelled") {
                        break;
                    }
                    if std::time::Instant::now() >= deadline {
                        return Err(format!("started migration never settled: {phase}").into());
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
                if let Some(runner) = &migration_runner {
                    while runner.orchestrator.is_running(job) {
                        if std::time::Instant::now() >= deadline {
                            return Err("settled migration retained an active task".into());
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                }
            }
            let after = snapshot(&c, &a, &b, action).await?;
            if let Some(fake) = &imap {
                let commands: Vec<_> = fake
                    .state
                    .commands
                    .lock()
                    .unwrap()
                    .iter()
                    .filter_map(|command| command.split_whitespace().next().map(str::to_uppercase))
                    .filter(|command| matches!(command.as_str(), "LOGIN" | "LIST" | "LOGOUT"))
                    .collect();

                if !commands.is_empty() {
                    return Err("rejected connection reached the IMAP command loop".into());
                }
            }
            let window = window.collect().await?;
            window.verify(&[], &[])?;
            let notifications = json!({"config":config.drain(&c).await?,"state":state.drain(&c).await?,"critical":critical.drain(&c).await?});
            check::same(
                "no self-service notifications",
                &json!({"config":[],"state":[],"critical":[]}),
                &notifications,
            )?;
            let denied = if projected && matches!(label, "anonymous" | "suspended" | "guest") {
                Some((401, "Unauthorized"))
            } else if projected && label == "nonpositive" {
                Some((500, "database error"))
            } else {
                response::rejection(action, label, tls_variant, again)
            };
            let committed = if let Some(cut) = commit_cut {
                let observed = tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    cut_task.take().ok_or("wire proxy")?,
                )
                .await???;
                if observed != cut {
                    return Err("wrong COMMIT boundary cut".into());
                }

                assert!(!reply.headers.contains_key("x-operation-id"));
                reply.problem(&check::problem(503, "", "operation outcome unknown"))?;
                cut == common::commit::CommitCut::AfterCommit
            } else if let Some((status, detail)) = denied {
                reply.problem(&check::problem(status, "", detail))?;
                false
            } else {
                true
            };
            assert_eq!(crate::common::operation_receipts(&c).await?, prior);
            if projected {
                let store = upload_store.lock().map_err(|_| "receipt store poisoned")?;
                assert_eq!(store.snapshot()?, json!({"attempts":[],"objects":{}}));
            }
            if committed && projected && !matches!(label, "duplicate" | "combined" | "alias") {
                projection::check(&reply, label, &ids)?;
                if label == "head" {
                    let size = reply.headers.get("content-length").cloned();
                    if again {
                        assert_eq!(size, legacy_length, "legacy HEAD size changed on opt-in");
                    } else {
                        legacy_length = size;
                    }
                }
            } else if committed {
                let mut case = state::Case {
                    c: &c,
                    a: &a,
                    b: &b,
                    ids: &ids,
                    action,
                    label: if second_upload.is_some() { "query-label" } else { label },
                    started,
                    window: &window,
                    before: &mut before,
                    after: &after,
                    emails: &emails,
                };
                let (want, body) = case
                    .success(
                        &reply,
                        commit_cut.is_some(),
                        message_ids.first(),
                        policy_ids.first(),
                        again,
                    )
                    .await?;
                if commit_cut.is_none() {
                    if body.is_null() {
                        reply.empty(want)?;
                    } else {
                        reply.expect(want, &body)?;
                    }
                    if let Some(second) = second_upload {
                        case.label = "second-cert";
                        let (status, body) = case.success(&second, false, None, None, false).await?;
                        second.expect(status, &body)?;
                    }
                    if matches!(action, "hook-create" | "app-create") {
                        let secret = body[if action == "hook-create" {
                            "secret"
                        } else {
                            "token"
                        }]
                        .as_str()
                        .ok_or("issued value")?;
                        if last_secret.as_deref() == Some(secret) {
                            return Err("repeat returned the same one-time value".into());
                        }
                        last_secret = Some(secret.to_owned());
                    }
                }
            }
            if uploading {
                state::storage(
                    &upload_store.lock().unwrap(),
                    label,
                    ids[0].0,
                    round,
                    committed,
                )?;
            }
            check::same("self-service state", &before, &after)?;
            if let Some(before) = org_before {
                let after:String=c.query_one("SELECT jsonb_agg(jsonb_build_object('id',id,'display_name',display_name,'first_name',first_name,'last_name',last_name,'job_title',job_title,'manager_id',manager_id,'department_id',department_id,'avatar_sha256',avatar_sha256) ORDER BY id)::text FROM users WHERE id=ANY($1)",&[&vec![a.user,b.user]]).await?.get(0);
                if before != after {
                    return Err("org-chart query changed an owned profile".into());
                }
            }
            if let Some(before) = dlp_before {
                let after:String=c.query_one("SELECT COALESCE(jsonb_agg(to_jsonb(v) ORDER BY id),'[]'::jsonb)::text FROM dlp_violations v WHERE mailbox_id=ANY($1)",&[&vec![a.mailbox,b.mailbox]]).await?.get(0);
                if before != after {
                    return Err("compose advisory persisted a DLP violation".into());
                }
            }
        }
        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        if !setjoin_conformance::active_metrics(&String::from_utf8(
            common::body_bytes(metrics).await.to_vec(),
        )?) {
            return Err("invalid host metrics".into());
        }
        server.abort();
        Ok::<_, BoxError>(())
    }.await;
    if tips_fault {
        c.batch_execute(
            "ALTER FUNCTION fixture_unavailable_ooo(bigint,jsonb) RENAME TO recipients_ooo_status",
        )
        .await?;
    }
    if chart_fault {
        c.batch_execute(
            "ALTER FUNCTION fixture_unavailable_managers(bigint) RENAME TO org_chart_managers",
        )
        .await?;
    }
    if toggle_fault {
        if let Some(enabled) = toggle_original {
            c.execute(
                "UPDATE feature_toggles SET enabled=$1 WHERE key=$2",
                &[&enabled, &toggle_key],
            )
            .await?;
        } else {
            c.execute("DELETE FROM feature_toggles WHERE key=$1", &[&toggle_key])
                .await?;
        }
    }
    c.execute("DELETE FROM dlp_policies WHERE id=ANY($1)", &[&policy_ids])
        .await?;
    if privilege_fault {
        c.batch_execute(&format!(
            "GRANT {fault_privilege} ON {fault_table} TO setjoin_app"
        ))
        .await?;
    }
    if action == "receipt" {
        c.execute("DELETE FROM outbound_queue o WHERE EXISTS(SELECT 1 FROM messages m WHERE m.mailbox_id=ANY($1) AND o.message_id LIKE '<mdn-'||m.id::text||'-%@mailserver>')",&[&vec![a.mailbox,b.mailbox]]).await?;
        c.execute("DELETE FROM read_receipts r USING messages m WHERE m.id=r.message_id AND m.received_at=r.received_at AND m.mailbox_id=ANY($1)",&[&vec![a.mailbox,b.mailbox]]).await?;
    }
    c.execute(
        "DELETE FROM app_passwords WHERE user_id=ANY($1)",
        &[&vec![a.user, b.user]],
    )
    .await?;
    if projected {
        projection::restore(&c, &a, &b, label).await?;
    }
    if action == "org" && matches!(label, "managers" | "reports") {
        c.execute(
            "UPDATE users SET manager_id=NULL WHERE id=ANY($1)",
            &[&vec![a.user, b.user]],
        )
        .await?;
        c.execute(
            "UPDATE users SET domain_id=$1 WHERE id=$2",
            &[&b.domain, &b.user],
        )
        .await?;
        c.execute(
            "UPDATE mailboxes SET domain_id=$1 WHERE id=$2 AND user_id=$3",
            &[&b.domain, &b.mailbox, &b.user],
        )
        .await?;
    }
    if action.starts_with("cert-") || action.starts_with("recipient-") {
        c.execute(
            "DELETE FROM user_smime_certs WHERE user_id=ANY($1)",
            &[&vec![a.user, b.user]],
        )
        .await?;
        c.execute(
            "DELETE FROM recipient_smime_certs WHERE owner_user_id=ANY($1)",
            &[&vec![a.user, b.user]],
        )
        .await?;
    }
    if action.starts_with("hook-") {
        c.execute(
            "DELETE FROM webhook_subscriptions WHERE user_id=ANY($1)",
            &[&vec![a.user, b.user]],
        )
        .await?;
    }
    fixture::remove(&c, &a).await?;
    fixture::remove(&c, &b).await?;
    result
}
