//! Real mailbox imports and exports with an isolated S3 peer and PostgreSQL.
use crate::calendar_mail_checks::{
    audit_id, audits, clock, denied, notices, scoped, Receipts, Reply, Window,
};
mod export;
mod import;
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::mailbox_io::MailboxIoRoute;
use setjoin_conformance::{check, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoin_worker_adapters::recovery_worker::S3Store;
use setjoind::{Config, Gateway, RouteTable};
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[path = "../drive_workers_oracle/fake_s3.rs"]
pub mod fake_s3;
mod plan;
use plan::{Fx, Target};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const REQUEST_ID: &str = "mailbox-import-export";

fn admin_token(user: i64) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let source = common::recovery_token(user);
    let fields = source.split('.').collect::<Vec<_>>();
    let mut claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(fields[1]).unwrap()).unwrap();
    claims["admin"] = json!(true);
    claims["perms"] = json!(["forged.permission"]);
    claims["auth_time"] = json!(claims["iat"].clone());
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let signature: p256::ecdsa::Signature = key.sign(format!("{}.{payload}", fields[0]).as_bytes());
    format!(
        "{}.{payload}.{}",
        fields[0],
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

fn utf8_or_b64(b: &[u8]) -> Value {
    match std::str::from_utf8(b) {
        Ok(s) => json!(s),
        Err(_) => {
            use base64::{engine::general_purpose::STANDARD, Engine};
            json!({"base64": STANDARD.encode(b)})
        }
    }
}

/// Entries of a ZIP, read from its central directory as written (no zip crate):
/// the ZIP header fields and the inflated contents.
fn zip_entries(bytes: &[u8]) -> Result<Vec<Value>, BoxError> {
    use std::io::Read;
    let u16at = |o: usize| u16::from_le_bytes([bytes[o], bytes[o + 1]]) as usize;
    let u32at = |o: usize| u32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
    let eocd = bytes.len().checked_sub(22).ok_or("short zip")?;
    if u32at(eocd) != 0x0605_4b50 {
        return Err("no end record".into());
    }
    let (count, mut at) = (u16at(eocd + 10), u32at(eocd + 16) as usize);
    let mut out = Vec::new();
    for _ in 0..count {
        if u32at(at) != 0x0201_4b50 {
            return Err("bad central header".into());
        }
        let (name_len, extra_len, comment_len) = (u16at(at + 28), u16at(at + 30), u16at(at + 32));
        let (csize, size, local) = (
            u32at(at + 20) as usize,
            u32at(at + 24) as usize,
            u32at(at + 42) as usize,
        );
        let name = &bytes[at + 46..at + 46 + name_len];
        let data_at = local + 30 + u16at(local + 26) + u16at(local + 28);
        let mut inflated = Vec::new();
        flate2::read::DeflateDecoder::new(&bytes[data_at..data_at + csize])
            .read_to_end(&mut inflated)?;
        let mut crc = flate2::Crc::new();
        crc.update(&inflated);
        out.push(json!({
            "name": utf8_or_b64(name),
            "version_made_by": u16at(at + 4), "version_needed": u16at(at + 6), "flags": u16at(at + 8),
            "method": u16at(at + 10), "dos_time": u16at(at + 12), "dos_date": u16at(at + 14),
            "crc32": format!("{:08x}", u32at(at + 16)), "crc_matches": crc.sum() == u32at(at + 16),
            "size": size, "inflated_size": inflated.len(),
            "extra_len": extra_len, "comment_len": comment_len, "external_attrs": u32at(at + 38),
            "local_flags": u16at(local + 6), "local_dos_time": u16at(local + 10), "local_dos_date": u16at(local + 12),
            "data": utf8_or_b64(&inflated),
        }));
        at += 46 + name_len + extra_len + comment_len;
    }
    Ok(out)
}

async fn snapshot(c: &tokio_postgres::Client, fx: &Fx) -> Result<Value, BoxError> {
    let domains = &[fx.a.domain, fx.b.domain];
    Ok(json!({
        "mailboxes":scoped(c,"SELECT to_jsonb(m)::text FROM mailboxes m WHERE m.domain_id=ANY($1) ORDER BY m.id",domains).await?,
        "tags":scoped(c,"SELECT to_jsonb(t)::text FROM tags t JOIN mailboxes m ON t.mailbox_id=m.id WHERE m.domain_id=ANY($1) ORDER BY t.id",domains).await?,
        "messages":scoped(c,"SELECT to_jsonb(s)::text FROM (SELECT g.id,g.mailbox_id,g.folder_id,g.message_id,g.subject,g.from_addr,g.from_name,g.to_addrs,g.cc_addrs,g.bcc_addrs,g.in_reply_to,g.references_hdr,g.body_text,g.body_html,g.size_bytes,g.raw_ref,g.received_at,g.sent_at,g.is_read,g.is_flagged,g.is_draft,g.is_deleted,g.is_answered,g.has_attachments,g.list_id,g.thread_id,g.imap_uid FROM messages g JOIN mailboxes m ON m.id=g.mailbox_id WHERE m.domain_id=ANY($1)) s ORDER BY s.id", domains).await?,
        "memberships":scoped(c,"SELECT to_jsonb(mt)::text FROM message_tags mt JOIN tags t ON t.id=mt.tag_id JOIN mailboxes m ON m.id=t.mailbox_id WHERE m.domain_id=ANY($1) ORDER BY mt.message_id,mt.tag_id",domains).await?,
        "journal":scoped(c,"SELECT to_jsonb(j)::text FROM jmap_changes_journal j JOIN mailboxes m ON m.id=j.mailbox_id WHERE m.domain_id=ANY($1) ORDER BY m.id,j.datatype,j.state_seq,j.entity_id",domains).await?,
    }))
}

fn refusal(label: &str) -> Result<&'static str, BoxError> {
    Ok(match label {
        "denied" | "wrong-perm" => "Forbidden",
        "cross-tenant" => "target mailbox not within your administrative scope",
        "invalid-id" | "zero-id" => "invalid mailbox id",
        "missing" => "mailbox not found",
        "folder-zero" | "folder-malformed" => "invalid folder id",
        "folder-foreign" | "folder-missing" => "folder not found",
        "folder-unavailable" | "bad-export-row" => "database error",
        "bad-query" => "invalid URL encoding",
        "bad-multipart" | "invalid-folder-text" => "invalid multipart form",
        "no-file" | "file-without-name" => "file required",
        "unsupported" => "unsupported file type (use .mbox, .eml, or .zip)",
        _ => return Err("unclassified mailbox I/O refusal".into()),
    })
}

pub async fn run(action: &str, kind: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    run_inner(action, kind).await
}

async fn run_inner(action: &str, kind: &str) -> Result<(), BoxError> {
    let label = kind;
    let Some(db) = Db::for_case("mailbox-io-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let p = plan::plan(action, label);
    let fx = Fx::build(&owner, &p.perms, p.scoped).await?;
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts: Vec<String> = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F05'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let s3 = fake_s3::DriveS3::start().await;
    let result = exercise(&db, &owner, &fx, &p, &s3, action, label).await;
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F05' AND operation_id::text<>ALL($1)", &[&receipts]).await?;
    fx.remove(&owner).await?;
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    result
}

async fn exercise(
    db: &Db,
    owner: &tokio_postgres::Client,
    fx: &Fx,
    p: &plan::Plan,
    s3: &fake_s3::DriveS3,
    action: &str,
    label: &str,
) -> Result<(), BoxError> {
    // Seed the stored messages of an export through the reducer's system path.
    let target_id = match p.target {
        Target::Mine => fx.s,
        Target::Shared => fx.shared,
        Target::Foreign => fx.b.mailbox,
        Target::Missing => 999_999_999,
        Target::Raw(_) => fx.s,
    };
    for seed in &p.seeds {
        let reference = format!("{:x}", Sha256::digest(&seed.body));
        let tag: Option<i64> = match seed.tag {
            Some(name) => Some(
                owner
                    .query_one(
                        "SELECT id FROM tags WHERE mailbox_id=$1 AND name=$2",
                        &[&target_id, &name],
                    )
                    .await?
                    .get(0),
            ),
            None => None,
        };
        let size = seed.body.len() as i64;
        owner.execute("SELECT import_message($1,$2,$3,'seed','seed@example.com','Seed','[]','[]','[]',NULL,NULL,'seed',NULL,$4,false,false,$5,$6::text::timestamptz)",
            &[&target_id, &tag, &seed.message_id, &size, &reference, &seed.date]).await?;
        if seed.stored {
            s3.put(&reference, &seed.body, 0);
        }
    }
    // Start from the same usage counters as a recovered mailbox.
    owner.execute("UPDATE mailboxes SET used_bytes=COALESCE((SELECT sum(size_bytes) FROM messages WHERE mailbox_id=mailboxes.id),0) WHERE domain_id=ANY($1)", &[&vec![fx.a.domain, fx.b.domain]]).await?;
    let _ = s3.take_log();
    let patient = std::time::Duration::from_secs(30);
    let timeouts = setjoin_pg::Timeouts {
        pool_wait: patient,
        create: patient,
        statement: patient,
    };
    let exec =
        setjoin_pg::AppPool::from_dsn_with(db.app.as_deref().unwrap_or(&db.dsn), 4, timeouts)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
    let worker = setjoin_pg::WorkerPool::from_dsn_with(
        db.worker
            .as_deref()
            .ok_or("worker test database required")?,
        4,
        timeouts,
    )
    .map_err(|e| e.0)?
    .with_audit_keys("22".repeat(32), String::new());
    let store = S3Store::new(
        &format!("http://{}", s3.addr),
        "mailblobs",
        "test-access",
        "test-secret",
    )?;
    let adapter = MailboxIoRoute {
        tx_factory: crate::common::tx_factory_with(&exec, &worker),
        exec,
        worker,
        store: Arc::new(store),
        keys: Arc::new(common::recovery_keys()),
        issuer: "mailserver".into(),
    };

    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::default().with(adapter),
    )?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(gateway.serve(listener));
    let folder = if label == "folder-foreign" {
        owner.query_one(
            "INSERT INTO folders(mailbox_id,name,path) VALUES ($1, 'Projects', 'Projects') RETURNING id",
            &[&fx.b.mailbox],
        ).await?.get::<_, i64>(0)
    } else {
        fx.folder
    }.to_string();
    let id_text = match p.target {
        Target::Raw(r) => r.to_owned(),
        _ => target_id.to_string(),
    };
    let uri = format!(
        "/api{}{}",
        p.pattern.replace("{id}", &id_text),
        p.query.replace("__FOLDER__", &folder)
    );
    let body: Vec<u8> = {
        let marker = b"__FOLDER__";
        let mut out = Vec::new();
        let mut i = 0;
        while i < p.body.len() {
            if p.body[i..].starts_with(marker) {
                out.extend_from_slice(folder.as_bytes());
                i += marker.len();
            } else {
                out.push(p.body[i]);
                i += 1;
            }
        }
        out
    };
    let token = admin_token(fx.a.user);
    let send = || {
        let mut request = Request::builder()
            .method(p.method)
            .uri(uri.clone())
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("x-request-id", REQUEST_ID)
            .header("authorization", format!("Bearer {token}"));
        if !p.content_type.is_empty() {
            request = request.header("content-type", p.content_type.clone());
        }
        let request = request.body(common::full(body.clone())).unwrap();
        async move { common::send(address, request).await }
    };
    let mut keys = s3.keys();
    let mut tagged = Vec::new();
    for mailbox in [fx.a.mailbox, fx.b.mailbox, fx.s, fx.shared] {
        tagged.push((mailbox, db.listen(&format!("tag:{mailbox}")).await?));
    }
    let mut alerts = db.listen("admin:alert").await?;
    for attempt in 0..=usize::from(p.repeat) {
        let mut expected = snapshot(owner, fx).await?;
        let last = audit_id(owner).await?;
        let writes = Receipts::start(owner, "F05").await?;
        let mut commands = vec![];
        let start = clock(owner).await?;
        let change = match label {
            "folder-unavailable" => Some((
                "ALTER TABLE folders RENAME COLUMN name TO unavailable_folder_name",
                "ALTER TABLE folders RENAME COLUMN unavailable_folder_name TO name",
            )),
            "bad-export-row" => Some((
                "ALTER TABLE messages RENAME COLUMN raw_ref TO saved_ref; \
                 ALTER TABLE messages ADD COLUMN raw_ref integer DEFAULT 1",
                "ALTER TABLE messages DROP COLUMN raw_ref; \
                 ALTER TABLE messages RENAME COLUMN saved_ref TO raw_ref",
            )),
            _ => None,
        };
        let response = common::with_read_fixture(owner, change, send()).await?;
        let reply = Reply::read(response).await;
        let window = Window(start, clock(owner).await?);
        let after = snapshot(owner, fx).await?;
        let log = s3.take_log();
        let mut audit = vec![];
        let mut events = vec![];
        if p.want != 200 {
            reply.json(
                REQUEST_ID,
                p.want,
                &check::problem(p.want, "", refusal(label)?),
                &[],
            )?;
            if matches!(label, "denied" | "wrong-perm") {
                let permission = if action == "export" {
                    "mail.export"
                } else {
                    "users.create"
                };
                audit.push(denied(&p.pattern.replace("{id}", &id_text), permission));
                commands.push("console.denied");
            }
            if !log.is_empty() {
                return Err("unexpected storage calls on refusal".into());
            }
        } else if action == "export" {
            export::check_export(&reply, p, label, &log, &window)?;
        } else {
            let result = import::expected(p, label)?;
            commands.extend(std::iter::repeat_n(
                "mailbox.import_message",
                result.imported,
            ));
            commands.push("mailbox.import_audit");
            let wanted = json!({"failed":result.failed,"imported":result.imported});
            reply.json(REQUEST_ID, 200, &wanted, &[])?;
            keys.extend(result.storage(&log, attempt > 0)?);
            keys.sort();
            keys.dedup();
            audit.push(json!({
                "user_id":fx.a.user,"action":"mailbox.import","target_type":"mailbox","target_id":target_id,
                "before_state":null,"after_state":{"file":result.filename,"imported":result.imported,"failed":result.failed.as_array().map_or(0,Vec::len)},
                "ip":"127.0.0.1","notes":""
            }));
            events = result.apply(
                &mut expected,
                &after,
                &window,
                target_id,
                matches!(label, "folder" | "folder-form" | "folder-query"),
            )?;
        }
        check::same("mailbox I/O state", &expected, &after)?;
        check::same("stored object keys", &json!(keys), &json!(s3.keys()))?;
        writes.check(owner, &window, &commands).await?;
        audits(owner, last, &window, audit).await?;
        notices(owner, &mut alerts, vec![]).await?;
        for (mailbox, listener) in &mut tagged {
            notices(
                owner,
                listener,
                if *mailbox == target_id {
                    events.clone()
                } else {
                    vec![]
                },
            )
            .await?;
        }
    }
    let metrics = common::send(
        address,
        Request::get("/_gateway/metrics").body(common::full(""))?,
    )
    .await;
    let metrics = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
    if !setjoin_conformance::active_metrics(&metrics) {
        return Err("invalid host metrics".into());
    }
    server.abort();
    Ok(())
}
