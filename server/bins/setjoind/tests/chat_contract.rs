//! Shared observations for the Chat and Compliance HTTP tests.
use crate::common::{self, BoxError};
use hyper::{body::Incoming, HeaderMap, Response};
use serde_json::{json, Value};
use setjoin_conformance::{
    check,
    harness::{Db, Listener},
};
use tokio_postgres::{types::ToSql, Client};

/// Register each action and its fixture as a separately runnable test.
/// The local run function drives the HTTP request and checks the result.
macro_rules! cases {
    ($($name:ident => ($action:literal, $fixture:literal),)*) => {
        $(
            #[tokio::test]
            async fn $name() -> Result<(), $crate::common::BoxError> {
                self::run($action, $fixture).await
            }
        )*
    };
}
pub(crate) use cases;

// Even unrelated cases share the audit high-water mark and the fixture
// feature switches under libtest. Nextest creates a fresh DB per test.
pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub struct Reply {
    pub status: u16,
    pub headers: HeaderMap,
    pub bytes: Vec<u8>,
}

impl Reply {
    pub async fn receive(response: Response<Incoming>) -> Self {
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let bytes = common::body_bytes(response).await.to_vec();
        Self {
            status,
            headers,
            bytes,
        }
    }

    /// The peer waits for the client to receive more than the response
    /// buffer before it supplies a late failure. EOF would falsely claim
    /// the streamed artifact was complete.
    pub async fn interrupted(
        response: Response<Incoming>,
        flushed: &tokio::sync::Notify,
    ) -> Result<Self, BoxError> {
        use http_body_util::BodyExt;
        let (head, mut body) = response.into_parts();
        let mut bytes = Vec::new();
        while let Some(frame) = common::within(body.frame()).await {
            match frame {
                Ok(frame) => {
                    if let Some(data) = frame.data_ref() {
                        let buffered = bytes.len() <= 2048;
                        bytes.extend_from_slice(data);
                        if buffered && bytes.len() > 2048 {
                            flushed.notify_one();
                        }
                    }
                }
                Err(_) if bytes.len() > 2048 => {
                    return Ok(Self {
                        status: head.status.as_u16(),
                        headers: head.headers,
                        bytes,
                    })
                }
                Err(_) => {
                    return Err("stream failed before client received the artifact prefix".into())
                }
            }
        }
        Err("interrupted artifact completed normally".into())
    }

    pub fn header(&self, name: &str) -> Result<&str, BoxError> {
        let value = self
            .headers
            .get(name)
            .ok_or_else(|| format!("missing {name}"))?
            .to_str()?;
        check::header(&self.headers, name, Some(value))?;
        Ok(value)
    }

    pub fn operation(&self) -> Result<&str, BoxError> {
        let op = self.header("x-operation-id")?;
        if op.len() != 32 || !op.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid operation handle".into());
        }
        Ok(op)
    }

    pub fn api(
        &self,
        id: &str,
        status: u16,
        media: Option<&str>,
        extra: &[(&str, &str)],
    ) -> Result<(), BoxError> {
        if self.bytes.len() > 2048 {
            if self.status != status {
                return Err(format!("expected HTTP {status}, got {}", self.status).into());
            }
            check::header(&self.headers, "content-type", media)?;
            check::header(&self.headers, "content-length", None)?;
            let mut fields = extra.to_vec();
            fields.push(("transfer-encoding", "chunked"));
            check::api_headers(&self.headers, id, &fields)?;
        } else {
            check::reply(self.status, &self.headers, &self.bytes, status, media)?;
            check::api_headers(&self.headers, id, extra)?;
        }
        Ok(())
    }

    pub fn body(&self) -> Result<Value, BoxError> {
        Ok(setjoin_http_wire::input::parse_json(&self.bytes)?)
    }

    pub fn json(
        &self,
        id: &str,
        status: u16,
        value: &Value,
        extra: &[(&str, &str)],
    ) -> Result<(), BoxError> {
        let media = if status >= 400 {
            "application/problem+json"
        } else {
            "application/json"
        };
        self.api(id, status, Some(media), extra)?;
        check::same("HTTP body", value, &self.body()?)?;
        Ok(())
    }
}

pub async fn rows(c: &Client, sql: &str, args: &[&(dyn ToSql + Sync)]) -> Result<Value, BoxError> {
    let mut values = Vec::new();
    for row in c.query(sql, args).await? {
        values.push(serde_json::from_str::<Value>(
            &row.try_get::<_, String>(0)?,
        )?);
    }
    Ok(Value::Array(values))
}

pub struct Window {
    pub last: i64,
    pub since: jiff::Timestamp,
    listeners: Vec<(String, Listener)>,
}

impl Window {
    pub async fn open(db: &Db, c: &Client, channels: &[String]) -> Result<Self, BoxError> {
        let mut listeners = Vec::new();
        for channel in channels {
            listeners.push((channel.clone(), db.listen(channel).await?));
        }
        let last = c
            .query_one("SELECT coalesce(max(id), 0) FROM admin_audit_log", &[])
            .await?
            .get(0);
        let since = jiff::Timestamp::now();
        Ok(Self {
            last,
            since,
            listeners,
        })
    }

    pub fn generated(&self, value: &Value) -> Result<Value, BoxError> {
        let stamp: jiff::Timestamp = value.as_str().ok_or("missing timestamp")?.parse()?;
        if stamp.as_second() < self.since.as_second() || stamp > jiff::Timestamp::now() {
            return Err("timestamp outside request".into());
        }
        Ok(value.clone())
    }

    pub async fn audit(&self, c: &Client, wanted: &[Value]) -> Result<(), BoxError> {
        let observed = rows(
            c,
            "SELECT to_jsonb(a)::text FROM admin_audit_log a WHERE id>$1 ORDER BY id",
            &[&self.last],
        )
        .await?;
        let records = observed.as_array().ok_or("expected audit rows")?;
        if records.len() != wanted.len() {
            return Err(format!(
                "expected {} audit rows, got {}",
                wanted.len(),
                records.len()
            )
            .into());
        }
        let mut prev = self.last;
        for (expected, actual) in wanted.iter().zip(records) {
            let mut row = expected.clone();
            let id = actual["id"].as_i64().ok_or("missing audit id")?;
            if id <= prev || actual["checksum"].as_str().is_none_or(str::is_empty) {
                return Err("invalid audit sequence or checksum".into());
            }
            row["id"] = json!(id);
            row["occurred_at"] = self.generated(&actual["occurred_at"])?;
            row["checksum"] = actual["checksum"].clone();
            check::same("admin audit", &row, actual)?;
            prev = id;
        }
        if !records.is_empty() {
            let valid: bool = c
                .query_one(
                    "SELECT count(*)=$3 AND bool_and(valid IS TRUE) FROM verify_audit_chain($1,$2)",
                    &[&(self.last + 1), &prev, &(records.len() as i64)],
                )
                .await?
                .get(0);
            if !valid {
                return Err("invalid admin audit chain".into());
            }
        }
        Ok(())
    }

    pub async fn drain(&mut self, c: &Client, channel: &str) -> Result<Vec<String>, BoxError> {
        let index = self
            .listeners
            .iter()
            .position(|(name, _)| name == channel)
            .ok_or("no subscription for channel")?;
        let (_, mut listener) = self.listeners.remove(index);
        listener.drain(c).await
    }

    pub async fn quiet(mut self, c: &Client) -> Result<(), BoxError> {
        for (channel, listener) in &mut self.listeners {
            if !listener.drain(c).await?.is_empty() {
                return Err(format!("unexpected notification on {channel}").into());
            }
        }
        Ok(())
    }
}

/// An empty verifier stream is valid only for a channel with no audit rows.
pub async fn verify_chain(c: &Client, channel: i64, expected: bool) -> Result<(), BoxError> {
    let row = c
        .query_one(
            "SELECT count(*)=(SELECT count(*) FROM chat_audit_log WHERE channel_id=$1),
                coalesce(bool_and(valid IS TRUE),true)
         FROM verify_chat_audit_chain($1)",
            &[&channel],
        )
        .await?;
    let complete: bool = row.try_get(0)?;
    let valid: bool = row.try_get(1)?;
    if !complete || valid != expected {
        return Err("incomplete or unexpected channel audit chain".into());
    }
    Ok(())
}

pub fn audit(actor: Option<i64>, action: &str, kind: &str, target: Option<i64>) -> Value {
    json!({"user_id":actor, "action":action, "target_type":kind, "target_id":target,
        "before_state":null, "after_state":null, "notes":null,"ip":null})
}

// Chat's authenticated seam needs a primary mailbox, not unrelated mail
// messages and their partition/state fixtures. Keep user/mailbox IDs divergent.
pub struct Principal {
    pub user: i64,
    pub mailbox: i64,
    domain: i64,
}
pub async fn principal_pair(
    owner: &tokio_postgres::Client,
    actor: &str,
    other: &str,
) -> Result<(Principal, Principal), BoxError> {
    owner.batch_execute("BEGIN").await?;
    let result = async {
        let account = principal_in_transaction(owner, actor).await?;
        let foreign = principal_in_transaction(owner, other).await?;
        owner.batch_execute("COMMIT").await?;
        Ok::<_, tokio_postgres::Error>((account, foreign))
    }
    .await;
    match result {
        Ok(pair) => Ok(pair),
        Err(error) => {
            let _ = owner.batch_execute("ROLLBACK").await;
            Err(format!("Chat principal-pair setup: {error:?}").into())
        }
    }
}
async fn principal_in_transaction(
    owner: &tokio_postgres::Client,
    label: &str,
) -> Result<Principal, tokio_postgres::Error> {
    let unique: String = owner
        .query_one("SELECT replace(gen_random_uuid()::text,'-','')", &[])
        .await?
        .get(0);
    let domain_name = format!("channel-{unique}.test");
    let email = format!("{label}@{domain_name}");
    let domain: i64 = owner
        .query_one(
            "INSERT INTO domains(name,is_local) VALUES($1,true) RETURNING id",
            &[&domain_name],
        )
        .await?
        .get(0);
    let user: i64 = owner
        .query_one(
            "INSERT INTO users(username,domain_id,email,display_name,password_hash)
             VALUES($1,$2,$1,$3,'x')
             RETURNING id",
            &[&email, &domain, &label],
        )
        .await?
        .get(0);
    let mut mailbox: i64 = owner
        .query_one("SELECT nextval('mailboxes_id_seq')", &[])
        .await?
        .get(0);
    if mailbox == user {
        mailbox = owner
            .query_one("SELECT nextval('mailboxes_id_seq')", &[])
            .await?
            .get(0);
    }
    owner
        .execute(
            "INSERT INTO mailboxes(id,user_id,domain_id,email,display_name,type,is_primary)
             VALUES($1,$2,$3,$4,$5,'personal',true)",
            &[&mailbox, &user, &domain, &email, &label],
        )
        .await?;
    Ok(Principal {
        user,
        mailbox,
        domain,
    })
}
pub async fn remove_principal(
    owner: &tokio_postgres::Client,
    p: &Principal,
) -> Result<(), BoxError> {
    owner
        .batch_execute(&format!(
            "BEGIN;
             SET LOCAL session_replication_role=replica;
             DELETE FROM mailbox_audit_log
             WHERE mailbox_id={};
             COMMIT;",
            p.mailbox
        ))
        .await?;
    owner
        .batch_execute(&format!(
            "BEGIN;
             DELETE FROM mailboxes
             WHERE id={} AND user_id={};
             DELETE FROM users WHERE id={}
             AND domain_id={};
             COMMIT;",
            p.mailbox, p.user, p.user, p.domain
        ))
        .await?;
    owner
        .execute("DELETE FROM domains WHERE id=$1", &[&p.domain])
        .await?;
    Ok(())
}

/// The message API projects the stored timestamp, but returns no internal
/// journal, search or moderation columns.
pub fn text_message(
    channel: i64,
    message: i64,
    author: i64,
    seq: i64,
    body: &str,
    created: &Value,
) -> Value {
    json!({
        "channelId":channel,"messageId":message,"authorId":author,"seq":seq,"body":body,"createdAt":created,
        "authorExternal":false,"authorRemoved":false,"federatedSenderAddr":null,"deliveredAt":null,
        "spamQuarantined":false,"parentMessageId":null,"msgType":"text","broadcast":null,"payload":null,
        "editedAt":null,"deletedAt":null,"pinned":false,"reactions":[],"mentionsMe":false,
        "replyCount":0,"lastReplyAt":null,"attachments":[]
    })
}

pub fn chat_problem(status: u16, path: &str, slug: &str, code: &str, detail: &str) -> Value {
    let mut value = check::problem(status, path, detail);
    value["type"] = json!(format!("https://setjoin.com/problems/chat/{slug}"));
    value["code"] = json!(code);
    value
}

pub fn append(rows: &mut Value, row: Value) -> Result<(), BoxError> {
    rows.as_array_mut().ok_or("expected rows")?.push(row);
    Ok(())
}

pub fn fresh_id(rows: &Value, field: &str, id: &Value) -> Result<i64, BoxError> {
    let id = id.as_i64().filter(|v| *v > 0).ok_or("missing new id")?;
    if rows
        .as_array()
        .ok_or("expected rows")?
        .iter()
        .any(|r| r[field] == id)
    {
        return Err(format!("reused {field}").into());
    }
    Ok(id)
}

/// Preserve the optional toggle and the first compliance-enabled instant.
/// A fixture may run after another test when the harness shares a database.
pub struct ComplianceSettings {
    enabled: Option<bool>,
    floor: Value,
}

impl ComplianceSettings {
    pub async fn open(c: &Client) -> Result<Self, BoxError> {
        let enabled = c
            .query_opt(
                "SELECT enabled FROM feature_toggles WHERE key='feature.chat_compliance'",
                &[],
            )
            .await?
            .map(|row| row.get(0));
        let floor = Self::floor(c).await?;
        Ok(Self { enabled, floor })
    }

    async fn floor(c: &Client) -> Result<Value, BoxError> {
        rows(
            c,
            "SELECT to_jsonb(t)::text FROM system_config t WHERE key='chat.compliance_enabled_at'",
            &[],
        )
        .await
    }

    pub async fn snapshot(c: &Client) -> Result<Value, BoxError> {
        let toggles = rows(
            c,
            "SELECT to_jsonb(t)::text FROM feature_toggles t
             WHERE key IN ('feature.chat','feature.chat_compliance','feature.drive','feature.federation')
             ORDER BY key",
            &[],
        ).await?;
        Ok(json!({"toggles":toggles, "floor":Self::floor(c).await?}))
    }

    pub async fn set(c: &Client, enabled: bool) -> Result<(), BoxError> {
        c.execute(
            "INSERT INTO feature_toggles(key,enabled) VALUES('feature.chat_compliance',$1)
             ON CONFLICT(key) DO UPDATE SET enabled=excluded.enabled",
            &[&enabled],
        )
        .await?;
        Ok(())
    }

    pub async fn restore(self, c: &Client) -> Result<(), BoxError> {
        if let Some(previous) = self.enabled {
            Self::set(c, previous).await?;
        } else {
            c.execute(
                "DELETE FROM feature_toggles WHERE key='feature.chat_compliance'",
                &[],
            )
            .await?;
        }
        if self.floor != Self::floor(c).await? {
            c.execute(
                "DELETE FROM system_config WHERE key='chat.compliance_enabled_at'",
                &[],
            )
            .await?;
            for row in self.floor.as_array().ok_or("missing saved audit floor")? {
                c.execute(
                    "INSERT INTO system_config SELECT (jsonb_populate_record(NULL::system_config,
                     $1::text::jsonb)).*",
                    &[&row.to_string()],
                )
                .await?;
            }
        }
        Ok(())
    }
}

/// Receipts are generated inside the same PG transaction as each command.
/// A rejected request must leave the full prior set intact. A lost COMMIT
/// response must point at the same command's durable row or a confirmed gap.
pub struct Receipts {
    family: &'static str,
    before: Value,
}

impl Receipts {
    pub async fn open(c: &Client, family: &'static str) -> Result<Self, BoxError> {
        let before = rows(
            c,
            "SELECT to_jsonb(r)::text
             FROM rust_operation_receipts r
             WHERE family=$1 ORDER BY committed_at,operation_id",
            &[&family],
        )
        .await?;
        Ok(Self { family, before })
    }

    pub async fn check(
        &self,
        c: &Client,
        window: &Window,
        commands: &[&str],
        operation: Option<&str>,
    ) -> Result<(), BoxError> {
        let after = Self::open(c, self.family).await?.before;
        let mut expected = self.before.clone();
        for &command in commands {
            let records = expected.as_array().ok_or("receipt list")?;
            let row = &after[records.len()];
            let id = row["operation_id"]
                .as_str()
                .ok_or("command did not obtain receipt")?;
            if setjoin_contracts::ids::parse_nonzero_uuid(id).as_deref() != Some(id)
                || records.iter().any(|r| r["operation_id"] == id)
            {
                return Err("invalid or reused receipt".into());
            }
            append(
                &mut expected,
                json!({
                    "operation_id":id,"family":self.family,"command":command,"committed_at":window.generated(&row["committed_at"])?
                }),
            )?;
        }
        check::same("operation receipts", &expected, &after)?;
        if let Some(handle) = operation {
            let latest = after
                .as_array()
                .and_then(|list| list.last())
                .map(|row| row["operation_id"].as_str());
            let id = setjoin_contracts::ids::parse_nonzero_uuid(handle)
                .ok_or("invalid operation handle")?;
            let present: bool = c
                .query_one(
                    "SELECT EXISTS(SELECT 1
                     FROM rust_operation_receipts
                     WHERE family=$1 AND operation_id=$2::text::uuid)",
                    &[&self.family, &id],
                )
                .await?
                .get(0);
            if present == commands.is_empty() || (present && latest != Some(Some(&id))) {
                return Err("COMMIT receipt does not match HTTP handle".into());
            }
        }
        Ok(())
    }

    pub async fn cleanup(&self, c: &Client) -> Result<(), BoxError> {
        let existing = self
            .before
            .as_array()
            .ok_or("receipt list")?
            .iter()
            .map(|row| row["operation_id"].as_str().ok_or("missing receipt id"))
            .collect::<Result<Vec<_>, _>>()?;
        c.execute(
            "DELETE FROM rust_operation_receipts
             WHERE family=$1 AND NOT(operation_id::text=ANY($2))",
            &[&self.family, &existing],
        )
        .await?;
        Ok(())
    }
}

/// F04 JSON and no-content replies. A committed, negative result can
/// carry a command receipt. The audit list is independent of HTTP status.
pub struct Expected {
    pub status: u16,
    pub body: Value,
    pub commands: Vec<&'static str>,
    pub audits: Vec<Value>,
}

impl Expected {
    pub fn json(status: u16, body: Value) -> Self {
        Self {
            status,
            body,
            commands: Vec::new(),
            audits: Vec::new(),
        }
    }

    /// The individual test asserts the media type, framing and file contents.
    pub fn artifact() -> Self {
        Self::json(200, Value::Null)
    }

    pub fn error(status: u16, detail: &str) -> Self {
        Self::json(status, check::problem(status, "", detail))
    }

    pub fn empty(command: &'static str) -> Self {
        Self::json(204, Value::Null).command(command)
    }

    pub fn command(mut self, command: &'static str) -> Self {
        self.commands.push(command);
        self
    }

    pub fn audit(mut self, row: Value) -> Self {
        self.audits.push(row);
        self
    }

    /// A COMMIT fault changes the transport result. The caller still
    /// asserts the independently expected command, rows and audit effects.
    pub fn unknown(mut self) -> Self {
        self.status = 503;
        self.body = check::problem(503, "", "operation outcome unknown");
        self
    }

    pub fn check(
        &self,
        id: &str,
        reply: &Reply,
        head: Option<usize>,
        extra: &[(&str, &str)],
    ) -> Result<(), BoxError> {
        if let Some(length) = head {
            reply.head(
                id,
                self.status,
                if self.status >= 400 {
                    "application/problem+json"
                } else {
                    "application/json"
                },
                length,
                extra,
            )
        } else if self.status == 204 {
            reply.api(id, 204, None, extra)
        } else {
            reply.json(id, self.status, &self.body, extra)
        }
    }
}

impl Reply {
    /// A validated GET establishes the representation length for HEAD.
    pub fn head(
        &self,
        id: &str,
        status: u16,
        media: &str,
        length: usize,
        extra: &[(&str, &str)],
    ) -> Result<(), BoxError> {
        if self.status != status || !self.bytes.is_empty() {
            return Err(format!(
                "HEAD expected empty HTTP {status}, got {} ({} bytes)",
                self.status,
                self.bytes.len()
            )
            .into());
        }
        check::header(&self.headers, "content-type", Some(media))?;
        let size = (length <= 2048).then(|| length.to_string());
        check::header(&self.headers, "content-length", size.as_deref())?;
        check::api_headers(&self.headers, id, extra)?;
        Ok(())
    }
}

pub async fn metrics(address: std::net::SocketAddr) -> Result<(), BoxError> {
    let request = hyper::Request::get("/_gateway/metrics").body(common::full(""))?;
    let response = common::send(address, request).await;
    if response.status() != 200
        || !setjoin_conformance::active_metrics(std::str::from_utf8(
            &common::body_bytes(response).await,
        )?)
    {
        return Err("gateway metrics unavailable or invalid".into());
    }
    Ok(())
}

/// Expected projection after the shared peer verifies SigV4 over the
/// received request, including the empty request body.
pub fn signed_get(uri: &str) -> Value {
    use sha2::{Digest, Sha256};
    let signed = if uri.ends_with("location=") {
        "host;x-amz-content-sha256;x-amz-date"
    } else {
        "accept;host;x-amz-content-sha256;x-amz-date"
    };
    json!({"method":"GET","uri":uri,"body":"","signed_headers":signed,"signature_valid":true,
        "scope":"test-access/<date>/us-east-1/s3/aws4_request","sha256":format!("{:x}",Sha256::digest([]))})
}

/// Enable a separate authentication endpoint and check the complete local
/// challenge for each application route. The probe must receive no traffic.
pub async fn local_routes(
    build: impl Fn() -> Result<setjoind::Gateway, BoxError>,
    routes: &[(String, String)],
) -> Result<(), BoxError> {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let hits = calls.clone();
    let auth = common::fake_upstream(move |_| {
        hits.fetch_add(1, Ordering::SeqCst);
        async {
            Response::builder()
                .status(299)
                .body(common::full("unexpected remote request"))
                .unwrap()
        }
    })
    .await;
    if build()?
        .with_rust_auth_upstream(format!("http://{auth}/admin").parse()?)
        .is_ok()
    {
        return Err("invalid remote authentication base accepted".into());
    }
    let gateway = build()?.with_rust_auth_upstream(format!("http://{auth}").parse()?)?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let mut server = tokio::task::JoinSet::new();
    server.spawn(gateway.serve(listener));
    let outcome = async {
        for (method, path) in routes {
            let request = hyper::Request::builder()
                .method(method.as_str())
                .uri(format!("/api{path}"))
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("x-request-id", "challenge")
                .body(common::full("{}"))?;
            let reply = Reply::receive(common::send(address, request).await).await;
            reply.json(
                "challenge",
                401,
                &check::problem(401, "", "Unauthorized"),
                &[(
                    "www-authenticate",
                    r#"Negotiate, Bearer realm="mailserver""#,
                )],
            )?;
        }
        metrics(address).await?;
        if calls.load(Ordering::SeqCst) != 0 {
            return Err("local route reached auth endpoint".into());
        }
        Ok::<_, BoxError>(())
    }
    .await;
    server.shutdown().await;
    outcome
}

/// Route just the writer connection through the local COMMIT fault peer.
pub struct Writer {
    pub app: String,
    pub worker: String,
    cut: Option<(
        common::commit::CommitCut,
        tokio::task::JoinHandle<std::io::Result<common::commit::CommitCut>>,
    )>,
}

impl Writer {
    pub async fn open(db: &Db, label: &str, worker_command: bool) -> Self {
        use common::commit::{commit_cut_proxy, CommitCut};
        let mut wire = Self {
            app: db.app_dsn().to_owned(),
            worker: db.worker_dsn().to_owned(),
            cut: None,
        };
        let cut = match label {
            "commit-before" => CommitCut::BeforeCommit,
            "commit-after" => CommitCut::AfterCommit,
            _ => return wire,
        };
        let dsn = if worker_command {
            &mut wire.worker
        } else {
            &mut wire.app
        };
        let (address, task) = commit_cut_proxy(dsn, cut).await;
        *dsn = address;
        wire.cut = Some((cut, task));
        wire
    }

    pub async fn confirm(mut self) -> Result<(), BoxError> {
        if let Some((expected, mut task)) = self.cut.take() {
            match tokio::time::timeout(std::time::Duration::from_secs(10), &mut task).await {
                Ok(observed) => assert_eq!(observed??, expected),
                Err(timeout) => {
                    task.abort();
                    let _ = task.await;
                    return Err(timeout.into());
                }
            }
        }
        Ok(())
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        if let Some((_, task)) = self.cut.take() {
            task.abort();
        }
    }
}

pub fn reducer_problem(path: &str, code: &str) -> (u16, Value) {
    let (status, detail, advice) = if matches!(code, "BZ192" | "BZ198") {
        (
            409,
            "conflict",
            "Refresh current state, resolve the conflict, and retry.",
        )
    } else {
        (
            422,
            "unprocessable",
            "Correct the requested operation using the documented runbook and retry.",
        )
    };
    let mut body = check::problem(status, path, detail);
    body["type"] = json!(format!(
        "https://setjoin.com/problems/reducer/{}",
        code.to_ascii_lowercase()
    ));
    body["code"] = json!(code);
    body["remediation"] = json!(advice);
    body["retryable"] = json!(false);

    (status, body)
}

impl Receipts {
    /// Resolve an F12 command with the same authenticated principal's mailbox.
    pub async fn resolve_mailbox(
        &self,
        db: &Db,
        user: i64,
        command: &'static str,
        reply: &Reply,
        committed: bool,
    ) -> Result<(), BoxError> {
        use setjoin_contracts::ids::{ActorId, OperationId};
        use setjoin_pg::{OperationLookup, ReceiptCommand};
        let operation = reply.operation()?;
        let mut id = [0; 16];
        for (i, byte) in id.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&operation[i * 2..i * 2 + 2], 16)?;
        }
        let pool = common::patient_exec(db.app_dsn(), 1)?;
        let factory = setjoin_authz::principals::TxFactory::new(pool);
        let actor = ActorId::new(user).map_err(|_| "actor id")?;
        let mb = factory
            .mint_capability_primary_mailbox(actor, "", "127.0.0.1")
            .await
            .map_err(|_| "primary mailbox lookup failed")?;
        let cap = mb.require_read().map_err(|_| "no read capability")?;
        let receipt = ReceiptCommand {
            family: self.family,
            command,
        };
        let found = factory
            .lookup_mailbox_command(&cap, OperationId(id), receipt)
            .await
            .map_err(|_| "mailbox receipt lookup failed")?;
        let expected = if committed {
            OperationLookup::Committed
        } else {
            OperationLookup::Absent
        };
        if found != expected {
            return Err("wrong outcome after losing COMMIT".into());
        }
        Ok(())
    }

    /// Resolve the HTTP operation through the caller's authenticated receipt API.
    pub async fn resolve(
        &self,
        db: &Db,
        token: String,
        command: &'static str,
        handle: &str,
        committed: bool,
    ) -> Result<(), BoxError> {
        let mut bytes = [0; 16];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::from_str_radix(&handle[i * 2..i * 2 + 2], 16)?;
        }
        let app = common::patient_exec(db.app_dsn(), 1)?;
        let mut headers = hyper::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {token}").parse()?);
        let keys = std::sync::Arc::new(common::recovery_keys());
        let verified =
            setjoin_authz::authorize_request(&app, &keys, "mailserver", &headers, "http")
                .await
                .ok_or("receipt authority")?;
        let factory = setjoin_authz::principals::TxFactory::new(app);
        let user = factory
            .mint_user_from_authorized(&verified, "127.0.0.1")
            .await
            .map_err(|_| "receipt principal")?;
        let result = factory
            .lookup_user_command(
                &user,
                setjoin_contracts::ids::OperationId(bytes),
                setjoin_pg::ReceiptCommand {
                    family: self.family,
                    command,
                },
            )
            .await
            .map_err(|_| "receipt lookup failed")?;
        let wanted = if committed {
            setjoin_pg::OperationLookup::Committed
        } else {
            setjoin_pg::OperationLookup::Absent
        };
        if result != wanted {
            return Err("incorrect COMMIT resolution".into());
        }
        Ok(())
    }
}

/// Serve one fixture on a fresh listener, including the distinct operation
/// sent after a lost COMMIT. Always check metrics and release the listener.
pub async fn on_host<F, Fut>(host: setjoind::Gateway, operation: F) -> Result<(), BoxError>
where
    F: FnOnce(std::net::SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<(), BoxError>>,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let mut server = tokio::task::JoinSet::new();
    server.spawn(host.serve(listener));
    let result = operation(address).await;
    let observed = metrics(address).await;
    server.shutdown().await;
    result?;
    observed
}
