//! Independent delivery accounting for one set of seeded queue items.
//! Read the sender's message, addresses and pre-attempt number before starting
//! the worker. The simulated MX replies determine what may be committed.
use super::{
    policy::{self, Route},
    wire::{self, Session},
    *,
};
use std::collections::BTreeMap;
use tokio_postgres::Client;

#[derive(Clone)]
struct Message {
    id: i64,
    message_id: String,
    from: String,
    to: Vec<String>,
    raw: String,
    attempts: i32,
    mailbox: Option<i64>,
    pk: Option<i64>,
    linked: bool,
}

struct Receipt {
    host: String,
    tls: bool,
    reply: Option<String>,
    error: Option<String>,
}

impl Receipt {
    fn local(host: &str, reason: String) -> Self {
        Self {
            host: host.into(),
            tls: false,
            reply: None,
            error: Some(reason),
        }
    }
    fn remote(host: &str, tls: bool, reply: &str, stage: Option<&str>) -> Self {
        Self {
            host: host.into(),
            tls,
            reply: Some(reply.into()),
            error: stage.map(|stage| format!("{stage} rejected: {reply}")),
        }
    }
    fn attempt(&self, job: &Message, address: &str) -> Value {
        let code = self
            .reply
            .as_ref()
            .and_then(|s| s.split_whitespace().next()?.parse::<i32>().ok());
        let outcome = match (self.error.is_none(), code) {
            (true, Some(250)) => "accepted",
            (false, Some(400..=499)) => "deferred",
            (false, Some(500..=599)) => "rejected",
            (false, _) => "error",
            _ => panic!("invalid fixture reply"),
        };
        json!({
            "message_pk":job.pk,"mailbox_id":job.mailbox,
            "attempt_number":job.attempts+1,"recipient_email":address,
            "mx_host":(!self.host.is_empty()).then_some(&self.host),
            "smtp_code":code,"smtp_text":self.reply.as_ref().or(self.error.as_ref()),
            "tls":self.tls,"outcome":outcome,
        })
    }
}

pub(super) async fn observe(owner: &Client, case: &Value) -> Value {
    let sql = match case["observe_file"].as_str() {
        Some("outbound-backlog-observe.sql") => {
            include_str!("../../../oracle/outbound-backlog-observe.sql")
        }
        Some("transport-report-observe.sql") => {
            include_str!("../../../oracle/transport-report-observe.sql")
        }
        Some("transport-observe.sql") => include_str!("../../../oracle/transport-observe.sql"),
        Some("outbound-observe.sql") | None => include_str!("../../../oracle/outbound-observe.sql"),
        other => panic!("unknown observation {other:?}"),
    };
    let sql = format!("SELECT ({})::text", sql.trim().trim_end_matches(';'));
    let mut observed: Value = serde_json::from_str(
        &owner
            .query_one(&sql, &[])
            .await
            .unwrap()
            .get::<_, String>(0),
    )
    .unwrap();
    let receipts: i64 = owner
        .query_one(
            "SELECT count(*) FROM public.rust_operation_receipts WHERE family='smtp' AND command='outbound'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    observed["settlements"] = json!(receipts);
    if case["name"]
        .as_str()
        .is_some_and(|n| n.starts_with("unwrap-"))
    {
        // A refusal before MAIL has no wire body to compare. The exact
        // original MIME or object key must still be available for retry.
        let source: String = owner
            .query_one(
                "SELECT raw_ref FROM public.outbound_queue
             WHERE id=9350011 AND mailbox_id=9348021 AND message_pk=9350001",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        observed["forward_source"] = Value::String(source);
    }
    observed
}

#[derive(Default)]
pub(super) struct Plan {
    sessions: Vec<Session>,
    queue: Vec<Value>,
    attempts: Vec<Value>,
    traces: Vec<Value>,
    reports: BTreeMap<String, Value>,
    objects: Vec<String>,
    prior: Value,
}

impl Plan {
    pub(super) async fn before(owner: &Client, case: &Value) -> Self {
        let prior = observe(owner, case).await;
        for field in ["attempts", "traces"] {
            assert_eq!(prior[field], json!([]), "unclean SMTP fixture");
        }
        let mut plan = Self {
            prior,
            ..Self::default()
        };
        let rows = owner.query(
            "SELECT q.id,q.message_id,q.from_addr,q.rcpt_addrs,q.raw_ref,q.attempt_count,q.mailbox_id,q.message_pk,
                EXISTS(SELECT 1 FROM messages m WHERE m.mailbox_id=q.mailbox_id AND m.id=q.message_pk)
             FROM outbound_queue q WHERE q.message_id LIKE '%smtp3.test%' AND q.id<9360000 ORDER BY q.queued_at,q.id",&[]
        ).await.unwrap();
        let batch = case["barrier"] == 10;
        assert_eq!(
            rows.len(),
            if batch { 11 } else { 1 },
            "missing fixture queue entries"
        );
        for (index, row) in rows.iter().enumerate() {
            let job = Message {
                id: row.get(0),
                message_id: row.get(1),
                from: row.get(2),
                to: row.get(3),
                raw: row.get(4),
                attempts: row.get(5),
                mailbox: row.get(6),
                pk: row.get(7),
                linked: row.get(8),
            };
            if batch && index == 10 {
                plan.queue.push(json!({"id":job.id,"status":"pending","rcpt_addrs":job.to,"attempt_count":0,"last_error":null,"delivered":false,"backoff_minutes":null}));
                continue;
            }
            plan.deliver(case, &job, 0);
            if case["transport_from_db"] == true {
                // The fixture explicitly enables DANE and appends a second
                // queue row between ticks. A reused plaintext path is invalid.
                plan.deliver(
                    case,
                    &Message {
                        id: 9350012,
                        message_id: "<live-second@smtp3.test>".into(),
                        ..job
                    },
                    1,
                );
            }
        }
        plan
    }

    fn deliver(&mut self, case: &Value, job: &Message, tick: usize) {
        let name = case["name"].as_str().unwrap();
        let mut raw = job.raw.as_bytes().to_vec();
        // A raw_ref without a line break names an object. The two
        // headerless single-line links therefore name missing objects.
        if !job.raw.is_empty() && !job.raw.contains(['\r', '\n']) {
            self.objects.push(format!("GET /mail/{}", job.raw));
            if let Some(encoded) = case["blobs"][&job.raw].as_str() {
                raw = STANDARD.decode(encoded).unwrap();
            }
        }
        let read_error = match name {
            "stored-existing"
            | "stored-missing"
            | "unwrap-unknown-inert"
            | "unwrap-unknown-markup" => Some("failed to read blob content: "),
            "empty-raw-ref" => Some("failed to read raw_ref: empty raw_ref"),
            "sending-connection-lost" => Some("failed to read raw_ref: "),
            _ => None,
        };
        if let Some(error) = read_error {
            self.failed(job, &job.to, error);
            return;
        }
        if name.starts_with("unwrap-") {
            raw = wire::forwarded(name, &raw)
        }
        let mut first = None;
        let mut remaining = vec![];
        let mut reason = String::new();
        for address in &job.to {
            let result = match name {
                "invalid-recipient" => {
                    Receipt::local("", format!("invalid recipient address: {address}"))
                }
                "no-mx" => Receipt::local("", "MX lookup failed for no-mx.test".into()),
                _ => self.exchange(case, job, address, &raw, tick),
            };
            if job.linked && name != "attempt-log-connection-lost" {
                self.attempts.push(result.attempt(job, address));
            }
            if let Some(error) = result.error {
                remaining.push(address.clone());
                reason = if result.host.is_empty() || error.starts_with("MTA-STS enforce:") {
                    error
                } else {
                    format!("delivery to {address} failed: {error}")
                };
            } else {
                first.get_or_insert((address, result.host));
            }
        }
        let total = job.to.len();
        let failures = remaining.len();
        if let Some((address, host)) = first {
            if matches!(
                name,
                "trace-connection-lost"
                    | "delivered-update-connection-lost"
                    | "receipt-commit-refused"
            ) {
                self.queue.push(json!({"id":job.id,"status":"sending","rcpt_addrs":job.to,
                    "attempt_count":job.attempts,"last_error":null,"delivered":false,"backoff_minutes":null}));
                return;
            }
            self.traces.push(json!({"message_id":job.message_id,"from_addr":job.from,"event":"delivered","rcpt_addr":address,"remote_host":host,
                "details":{"delivered":total-failures,"total":total}}));
            if failures == 0 {
                self.queue.push(json!({"id":job.id,"status":"delivered","rcpt_addrs":job.to,"attempt_count":job.attempts+1,"last_error":null,"delivered":true,"backoff_minutes":null}));
            } else {
                self.failed(
                    job,
                    &remaining,
                    &format!("partial delivery ({failures}/{total} failed): {reason}"),
                );
            }
        } else if name == "timeout-final" {
            self.queue.push(json!({"id":job.id,"status":"uncertain","rcpt_addrs":job.to,
                "attempt_count":job.attempts+1,
                "last_error":"SMTP delivery uncertain at remaining recipient 1. Manual reconciliation required.",
                "delivered":false,"backoff_minutes":null}));
        } else {
            self.failed(job, &job.to, &format!("all recipients failed: {reason}"));
        }
    }

    fn failed(&mut self, job: &Message, remaining: &[String], error: &str) {
        let attempt = job.attempts + 1;
        let backoff = match attempt {
            1 => 1,
            2..=4 => 15,
            5..=9 => 240,
            10.. => 1440,
            _ => panic!("non-positive attempt"),
        };
        let status = if attempt >= 20 {
            self.traces.push(json!({"message_id":job.message_id,"from_addr":job.from,"event":"bounced",
                "rcpt_addr":remaining.first().unwrap(),"remote_host":null,"details":{"error":error}}));
            "bounced"
        } else {
            "deferred"
        };
        self.queue.push(json!({"id":job.id,"status":status,"rcpt_addrs":remaining,
            "attempt_count":attempt,"last_error":error,"delivered":false,"backoff_minutes":backoff}));
    }

    fn exchange(
        &mut self,
        case: &Value,
        job: &Message,
        address: &str,
        raw: &[u8],
        tick: usize,
    ) -> Receipt {
        let name = case["name"].as_str().unwrap();
        let hosts = case["mx"]["dest.test"].as_array().unwrap();
        let mut final_reply = None;
        for host in hosts {
            let host = host.as_str().unwrap();
            let route = policy::route(name, address, tick);
            let result = self.session(case, job, address, host, raw, route);
            if let Some(row) = policy::report(
                name,
                host,
                result.error.as_deref().unwrap_or_default(),
                job.to.len(),
            ) {
                self.reports.insert(host.to_owned(), row);
            }
            if result.error.is_none() {
                return result;
            }
            final_reply = Some(result);
        }
        final_reply.expect("local peer addresses")
    }

    fn session(
        &mut self,
        case: &Value,
        job: &Message,
        address: &str,
        host: &str,
        raw: &[u8],
        route: Route,
    ) -> Receipt {
        let name = case["name"].as_str().unwrap();
        let error = |e| Receipt::local(host, e);
        match route {
            Route::NoPolicyMx => {
                return error(format!(
                    "MTA-STS enforce: MX {host} not in policy for dest.test"
                ))
            }
            Route::NoTlsaAnswer => {
                return error(format!(
                    "DANE: server {host} unreachable — TLSA lookup failed per RFC 7672 §2.1"
                ))
            }
            _ => {}
        }
        let tls = route == Route::Encrypted;
        let fresh = address == job.to[0]
            || matches!(
                route,
                Route::EncryptionRequired | Route::CertificateMismatch | Route::UpgradeRefused
            )
            || matches!(
                name,
                "partial-first-rejected"
                    | "from-crlf"
                    | "report-smtp-rejection-is-validation-failure"
            )
            || host == "mx.first.test.";
        if !fresh {
            let prior = self
                .sessions
                .iter_mut()
                .rev()
                .find(|s| s.host == host)
                .expect("previous delivery to reuse");
            prior.commands.push("RSET".into());
            let result = send(case, prior, job, address, raw, tls);
            if name != "pooled-failure-retries-fresh" {
                return result;
            }
        }
        self.sessions.push(Session::open(host));
        let session = self.sessions.last_mut().unwrap();
        if name == "timeout-greeting" {
            return error("greeting: read timed out".into());
        }
        if let Some(greeting) = case["greeting"].as_str().filter(|s| !s.is_empty()) {
            return error(format!("unexpected greeting: {greeting}"));
        }
        session.ehlo();
        if name == "timeout-ehlo" {
            return error("ehlo response: read timed out".into());
        }
        if route == Route::EncryptionRequired {
            return error(format!(
                "TLS required but not offered by {host} (MTA-STS enforce or DANE policy)"
            ));
        }
        if route != Route::Plain {
            session.commands.push("STARTTLS".into());
            match route {
                Route::UpgradeRefused=>return error(format!("starttls rejected: {}",case["starttls_reply"].as_str().unwrap())),
                Route::CertificateMismatch=>return error(format!("DANE: certificate does not match the authenticated TLSA records for {host} — delivery rejected per RFC 7672 §2.2")),
                Route::Encrypted=>session.ehlo(),
                _=>unreachable!(),
            }
        }
        if let Some(b) = job
            .from
            .bytes()
            .chain(address.bytes())
            .find(|c| c.is_ascii_control())
        {
            return error(format!(
                "smtp: envelope address contains invalid character 0x{b:02X}"
            ));
        }
        send(case, session, job, address, raw, tls)
    }

    pub(super) fn check(
        mut self,
        name: &str,
        mut observed: Value,
        wire: Vec<Session>,
        objects: &[String],
        alerts: &[String],
    ) {
        wire::compare(name, wire, self.sessions);
        assert_eq!(objects, self.objects, "{name}: object-store I/O");
        if name.starts_with("unwrap-") {
            assert_eq!(
                observed["forward_source"], self.prior["forward_source"],
                "{name}: forwarding must preserve the queued source"
            );
        }
        if name == "future-backlog-alert" {
            assert_eq!(alerts.len(), 1);
            assert_eq!(
                serde_json::from_str::<Value>(&alerts[0]).unwrap(),
                json!({"type":"queue_backlog","depth":1001})
            );
            assert_eq!(observed["future_pending"], 1000);
        } else {
            assert!(alerts.is_empty());
        }
        for field in ["audit_count", "mailbox_states"] {
            assert_eq!(
                observed[field], self.prior[field],
                "{name}: no mailbox-side {field}"
            );
        }
        if observed.get("policies").is_some() {
            let policies = match policy::fetch(name) {
                Some((_, policy)) => Value::Array(policy.into_iter().collect()),
                None => self.prior["policies"].clone(),
            };
            assert_eq!(observed["policies"], policies, "{name}: policy persistence");
        }
        if let Some(rows) = observed.get("tls_sessions") {
            assert_eq!(
                rows,
                &Value::Array(self.reports.into_values().collect()),
                "{name}: TLS reports"
            );
        }
        let settlements = self
            .traces
            .iter()
            .filter(|trace| trace["event"] == "delivered")
            .count();
        assert_eq!(
            observed["settlements"].as_u64().unwrap() - self.prior["settlements"].as_u64().unwrap(),
            settlements as u64,
            "{name}: committed effects, one receipt per accepted attempt"
        );
        let queue = observed["queue"].as_array().unwrap();
        assert_eq!(
            queue.len(),
            self.queue.len(),
            "{name}: committed effects, queue membership"
        );
        for (row, mut expected) in queue.iter().zip(self.queue) {
            let mut row = row.clone();
            if matches!(
                name,
                "stored-existing"
                    | "stored-missing"
                    | "unwrap-unknown-inert"
                    | "unwrap-unknown-markup"
                    | "sending-connection-lost"
            ) {
                let error = row.as_object_mut().unwrap().remove("last_error").unwrap();
                let prefix = expected
                    .as_object_mut()
                    .unwrap()
                    .remove("last_error")
                    .unwrap();
                let detail = error
                    .as_str()
                    .unwrap()
                    .strip_prefix(prefix.as_str().unwrap())
                    .unwrap();
                assert!(!detail.is_empty(), "{name}: missing transport cause");
                match name {
                    "stored-existing" => assert!(
                        detail.to_ascii_lowercase().contains("last-modified"),
                        "{name}: S3 metadata"
                    ),
                    "stored-missing" | "unwrap-unknown-inert" | "unwrap-unknown-markup" => assert!(
                        detail.contains("The specified key does not exist"),
                        "{name}: missing key"
                    ),
                    _ => assert!(
                        detail.contains("closed")
                            || detail.contains("connection")
                            || detail.contains("db error"),
                        "{name}: interrupted worker connection"
                    ),
                }
            }
            assert_eq!(
                row, expected,
                "{name}: committed effects, queue status and retry recipients"
            );
        }
        for (field, values) in [
            ("traces", &mut self.traces),
            ("attempts", &mut self.attempts),
        ] {
            let actual = observed[field].as_array_mut().unwrap();
            actual.sort_by_key(Value::to_string);
            values.sort_by_key(Value::to_string);
            assert_eq!(actual, values, "{name}: committed effects, {field}");
        }
    }
}

fn send(
    case: &Value,
    session: &mut Session,
    job: &Message,
    address: &str,
    raw: &[u8],
    tls: bool,
) -> Receipt {
    let rcpt = format!("RCPT TO:<{address}>");
    // The fixture specifies the peer's offers. The message contract below
    // independently pins each required extension and pre-MAIL failure.
    let name = case["name"].as_str().unwrap();
    let suffix = match name {
        "unwrap-edge-binary-plain" => " BODY=8BITMIME",
        "unwrap-edge-binary-unknown" => " SMTPUTF8",
        "unwrap-bdat" => " BODY=BINARYMIME",
        "unwrap-broken-multipart" => {
            return Receipt::local(&session.host, "mail from: incomplete MIME multipart".into())
        }
        "unwrap-no-8bitmime" => {
            return Receipt::local(
                &session.host,
                "mail from: peer does not offer 8BITMIME".into(),
            )
        }
        "unwrap-no-smtputf8" => {
            return Receipt::local(
                &session.host,
                "mail from: peer does not offer SMTPUTF8".into(),
            )
        }
        "unwrap-no-chunking" | "unwrap-no-binarymime" => {
            return Receipt::local(
                &session.host,
                "mail from: binary transfer requires CHUNKING and BINARYMIME".into(),
            )
        }
        _ => "",
    };
    session
        .commands
        .push(format!("MAIL FROM:<{}>{suffix}", job.from));
    if case["hang_at"] == "mail" {
        return Receipt::local(&session.host, "mail from: read timed out".into());
    }
    session.commands.push(rcpt.clone());
    if case["hang_at"] == "rcpt" {
        return Receipt::local(&session.host, "rcpt to: read timed out".into());
    }
    let host = session.host.clone();
    if case["name"] == "malformed-reply" {
        // The peer supplied no SMTP status. Pin the parser diagnostic for
        // both the queue error and the attempt's text, with a NULL code.
        assert_eq!(case["replies"][&rcpt], "garbage reply");
        return Receipt::local(&host, "rcpt to: invalid SMTP reply".into());
    }
    if let Some(line) = case["replies"][&rcpt]
        .as_str()
        .or_else(|| case["replies"][&host].as_str())
    {
        if !line.starts_with("251 ") {
            return Receipt::remote(&host, tls, line, Some("rcpt to"));
        }
    }
    if name == "unwrap-bdat" {
        session.commands.push(format!("BDAT {} LAST", raw.len()));
        session.data.push(raw.to_vec());
    } else {
        session.commands.push("DATA".into());
        if case["hang_at"] == "data" {
            return Receipt::local(&host, "data response: read timed out".into());
        }
        if let Some(line) = case["data_reply"].as_str().filter(|s| !s.is_empty()) {
            return Receipt::remote(&host, tls, line, Some("data"));
        }
        session.data(raw);
    }
    if case["hang_at"] == "final" {
        return Receipt::local(&host, "delivery response: read timed out".into());
    }
    if let Some(line) = case["final_reply"].as_str().filter(|s| !s.is_empty()) {
        return Receipt::remote(&host, tls, line, Some("delivery"));
    }
    Receipt::remote(&host, tls, "250 queued", None)
}
