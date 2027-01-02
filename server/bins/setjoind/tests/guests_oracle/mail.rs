//! Invitation email, object storage and delivery queue assertions.
use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::Response;
use serde_json::{json, Value};
use setjoin_conformance::check;
use std::sync::{Arc, Mutex};
pub type Captures = Arc<Mutex<Vec<(String, Vec<u8>)>>>;
pub async fn endpoint(fail: bool) -> (std::net::SocketAddr, Captures) {
    let captures = Arc::new(Mutex::new(vec![]));
    let output = captures.clone();
    let addr = common::fake_upstream(move |r| {
        let output = output.clone();
        async move {
            if r.method() == hyper::Method::PUT {
                use http_body_util::BodyExt;
                let path = r.uri().path().to_owned();
                let (parts, body) = r.into_parts();
                let request = hyper::Request::from_parts(parts, ());
                let bytes = body.collect().await.unwrap().to_bytes().to_vec();
                common::s3::observe(&request, &bytes).expect("valid storage signature");
                let bytes = if request
                    .headers()
                    .get("x-amz-content-sha256")
                    .is_some_and(|h| h == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
                {
                    let mut rest = bytes.as_slice();
                    let mut decoded = vec![];
                    loop {
                        let end = rest
                            .windows(2)
                            .position(|s| s == b"\r\n")
                            .expect("chunk line");
                        let line = std::str::from_utf8(&rest[..end]).unwrap();
                        let size =
                            usize::from_str_radix(line.split(';').next().unwrap(), 16).unwrap();
                        rest = &rest[end + 2..];
                        if size == 0 {
                            break;
                        }
                        decoded.extend_from_slice(&rest[..size]);
                        rest = &rest[size + 2..];
                    }
                    decoded
                } else {
                    bytes
                };
                output.lock().unwrap().push((path, bytes));
                Response::builder()
                    .status(if fail { 503 } else { 200 })
                    .header("etag", "\"stored\"")
                    .body(common::full(""))
                    .unwrap()
            } else {
                Response::new(common::full(
                    "<LocationConstraint>us-east-1</LocationConstraint>",
                ))
            }
        }
    })
    .await;
    (addr, captures)
}

/// The expected body uses only ASCII. The token separator is the one escaped
/// octet in this fixture and cannot straddle the 75-column soft break.
fn message(domain: &str, email: &str, token: &str, id: &str, date: &str) -> String {
    let mut result=format!("From: \"{domain}\" <invite@host.test>\r\nTo: <{email}>\r\nSubject: You've been invited to {domain}\r\nMessage-ID: {id}\r\nDate: {date}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n");
    let greeting = format!("You've been invited to join {domain} as an external guest.");
    let accept = format!("https://auth.host.test/guest-invite/accept?token=3D{token}");
    let lines = [
        greeting.as_str(),
        "",
        "Click the link below to set your password and activate your account:",
        &accept,
        "",
        "This link expires in 7 day(s).",
        "",
        "If you did not expect this invitation, you may ignore this email.",
        "",
    ];
    for mut line in lines {
        while line.len() > 75 {
            let (head, tail) = line.split_at(75);
            result.push_str(head);
            result.push_str("=\r\n");
            line = tail;
        }
        result.push_str(line);
        result.push_str("\r\n");
    }
    result
}

pub async fn queue(c: &tokio_postgres::Client, email: &str) -> Result<Vec<Value>, BoxError> {
    let queue = c
        .query(
            "SELECT to_jsonb(t)::text FROM outbound_queue t WHERE $1=ANY(rcpt_addrs) ORDER BY id",
            &[&email],
        )
        .await?
        .iter()
        .map(|r| serde_json::from_str::<Value>(&r.get::<_, String>(0)))
        .collect::<Result<Vec<_>, _>>()?;

    Ok(queue)
}

pub struct Delivery<'a> {
    pub email: &'a str,
    pub domain: &'a str,
    pub captured: &'a Captures,
    pub failed: bool,
    pub sent: bool,
}
impl Delivery<'_> {
    pub async fn verify(
        &self,
        window: &admin::Window<'_>,
        mut expected: Vec<Value>,
    ) -> Result<Option<String>, BoxError> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        use mailparse::MailHeaderMap;
        use sha2::{Digest, Sha256};
        let mut items = std::mem::take(&mut *self.captured.lock().unwrap());
        let actual = queue(window.db, self.email).await?;
        let attempts = if !self.sent {
            0
        } else if self.failed {
            10
        } else {
            1
        };
        if items.len() != attempts {
            return Err(format!("wanted {attempts} mail writes, got {}", items.len()).into());
        }
        let mut digest = None;
        if let Some((key, bytes)) = items.pop() {
            if !items.iter().all(|(k, b)| k == &key && b == &bytes) {
                return Err("object changed on mail retry".into());
            }
            let reference = format!("invite/{}.eml", hex(&Sha256::digest(&bytes)));
            if key != format!("/mailblobs/{reference}") {
                return Err("unexpected invitation object key".into());
            }
            let parsed = mailparse::parse_mail(&bytes)?;
            let text = parsed.get_body()?;
            let token = text
                .split_once("?token=")
                .and_then(|(_, v)| v.split_whitespace().next())
                .ok_or("missing invitation token")?;
            if URL_SAFE_NO_PAD.decode(token)?.len() != 32 {
                return Err("invalid invitation length".into());
            }
            digest = Some(hex(&Sha256::digest(token.as_bytes())));
            let id = parsed
                .headers
                .get_first_value("Message-ID")
                .ok_or("missing Message-ID")?;
            let nanos = id
                .strip_prefix("<invite/")
                .and_then(|v| v.strip_suffix("@host.test>"))
                .ok_or("message namespace")?
                .parse::<u64>()?;
            let date = parsed
                .headers
                .get_first_value("Date")
                .ok_or("missing mail date")?;
            let instant = jiff::fmt::rfc2822::parse(&date)?.timestamp();
            if (instant.as_second() - i64::try_from(nanos / 1_000_000_000)?).abs() > 1 {
                return Err("message date and identity disagree".into());
            }
            window
                .timestamp(&json!(
                    jiff::Timestamp::from_nanosecond(nanos.into())?.to_string()
                ))
                .await?;
            if message(self.domain, self.email, token, &id, &date).as_bytes() != bytes {
                return Err("unexpected guest MIME bytes".into());
            }
            if !self.failed {
                let row = actual.last().ok_or("missing queued message")?;
                let pk = row["id"]
                    .as_i64()
                    .filter(|&v| v > 0)
                    .ok_or("queue identifier")?;
                let at = window.timestamp(&row["queued_at"]).await?;
                let next = window.timestamp(&row["next_attempt_at"]).await?;
                expected.push(json!({"id":pk,"attempt_count":0,"dedup_key":null,"delivered_at":null,"dkim_signed":false,"forward_unwrap_links":false,"requires_binarymime":false,"from_addr":"invite@host.test","last_error":null,"mailbox_id":null,"message_id":id,"message_pk":null,"next_attempt_at":next,"queued_at":at,"raw_ref":reference,"rcpt_addrs":[self.email],"status":"pending"}));
            }
        }
        check::same("outbound queue", &json!(expected), &json!(actual))?;
        Ok(digest)
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
/// Serial test process only; restore deployment configuration on every exit.
pub struct Environment(Vec<(&'static str, Option<std::ffi::OsString>)>);
impl Environment {
    pub fn new(endpoint: std::net::SocketAddr) -> Self {
        let fields = [
            ("S3_ENDPOINT", format!("http://{endpoint}")),
            ("S3_ACCESS_KEY", "test-access".into()),
            ("S3_SECRET_KEY", "test-secret".into()),
            ("S3_BUCKET", "mailblobs".into()),
            ("S3_SECURE", "false".into()),
        ];
        let old = fields
            .iter()
            .map(|(k, _)| (*k, std::env::var_os(k)))
            .collect();
        for (k, v) in fields {
            std::env::set_var(k, v)
        }
        Self(old)
    }
}
impl Drop for Environment {
    fn drop(&mut self) {
        for (k, v) in &self.0 {
            if let Some(v) = v {
                std::env::set_var(k, v)
            } else {
                std::env::remove_var(k)
            }
        }
    }
}
