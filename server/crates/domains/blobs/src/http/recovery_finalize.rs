//! Finalization: verified object -> mandatory scan -> MIME projection -> reducer (#683).

use std::{
    future::Future,
    pin::Pin,
    time::{Duration, Instant},
};

use hyper::{Method, Request, Response, StatusCode};
use serde_json::{json, Value};
use setjoin_pg::CommandOutcome;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use crate::{
    recovery_uuid,
    store::{Body, ObjectStore},
    Quarantine,
};

use super::{
    random_bytes_16,
    recovery::{problem, rejection_response, unknown_outcome, RecoveryDbStore},
};

pub trait MalwareScanner: Send + Sync {
    fn scan<'a>(
        &'a self,
        raw: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>>;
}

trait ScannerStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> ScannerStream for T {}

type Connection = (BufReader<Box<dyn ScannerStream>>, Instant);

pub struct ClamAV {
    address: String,
    connection: tokio::sync::Mutex<Option<Connection>>,
}

impl ClamAV {
    pub fn new(address: String) -> Self {
        Self {
            address,
            connection: tokio::sync::Mutex::new(None),
        }
    }
}

impl MalwareScanner for ClamAV {
    fn scan<'a>(
        &'a self,
        raw: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(async move {
            let mut cached = self.connection.lock().await;
            if cached
                .as_ref()
                .is_some_and(|(_, at)| at.elapsed() >= Duration::from_secs(30))
            {
                *cached = None;
            }
            let exchange = async {
                if cached.is_none() {
                    let stream: Box<dyn ScannerStream> = if self.address.starts_with(['/', '.']) {
                        Box::new(
                            tokio::net::UnixStream::connect(&self.address)
                                .await
                                .map_err(|e| e.to_string())?,
                        )
                    } else {
                        Box::new(
                            tokio::net::TcpStream::connect(&self.address)
                                .await
                                .map_err(|e| e.to_string())?,
                        )
                    };
                    *cached = Some((BufReader::new(stream), Instant::now()));
                }
                let (stream, _) = cached.as_mut().expect("scanner connected");
                stream
                    .get_mut()
                    .write_all(b"nINSTREAM\n")
                    .await
                    .map_err(|e| e.to_string())?;
                for chunk in raw.chunks(4096) {
                    stream
                        .get_mut()
                        .write_u32(chunk.len() as u32)
                        .await
                        .map_err(|e| e.to_string())?;
                    stream
                        .get_mut()
                        .write_all(chunk)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                stream
                    .get_mut()
                    .write_u32(0)
                    .await
                    .map_err(|e| e.to_string())?;
                let mut response = String::new();
                let n = stream
                    .read_line(&mut response)
                    .await
                    .map_err(|e| e.to_string())?;
                if n == 0 || !response.ends_with('\n') {
                    return Err("clamd incomplete response".into());
                }
                let response = response.trim();
                if response.ends_with("OK") {
                    return Ok(String::new());
                }
                if response.contains("FOUND") {
                    let parts: Vec<_> = response.split(' ').collect();
                    if parts.len() >= 3 {
                        return Ok(parts[parts.len() - 2].into());
                    }
                }
                Err("clamd scan failed".into())
            };
            let result = tokio::time::timeout(Duration::from_secs(30), exchange)
                .await
                .unwrap_or_else(|_| Err("clamd timeout".into()));
            if result.is_err() {
                *cached = None;
            }
            result
        })
    }
}

pub fn matches_finalize_route(method: &Method, path: &str) -> bool {
    *method == Method::POST && target(path).is_some()
}

pub async fn handle_finalize(
    req: Request<Body>,
    scheme: &str,
    db: &dyn RecoveryDbStore,
    store: Option<&dyn ObjectStore>,
    scanner: Option<&dyn MalwareScanner>,
) -> Response<Body> {
    let Some(operation) = random_bytes_16() else {
        let id = setjoin_http_wire::request_id(req.headers().get("x-request-id"), [0; 16]);
        return problem(400, "mail recovery operation failed", scheme, &id);
    };
    let id = setjoin_http_wire::request_id(req.headers().get("x-request-id"), operation);
    let fail = |detail| problem(400, detail, scheme, &id);
    let Some(raw_session) = target(req.uri().path()) else {
        return problem(404, "not found", scheme, &id);
    };
    let session = String::from_utf8(setjoin_http_wire::unescape_percent(raw_session))
        .ok()
        .and_then(|v| recovery_uuid(&v));
    let Some(session) = session else {
        return problem(400, "invalid recovery identifier", scheme, &id);
    };
    let Ok(Some(meta)) = db.read_finalize_item(&session).await else {
        return fail("mail recovery operation failed");
    };
    let Some(reference) = meta.reference else {
        return fail("mail recovery operation failed");
    };
    if matches!(
        meta.status.as_str(),
        "quarantined" | "deduplicated" | "rejected"
    ) {
        if let Ok(Some(raw)) = db.read_replay_finalize(&session).await {
            if let Ok(value) = serde_json::from_str::<Value>(&raw) {
                return setjoin_http_wire::json_response(
                    setjoin_http_wire::go_json(&value),
                    StatusCode::CREATED,
                    scheme,
                    &id,
                );
            }
        }
    }
    if reference.is_empty() || meta.size <= 0 || meta.size > 50 << 20 {
        return fail("mail recovery operation failed");
    }
    let Some(store) = store else {
        return fail("mail recovery operation failed");
    };
    let Ok(raw) = store.read(&reference, (50 << 20) + 1).await else {
        return fail("mail recovery operation failed");
    };
    if raw.len() > 50 << 20 {
        return fail("mail recovery operation failed");
    }
    let Some(scanner) = scanner else {
        return fail("mail recovery operation failed");
    };
    let Ok(virus) = scanner.scan(&raw).await else {
        return fail("mail recovery operation failed");
    };
    let malware = if virus.is_empty() {
        "clean"
    } else {
        "infected"
    };
    let mut reason = if virus.is_empty() {
        None
    } else {
        Some("malware_detected")
    };
    let parsed = match parse_message(&raw, &meta.eligibility) {
        Some(parsed) => parsed,
        None => {
            reason = Some("malformed_message");
            empty_parsed(&meta.eligibility)
        }
    };
    let Some(artifact_rand) = random_bytes_16() else {
        return fail("mail recovery operation failed");
    };
    let artifact = setjoin_http_wire::request_id(None, artifact_rand);
    let parsed = parsed.to_string();
    match db
        .quarantine(
            Quarantine {
                session: &session,
                artifact: &artifact,
                parsed: &parsed,
                malware,
                rejection: reason,
            },
            operation,
        )
        .await
    {
        CommandOutcome::Committed(raw) => {
            let value: Value = serde_json::from_str(&raw).expect("reducer JSON");
            setjoin_http_wire::json_response(
                setjoin_http_wire::go_json(&value),
                StatusCode::CREATED,
                scheme,
                &id,
            )
        }
        CommandOutcome::RolledBack(error) => rejection_response(
            &error,
            req.uri().path(),
            scheme,
            &id,
            "mail recovery operation failed",
            400,
        ),
        CommandOutcome::Unknown { operation } => unknown_outcome(operation, scheme, &id),
    }
}

fn target(path: &str) -> Option<&str> {
    let value = path
        .strip_prefix("/api/recovery/uploads/")?
        .strip_suffix("/finalize")?;
    (!value.is_empty() && !value.contains('/')).then_some(value)
}

fn empty_parsed(eligibility: &str) -> Value {
    json!({
        "messageId": "",
        "subject": "",
        "fromAddr": "",
        "fromName": "",
        "toAddrs": null,
        "ccAddrs": null,
        "bccAddrs": null,
        "inReplyTo": "",
        "references": "",
        "bodyText": "",
        "bodyHtml": "",
        "receivedAt": "",
        "eligibility": eligibility
    })
}

fn parse_message(raw: &[u8], eligibility: &str) -> Option<Value> {
    if raw.is_empty()
        || raw.len() > 50 << 20
        || !matches!(eligibility, "received" | "sent-terminal")
    {
        return None;
    }
    let parsed = mailparse::parse_mail(raw).ok()?;
    let text = String::from_utf8_lossy(raw);
    let (from_name, from_addr) = address(&header(&text, "From"));
    if from_addr.is_empty() || from_addr.len() > 320 {
        return None;
    }
    let now = jiff::Timestamp::now();
    let min_received = now
        .to_zoned(jiff::tz::TimeZone::UTC)
        .checked_sub(jiff::Span::new().months(240))
        .map(|z| z.timestamp())
        .unwrap_or(now);
    let received = jiff::fmt::rfc2822::parse(&header(&text, "Date"))
        .ok()
        .map(|d| d.timestamp())
        .filter(|d| *d < now + jiff::SignedDuration::from_secs(5 * 60) && *d > min_received)
        .unwrap_or(now);
    let content_type = header(&text, "Content-Type");
    let multipart = content_type.to_lowercase().contains("multipart");
    let (mut plain, mut html) = if multipart {
        let mut plain = String::new();
        let mut html = String::new();
        walk_parts(&parsed, &mut plain, &mut html);
        (plain, html)
    } else {
        let body = split_body(raw).unwrap_or_default();
        let decoded = decode_charset(body, &content_type);
        (
            decoded.clone(),
            if content_type.to_lowercase().contains("text/html") {
                decoded
            } else {
                String::new()
            },
        )
    };
    truncate_bytes(&mut plain, 64 << 10);
    truncate_bytes(&mut html, 64 << 10);
    Some(json!({
        "messageId": header(&text, "Message-ID"),
        "subject": header(&text, "Subject"),
        "fromAddr": from_addr,
        "fromName": from_name,
        "toAddrs": addresses(&header(&text, "To")),
        "ccAddrs": addresses(&header(&text, "Cc")),
        "bccAddrs": addresses(&header(&text, "Bcc")),
        "inReplyTo": header(&text, "In-Reply-To"),
        "references": header(&text, "References"),
        "bodyText": plain,
        "bodyHtml": html,
        "receivedAt": received.to_zoned(jiff::tz::TimeZone::UTC).strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "eligibility": eligibility
    }))
}

fn header(raw: &str, name: &str) -> String {
    let end = raw
        .find("\r\n\r\n")
        .or_else(|| raw.find("\n\n"))
        .unwrap_or(raw.len());
    let mut unfolded = Vec::<String>::new();
    for line in raw[..end].split('\n') {
        let line = line.trim_end_matches('\r');
        if line.starts_with([' ', '\t']) {
            if let Some(last) = unfolded.last_mut() {
                last.push(' ');
                last.push_str(line.trim());
            }
        } else {
            unfolded.push(line.into());
        }
    }
    for line in unfolded {
        if let Some((key, value)) = line.split_once(':') {
            if key.trim().eq_ignore_ascii_case(name) {
                let value = value.trim();
                if value.starts_with("=?")
                    && value.ends_with("?=")
                    && value.matches("?=").count() == 1
                {
                    if let Ok((header, _)) =
                        mailparse::parse_header(format!("{name}: {value}").as_bytes())
                    {
                        return header.get_value();
                    }
                }
                return value.into();
            }
        }
    }
    String::new()
}

fn address(value: &str) -> (String, String) {
    if let Ok(list) = mailparse::addrparse(value) {
        if list.len() == 1 {
            if let mailparse::MailAddr::Single(a) = &list[0] {
                return (a.display_name.clone().unwrap_or_default(), a.addr.clone());
            }
        }
    }
    let trimmed = value.trim();
    let email = if let Some((_, rest)) = trimmed.split_once('<') {
        rest.split_once('>').map(|v| v.0).unwrap_or(trimmed)
    } else {
        trimmed.trim_matches(['<', '>'])
    };
    (String::new(), email.into())
}

fn addresses(value: &str) -> Value {
    if value.is_empty() {
        return json!([]);
    }
    let single = |name: String, email: String| {
        if name.is_empty() {
            json!({"email": email})
        } else {
            json!({"name": name, "email": email})
        }
    };
    if let Ok(list) = mailparse::addrparse(value) {
        let mut result = Vec::new();
        for addr in list.iter() {
            match addr {
                mailparse::MailAddr::Single(a) => result.push(single(
                    a.display_name.clone().unwrap_or_default(),
                    a.addr.clone(),
                )),
                mailparse::MailAddr::Group(g) => {
                    for a in &g.addrs {
                        result.push(single(
                            a.display_name.clone().unwrap_or_default(),
                            a.addr.clone(),
                        ));
                    }
                }
            }
        }
        json!(result)
    } else {
        json!(value
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                let (n, e) = address(s);
                single(n, e)
            })
            .collect::<Vec<_>>())
    }
}

fn split_body(raw: &[u8]) -> Option<&[u8]> {
    raw.windows(4)
        .position(|v| v == b"\r\n\r\n")
        .map(|i| &raw[i + 4..])
        .or_else(|| {
            raw.windows(2)
                .position(|v| v == b"\n\n")
                .map(|i| &raw[i + 2..])
        })
}

fn decode_charset(body: &[u8], content_type: &str) -> String {
    let body = std::str::from_utf8(body)
        .map(|s| s.trim().as_bytes())
        .unwrap_or_else(|_| body.trim_ascii());
    let charset = mailparse::parse_content_type(content_type)
        .params
        .get("charset")
        .cloned()
        .unwrap_or_default();
    if charset.is_empty()
        || charset.eq_ignore_ascii_case("utf-8")
        || charset.eq_ignore_ascii_case("us-ascii")
    {
        return String::from_utf8_lossy(body).into();
    }
    encoding_rs::Encoding::for_label(charset.as_bytes())
        .map(|e| e.decode(body).0.into_owned())
        .unwrap_or_else(|| String::from_utf8_lossy(body).into())
}

fn walk_parts(part: &mailparse::ParsedMail<'_>, plain: &mut String, html: &mut String) {
    for child in &part.subparts {
        let text = String::from_utf8_lossy(child.raw_bytes);
        let ct = header(&text, "Content-Type");
        let headers = text
            .split_once("\r\n\r\n")
            .or_else(|| text.split_once("\n\n"))
            .map(|p| p.0)
            .unwrap_or(&text)
            .to_lowercase();
        if plain.is_empty() && headers.contains("content-type: text/plain") {
            *plain = decode_charset(split_body(child.raw_bytes).unwrap_or_default(), &ct);
        }
        if html.is_empty() && headers.contains("content-type: text/html") {
            *html = decode_charset(split_body(child.raw_bytes).unwrap_or_default(), &ct);
        }
        walk_parts(child, plain, html);
    }
}

fn truncate_bytes(value: &mut String, limit: usize) {
    if value.len() > limit {
        let bytes = value.as_bytes()[..limit].to_vec();
        *value = String::from_utf8_lossy(&bytes).into();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FinalizeItem;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use setjoin_pg::StatementFailure;
    use std::sync::Mutex;

    struct MockFinalizeDb {
        item: FinalizeItem,
        captured: Mutex<Option<(String, String, Option<String>)>>,
    }

    impl RecoveryDbStore for MockFinalizeDb {
        fn read_item_for_commit<'a>(
            &'a self,
            _s: &'a str,
            _i: &'a str,
        ) -> crate::store::BoxFuture<'a, Result<Option<crate::ItemCommit>, StatementFailure>>
        {
            Box::pin(async { Ok(None) })
        }
        fn read_item_chunks<'a>(
            &'a self,
            _s: &'a str,
            _i: &'a str,
        ) -> crate::store::BoxFuture<'a, Result<Vec<crate::QuarantineChunk>, StatementFailure>>
        {
            Box::pin(async { Ok(vec![]) })
        }
        fn reactivate_blob_v2<'a>(
            &'a self,
            _d: &'a str,
            _k: Option<&'a str>,
        ) -> crate::store::BoxFuture<'a, Result<bool, ()>> {
            Box::pin(async { Ok(false) })
        }
        fn has_pending_promote_verify<'a>(
            &'a self,
            _k: &'a str,
        ) -> crate::store::BoxFuture<'a, bool> {
            Box::pin(async { false })
        }
        fn verify_item<'a>(
            &'a self,
            _s: &'a str,
            _i: &'a str,
            _d: &'a str,
            _k: Option<&'a str>,
            _op: [u8; 16],
        ) -> crate::store::BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
            Box::pin(async { CommandOutcome::Committed("{}".into()) })
        }
        fn read_upload_item<'a>(
            &'a self,
            _s: &'a str,
            _i: &'a str,
        ) -> crate::store::BoxFuture<'a, Result<Option<crate::UploadItem>, StatementFailure>>
        {
            Box::pin(async { Ok(None) })
        }
        fn read_chunk_at<'a>(
            &'a self,
            _s: &'a str,
            _i: &'a str,
            _st: i64,
        ) -> crate::store::BoxFuture<'a, Result<Option<crate::ExistingChunk>, StatementFailure>>
        {
            Box::pin(async { Ok(None) })
        }
        fn record_chunk<'a>(
            &'a self,
            _r: crate::ChunkRecord<'a>,
            _op: [u8; 16],
        ) -> crate::store::BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
            Box::pin(async { CommandOutcome::Committed(String::new()) })
        }
        fn fork_consent<'a>(
            &'a self,
            _a: &'a str,
            _d: &'a str,
            _op: [u8; 16],
        ) -> crate::store::BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
            Box::pin(async { CommandOutcome::Committed("{}".into()) })
        }
        fn abort_upload<'a>(
            &'a self,
            _s: &'a str,
            _op: [u8; 16],
        ) -> crate::store::BoxFuture<'a, CommandOutcome<Vec<String>, StatementFailure>> {
            Box::pin(async { CommandOutcome::Committed(vec![]) })
        }
        fn user_incidents(&self) -> crate::store::BoxFuture<'_, Result<String, StatementFailure>> {
            Box::pin(async { Ok("{}".into()) })
        }
        fn begin_upload<'a>(
            &'a self,
            _cmd: crate::BeginUpload<'a>,
            _op: [u8; 16],
        ) -> crate::store::BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
            Box::pin(async { CommandOutcome::Committed("{}".into()) })
        }
        fn read_finalize_item<'a>(
            &'a self,
            _s: &'a str,
        ) -> crate::store::BoxFuture<'a, Result<Option<FinalizeItem>, StatementFailure>> {
            let item = FinalizeItem {
                status: self.item.status.clone(),
                eligibility: self.item.eligibility.clone(),
                reference: self.item.reference.clone(),
                size: self.item.size,
            };
            Box::pin(async move { Ok(Some(item)) })
        }
        fn read_replay_finalize<'a>(
            &'a self,
            _s: &'a str,
        ) -> crate::store::BoxFuture<'a, Result<Option<String>, StatementFailure>> {
            Box::pin(async { Ok(None) })
        }
        fn quarantine<'a>(
            &'a self,
            cmd: Quarantine<'a>,
            _op: [u8; 16],
        ) -> crate::store::BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
            *self.captured.lock().unwrap() = Some((
                cmd.malware.to_owned(),
                cmd.parsed.to_owned(),
                cmd.rejection.map(str::to_owned),
            ));
            Box::pin(async { CommandOutcome::Committed(r#"{"status":"quarantined"}"#.into()) })
        }
    }

    struct StubStore(Vec<u8>);
    impl ObjectStore for StubStore {
        fn read<'a>(
            &'a self,
            _key: &'a str,
            _maximum: usize,
        ) -> crate::store::BoxFuture<'a, Result<Vec<u8>, String>> {
            let bytes = self.0.clone();
            Box::pin(async move { Ok(bytes) })
        }
        fn remove<'a>(&'a self, _key: &'a str) -> crate::store::BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
    }

    struct StubScanner(String);
    impl MalwareScanner for StubScanner {
        fn scan<'a>(
            &'a self,
            _raw: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
            let sig = self.0.clone();
            Box::pin(async move { Ok(sig) })
        }
    }

    #[tokio::test]
    async fn finalize_projects_mime_for_clean_mail_and_flags_infected_mail() {
        let session = "11111111-1111-4111-8111-111111111111";
        let raw_mail = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Hello\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHi Bob\r\n";
        let db = MockFinalizeDb {
            item: FinalizeItem {
                status: "verified".into(),
                eligibility: "received".into(),
                reference: Some("obj-ref".into()),
                size: raw_mail.len() as i64,
            },
            captured: Mutex::new(None),
        };
        let store = StubStore(raw_mail.to_vec());
        let clean_req = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/recovery/uploads/{session}/finalize"))
            .body(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
            .unwrap();
        let resp = handle_finalize(
            clean_req,
            "https",
            &db,
            Some(&store),
            Some(&StubScanner(String::new())),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        let (malware, parsed_str, reason) = db.captured.lock().unwrap().clone().unwrap();
        assert_eq!(malware, "clean");
        assert!(reason.is_none());
        let parsed: Value = serde_json::from_str(&parsed_str).unwrap();
        assert_eq!(parsed["fromAddr"], "alice@example.com");
        assert_eq!(parsed["subject"], "Hello");
        assert_eq!(parsed["bodyText"], "Hi Bob");

        let bad_req = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/recovery/uploads/{session}/finalize"))
            .body(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
            .unwrap();
        let resp_bad = handle_finalize(
            bad_req,
            "https",
            &db,
            Some(&store),
            Some(&StubScanner("Eicar-Test-Signature".into())),
        )
        .await;
        assert_eq!(resp_bad.status(), StatusCode::CREATED);
        let (malware2, _, reason2) = db.captured.lock().unwrap().clone().unwrap();
        assert_eq!(malware2, "infected");
        assert_eq!(reason2.as_deref(), Some("malware_detected"));
    }
}
