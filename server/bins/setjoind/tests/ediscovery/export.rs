//! Signed object reads and byte-exact MBOX chain of custody.
use super::*;
use chat_contract::{audit, signed_get};
use sha2::{Digest, Sha256};
use std::sync::Mutex;

pub(super) type Calls = Arc<Mutex<Vec<Value>>>;

fn raw_message(label: &str, key: &str) -> Vec<u8> {
    let mut body =
        format!("From: sender@example.test\r\nSubject: Raw {key}\r\n\r\nEvidence {key}\r\n")
            .into_bytes();
    if matches!(label, "large" | "huge-head" | "late-blob") {
        body.extend(std::iter::repeat_n(b'x', 5000));
    }
    if label == "binary" {
        body.extend_from_slice(&[0, 255, 128, 13, 10]);
    }
    body
}

pub(super) async fn store(label: &str, flushed: Arc<tokio::sync::Notify>) -> (SocketAddr, Calls) {
    let calls = Calls::default();
    let seen = calls.clone();
    let label = label.to_owned();
    let address = common::fake_upstream(move |request| {
        let calls = seen.clone();
        let label = label.clone();
        let flushed = flushed.clone();
        async move {
            let (parts, body) = request.into_parts();
            let bytes = http_body_util::BodyExt::collect(body)
                .await
                .unwrap()
                .to_bytes();
            let request = Request::from_parts(parts, ());
            let observed =
                common::s3::observe(&request, &bytes).unwrap_or_else(|_| json!({"signature_valid":false}));
            calls.lock().unwrap().push(observed);
            if request.uri().query() == Some("location=") {
                return Response::builder().header("content-type","application/xml")
                            .body(common::full(r#"<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>"#)).unwrap();
            }
            let key = request
                .uri()
                .path()
                .strip_prefix("/mailblobs/compl1/export-")
                .unwrap_or_default();
            if label == "late-blob" && key == "b" {
                common::within(flushed.notified()).await;
                return Response::builder()
                    .status(404)
                    .body(common::full("<Error><Code>NoSuchKey</Code></Error>"))
                    .unwrap();
            }
            if !matches!(key, "a" | "b") || (label == "missing-blob" && key == "a") {
                return Response::builder()
                    .status(404)
                    .body(common::full("<Error><Code>NoSuchKey</Code></Error>"))
                    .unwrap();
            }
            let mut response = Response::builder()
                .header("content-type", "message/rfc822")
                .header("etag", "\"compl1-test\"");
            if label != "success" {
                response = response.header("last-modified", "Mon, 02 Nov 2026 01:00:00 GMT");
            }
            response
                .body(common::full(raw_message(&label, key)))
                .unwrap()
        }
    })
    .await;
    (address, calls)
}

impl Call<'_> {
    pub(super) fn export(&self) -> Result<Expected, BoxError> {
        let a = self.fixture.account;
        let rejected = |status, detail| Expected::error(status, detail).command("export.authorize");
        let outcome = match self.label {
            "byte-ids" | "bad-escape" => Expected::error(400, "invalid URL encoding"),
            "missing-ids" | "semicolon" => Expected::error(400, "ids required"),
            "missing-case-id" => Expected::error(400, "caseId is required"),
            "invalid" => Expected::error(400, "invalid caseId"),
            "mixed" | "empty-numeric" => Expected::error(400, "invalid ids"),
            "too-many" => Expected::error(400, "1-500 ids required"),
            "missing-case" => rejected(404, "case not found"),
            "closed" => rejected(403, "case is closed"),
            "no-completed" | "unbound" => {
                rejected(403, "no completed eDiscovery search authorizes this case")
            }
            "empty-binding" | "unbound-id" => rejected(
                403,
                "message ids are not bound to this case's completed search results",
            ),
            "audit-error" => rejected(500, "export audit could not be persisted"),
            "success" | "repeat" | "duplicates" | "raw" | "large" | "binary" | "head"
            | "large-head" | "huge-head" | "pst" | "missing-blob" | "late-blob" => {
                let mut log = audit(
                    Some(a.user),
                    "ediscovery_export",
                    "ediscovery_case",
                    Some(970001),
                );
                log["before_state"] = json!([a.two_labels.to_string(), a.inbox_only.to_string()]);
                log["ip"] = json!("127.0.0.1");
                log["notes"] = json!("");
                let expected = match self.label {
                    "pst" => Expected::error(501, "PST export: streaming support pending"),
                    "missing-blob" => Expected::error(500, "failed to export message blob"),
                    _ => Expected::artifact(),
                };
                expected.command("export.authorize").audit(log)
            }
            _ => return Err("unhandled export selection".into()),
        };
        Ok(outcome)
    }

    pub(super) fn mbox(&self, reply: &Reply, head: Option<usize>) -> Result<(), BoxError> {
        let filename = reply.header("content-disposition")?;
        let stamp = filename
            .strip_prefix("attachment; filename=ediscovery-")
            .and_then(|s| s.strip_suffix(".mbox"))
            .ok_or("bad export filename")?;
        let now = jiff::civil::DateTime::strptime("%Y%m%d-%H%M%S", stamp)?
            .to_zoned(jiff::tz::TimeZone::UTC)?;
        self.window.generated(&json!(now.timestamp().to_string()))?;
        let disposition = format!(
            "attachment; filename=ediscovery-{}.mbox",
            now.strftime("%Y%m%d-%H%M%S")
        );
        let extra = [("content-disposition", disposition.as_str())];
        if let Some(length) = head {
            return reply.head(REQUEST_ID, 200, "application/mbox", length, &extra);
        }
        reply.api(REQUEST_ID, 200, Some("application/mbox"), &extra)?;
        let a = self.fixture.account;
        let ids = format!("{},{}", a.two_labels, a.inbox_only);
        let checksum = Sha256::digest(ids.as_bytes());
        let mut body = format!(
            "From custody-chain@mailserver {}\r\n\
             X-Custody-Case-ID: 970001\r\n\
             X-Custody-Message-Count: 2\r\n\
             X-Custody-Checksum: sha256:{checksum:x}\r\n\
             X-Custody-Requested-At: {}\r\n\
             X-Custody-Message-IDs: {ids}\r\n\r\n",
            now.strftime("%a %b %d %H:%M:%S %Y"),
            now.timestamp()
        )
        .into_bytes();
        for (index, key, id, title) in [
            (0, "a", a.two_labels, "Exported A"),
            (1, "b", a.inbox_only, "Exported B"),
        ] {
            let date: jiff::Timestamp = self.before["messages"][index]["received_at"]
                .as_str()
                .ok_or("message date")?
                .parse()?;
            body.extend_from_slice(
                format!(
                "From sender@example.test {}\r\nSubject: {title}\r\nX-Custody-Message-ID: {id}\r\n",
                date.to_zoned(jiff::tz::TimeZone::UTC).strftime("%a %b %d %H:%M:%S %Y")
            )
                .as_bytes(),
            );
            if self.label == "late-blob" && key == "b" {
                if !body.starts_with(&reply.bytes) || reply.bytes.len() <= 2048 {
                    return Err("interrupted MBOX prefix differs".into());
                }
                return Ok(());
            }
            body.extend_from_slice(&raw_message(self.label, key));
            body.extend_from_slice(b"\r\n");
        }
        if reply.bytes != body {
            return Err("MBOX custody headers or message bytes differ".into());
        }
        Ok(())
    }
}

pub(super) fn objects(
    calls: &Calls,
    action: &str,
    label: &str,
    status: u16,
    head: Option<usize>,
) -> Result<(), BoxError> {
    let mut wanted = Vec::new();
    if action == "export" && (status == 200 || label == "missing-blob") {
        if head.is_none() && label != "repeat" {
            wanted.push(signed_get("/mailblobs/?location="));
        }
        wanted.push(signed_get("/mailblobs/compl1/export-a"));
        if label != "missing-blob" {
            wanted.push(signed_get("/mailblobs/compl1/export-b"));
        }
    }
    let seen = std::mem::take(&mut *calls.lock().unwrap());
    check::same(
        "signed eDiscovery object reads",
        &Value::Array(wanted),
        &Value::Array(seen),
    )?;
    Ok(())
}
