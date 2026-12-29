//! The mail the booking routes queue: the fake object store records every PUT
//! (its SigV4 signature is checked), and the outbound queue rows are read back.
//! Validate each complete MIME object, its queue envelope and content hash.
use super::{effects::validate_token, sha, World, BOOKER};
use crate::calendar_mail_checks::{row, Window};
use crate::common::{self, BoxError};
use hyper::Response;
use serde_json::{json, Value};
use setjoin_conformance::check;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

pub type Captures = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

pub async fn endpoint() -> (std::net::SocketAddr, Captures) {
    let captures: Captures = Arc::new(Mutex::new(vec![]));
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
                    .status(200)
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

/// Wait for the detached sends of a confirmed booking to reach the queue.
pub async fn settle(c: &tokio_postgres::Client, mark: i64, rows: usize) -> Result<(), BoxError> {
    for _ in 0..200 {
        let n: i64 = c
            .query_one("SELECT count(*) FROM outbound_queue WHERE id>$1", &[&mark])
            .await?
            .get(0);
        if n as usize >= rows {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    Err(format!("expected {rows} queued messages").into())
}

fn hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn field<'a>(text: &'a str, key: &str) -> Result<&'a str, BoxError> {
    text.split("\r\n")
        .find_map(|line| line.strip_prefix(key))
        .ok_or_else(|| format!("missing MIME field {key}").into())
}

fn in_window(window: &Window, raw: &str, pattern: &str) -> Result<(), BoxError> {
    for sec in window.0.as_second()..=window.1.as_second() {
        if jiff::Timestamp::from_second(sec)?
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime(pattern)
            .to_string()
            == raw
        {
            return Ok(());
        }
    }
    Err("booking mail stamp outside delivery window".into())
}

fn message_time(raw: &str, prefix: &str, domain: &str, window: &Window) -> Result<i128, BoxError> {
    let n = raw
        .strip_prefix(&format!("<{prefix}"))
        .and_then(|s| s.strip_suffix(&format!("@{domain}>")))
        .ok_or("wrong MIME message identifier")?
        .parse::<i128>()?;
    if !(window.0.as_nanosecond()..=window.1.as_nanosecond()).contains(&n) {
        return Err("message timestamp outside request".into());
    }
    Ok(n)
}

/// Only the verification URL wraps in these fixture messages. Its 43-byte
/// random component is also the value bound by the stored verification hash.
fn plain(
    w: &World,
    s: &Value,
    text: &str,
    window: &Window,
    verification: bool,
) -> Result<(String, String), BoxError> {
    let owner = &w.email_a;
    let domain = owner.split_once('@').ok_or("owner email")?.1;
    let date = field(text, "Date: ")?;
    in_window(window, date, "%a, %d %b %Y %H:%M:%S +0000")?;
    let message = field(text, "Message-ID: ")?;
    let n = message_time(message, "booking-", domain, window)?;
    let request = &s["requests"][0];
    let page = row(&s["pages"], "id", &request["page_id"])?;
    let (title, subject) = match page["title"].as_str() {
        Some("Intro call") => (
            "Intro call",
            if verification {
                "Confirm your booking: Intro call"
            } else {
                "New booking: Intro call"
            },
        ),
        Some("Caf\u{e9} chat \u{2615}") => (
            "Caf=C3=A9 chat =E2=98=95",
            if verification {
                "=?utf-8?q?Confirm_your_booking:_Caf=C3=A9_chat_=E2=98=95?="
            } else {
                "=?utf-8?q?New_booking:_Caf=C3=A9_chat_=E2=98=95?="
            },
        ),
        _ => return Err("unexpected booking title".into()),
    };
    let (to, body) = if verification {
        let joined = text.replace("=\r\n", "");
        let link = "https://mail.test/book/confirm?token=3D";
        let raw = field(&joined, link)?;
        validate_token(raw)?;
        if request["verify_token_hash"] != sha(raw) {
            return Err("delivered confirmation link does not match booking".into());
        }
        let url = format!("{link}{raw}");
        let (head, tail) = url.split_at(75);
        let body=format!("Please confirm your booking for \"{title}\".\r\n\r\nClick to confirm (valid for 24 hours):\r\n{head}=\r\n{tail}\r\n\r\nIf you didn't request this, ignore this email.\r\n\r\n");
        (
            if request["page_id"] == w.page_uni {
                BOOKER
            } else {
                "Booker@Cal1-External.test"
            },
            body,
        )
    } else {
        let body=format!("{BOOKER} just booked \"{title}\" with you.\r\n\r\nWhen: {}T10:00:00+00:00\r\n\r\nA calendar invite has been sent separately.\r\n\r\n",w.d);
        (owner.as_str(), body)
    };
    let want=format!("From: <{owner}>\r\nTo: <{to}>\r\nSubject: {subject}\r\nMessage-ID: <booking-{n}@{domain}>\r\nDate: {date}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n{body}");
    if text != want {
        return Err("unexpected booking text message".into());
    }
    Ok((message.to_owned(), to.to_owned()))
}

fn invitation(
    w: &World,
    s: &Value,
    text: &str,
    window: &Window,
) -> Result<(String, String), BoxError> {
    let date = field(text, "Date: ")?;
    in_window(window, date, "%a, %d %b %Y %H:%M:%S +0000")?;
    let dt = field(text, "DTSTAMP:")?;
    in_window(window, dt, "%Y%m%dT%H%M%SZ")?;
    let n = message_time(field(text, "Message-ID: ")?, "", "mailserver", window)?;
    let owner = &w.email_a;
    let name = w.display.as_deref().ok_or("owner display")?;
    let uid = s["events"][0]["uid"].as_str().ok_or("invite UID")?;
    let title = s["events"][0]["title"].as_str().ok_or("event title")?;
    let day =
        w.d.parse::<jiff::civil::Date>()?
            .strftime("%A, %B %-d, %Y")
            .to_string();
    let compact = w.d.replace('-', "");
    let when = format!("{day} at 10:00 AM UTC - {day} at 11:00 AM UTC");
    let summary=format!("Invitation: {title}\nWhen: {when}\nOrganizer: {name} <{owner}>\nAttendees:\n  - Booker One <{BOOKER}> (accepted)\n\nTopic\n\n");
    let calendar = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "METHOD:REQUEST",
        "PRODID:-//Mailserver//iMIP//EN",
        "BEGIN:VEVENT",
        &format!("DTSTAMP:{dt}"),
        "SEQUENCE:0",
        &format!("UID:{uid}"),
        &format!("SUMMARY:{title}"),
        "DESCRIPTION:Topic\\n",
        &format!("DTSTART:{compact}T100000Z"),
        &format!("DTEND:{compact}T110000Z"),
        "STATUS:CONFIRMED",
        &format!("ORGANIZER;CN={name}:mailto:{owner}"),
        &format!("ATTENDEE;CN=Booker One;ROLE=REQ-PARTICIPANT;PARTSTAT=ACCEPTED:mailto:{BOOKER}"),
        "END:VEVENT",
        "END:VCALENDAR",
        "",
    ]
    .join("\r\n");
    let boundary = format!("mailserver-imip-{n}");
    let want = [
        &format!("From: {name} <{owner}>"),
        &format!("To: Booker One <{BOOKER}>"),
        &format!("Subject: Invitation: {title}"),
        &format!("Date: {date}"),
        &format!("Message-ID: <{n}@mailserver>"),
        "MIME-Version: 1.0",
        &format!("Content-Type: multipart/alternative; boundary={boundary}"),
        "",
        &format!("--{boundary}"),
        "Content-Type: text/plain; charset=utf-8",
        "",
        &summary,
        &format!("--{boundary}"),
        "Content-Type: text/calendar; method=REQUEST; component=VEVENT; charset=utf-8",
        "Content-Transfer-Encoding: 8bit",
        "",
        &calendar,
        &format!("--{boundary}--"),
        "",
    ]
    .join("\r\n");
    if text != want {
        return Err("unexpected MIME invitation".into());
    }
    Ok((uid.to_owned(), BOOKER.to_owned()))
}

pub(super) async fn verify(
    c: &tokio_postgres::Client,
    captures: &Captures,
    mark: i64,
    w: &World,
    window: &Window,
    count: usize,
    s: &Value,
) -> Result<(), BoxError> {
    let queue = c
        .query(
            "SELECT to_jsonb(q)::text FROM outbound_queue q WHERE id>$1 ORDER BY id",
            &[&mark],
        )
        .await?;
    let objects = std::mem::take(&mut *captures.lock().unwrap());
    if queue.len() != count || objects.len() != count {
        return Err("unexpected mail or object count".into());
    }
    let mut previous = mark;
    for (index, (pg, (path, object))) in queue.iter().zip(objects).enumerate() {
        let got: Value = serde_json::from_str(&pg.get::<_, String>(0))?;
        let id = got["id"]
            .as_i64()
            .filter(|n| *n > previous)
            .ok_or("invalid outbound id")?;
        previous = id;
        let stamp = window.stamp(&got["queued_at"])?;
        let text = std::str::from_utf8(&object)?;
        let (folder, (message, to)) = match (count, index) {
            (1, 0) => ("booking/verify", plain(w, s, text, window, true)?),
            (2, 0) => ("imip", invitation(w, s, text, window)?),
            (2, 1) => ("booking/notify", plain(w, s, text, window, false)?),
            _ => return Err("unexpected booking mail index".into()),
        };
        let key = format!("{folder}/{}.eml", hex(&object));
        if path != format!("/mailblobs/{key}") {
            return Err("wrong S3 booking object key".into());
        }
        let expected = json!({
            "id":id,"message_id":message,"from_addr":w.email_a,"rcpt_addrs":[to],"raw_ref":key,
            "dkim_signed":false,"status":"pending","attempt_count":0,"next_attempt_at":stamp,
            "last_error":null,"queued_at":stamp,"delivered_at":null,"mailbox_id":null,"dedup_key":null,
            "forward_unwrap_links":false,"requires_binarymime":false,"message_pk":null
        });
        check::same("outbound queue", &expected, &got)?;
    }
    Ok(())
}
