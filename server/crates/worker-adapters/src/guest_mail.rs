//! Token-bearing guest delivery. Credentials live only in memory and MIME storage.
use crate::blob_store::ObjectStore;
use setjoin_guests::Prepared;
use setjoin_pg::WorkerPool;

pub fn credential() -> Option<(String, String)> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use sha2::{Digest, Sha256};
    let mut bytes = [0; 32];
    getrandom::getrandom(&mut bytes).ok()?;
    let token = URL_SAFE_NO_PAD.encode(bytes);
    Some((
        token.clone(),
        format!("{:x}", Sha256::digest(token.as_bytes())),
    ))
}
pub async fn send(
    worker: &WorkerPool,
    store: Option<&dyn ObjectStore>,
    invite: &Prepared,
    token: &str,
) -> bool {
    let Some(store) = store else { return false };
    if !single_address(&invite.from) || !single_address(&invite.email) {
        return false;
    }
    let Some((_, domain)) = invite.from.rsplit_once('@') else {
        return false;
    };
    let nanos = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(n) => n.as_nanos() as u64,
        Err(_) => return false,
    };
    static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut previous = LAST.load(std::sync::atomic::Ordering::Relaxed);
    let nanos = loop {
        let Some(next) = previous.checked_add(1).map(|next| next.max(nanos)) else {
            return false;
        };
        match LAST.compare_exchange_weak(
            previous,
            next,
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
        ) {
            Ok(_) => break next,
            Err(actual) => previous = actual,
        }
    };
    let message = format!("<invite/{nanos}@{domain}>");
    let normalize = |s: &str| {
        s.replace("\r\n", "\n")
            .replace('\r', "\n")
            .replace('\n', " ")
    };
    let from = sender(&normalize(&invite.org), &invite.from);
    let subject = qencode(&normalize(&format!(
        "You've been invited to {}",
        invite.org
    )));
    let accept = format!(
        "{}/guest-invite/accept?token={token}",
        invite.base.trim_end_matches('/')
    );
    let text=format!("You've been invited to join {} as an external guest.\n\nClick the link below to set your password and activate your account:\n{accept}\n\nThis link expires in {} day(s).\n\nIf you did not expect this invitation, you may ignore this email.\n",invite.org,invite.ttl);
    let body = quoted_printable(
        &(text
            .replace("\r\n", "\n")
            .replace('\r', "\n")
            .replace('\n', "\r\n")
            + "\r\n"),
    );
    let mime=format!("From: {from}\r\nTo: <{}>\r\nSubject: {subject}\r\nMessage-ID: {message}\r\nDate: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n{body}",invite.email,jiff::Timestamp::now().to_zoned(jiff::tz::TimeZone::UTC).strftime("%a, %d %b %Y %H:%M:%S +0000"));
    use sha2::{Digest, Sha256};
    let key = format!(
        "invite/{}.eml",
        format!("{:x}", Sha256::digest(mime.as_bytes()))
    );
    let stored = put_retrying(store, &key, mime.as_bytes(), "message/rfc822").await;
    if !stored {
        return false;
    }
    let Ok(mut tx) = worker.begin_read_write().await else {
        return false;
    };
    let res: Result<(), setjoin_pg::StatementFailure> = async {
        let rows = tx
            .query_contract(
                &setjoin_guests::sql::ENQUEUE_OUTBOUND,
                &[&message, &invite.from, &invite.email, &key],
            )
            .await?;
        if rows.len() != 1 {
            return Err(setjoin_pg::StatementFailure {
                sqlstate: None,
                hint: None,
                message: "enqueue returned unexpected rows".into(),
            });
        }
        Ok(())
    }
    .await;
    match res {
        Ok(()) => tx.commit().await.is_ok(),
        Err(_) => {
            let _ = tx.rollback().await;
            false
        }
    }
}
/// Frozen MinIO's `PutObject` retry (ten attempts, transient HTTP statuses
/// only, jittered backoff). Shared by every system mail that stores a message
/// object before queueing it (guest invites, #408's guest digest).
pub async fn put_retrying(
    store: &dyn ObjectStore,
    key: &str,
    bytes: &[u8],
    content_type: &str,
) -> bool {
    for attempt in 0..10 {
        match store.put(key, bytes, content_type).await {
            Ok(()) => return true,
            Err(error) => {
                let transient = [
                    "HTTP 408", "HTTP 429", "HTTP 500", "HTTP 502", "HTTP 503", "HTTP 504",
                ]
                .iter()
                .any(|code| error.contains(code));
                if !transient {
                    return false;
                }
                // Frozen MinIO's MaxJitter timer sleeps after every failed
                // attempt, including the final one: uniform [0, min(1s,200ms*2^n)].
                let bound = (200_000_000u64 << attempt.min(9)).min(1_000_000_000);
                let mut random = [0; 8];
                let _ = getrandom::getrandom(&mut random);
                let fraction = u64::from_ne_bytes(random) >> 11;
                let delay = bound - ((u128::from(fraction) * u128::from(bound)) >> 53) as u64;
                tokio::time::sleep(std::time::Duration::from_nanos(delay)).await;
            }
        }
    }
    false
}
pub(crate) fn single_address(value: &str) -> bool {
    if value.contains(['\r', '\n']) {
        return false;
    }
    match mailparse::addrparse(value) {
        Ok(list) if list.len() == 1 => matches!(&list[0], mailparse::MailAddr::Single(info)
            if info.addr == value && info.display_name.is_none()),
        _ => false,
    }
}

pub(crate) fn sender(name: &str, address: &str) -> String {
    if name.is_empty() {
        return format!("<{address}>");
    }
    if name.is_ascii() {
        let quoted = name.replace('\\', "\\\\").replace('"', "\\\"");
        return format!("\"{quoted}\" <{address}>");
    }
    let encoded = qencode(name);
    let last = encoded
        .rsplit_once("\r\n")
        .map_or("From: ".len() + encoded.len(), |(_, line)| line.len());
    if last + 3 + address.len() > 76 {
        format!("{encoded}\r\n <{address}>")
    } else {
        format!("{encoded} <{address}>")
    }
}

pub fn qencode(value: &str) -> String {
    if value.bytes().all(|b| (32..127).contains(&b)) {
        return value.to_owned();
    }
    // RFC 2047: allow for "Subject: " on the first line and folding whitespace
    // thereafter. Each word must contain complete UTF-8 characters.
    let mut out = String::from("=?utf-8?q?");
    let mut remaining = 76 - "Subject: ".len() - 12;
    for ch in value.chars() {
        let literal = ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '!' | '*' | '+' | '-' | '/');
        let size = if literal { 1 } else { 3 * ch.len_utf8() };
        if size > remaining {
            out.push_str("?=\r\n =?utf-8?q?");
            remaining = 75 - 12;
        }
        remaining -= size;
        if literal {
            out.push(if ch == ' ' { '_' } else { ch });
        } else {
            for b in ch.encode_utf8(&mut [0; 4]).bytes() {
                out.push_str(&format!("={b:02X}"));
            }
        }
    }
    out.push_str("?=");
    out
}
pub use setjoin_mime::quoted_printable;
pub fn expiry(value: &str) -> Option<String> {
    let t = value.parse::<jiff::Timestamp>().ok()?;
    let mut out = t
        .to_zoned(jiff::tz::TimeZone::UTC)
        .strftime("%Y-%m-%dT%H:%M:%S%.6fZ")
        .to_string();
    out.pop();
    while out.ends_with('0') {
        out.pop();
    }
    if out.ends_with('.') {
        out.pop();
    }
    out.push('Z');
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_headers_require_one_bare_address() {
        assert!(single_address("member@example.org"));
        for invalid in [
            "Member <member@example.org>",
            "group: member@example.org;",
            "one@example.org, two@example.org",
            "member@example.org\r\nBcc: other@example.org",
        ] {
            assert!(!single_address(invalid));
        }
    }

    #[test]
    fn guest_encoded_words_fold_without_splitting_utf8() {
        let name = "東京, 研究部 📨_?=".repeat(3);
        let subject = format!("Subject: {}", qencode(&name));
        let from = format!("From: {}", sender(&name, "member@example.org"));
        for header in [&subject, &from] {
            assert!(header.contains("\r\n "));
            assert!(header.split("\r\n").all(|line| line.len() <= 76));
            assert!(header.contains("=2C"));
        }
        assert!(sender("東京東京東京", "member@example.org").ends_with("\r\n <member@example.org>"));
        let (header, _) = mailparse::parse_header(subject.as_bytes()).unwrap();
        assert_eq!(header.get_value(), name);
        assert_eq!(qencode("plain subject"), "plain subject");
    }
}
