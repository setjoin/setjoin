//! iMIP egress for CalendarEvent/counter, sendUpdate, set and setOccurrence
//! (#369): Go `serializeAndEnqueueInvite` / `serializeAndEnqueueCounter`
//! (calendar.go:398/:798). Mail leaves the system here, so this module, not
//! the family seam, owns the egress rules: the sender (the caller, or a
//! mailbox the caller may send as), exact addr-specs, Go's closed seven-header
//! head with an exact `From:` address, and size bounds. Family code reaches it
//! only through `family::seam::send_imip`, which gates the method, bounds the
//! messages per method call (per `Cx`) and passes the verified caller. Every
//! rejected envelope recipient is logged as `invalid recipient address` with
//! the method and uid. Invites with no valid recipients are dropped and still
//! count toward the per-method-call bound.
use std::sync::Arc;
use std::time::Duration;

use setjoin_authz::principals::TxFactory;
use setjoin_contracts::ids::ActorId;
use setjoin_pg::StatementFailure;

use crate::ports::{JmapObjectStore, JmapWorkerPort};

/// One serialized iMIP message (Go `buildInviteMIME` / `buildCounterMIME`).
pub struct Imip {
    pub message_id: String,
    pub from: String,
    pub recipients: Vec<String>,
    pub mime: String,
}

/// The methods that may send iMIP (Go's four egress call sites).
pub(crate) const METHODS: &[&str] = &[
    "CalendarEvent/counter",
    "CalendarEvent/sendUpdate",
    "CalendarEvent/set",
    "CalendarEvent/setOccurrence",
];

/// Rust-only bounds (Go has none); a message over them is dropped and logged
/// (seam-security-fixes.json SEAM-3, SEAM-4).
pub(crate) const MAX_MESSAGES_PER_REQUEST: usize = 100;
pub const MAX_MIME_BYTES: usize = 10 * 1024 * 1024;
const MAX_RECIPIENTS: usize = 500;
const MAX_ADDRESS_BYTES: usize = 320;

/// Go's head, exactly these lines in this order (caldav/imip.go:55-61).
const HEADERS: [&str; 7] = [
    "From",
    "To",
    "Subject",
    "Date",
    "Message-ID",
    "MIME-Version",
    "Content-Type",
];

thread_local! {
    /// The last drop reason on this thread (the observable boundary for tests).
    pub static LAST_DROP: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
}

/// Log a dropped message or recipient by method and uid (`{:?}` escapes controls).
pub(crate) fn dropped(method: &str, uid: &str, reason: &'static str) {
    LAST_DROP.with(|last| last.set(Some(reason)));
    eprintln!("setjoin-gateway: imip {method} uid={uid:?}: dropped ({reason})");
}

/// An RFC 5322 dot-atom addr-spec: ASCII atext atoms, a dotted LDH domain,
/// local part at most 64 and the whole at most 320 bytes. No quoted local
/// parts, comments, whitespace, controls or `<>,;"`.
pub(crate) fn addr_spec(value: &str) -> bool {
    const SPECIAL: &str = "!#$%&'*+-/=?^_`{|}~";
    if value.len() > MAX_ADDRESS_BYTES {
        return false;
    }
    let Some((local, domain)) = value.rsplit_once('@') else {
        return false;
    };
    let local_ok = !local.is_empty()
        && local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || SPECIAL.contains(ch))
        });
    let domain_ok = !domain.is_empty()
        && domain.len() <= 255
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
        });
    local_ok && domain_ok
}

/// Message-level checks that need no database; `Err` names the refused part.
pub(crate) fn well_formed(mail: &Imip) -> Result<(), &'static str> {
    if mail.message_id.is_empty()
        || mail.message_id.len() > 255
        || !mail.message_id.chars().all(|ch| ch.is_ascii_graphic())
    {
        return Err("message id");
    }
    if !addr_spec(&mail.from) {
        return Err("sender");
    }
    if mail.recipients.is_empty() || mail.recipients.len() > MAX_RECIPIENTS {
        return Err("recipient count");
    }
    if mail.mime.len() > MAX_MIME_BYTES {
        return Err("size");
    }
    let Some((head, _)) = mail.mime.split_once("\r\n\r\n") else {
        return Err("header block");
    };
    let lines: Vec<&str> = head.split("\r\n").collect();
    if lines.len() != HEADERS.len() {
        return Err("header block");
    }
    for (line, name) in lines.iter().zip(HEADERS) {
        if line.chars().any(char::is_control) {
            return Err("header block");
        }
        if line
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix(": "))
            .is_none()
        {
            return Err("header block");
        }
    }
    let from = lines[0].strip_prefix("From: ").unwrap_or_default();
    let Some((display, address)) = from.rsplit_once('<') else {
        return Err("From header");
    };
    if address != format!("{}>", mail.from) || display.contains(['<', '>']) {
        return Err("From header");
    }
    Ok(())
}

/// Whether the session user may send as `from`.
pub async fn sender_allowed(
    tx: &TxFactory,
    actor: ActorId,
    user: i64,
    from: &str,
) -> Result<bool, StatementFailure> {
    let principal = tx
        .mint_capability_user(actor, "", "")
        .await
        .map_err(|err| StatementFailure {
            sqlstate: None,
            message: err.to_string(),
            hint: None,
        })?;
    let rows = tx
        .run_user_read_contract(
            &principal,
            &crate::sql::IMIP_SENDER_ALLOWED,
            &[&user, &from],
        )
        .await?;
    Ok(rows.first().and_then(|row| row.try_get::<_, bool>(0).ok()) == Some(true))
}

/// Check the message and filter envelope recipients before storing a
/// content-addressed `imip/<sha256>.eml` object and inserting one
/// `outbound_queue` row on the request credential (Go's plain-pool `Exec`).
pub async fn deliver(
    tx: &TxFactory,
    worker: &dyn JmapWorkerPort,
    store: &dyn JmapObjectStore,
    actor: ActorId,
    user: i64,
    method: &str,
    mail: &Imip,
) -> Result<(), &'static str> {
    well_formed(mail)?;
    let mut recipients = Vec::with_capacity(mail.recipients.len());
    for recipient in &mail.recipients {
        if addr_spec(recipient) {
            recipients.push(recipient.clone());
        } else {
            dropped(method, &mail.message_id, "invalid recipient address");
        }
    }
    if recipients.is_empty() {
        return Err("no valid recipients");
    }
    match sender_allowed(tx, actor, user, &mail.from).await {
        Ok(true) => {}
        Ok(false) => return Err("sender not allowed"),
        Err(error) => {
            eprintln!(
                "setjoin-gateway: imip sender check failed: sqlstate={}",
                error.sqlstate.as_deref().unwrap_or("none")
            );
            return Err("sender check failed");
        }
    }
    let digest: [u8; 32] = {
        use sha2::Digest as _;
        sha2::Sha256::digest(mail.mime.as_bytes()).into()
    };
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let key = format!("imip/{hex}.eml");
    if let Err(error) = store
        .put(&key, mail.mime.as_bytes(), "message/rfc822")
        .await
    {
        eprintln!("setjoin-gateway: imip store failed: {error}");
        return Err("store failed");
    }
    if let Err(error) = worker
        .enqueue_imip_outbound(&mail.message_id, &mail.from, &recipients, &key)
        .await
    {
        eprintln!("setjoin-gateway: imip enqueue failed: {error}");
        return Err("enqueue failed");
    }
    Ok(())
}

/// Detached and best effort, bounded like Go (5 minutes).
pub(crate) fn spawn(
    tx: TxFactory,
    worker: Arc<dyn JmapWorkerPort>,
    store: Arc<dyn JmapObjectStore>,
    actor: ActorId,
    user: i64,
    method: &'static str,
    mail: Imip,
) {
    tokio::spawn(async move {
        let outcome = tokio::time::timeout(
            Duration::from_secs(300),
            deliver(
                &tx,
                worker.as_ref(),
                store.as_ref(),
                actor,
                user,
                method,
                &mail,
            ),
        )
        .await;
        match outcome {
            Ok(Ok(())) => {}
            Ok(Err(reason)) => dropped(method, &mail.message_id, reason),
            Err(_) => dropped(method, &mail.message_id, "timed out"),
        }
    });
}

#[doc(hidden)]
pub fn head(from_name: &str, from: &str) -> String {
    format!(
        "From: {from_name} <{from}>\r\nTo: B <b@y.test>\r\nSubject: Invitation: x\r\n\
         Date: Sat, 14 Nov 2026 10:00:00 +0000\r\nMessage-ID: <1@mailserver>\r\n\
         MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n--b--\r\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mail(from: &str, mime: String) -> Imip {
        Imip {
            message_id: "uid-1".into(),
            from: from.into(),
            recipients: vec!["b@y.test".into()],
            mime,
        }
    }

    #[test]
    fn egress_fields_are_exact() {
        assert_eq!(
            well_formed(&mail("a@x.test", head("A", "a@x.test"))),
            Ok(())
        );
        assert_eq!(well_formed(&mail("a@x.test", head("", "a@x.test"))), Ok(()));
        let spoofed = [
            head("A", "ceo@x.test"),
            head("A", "a@x.test.evil.org"),
            head("A <a@x.test>", "ceo@x.test"),
            head("A", "a@x.test").replacen("From: ", "From : ", 1),
        ];
        for mime in spoofed {
            assert!(
                well_formed(&mail("a@x.test", mime.clone())).is_err(),
                "{mime:?}"
            );
        }
        let injected = head("A", "a@x.test").replacen("To: ", "Bcc: e@z.test\r\nTo: ", 1);
        assert_eq!(
            well_formed(&mail("a@x.test", injected)),
            Err("header block")
        );
        let doubled = head("A", "a@x.test").replacen("To: ", "From: e@z.test\r\nTo: ", 1);
        assert_eq!(well_formed(&mail("a@x.test", doubled)), Err("header block"));
        let lf = head("A", "a@x.test").replace("\r\n", "\n");
        assert_eq!(well_formed(&mail("a@x.test", lf)), Err("header block"));
        let tab = head("A", "a@x.test").replacen("Subject: ", "Subject: \t", 1);
        assert_eq!(well_formed(&mail("a@x.test", tab)), Err("header block"));
        for bad in [
            "a b@x.test",
            "<a@x.test>",
            "b@y.test>",
            "a@x.test,b@y.test",
            "a;b@x.test",
            "\"a\"@x.test",
            "josé@y.test",
            "a@x..test",
            "a@-x.test",
            "a\u{7}@x.test",
            "a@x.test\r\nBcc: e@z.test",
            "",
            "@x.test",
            "a@",
        ] {
            assert!(!addr_spec(bad), "{bad:?}");
            assert_eq!(
                well_formed(&mail(bad, head("A", bad))),
                Err("sender"),
                "{bad:?}"
            );
        }
        assert!(addr_spec(&format!("{}@x.test", "a".repeat(64))));
        assert!(!addr_spec(&format!("{}@x.test", "a".repeat(65))));
        assert!(!addr_spec(&format!("a@{}.test", "x".repeat(320))));
        let mut id = mail("a@x.test", head("A", "a@x.test"));
        id.message_id = "u\nBcc: e@z.test".into();
        assert_eq!(well_formed(&id), Err("message id"));
        let mut none = mail("a@x.test", head("A", "a@x.test"));
        none.recipients.clear();
        assert_eq!(well_formed(&none), Err("recipient count"));
        let mut flood = mail("a@x.test", head("A", "a@x.test"));
        flood.recipients = vec!["b@y.test".into(); MAX_RECIPIENTS + 1];
        assert_eq!(well_formed(&flood), Err("recipient count"));
        let large = format!("{}{}", head("A", "a@x.test"), "x".repeat(MAX_MIME_BYTES));
        assert_eq!(well_formed(&mail("a@x.test", large)), Err("size"));
    }
}
