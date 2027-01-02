//! Independently describe the fixture messages and their target tags. Include
//! both message and membership UIDs, the durable UID ledger, tag counters,
//! and the bytes of each object written to storage.
use super::*;
use jobs::digest;
use projection::Object;
use state::Changes;
use tokio_postgres::Client;

struct Mail<'a> {
    raw: &'a [u8],
    subject: &'static str,
    text: &'static str,
    message_id: Option<String>,
    tag: &'static str,
    provider: bool,
    received: Option<&'static str>,
    sent: Option<&'static str>,
    is_read: bool,
    is_flagged: bool,
}

pub async fn imported(
    c: &Client,
    e: &mut Changes,
    fx: &Fx,
    job: i64,
    label: &str,
) -> Result<Vec<Object>, BoxError> {
    let mut items = vec![];
    if label.starts_with("ews-") || label.starts_with("m365-") {
        let ews = label.starts_with("ews-");
        let mail = Mail {
            raw: providers::fake::MAIL.as_bytes(),
            subject: "Provider mail",
            text: "hello",
            message_id: Some("<m7@example.test>".into()),
            tag: "Inbox",
            provider: true,
            received: Some("2026-11-07T09:00:00+00:00"),
            // #19. Pin the sent instant independently of the partition key.
            sent: match label {
                "ews-contacts-only" => None,
                _ if ews => Some("2026-11-07T08:58:33.123456+00:00"),
                _ => Some("2026-11-07T08:59:00+00:00"),
            },
            is_read: false,
            is_flagged: false,
        };
        let target = verify(c, e, fx, job, &mail).await?;
        items.push(Object {
            kind: "mail",
            key: if ews { "inbox-item" } else { "mail-1" }.into(),
            version: if ews { "v1" } else { "m1" }.into(),
            folder: "inbox".into(),
            hash: digest(mail.raw),
            target,
        });
    } else {
        for folder in source_folders() {
            for message in folder.messages {
                // #19. Pin state by source folder and UID independently of flag parsing.
                let (tag, subject, text, is_read, is_flagged) =
                    match (folder.name.as_str(), message.uid) {
                        ("INBOX", 1) => ("Inbox", "hello", "first body", false, false),
                        ("INBOX", 2) => ("Inbox", "second", "second body", false, true),
                        ("INBOX", 3) => ("Inbox", "no id", "anonymous", true, false),
                        ("Sent", 5) => ("Sent", "outgoing", "sent body", true, true),
                        ("Work/Projects", 1) => {
                            ("Projects", "nested", "project body", false, false)
                        }
                        _ => return Err("unexpected IMAP fixture object".into()),
                    };
                let mail = Mail {
                    raw: &message.raw,
                    subject,
                    text,
                    message_id: (message.uid != 3)
                        .then(|| format!("<m{}-{}@example.org>", message.uid, subject.len())),
                    tag,
                    provider: false,
                    received: None,
                    sent: None,
                    is_read,
                    is_flagged,
                };
                let target = verify(c, e, fx, job, &mail).await?;
                let hash = digest(mail.raw);
                items.push(Object {
                    kind: "mail",
                    key: format!(
                        "imap:{}:{}:{}",
                        folder.name, folder.uid_validity, message.uid
                    ),
                    folder: folder.name.clone(),
                    version: hash.clone(),
                    hash,
                    target,
                });
            }
        }
    }
    Ok(items)
}

// Resume must preserve the first committed page, including its unread badge.
pub(super) fn inbox_state(state: &Value, mailbox: i64) -> Result<Value, BoxError> {
    let inbox = state["tags"]
        .as_array()
        .ok_or("missing tags")?
        .iter()
        .find(|tag| tag["mailbox_id"] == mailbox && tag["name"] == "Inbox")
        .ok_or("missing Inbox")?;
    let rows: Vec<_> = state["messages"]
        .as_array()
        .ok_or("missing messages")?
        .iter()
        .filter(|row| row["mailbox_id"] == mailbox && row["folder_id"] == inbox["id"])
        .map(|row| {
            json!([
                row["id"],
                row["received_at"],
                row["is_read"],
                row["is_flagged"]
            ])
        })
        .collect();
    Ok(json!({"messages":rows, "unread":inbox["unread_count"]}))
}

fn tag_id(e: &mut Changes, mailbox: i64, name: &str, parent: Option<i64>) -> Result<i64, BoxError> {
    let tags = e.expected["tags"].as_array().ok_or("missing tag list")?;
    if let Some(existing) = tags
        .iter()
        .find(|r| r["mailbox_id"] == mailbox && r["name"] == name)
    {
        return existing["id"]
            .as_i64()
            .ok_or_else(|| "missing tag id".into());
    }
    let order = match name {
        "Projects" | "Work" => 20,
        _ => return Err("expected default mailbox tag".into()),
    };
    let id = e.identity("tags")?;
    let created = e.timestamp(&e.next("tags")?["created_at"])?;
    let at = created
        .as_str()
        .ok_or("tag creation time missing")?
        .parse::<jiff::Timestamp>()?;
    let validity = (at.as_microsecond() + 500_000) / 1_000_000;
    let color = format!("#{}", &digest(name)[..6]);
    e.add("tags",json!({"id":id,"mailbox_id":mailbox,"parent_id":parent,"name":name,
        "color":color,"icon":null,"sort_order":order,"tag_type":"user","exclusive_group":null,
        "is_default":false,"total_count":0,"unread_count":0,"size_bytes":0,"imap_expose":true,
        "imap_name":null,"imap_uid_validity":validity,"imap_uid_next":1,"imap_modseq":1,"jmap_state":0,
        "created_at":created,"updated_at":created}))?;
    Ok(id)
}

fn message_id(e: &Changes, mail: &Mail<'_>, row: &Value) -> Result<String, BoxError> {
    if let Some(id) = &mail.message_id {
        return Ok(id.clone());
    }
    let id = row["message_id"]
        .as_str()
        .ok_or("missing generated Message-ID")?;
    let nonce = id
        .strip_prefix("<imported-")
        .and_then(|s| s.strip_suffix("@migration>"))
        .ok_or("invalid generated Message-ID")?;
    if nonce.len() != 32
        || !nonce
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err("invalid Message-ID nonce".into());
    }
    if e.expected["messages"]
        .as_array()
        .ok_or("missing messages")?
        .iter()
        .any(|m| m["message_id"] == id)
    {
        return Err("reused generated Message-ID".into());
    }
    Ok(id.to_owned())
}

async fn verify(
    c: &Client,
    e: &mut Changes,
    fx: &Fx,
    job: i64,
    mail: &Mail<'_>,
) -> Result<i64, BoxError> {
    let mailbox = fx.b.mailbox;
    let row = e.next("messages")?;
    let id = e.identity("messages")?;
    // Receipt time keys the message, membership and UID ledger. Their
    // added_at and allocated_at fields still record the import transaction.
    let imported = e.timestamp(&e.next("membership")?["added_at"])?;
    let at = mail.received.map_or_else(|| imported.clone(), Value::from);
    let sent = mail.sent.map_or_else(|| at.clone(), Value::from);
    if let Some(received) = mail.received {
        times::verify_dates(fx, job, &row, received, mail.sent)?;
    }
    let parent = if mail.tag == "Projects" {
        Some(tag_id(e, mailbox, "Work", None)?)
    } else {
        None
    };
    let tag = tag_id(e, mailbox, mail.tag, parent)?;
    let size = mail.raw.len();
    let hash = digest(mail.raw);
    let mid = message_id(e, mail, &row)?;
    let (from, name, to) = if mail.provider {
        (
            "alice@example.test",
            "Alice",
            json!([{"name":"Bob","email":"bob@example.test"}]),
        )
    } else if mail.message_id.is_none() {
        ("carol@example.org", "Carol", json!([]))
    } else {
        (
            "alice@example.org",
            "Alice",
            json!([{"email":"bob@example.com"}]),
        )
    };
    let mb = check::row_mut(&mut e.expected["mailboxes"], "id", &json!(mailbox))?;
    let modseq = mb["jmap_email_state"].as_i64().ok_or("no email state")? + 1;
    let used = mb["used_bytes"]
        .as_i64()
        .ok_or("missing mailbox used_bytes")?;
    mb["used_bytes"] = json!(used + size as i64);
    let t = check::row_mut(&mut e.expected["tags"], "id", &json!(tag))?;
    let uid = t["imap_uid_next"].as_i64().ok_or("missing next UID")?;
    t["imap_uid_next"] = json!(uid + 2);
    t["imap_modseq"] = json!(modseq.max(t["imap_modseq"].as_i64().ok_or("missing tag modseq")?));
    t["updated_at"] = imported.clone();
    for (field, n) in [
        ("jmap_state", 1),
        ("total_count", 1),
        ("unread_count", if mail.is_read { 0 } else { 1 }),
        ("size_bytes", size as i64),
    ] {
        t[field] = json!(t[field].as_i64().ok_or("missing tag counter")? + n);
    }
    let tsv=c.query_one("SELECT to_tsvector('simple',$1)::text,to_tsvector('simple',$2)::text,to_tsvector('simple',$3)::text",&[&mail.text,&mail.subject,&format!("{from} {name}")]).await?;
    let mut expected = json!({"id":id,"mailbox_id":mailbox,"folder_id":tag,"message_id":mid,"subject":mail.subject,
        "from_addr":from,"from_name":name,"to_addrs":to,"cc_addrs":[],"bcc_addrs":[],"in_reply_to":"","references_hdr":"",
        "body_text":mail.text,"body_html":"","body_tsv":tsv.get::<_,String>(0),"subject_tsv":tsv.get::<_,String>(1),
        "from_tsv":tsv.get::<_,String>(2),"size_bytes":size,"categories":[],"thread_id":mid.trim_matches(['<','>']),
        "imap_uid":uid,"raw_ref":hash,"sent_at":sent,"received_at":at,"priority":0,"is_first_time":true});
    expected["is_read"] = json!(mail.is_read);
    expected["is_flagged"] = json!(mail.is_flagged);
    for field in [
        "has_attachments",
        "is_answered",
        "is_draft",
        "is_deleted",
        "held",
        "read_receipt_requested",
        "delivery_receipt_requested",
        "is_external",
        "is_name_spoof",
    ] {
        expected[field] = json!(false);
    }
    for field in [
        "reply_to",
        "imap_modseq",
        "spam_score",
        "spam_headers",
        "spf_result",
        "dkim_result",
        "dmarc_result",
        "dkim_selector",
        "dkim_domain",
        "crypto_type",
        "sensitivity",
        "vote_options",
        "scheduled_at",
        "deleted_at",
        "pinned_at",
        "vote_response",
        "sender_display_name",
        "list_unsubscribe",
        "list_id",
        "flag_due_at",
        "flag_reminder_at",
        "smime_status",
        "smime_signer_email",
        "smime_signer_cn",
        "smime_issuer_cn",
        "reply_parent_id",
        "reply_parent_received_at",
        "submission_handed_off",
        "imap_append_message_id",
        "imap_internal_date",
        "imap_internal_zone",
        "sender_addr",
    ] {
        expected[field] = Value::Null;
    }
    check::same("imported message", &expected, &row)?;
    e.add("messages", expected)?;
    e.add("membership",json!({"message_id":id,"received_at":at,"tag_id":tag,"added_at":imported,"added_by":"import",
        "snooze_until":null,"scheduled_at":null,"is_primary":true,"imap_uid":uid+1,"imap_modseq":modseq}))?;
    e.add(
        "ledger",
        json!({"message_id":id,"received_at":at,"tag_id":tag,"imap_uid":uid+1,"active":true,
        "allocated_at":imported,"retired_at":null,"retired_modseq":null}),
    )?;
    e.note(
        "tag",
        mailbox,
        json!({"event":"imported","message_id":id,"tag_id":tag}),
    )?;
    e.io.push(put(&hash, mail.raw, "message/rfc822"));
    e.keys.push(hash);
    Ok(id)
}
