//! Mail effects shared by HTTP, batch and WebSocket tests.
use crate::jmap_effects::{self as effects, generated_id, one, rows, Effects, Result, Scope};
use serde_json::{json, Value};
use setjoin_conformance::fixture::Account;

mod membership;
pub use membership::Membership;

pub fn message(a: &Account, e: &Effects, id: i64, projection: bool) -> Result<Value> {
    let row = e.original("messages", json!({"mailbox_id":a.mailbox,"id":id}))?;
    let mut memberships = json!({});
    for tag in rows(&e.before, "message_tags")?
        .iter()
        .filter(|t| t["message_id"] == id)
    {
        memberships[tag["tag_id"].to_string()] = json!(true);
    }
    let mut message = json!({"id":id.to_string(),"subject":"oracle","mailboxIds":memberships,
            "keywords":{"$seen":row["is_read"],"$answered":false,"$flagged":row["is_flagged"],"$draft":false}});
    if !projection {
        let fields = json!({
            "blobId":row["raw_ref"],"threadId":row["thread_id"],"size":10,"receivedAt":row["received_at"],
            "sentAt":null,"hasAttachment":false,"priority":0,"sensitivity":null,"readReceiptRequested":false,
            "deliveryReceiptRequested":false,"voteOptions":null,"scheduledAt":null,"pinnedAt":null,
            "preview":null,"bodyText":null,"bodyHTML":null,"from":[{"name":null,"email":"oracle@example.test"}],
            "to":[],"cc":[],"bcc":[],"replyTo":null,"messageId":[row["message_id"]],"isExternal":false,
            "sender":null,"senderDisplayName":null,"isNameSpoof":false,"isFirstTime":true,"flagDueAt":null,"flagReminderAt":null,
            "cryptoType":null,"smimeStatus":null,"smimeSignerEmail":null,"smimeSignerCn":null,"smimeIssuerCn":null,
            "inlineImages":null,"attachments":[]
        });
        message
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
    }
    Ok(message)
}

pub fn scope(a: &Account, b: &Account) -> Scope {
    let mut scope = Scope::new(vec![a.mailbox, b.mailbox], vec![a.user, b.user]);
    scope.mail();
    scope
}

pub fn push_scope(accounts: &[&Account]) -> Scope {
    let mut scope = Scope::new(
        accounts.iter().map(|a| a.mailbox).collect(),
        accounts.iter().map(|a| a.user).collect(),
    );
    scope.mail();
    scope.include("users", "id=ANY($2)");
    scope.include("user_app_entitlements", "user_id=ANY($2)");
    scope.include("rust_operation_receipts", "family='jmap'");
    scope
}

pub fn channels(a: &Account, b: &Account) -> [String; 2] {
    [format!("tag:{}", a.mailbox), format!("tag:{}", b.mailbox)]
}

pub fn query(a: &Account, state: i64, position: i64, total: usize, ids: &[i64]) -> Value {
    let ids = ids.iter().map(i64::to_string).collect::<Vec<_>>();
    json!({"accountId":a.mailbox.to_string(),"state":state.to_string(),"position":position,"total":total,"canCalculateChanges":false,"ids":ids})
}

pub enum Seen {
    Set(bool),
    ReadAndFlag,
    ReadAndRelabel,
    Rejected,
    Missing,
}

/// Verify a single mark-read call against the pre-call state. A no-op
/// still needs a distinct audit operation but produces no journal or event.
pub fn seen(e: &mut Effects, f: &Account, id: i64, expected: Seen) -> Result<Value> {
    let m = f.mailbox;
    let old = e.original("mailboxes", json!({"id":m}))?["jmap_email_state"]
        .as_i64()
        .ok_or("missing state")?;
    let mut result = json!({"accountId":m.to_string(),"oldState":old.to_string(),"newState":old.to_string(),
        "updated":{},"notUpdated":{}});
    audit(f, e, "email_set")?;
    match expected {
        Seen::Missing => result["notUpdated"][id.to_string()] = json!({"type":"notFound"}),
        Seen::Rejected => {
            result["notUpdated"][id.to_string()] =
                json!({"type":"invalidArguments","description":"Update failed"})
        }
        Seen::Set(_) | Seen::ReadAndFlag | Seen::ReadAndRelabel => {
            let read = !matches!(expected, Seen::Set(false));
            let key = json!({"mailbox_id":m,"id":id});
            if e.original("messages", key.clone())?["is_read"] != read {
                e.patch("messages", key, json!({"is_read":read}))?;
                let mut tags = vec![f.inbox];
                if id == f.two_labels {
                    tags.push(f.label);
                }
                for tag in tags {
                    let key = json!({"mailbox_id":m,"id":tag});
                    e.bump(
                        "tags",
                        key.clone(),
                        "unread_count",
                        if read { -1 } else { 1 },
                    )?;
                    e.bump("tags", key, "jmap_state", 1)?;
                }
                if matches!(expected, Seen::ReadAndFlag) {
                    e.patch(
                        "messages",
                        json!({"mailbox_id":m,"id":id}),
                        json!({"is_flagged":true}),
                    )?;
                }
                if matches!(expected, Seen::ReadAndRelabel) {
                    let stamp = e.stamp(
                        &e.committed("message_tags", json!({"message_id":id,"tag_id":f.label}))?
                            ["added_at"],
                    )?;
                    Membership::new(m, id, f.inbox).retire(e, &stamp, old + 2)?;
                    if id == f.two_labels {
                        Membership::new(m, id, f.label).remove(e, &stamp, old + 2, false)?;
                    }
                    Membership::new(m, id, f.label).add(e, &stamp, false, "user")?;
                    e.bump("mailboxes", json!({"id":m}), "jmap_tag_state", 1)?;
                }
                let state = e.bump("mailboxes", json!({"id":m}), "jmap_email_state", 1)?;
                result["newState"] = json!(state.to_string());
                journal(e, m, id, "updated", f.inbox, state)?;
                e.notify(
                    format!("tag:{m}"),
                    json!({"event":"state_change","state":state,"tag_id":null}),
                );
            }
            result["updated"][id.to_string()] = Value::Null;
        }
    }
    Ok(result)
}

pub fn audit(f: &Account, e: &mut Effects, action: &str) -> Result<Value> {
    let key = json!({"mailbox_id":f.mailbox,"actor_user_id":f.user,"action":action});
    let row = e.allocated("mailbox_audit_log", key.clone())?;
    if action == "email_get" {
        let mut fields = key;
        fields["occurred_at"] = e.stamp(&row["occurred_at"])?;
        return e.insert(
            "mailbox_audit_log",
            json!({"id":generated_id(&row)?}),
            fields,
        );
    }
    let operation = row["details"]["operation"]
        .as_str()
        .ok_or("missing operation")?;
    if operation.len() != 32
        || !operation.bytes().all(|b| b.is_ascii_hexdigit())
        || rows(&e.before, "mailbox_audit_log")?
            .iter()
            .any(|r| r["details"]["operation"] == operation)
    {
        return Err("audit requires a fresh operation ID".into());
    }
    let mut fields = key;
    fields["occurred_at"] = e.stamp(&row["occurred_at"])?;
    fields["details"] = json!({"operation":operation});
    e.insert(
        "mailbox_audit_log",
        json!({"id":generated_id(&row)?}),
        fields,
    )
}

/// A send, cancellation or recall may journal multiple message IDs at the
/// same state. UID comes from the new message except when the old one is gone.
pub fn journal(
    e: &mut Effects,
    m: i64,
    id: i64,
    op: &str,
    collection: i64,
    state: i64,
) -> Result<()> {
    let key = json!({"mailbox_id":m,"entity_id":id,"state_seq":state,"datatype":"email"});
    let journal = e.committed("jmap_changes_journal", key.clone())?;
    let message = json!({"mailbox_id":m,"id":id});
    let current = rows(&e.wanted, "messages")?
        .iter()
        .any(|r| effects::matches(r, &message));
    let source = if current { &e.wanted } else { &e.before };
    let uid = one(source, "messages", &message)?["imap_uid"].clone();
    e.insert(
        "jmap_changes_journal",
        key,
        json!({"collection_id":collection,"op":op,
        "created_at":e.stamp(&journal["created_at"])?,"imap_uid":uid}),
    )?;
    let seq = json!({"imap_modseq":state+1});
    if current {
        e.patch("messages", message, seq.clone())?;
    }
    let tags = rows(&e.wanted, "message_tags")?
        .iter()
        .filter(|r| r["message_id"] == id)
        .map(|r| r["tag_id"].clone())
        .collect::<Vec<_>>();
    for tag in tags {
        e.patch(
            "message_tags",
            json!({"message_id":id,"tag_id":tag}),
            seq.clone(),
        )?;
        e.patch("tags", json!({"mailbox_id":m,"id":tag}), seq.clone())?;
    }
    e.patch("tags", json!({"mailbox_id":m,"id":collection}), seq)?;
    Ok(())
}
