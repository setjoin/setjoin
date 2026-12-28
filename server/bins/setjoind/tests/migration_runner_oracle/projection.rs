//! Expected durable positions and one completed operation per fixture object.
//! Object order is independent of retrieval order. Checkpoints count all objects
//! committed through a closed page, including pages which carried no items.
use super::*;
use state::Changes;

pub struct Object {
    pub kind: &'static str,
    pub key: String,
    pub version: String,
    pub folder: String,
    pub hash: String,
    pub target: i64,
}

pub fn verify(
    e: &mut Changes,
    fx: &Fx,
    id: i64,
    label: &str,
    mut items: Vec<Object>,
    conflict: bool,
) -> Result<(), BoxError> {
    let last = items
        .iter()
        .filter(|item| item.kind == "mail")
        .map(|item| item.target)
        .max()
        .ok_or("no imported mail")?;
    let instance =
        check::row_mut(&mut e.expected["instances"], "job_id", &json!(id))?["id"].clone();
    items.sort_by(|a, b| (a.kind, &a.key).cmp(&(b.kind, &b.key)));
    for item in &items {
        let kind = match item.kind {
            "mail" => "message",
            "calendar" => "calendar_event",
            "contact" => "contact",
            _ => return Err("unknown source object".into()),
        };
        let receipt = e.next("operations")?;
        let uuid = receipt["operation_id"]
            .as_str()
            .ok_or("missing operation id")?;
        if uuid.len() != 36 || uuid.as_bytes()[14] != b'5' {
            return Err("expected a version-5 operation id".into());
        }
        let created = e.timestamp(&receipt["created_at"])?;
        let folder = match (label, item.kind) {
            ("m365-contact-failure", "contact") => "book",
            _ => item.folder.as_str(),
        };
        let common = json!({"source_instance_id":instance,"object_type":item.kind,"source_object_id":item.key,
            "source_version":item.version,"source_folder_id":folder,"target_kind":kind,"target_id":item.target,"content_hash":item.hash});
        let mut operation = common.clone();
        operation["operation_id"] = json!(uuid);
        operation["job_id"] = json!(id);
        operation["source_change"] = json!("upsert");
        operation["state"] = json!("completed");
        operation["error_code"] = Value::Null;
        operation["created_at"] = created.clone();
        operation["completed_at"] = created.clone();
        e.add("operations", operation)?;
        let mut projection = common;
        projection["applied_operation_id"] = json!(uuid);
        projection["projection_state"] = json!("applied");
        projection["applied_at"] = created;
        e.add("objects", projection)?;
    }
    if !conflict {
        let reconcile = e.next("reconcile")?;
        e.add("reconcile",json!({"job_id":id,"target_mailbox_id":fx.b.mailbox,"after_message_id":last,
        "remaining":0,"state":"completed","attempts":1,"lease_until":null,"updated_at":e.timestamp(&reconcile["updated_at"])?}))?;
    }
    let mut checkpoint = |scope: &str,
                          kind: &str,
                          value: Value,
                          count: usize|
     -> Result<(), BoxError> {
        let c = e.next("checkpoints")?;
        e.add("checkpoints",json!({"job_id":id,"scope_key":scope,"cursor_kind":kind,"cursor_value":value,
            "source_generation":1,"committed_count":count,"committed_at":e.timestamp(&c["committed_at"])?}))
    };
    if conflict {
        return checkpoint("inbox", "ews_sync_state", json!("state-inbox"), 1);
    }
    if label.starts_with("ews-") {
        let calendar = label != "ews-contacts-only";
        if calendar {
            checkpoint("calendar", "ews_sync_state", json!("state-calendar"), 2)?;
        }
        checkpoint(
            "contacts",
            "ews_sync_state",
            json!("state-contacts"),
            if calendar { 3 } else { 2 },
        )?;
        checkpoint("inbox", "ews_sync_state", json!("state-inbox"), 1)?;
    } else if label.starts_with("m365-") {
        let china = label == "m365-china";
        let host = if china {
            "microsoftgraph.chinacloudapi.cn"
        } else {
            "graph.microsoft.com"
        };
        let base = format!("https://{host}/v1.0");
        // Listings persist a JSON string containing the expected source versions.
        // Only folder deltas persist the provider's continuation URL.
        let snapshot = |scope: &str, object_kind: &str| {
            let versions = items
                .iter()
                .filter(|item| item.kind == object_kind)
                .map(|item| (&item.key, &item.version))
                .collect::<std::collections::BTreeMap<_, _>>();
            let collection = format!("{base}/users/source-user/{scope}");
            Value::String(json!({"collection": collection, "versions": versions}).to_string())
        };
        let mut count = usize::from(label == "m365-contact-failure");
        let kind = "m365_delta_link";
        if china {
            checkpoint("contacts", kind, snapshot("contacts", "contact"), count)?;
        } else {
            checkpoint(
                "contacts:book",
                kind,
                json!(format!("{base}/done/contacts")),
                count,
            )?;
        }
        if matches!(label, "m365-contact-failure" | "m365-calendar-failure") {
            count += 1;
        }
        checkpoint("events", kind, snapshot("events", "calendar"), count)?;
        for folder in ["deleteditems", "drafts", "inbox", "junkemail", "sentitems"] {
            if folder == "inbox" {
                count += 1;
            }
            checkpoint(
                &format!("messages:{folder}"),
                kind,
                json!(format!("{base}/done/messages")),
                count,
            )?;
        }
    } else {
        for (folder, validity, uid, count) in [
            ("INBOX", 100, 3, 3),
            ("Sent", 200, 5, 4),
            ("Work/Projects", 300, 1, 5),
        ] {
            // The first page keeps its original checkpoint. Other scopes
            // count objects committed since the resumed pass began.
            let count = if label == "after-inbox" && folder != "INBOX" {
                count - source_folders()[0].messages.len()
            } else {
                count
            };
            checkpoint(
                folder,
                "imap_uid",
                json!({"uid":uid,"uidValidity":validity}),
                count,
            )?;
        }
    }
    Ok(())
}
