//! Expected calendar and contact projections from the fixture ICS/vCard and
//! Graph records. Uploads use the legacy import columns. Connected providers
//! use the JMAP creation reducers and attach each target to the source ledger.
use super::*;
use jobs::digest;
use projection::Object;
use state::Changes;

const GRAPH_EVENT:&str=concat!(
    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Mailserver//Migration//EN\r\nBEGIN:VEVENT\r\n",
    "UID:graph-event\r\nSUMMARY:Graph event\r\nDTSTART:20261107T100000Z\r\nDTEND:20261107T110000Z\r\n",
    "END:VEVENT\r\nEND:VCALENDAR\r\n"
);
const GRAPH_CONTACT: &str = concat!(
    "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:contact-1\r\nFN:Graph contact\r\n",
    "N:Contact;Graph;;;\r\nEMAIL:graph@example.test\r\nEND:VCARD\r\n"
);

pub fn provider(
    e: &mut Changes,
    fx: &Fx,
    label: &str,
    items: &mut Vec<Object>,
) -> Result<(), BoxError> {
    let ews = label.starts_with("ews-");
    if (ews && label != "ews-contacts-only")
        || matches!(label, "m365-calendar-failure" | "m365-contact-failure")
    {
        let target = event(e, fx, label)?;
        items.push(Object {
            kind: "calendar",
            key: if ews { "calendar-item" } else { "event-1" }.into(),
            version: if ews { "v1" } else { "e1" }.into(),
            folder: if ews { "calendar" } else { "" }.into(),
            hash: digest(if ews {
                providers::fake::ICS
            } else {
                GRAPH_EVENT
            }),
            target,
        });
    }
    if ews || label == "m365-contact-failure" {
        let target = contact(e, fx, label)?;
        items.push(Object {
            kind: "contact",
            key: if ews { "contacts-item" } else { "contact-1" }.into(),
            version: if ews { "v1" } else { "c1" }.into(),
            folder: if ews { "contacts" } else { "" }.into(),
            hash: digest(if ews {
                providers::fake::VCF
            } else {
                GRAPH_CONTACT
            }),
            target,
        });
    }
    Ok(())
}

pub fn upload(e: &mut Changes, fx: &Fx, label: &str, phase: &str) -> Result<(), BoxError> {
    let (table, field, uid) = if phase == "ics" {
        ("events", "uid", "m7-event")
    } else {
        ("contacts", "vcard_uid", "m7-contact")
    };
    if label.ends_with("overwrite") {
        let rows = e.expected[table]
            .as_array_mut()
            .ok_or("missing fixture rows")?;
        if rows.len() != 1 || rows[0][field] != uid {
            return Err("missing conflict fixture".into());
        }
        let old = rows.remove(0);
        if old["id"] == e.next(table)?["id"] {
            return Err("overwrite must create a replacement".into());
        }
    }
    if phase == "ics" {
        event(e, fx, label)?;
    } else {
        contact(e, fx, label)?;
    }
    Ok(())
}

fn tag(v: &Value, len: usize) -> Result<Value, BoxError> {
    let hash = v.as_str().ok_or("missing ETag")?;
    if hash.len() != len
        || !hash
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err("invalid provider ETag".into());
    }
    Ok(v.clone())
}

fn event(e: &mut Changes, fx: &Fx, label: &str) -> Result<i64, BoxError> {
    let graph = label.starts_with("m365-");
    let upload = label.starts_with("upload-");
    let uid = if graph {
        "graph-event"
    } else if label.ends_with("rename") {
        "m7-event-migrated"
    } else {
        "m7-event"
    };
    let title = if graph {
        "Graph event"
    } else {
        "Provider event"
    };
    let row = e.next("events")?;
    let id = e.identity("events")?;
    let created = e.timestamp(&row["created_at"])?;
    let parent = check::row_mut(
        &mut e.expected["calendars"],
        "mailbox_id",
        &json!(fx.b.mailbox),
    )?;
    if parent["is_default"] != true {
        return Err("expected a default calendar".into());
    }
    let calendar = parent["id"].clone();
    parent["jmap_state"] = json!(
        parent["jmap_state"]
            .as_i64()
            .ok_or("missing calendar state")?
            + 1
    );
    parent["updated_at"] = created.clone();
    let etag = if upload {
        Value::Null
    } else {
        tag(&row["etag"], 64)?
    };
    let mut expected = json!({"id":id,"calendar_id":calendar,"uid":uid,"component_type":"VEVENT","title":title,"description":"",
        "location":"","start_at":"2026-11-07T10:00:00+00:00","end_at":"2026-11-07T11:00:00+00:00","all_day":false,"timezone":if upload{""}else{"UTC"},
        "percent_complete":if upload{Some(0)}else{None},"rrule":"","status":"confirmed","transp":"OPAQUE","is_meeting":false,
        "sequence":0,"jmap_state":if upload{0}else{1},"etag":etag,"created_at":created,"updated_at":created,"classification":"PUBLIC"});
    for field in [
        "url",
        "priority",
        "completed_at",
        "due_at",
        "rdate",
        "exdate",
        "recurrence_id",
        "meeting_url",
        "organizer_email",
        "organizer_name",
        "valarm",
        "parent_event_uid",
        "recurrence_override",
        "color",
    ] {
        expected[field] = Value::Null;
    }
    check::same("imported event", &expected, &row)?;
    e.add("events", expected)?;
    e.note(
        "calendar",
        fx.b.mailbox,
        json!({"event":"event_created","event_id":id,"calendar_id":calendar}),
    )?;
    Ok(id)
}

fn contact(e: &mut Changes, fx: &Fx, label: &str) -> Result<i64, BoxError> {
    let graph = label.starts_with("m365-");
    let uid = if graph {
        "contact-1"
    } else if label.ends_with("rename") {
        "m7-contact-migrated"
    } else {
        "m7-contact"
    };
    let (first, email) = if graph {
        ("Graph", "graph@example.test")
    } else {
        ("Provider", "person@example.test")
    };
    let row = e.next("contacts")?;
    let id = e.identity("contacts")?;
    let created = e.timestamp(&row["created_at"])?;
    let parent = check::row_mut(&mut e.expected["books"], "mailbox_id", &json!(fx.b.mailbox))?;
    if parent["is_default"] != true {
        return Err("expected a default address book".into());
    }
    let book = parent["id"].clone();
    parent["jmap_state"] = json!(
        parent["jmap_state"]
            .as_i64()
            .ok_or("missing contact state")?
            + 1
    );
    let etag = if label.starts_with("upload-") {
        json!("")
    } else {
        tag(&row["etag"], 32)?
    };
    let expected = json!({"id":id,"addressbook_id":book,"vcard_uid":uid,"display_name":format!("{first} contact"),"first_name":first,
        "last_name":"Contact","company":"","job_title":"","department":null,"emails":[{"address":email,"type":"other"}],
        "phones":[],"addresses":[],"urls":[],"instant_msgs":[],"notes":"","birthday":null,"anniversary":null,"avatar_sha256":null,
        "categories":[],"etag":etag,"jmap_state":0,"created_at":created,"updated_at":created});
    check::same("imported contact", &expected, &row)?;
    e.add("contacts", expected)?;
    e.note(
        "contact",
        fx.b.mailbox,
        json!({"event":"contact_created","contact_id":id}),
    )?;
    Ok(id)
}
