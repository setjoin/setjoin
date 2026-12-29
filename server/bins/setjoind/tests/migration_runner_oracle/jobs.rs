//! A scheduled job starts with the request's target and options. Later controls
//! can only change that job. Completed jobs drop their source configuration,
//! while a paused or failed import retains exactly the original options.
use super::*;
use state::Changes;
use tokio_postgres::Client;

fn progress(done: usize, failed: usize, folder: Option<&str>) -> Value {
    let mut v = json!({"items_done":done,"items_failed":failed,"imported":done,"updated":0,"moved":0,
                     "deleted":0,"unchanged":0,"replayed":0});
    if let Some(folder) = folder {
        v["current_folder"] = json!(folder);
    }
    v
}

async fn retained_config(
    c: &Client,
    fx: &Fx,
    id: i64,
    port: u16,
    label: &str,
) -> Result<Value, BoxError> {
    use setjoin_mailboxes::migration as m;
    let bytes:Vec<u8>=c.query_one("SELECT source_config_enc FROM migration_jobs WHERE id=$1 AND user_id=$2 AND target_mailbox_id=$3",&[&id,&fx.b.user,&fx.b.mailbox]).await?.try_get(0)?;
    let key = m::derive_key(&plan::root(), "migration").ok_or("test migration key missing")?;
    let plain = m::open(&bytes, &key).ok_or("retained config is unreadable")?;
    let mut expected: Value = serde_json::from_str(&plan::job_config(if label == "no-port" {
        993
    } else {
        port
    }))?;
    if label == "ews-repeat" {
        expected = json!({"source_type":"ews","use_global_auth":true,"self_service":false,
          "ews":{"serverURL":"https://ews.mbox7.test/EWS","username":"service","password":"pw","insecureSkipVerify":false,
          "includeMail":false,"includeCalendar":false,"includeContacts":false,"impersonateAs":"source@example.test"}});
    }
    if label == "bare" {
        expected["use_global_auth"] = json!(false);
    }
    check::same(
        "job configuration",
        &expected,
        &serde_json::from_slice(&plain)?,
    )?;
    let mut binary = String::from("\\x");
    for byte in bytes {
        use std::fmt::Write;
        write!(binary, "{byte:02x}")?;
    }
    Ok(json!(binary))
}

pub(super) fn paused_inbox(e: &Changes, id: i64) -> Result<Value, BoxError> {
    let folder = &source_folders()[0];
    let count = folder.messages.len();
    let last = folder.messages.last().ok_or("empty inbox")?.uid;
    let find = |state: &Value| -> Result<Value, BoxError> {
        let job = state["jobs"]
            .as_array()
            .ok_or("missing jobs")?
            .iter()
            .find(|j| j["id"] == id)
            .ok_or("missing import")?;
        Ok(job.clone())
    };
    let mut expected = find(&e.expected)?;
    expected["status"] = json!("paused");
    expected["progress"]["connector"] = progress(count, 0, Some(&folder.name));
    expected["resume_cursor"] = json!({"uids":{(folder.name.as_str()):last}});
    let mut actual = find(&e.actual)?;
    actual["resume_cursor"] = serde_json::from_str(
        actual["resume_cursor"]
            .as_str()
            .ok_or("missing resume cursor")?,
    )?;
    check::same("paused import", &expected, &actual)?;
    for table in ["messages", "objects", "operations"] {
        let previous = e.expected[table]
            .as_array()
            .ok_or("missing initial rows")?
            .len();
        let current = e.actual[table]
            .as_array()
            .ok_or("missing paused rows")?
            .len();
        assert_eq!(
            current,
            previous + count,
            "paused {table} must contain just the first page"
        );
    }
    let checkpoint = e.next("checkpoints")?;
    let committed_at = e.timestamp(&checkpoint["committed_at"])?;
    let mut checkpoints = e.expected["checkpoints"].clone();
    checkpoints
        .as_array_mut()
        .ok_or("missing checkpoints")?
        .push(json!({
            "job_id":id, "scope_key":folder.name, "cursor_kind":"imap_uid",
            "cursor_value":{"uid":last,"uidValidity":folder.uid_validity},
            "source_generation":1, "committed_count":count, "committed_at":committed_at
        }));
    check::same("paused checkpoints", &checkpoints, &e.actual["checkpoints"])?;
    Ok(checkpoint)
}

pub async fn apply(
    c: &Client,
    e: &mut Changes,
    fx: &Fx,
    id: i64,
    port: u16,
    label: &str,
    outcome: Outcome,
) -> Result<(), BoxError> {
    use Outcome::*;
    let source = if label.starts_with("ews-") {
        "ews"
    } else if label.starts_with("m365-") {
        "m365"
    } else {
        "imap"
    };
    let new = outcome.creates_job();
    let actual = check::row_mut(&mut e.actual["jobs"], "id", &json!(id))?.clone();
    let mut want = if new {
        let previous = e.expected["jobs"]
            .as_array()
            .ok_or("no jobs")?
            .last()
            .and_then(|r| r["id"].as_i64())
            .ok_or("missing fixture job")?;
        if id <= previous {
            return Err("scheduled job did not get a fresh identity".into());
        }
        let created = e.timestamp(&actual["created_at"])?;
        json!({"id":id,"user_id":fx.b.user,"target_mailbox_id":fx.b.mailbox,"source_type":source,
            "source_config_enc":null,"status":"pending","conflict_strategy":"skip","created_at":created,
            "started_at":null,"completed_at":null,"progress":{},"resume_cursor":null,"error_log":[]})
    } else {
        check::row_mut(&mut e.expected["jobs"], "id", &json!(id))?.clone()
    };
    if want["started_at"].is_null() {
        want["started_at"] = e.timestamp(&actual["started_at"])?;
    }
    want["resume_cursor"] = json!("{}");
    let connector = want["source_type"]
        .as_str()
        .is_some_and(|kind| kind.split('|').any(|s| s == source));
    if connector && (new || outcome == Continue) {
        bind(e, id, source)?;
    }
    let failure = match label {
        "bad-login" => Some("imap login: Authentication failed.".to_owned()),
        "no-port" => Some(format!(
            "IMAP destination is not allowed: dial tcp {}:993: connect: connection refused",
            imap_peer_ip(port)?
        )),
        "bare" => Some(
            "IMAP destination is not allowed: URL is not allowed (must be http/https to a public host)"
                .to_owned(),
        ),
        _ => None,
    };
    if outcome == Stalled {
        want["status"] = json!("fetching");
        want["source_config_enc"] = retained_config(c, fx, id, port, label).await?;
    } else if matches!(outcome, Paused | Cancelled) {
        want["status"] = json!(if outcome == Paused {
            "paused"
        } else {
            "cancelled"
        });
        if outcome == Cancelled {
            want["source_config_enc"] = Value::Null;
        }
        want["progress"]["connector"] = progress(0, 0, None);
    } else if outcome == CalendarConflict {
        // A fresh EWS job imports the first page. The calendar UID already
        // belongs to the earlier job, so the calendar page must roll back.
        let items = mail::imported(c, e, fx, id, label).await?;
        projection::verify(e, fx, id, label, items, true)?;
        want["status"] = json!("failed");
        want["source_config_enc"] = retained_config(c, fx, id, port, label).await?;
        want["progress"]["connector"] = progress(1, 1, Some("calendar"));
        want["resume_cursor"] = json!(r#"{"delta": {"folder:inbox": "state-inbox"}}"#);
        want["error_log"] = json!([
            r#"import source event "calendar-item": projection reducer did not create an object"#
        ]);
    } else if let Some(failure) = failure {
        want["status"] = json!("failed");
        want["source_config_enc"] = retained_config(c, fx, id, port, label).await?;
        want["progress"]["connector"] = progress(0, 0, None);
        want["error_log"] = json!([failure]);
    } else {
        if connector {
            let mut items = mail::imported(c, e, fx, id, label).await?;
            auxiliary::provider(e, fx, label, &mut items)?;
            projection::verify(e, fx, id, label, items, false)?;
            let (count, folder, mail) = match source {
                "ews" => (
                    if label == "ews-contacts-only" { 2 } else { 3 },
                    "contacts",
                    1,
                ),
                "m365" => (
                    match label {
                        // The original case names cover the corrected Graph projections.
                        "m365-contact-failure" => 3,
                        "m365-calendar-failure" => 2,
                        _ => 1,
                    },
                    "Inbox",
                    1,
                ),
                "imap" if label == "after-inbox" => {
                    // Connector progress counts this pass. Thread reconciliation
                    // covers the whole import, including the committed inbox.
                    let folders = source_folders();
                    let total: usize = folders.iter().map(|f| f.messages.len()).sum();
                    (total - folders[0].messages.len(), "Work/Projects", total)
                }
                _ => (5, "Work/Projects", 5),
            };
            want["progress"]["connector"] = progress(count, 0, Some(folder));
            want["progress"]["thread_reconcile"] = json!({"processed":mail,"remaining":0});
        }
        if label.starts_with("upload-") {
            for phase in ["ics", "vcf"] {
                if label.contains(phase) || label.contains("compound") {
                    e.io.push(json!({"method":"GET","path":format!("/mailblobs/migration/upload/{id}/{phase}")}));
                    if label.ends_with("-missing") {
                        want["error_log"] = json!([format!(
                            "{phase}: no uploaded {} data",
                            phase.to_uppercase()
                        )]);
                    } else if label.ends_with("-skip") {
                        want["progress"][phase] = json!({"imported":0,"skipped":1});
                    } else {
                        auxiliary::upload(e, fx, label, phase)?;
                        want["progress"][phase] = json!({"imported":1,"skipped":0});
                    }
                }
            }
        }
        want["status"] = json!("completed");
        want["completed_at"] = e.timestamp(&actual["completed_at"])?;
        want["resume_cursor"] = Value::Null;
        want["source_config_enc"] = Value::Null;
    }
    check::same("migration job", &want, &actual)?;
    if new {
        e.add("jobs", want)?
    } else {
        *check::row_mut(&mut e.expected["jobs"], "id", &json!(id))? = want;
    }
    Ok(())
}

pub fn digest(bytes: impl AsRef<[u8]>) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}

fn bind(e: &mut Changes, id: i64, source: &str) -> Result<(), BoxError> {
    let selector = match source {
        "ews" => "ews\0https://ews.mbox7.test/ews\0source@example.test".to_owned(),
        "m365" => "m365\0source@example.test".to_owned(),
        _ => format!("imap\0{}\0{}", plan::HOST, plan::USER),
    };
    let digest = digest(selector);
    let key = if source == "m365" {
        "m365:source-user".to_owned()
    } else {
        format!("{source}:{digest}")
    };
    let instance = e.next("instances")?;
    let uuid = instance["id"].as_str().ok_or("source UUID missing")?;
    if uuid.len() != 36 || uuid.as_bytes()[14] != b'4' {
        return Err("expected fresh source UUID".into());
    }
    let created = e.timestamp(&instance["created_at"])?;
    e.add(
        "instances",
        json!({"id":uuid,"job_id":id,"source_type":source,"source_mailbox_key":key,
        "selector_digest":digest,"generation":1,"created_at":created,"updated_at":created}),
    )
}
