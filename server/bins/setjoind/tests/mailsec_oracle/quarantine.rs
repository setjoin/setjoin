//! Slice `quarantine` (#320): user self-service and admin quarantine actions.
use super::{
    checks::{
        increment, rows, scoped_rows, unique, utc, utc_seconds, Case, Effects, Reply, MAIL_READ,
    },
    Req, Seed,
};
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::check::row_mut;
use setjoin_conformance::fixture::{self, Account};

/// `(method, inventory pattern)` for an action.
pub fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "user-list" => ("GET", "/quarantine"),
        "user-count" => ("GET", "/quarantine/count"),
        "user-release" => ("POST", "/quarantine/{id}/release"),
        "user-reject" => ("POST", "/quarantine/{id}/reject"),
        "admin-list" => ("GET", "/admin/quarantine"),
        "admin-stats" => ("GET", "/admin/quarantine/stats"),
        "admin-preview" => ("GET", "/admin/quarantine/{id}/preview"),
        "admin-release" => ("POST", "/admin/quarantine/{id}/release"),
        "admin-reject" => ("POST", "/admin/quarantine/{id}/reject"),
        _ => panic!("unknown quarantine action {action}"),
    }
}

/// The permissions that satisfy an action's gate.
pub fn granted(action: &str) -> Vec<&'static str> {
    match action {
        "admin-preview" => vec!["mail.export"],
        "admin-release" | "admin-reject" => vec!["security.write"],
        _ => vec!["mail.security"],
    }
}

struct Spec {
    key: &'static str,
    mine: bool,
    reason: &'static str,
    kind: &'static str,
    virus: Option<&'static str>,
    subject: &'static str,
    from: &'static str,
    html: Option<&'static str>,
    at: &'static str,
    state: &'static str,
}

const SPECS: [Spec; 5] = [
    Spec {
        key: "qa1",
        mine: true,
        reason: "r-a1 Eicar & <found>",
        kind: "virus",
        virus: Some("Eicar-Test"),
        subject: "Invoice <b>1</b> & more",
        from: "evil@bad.test",
        html: Some("<p onclick=\"x()\">hi & bye \u{2028}</p>"),
        at: "2026-10-01T10:00:04Z",
        state: "active",
    },
    Spec {
        key: "qa2",
        mine: true,
        reason: "r-a2",
        kind: "dlp",
        virus: None,
        subject: "Quarterly numbers",
        from: "cfo@corp.test",
        html: None,
        at: "2026-10-01T10:00:03Z",
        state: "active",
    },
    Spec {
        key: "qa3",
        mine: true,
        reason: "r-a3",
        kind: "admin",
        virus: None,
        subject: "Released one",
        from: "friend@ok.test",
        html: Some("<i>ok</i>"),
        at: "2026-10-01T10:00:02Z",
        state: "released",
    },
    Spec {
        key: "qa4",
        mine: true,
        reason: "r-a4",
        kind: "sandbox",
        virus: None,
        subject: "Rejected one",
        from: "spam@bad.test",
        html: Some("<b>no</b>"),
        at: "2026-10-01T10:00:01Z",
        state: "rejected",
    },
    Spec {
        key: "qb1",
        mine: false,
        reason: "r-b1",
        kind: "virus",
        virus: Some("Other-Virus"),
        subject: "Other tenant",
        from: "x@other.test",
        html: Some("<p>b</p>"),
        at: "2026-10-01T10:00:00Z",
        state: "active",
    },
];

async fn quarantine_one(
    owner: &tokio_postgres::Client,
    account: &Account,
    spec: &Spec,
    user: i64,
) -> Result<(i64, i64), BoxError> {
    let message = fixture::message(
        owner,
        account.mailbox,
        account.inbox,
        &[account.inbox],
        false,
    )
    .await?;
    owner
        .execute(
            "UPDATE messages SET subject=$2, from_addr=$3, body_html=$4 WHERE id=$1 AND mailbox_id=$5",
            &[&message, &spec.subject, &spec.from, &spec.html, &account.mailbox],
        )
        .await?;
    owner
        .execute(
            "SELECT quarantine_message($1,$2,$3,$4,$5,FALSE)",
            &[
                &message,
                &account.mailbox,
                &spec.reason,
                &spec.kind,
                &spec.virus,
            ],
        )
        .await?;
    let id: i64 = owner
        .query_one(
            "SELECT id FROM quarantined_messages WHERE message_id=$1 AND mailbox_id=$2",
            &[&message, &account.mailbox],
        )
        .await?
        .get(0);
    owner
        .execute(
            "UPDATE quarantined_messages SET quarantined_at=$2::text::timestamptz WHERE id=$1 AND mailbox_id=$3",
            &[&id, &spec.at,&account.mailbox],
        )
        .await?;
    match spec.state {
        "released" => {
            owner.execute("UPDATE quarantined_messages SET released_at='2026-10-02T00:00:00Z', released_by=$2 WHERE id=$1 AND mailbox_id=$3", &[&id, &user,&account.mailbox]).await?;
        }
        "rejected" => {
            owner.execute("UPDATE quarantined_messages SET rejected_at='2026-10-03T00:00:00Z', rejected_by=$2 WHERE id=$1 AND mailbox_id=$3", &[&id, &user,&account.mailbox]).await?;
        }
        _ => {}
    }
    Ok((message, id))
}

pub async fn seed(
    owner: &tokio_postgres::Client,
    a: &Account,
    b: &Account,
    _action: &str,
    label: &str,
) -> Result<Seed, BoxError> {
    let mut vars = std::collections::BTreeMap::new();
    for spec in &SPECS {
        // The `foreign` label gives the actor no quarantine rows at all.
        if spec.mine && label == "foreign" {
            continue;
        }
        let (account, user) = if spec.mine { (a, a.user) } else { (b, b.user) };
        let (_, id) = quarantine_one(owner, account, spec, user).await?;
        vars.insert(spec.key, id);
    }
    Ok(Seed {
        stash: vec![],
        directory: None,
        vars,
    })
}

pub async fn plant_foreign(
    owner: &tokio_postgres::Client,
    b: &Account,
    seed: &Seed,
) -> Result<(), BoxError> {
    let _ = seed;
    let spec = Spec {
        key: "qb2",
        mine: false,
        reason: "r-b2 planted",
        kind: "dlp",
        virus: None,
        subject: "Planted",
        from: "p@other.test",
        html: None,
        at: "2026-10-01T10:00:05Z",
        state: "active",
    };
    quarantine_one(owner, b, &spec, b.user).await?;
    Ok(())
}

pub fn request(action: &str, label: &str, seed: &Seed) -> Req {
    let (_, pattern) = route(action);
    let var = |k: &str| seed.vars.get(k).copied().unwrap_or(0);
    let id = match label {
        "bad-id" => "abc".to_string(),
        "missing" => "999999999".to_string(),
        "foreign" => var("qb1").to_string(),
        "already" if action.ends_with("release") || action == "admin-reject" => {
            var("qa3").to_string()
        }
        "already" => var("qa3").to_string(),
        "rejected-again" => var("qa4").to_string(),
        "no-html" => var("qa2").to_string(),
        "second" => var("qa2").to_string(),
        _ => var("qa1").to_string(),
    };
    let query = match (action, label) {
        ("user-list", "limit") => "?limit=1",
        ("user-list", "offset") => "?limit=1&offset=1",
        ("user-list", "clamp") => "?limit=100&offset=0",
        ("user-list", "bad-limit") => "?limit=abc&offset=zz",
        ("user-list", "negative-offset") => "?offset=-1",
        ("user-list", "zero-limit") => "?limit=0",
        ("admin-list", "active") => "?status=active",
        ("admin-list", "released") => "?status=released",
        ("admin-list", "rejected") => "?status=rejected",
        ("admin-list", "all") => "?status=all",
        ("admin-list", "unknown-status") => "?status=bogus",
        ("admin-list", "q-subject") => "?q=invoice",
        ("admin-list", "q-from") => "?q=CORP.test",
        ("admin-list", "q-wild") => "?q=%25",
        ("admin-list", "limit") => "?limit=1",
        ("admin-list", "offset") => "?limit=1&offset=1",
        ("admin-list", "bad-limit") => "?limit=abc&offset=zz",
        ("admin-list", "negative-offset") => "?offset=-5",
        ("admin-list", "big-limit") => "?limit=1000",
        (_, "ignored-query") => "?limit=-1&x=%zz",
        _ => "",
    };
    Req {
        path: pattern.replace("{id}", &id),
        query: query.to_string(),
        body: String::new(),
        headers: vec![],
    }
}

pub async fn snapshot(
    owner: &tokio_postgres::Client,
    a: &Account,
    b: &Account,
    _seed: &Seed,
) -> Result<Value, BoxError> {
    let ids = &[a.mailbox, b.mailbox];
    Ok(json!({
        "quarantine":scoped_rows(owner,"SELECT to_jsonb(q)::text FROM quarantined_messages q WHERE q.mailbox_id=ANY($1) ORDER BY id",ids).await?,
        "messages":scoped_rows(owner,"SELECT to_jsonb(m)::text FROM messages m WHERE m.mailbox_id=ANY($1) ORDER BY id,received_at",ids).await?,
        "mailboxes":scoped_rows(owner,"SELECT to_jsonb(mb)::text FROM mailboxes mb WHERE mb.id=ANY($1) ORDER BY id",ids).await?,
        "tags":scoped_rows(owner,"SELECT to_jsonb(t)::text FROM tags t WHERE t.mailbox_id=ANY($1) ORDER BY id",ids).await?,
        "labels":scoped_rows(owner,"SELECT to_jsonb(mt)::text FROM message_tags mt JOIN tags t ON t.id=mt.tag_id WHERE t.mailbox_id=ANY($1) ORDER BY mt.message_id,mt.tag_id",ids).await?,
        "ledger":scoped_rows(owner,"SELECT to_jsonb(l)::text FROM imap_membership_uid_ledger l JOIN tags t ON t.id=l.tag_id WHERE t.mailbox_id=ANY($1) ORDER BY l.tag_id,l.imap_uid",ids).await?,
        "journal":scoped_rows(owner,"SELECT to_jsonb(j)::text FROM jmap_changes_journal j WHERE j.mailbox_id=ANY($1) ORDER BY j.mailbox_id,j.datatype,j.state_seq,j.entity_id",ids).await?,
    }))
}

pub fn expect(case: &Case<'_>, effects: &mut Effects) -> Result<Reply, BoxError> {
    let (action, label) = (case.action, case.label);
    if label == "denied" {
        return Ok(case.denied(
            effects,
            match action {
                "admin-list" | "admin-stats" => MAIL_READ,
                "admin-preview" => "mail.export",
                _ => "security.write",
            },
        ));
    }
    if label == "ignored-query" {
        return Ok(Reply::problem(400, "invalid URL encoding"));
    }
    if label == "bad-id" {
        return Ok(Reply::problem(400, "invalid id"));
    }
    match action {
        "user-count" => Ok(Reply::json(
            200,
            json!({"count":if label=="foreign"{0}else{2}}),
        )),
        "admin-stats" => Ok(Reply::json(
            200,
            if label == "scoped" {
                json!({"active":1,"released":0,"rejected":0})
            } else {
                json!({"active":3,"released":1,"rejected":1})
            },
        )),
        "admin-preview" if matches!(label, "missing" | "scoped") => {
            Ok(Reply::problem(404, "not found"))
        }
        "admin-preview" => {
            let spec = &SPECS[usize::from(label == "no-html")];
            Ok(Reply::json(
                200,
                json!({"fromAddr":spec.from,"subject":spec.subject,
                "html":spec.html.unwrap_or(""),"quarantinedAt":spec.at}),
            ))
        }
        "user-list" | "admin-list" => list(case),
        "user-release" | "user-reject" | "admin-release" | "admin-reject" => {
            resolve(case, effects, 1)
        }
        _ => Err(format!("unknown quarantine action {action}").into()),
    }
}

fn list(case: &Case<'_>) -> Result<Reply, BoxError> {
    let admin = case.action == "admin-list";
    let indices: &[usize] = match (admin, case.label) {
        (false, "foreign") => &[],
        (false, "success" | "clamp" | "bad-limit" | "negative-offset" | "zero-limit") => {
            &[0, 1, 2, 3]
        }
        (
            true,
            "success" | "all" | "unknown-status" | "q-wild" | "bad-limit" | "negative-offset"
            | "big-limit",
        ) => &[0, 1, 2, 3, 4],
        (true, "scoped") => &[4],
        (true, "active") => &[0, 1, 4],
        (true, "released") => &[2],
        (true, "rejected") => &[3],
        (true, "q-subject") | (_, "limit") => &[0],
        (true, "q-from") | (_, "offset") => &[1],
        (_, label) => return Err(format!("unknown quarantine list filter {label}").into()),
    };
    let mut items = Vec::new();
    for &i in indices {
        let spec = &SPECS[i];
        let id = case.seed.vars[spec.key];
        let stored = unique(&case.before["quarantine"], "id", &json!(id))?;
        let mut item = json!({"id":id,"messageId":stored["message_id"],"subject":spec.subject,"fromAddr":spec.from,
            "previewToken":stored["preview_token"],"reason":spec.reason,"quarantinedAt":spec.at,"sizeBytes":10});
        if let Some(virus) = spec.virus {
            item["virusName"] = json!(virus);
        }
        if admin {
            let mb = unique(&case.before["mailboxes"], "id", &stored["mailbox_id"])?;
            item["mailboxId"] = stored["mailbox_id"].clone();
            item["recipient"] = mb["email"].clone();
            item["reasonType"] = json!(spec.kind);
            item["originalTag"] = json!("Inbox");
        }
        for state in ["released", "rejected"] {
            if state == spec.state {
                item[format!("{state}At")] = json!(utc(&stored[format!("{state}_at")])?);
                if admin {
                    item[format!("{state}By")] = json!(case.a.user);
                }
            }
        }
        items.push(item);
    }
    Ok(Reply::json(200, json!({"items":items})))
}

pub fn expect_extra_bump(case: &Case<'_>, effects: &mut Effects) -> Result<Reply, BoxError> {
    resolve(case, effects, 2)
}

fn resolve(case: &Case<'_>, effects: &mut Effects, bumps: i64) -> Result<Reply, BoxError> {
    let admin = case.action.starts_with("admin-");
    let release = case.action.ends_with("-release");
    effects.receipt = Some(if release {
        "quarantine.release"
    } else {
        "quarantine.reject"
    });
    if matches!(
        case.label,
        "missing" | "already" | "rejected-again" | "foreign" | "scoped"
    ) || (case.repeat && (release || !admin))
    {
        return Ok(if admin {
            Reply::problem(404, "not found or already processed")
        } else if release {
            Reply::problem(403, "not found or already released")
        } else {
            Reply::problem(403, "not found or already processed")
        });
    }
    let status = if release { "released" } else { "rejected" };
    let id = json!(case.seed.vars["qa1"]);
    let key = format!("{status}_at");
    let stamp = case.generated(&unique(&case.after["quarantine"], "id", &id)?[&key])?;
    let row = row_mut(&mut effects.rows["quarantine"], "id", &id)?;
    row[&key] = stamp.clone();
    row[format!("{status}_by")] = json!(case.a.user);
    let message = row["message_id"].clone();
    // An administrator can repeat a rejection after the hard delete. The status
    // is refreshed, but there is no surviving message to destroy a second time.
    if !case.repeat {
        transition(case, effects, &message, &stamp, release, admin, bumps)?;
    }
    Ok(Reply::json(200, json!({"status":status})))
}

fn transition(
    case: &Case<'_>,
    effects: &mut Effects,
    message: &Value,
    time: &Value,
    release: bool,
    admin: bool,
    bumps: i64,
) -> Result<(), BoxError> {
    let mailbox = case.a.mailbox;
    let mb = row_mut(&mut effects.rows["mailboxes"], "id", &json!(mailbox))?;
    let state = increment(mb, "jmap_email_state", bumps)?;
    if release {
        increment(mb, "jmap_tag_state", 1)?;
    }
    let modseq = state + 1;
    let old = unique(&case.before["labels"], "message_id", message)?;
    let tag = &old["tag_id"];
    let uid = unique(&case.before["messages"], "id", message)?["imap_uid"].clone();
    let removed = admin && !release;

    let quarantine = row_mut(&mut effects.rows["tags"], "id", tag)?;
    quarantine["imap_modseq"] = json!(modseq);
    if release || removed {
        increment(quarantine, "total_count", -1)?;
        increment(quarantine, "unread_count", -1)?;
        increment(quarantine, "size_bytes", -10)?;
        increment(quarantine, "jmap_state", 1)?;
        let ledger = effects.rows["ledger"]
            .as_array_mut()
            .ok_or("missing ledger")?;
        let previous = ledger
            .iter_mut()
            .find(|r| r["tag_id"] == *tag && r["imap_uid"] == old["imap_uid"])
            .ok_or("missing quarantine ledger entry")?;
        previous["retired_at"] = time.clone();
        previous["retired_modseq"] = json!(modseq);
        previous["active"] = json!(false);
    }

    if removed {
        effects.rows["messages"]
            .as_array_mut()
            .ok_or("messages")?
            .retain(|r| r["id"] != *message);
        effects.rows["labels"]
            .as_array_mut()
            .ok_or("labels")?
            .retain(|r| r["message_id"] != *message);
    } else {
        let stored = row_mut(&mut effects.rows["messages"], "id", message)?;
        stored["imap_modseq"] = json!(modseq);
        if release {
            stored["folder_id"] = json!(case.a.inbox);
        } else {
            stored["is_deleted"] = json!(true);
        }
        let label = row_mut(&mut effects.rows["labels"], "message_id", message)?;
        label["imap_modseq"] = json!(modseq);
    }
    if release {
        let inbox = row_mut(&mut effects.rows["tags"], "id", &json!(case.a.inbox))?;
        increment(inbox, "total_count", 1)?;
        increment(inbox, "unread_count", 1)?;
        increment(inbox, "size_bytes", 10)?;
        increment(inbox, "jmap_state", 1)?;
        inbox["updated_at"] = time.clone();
        inbox["imap_modseq"] = json!(modseq);
        let allocated = increment(inbox, "imap_uid_next", 1)? - 1;
        let label = row_mut(&mut effects.rows["labels"], "message_id", message)?;
        label["tag_id"] = json!(case.a.inbox);
        label["imap_uid"] = json!(allocated);
        label["added_at"] = time.clone();
        let ledger = effects.rows["ledger"]
            .as_array_mut()
            .ok_or("missing ledger")?;
        ledger.push(json!({"tag_id":case.a.inbox,"imap_uid":allocated,"message_id":message,
            "received_at":old["received_at"],"active":true,"allocated_at":time,"retired_at":null,"retired_modseq":null}));
        ledger.sort_by_key(|r| (r["tag_id"].as_i64(), r["imap_uid"].as_i64()));
    }
    let journal = effects.rows["journal"].as_array_mut().ok_or("journal")?;
    journal.push(
        json!({"mailbox_id":mailbox,"datatype":"email","state_seq":state,"entity_id":message,
        "op":if release {"updated"} else {"destroyed"},"created_at":time,"collection_id":tag,
        "imap_uid":uid,"resource_uid":null}),
    );
    journal.sort_by_key(|r| {
        (
            r["mailbox_id"].as_i64(),
            r["datatype"].to_string(),
            r["state_seq"].as_i64(),
            r["entity_id"].as_i64(),
        )
    });
    effects.notify(
        &format!("tag:{mailbox}"),
        json!({"event":"state_change","tag_id":release.then_some(tag),"state":state}),
    );
    effects.notify("sync", json!(format!("mailbox:{mailbox}:0:Email")));
    Ok(())
}
