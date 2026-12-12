//! Slice `spam` (#322): the ML spam dashboard and model switches, the per-user sender
//! lists, trusted senders, external-sender warning, the sender-control center and the user
//! report. User routes need only a verified token; the three admin switches reach a target
//! user through `admin_can_reach`, so their cross-tenant cases scope the admin to the
//! other tenant's domain.
use super::{
    checks::{
        increment, new_id, rows, scoped_rows, stamp, unique, utc, utc_seconds, Case, Effects,
        Reply, MAIL_READ,
    },
    Req, Seed,
};
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::check::row_mut;
use setjoin_conformance::fixture::Account;

const ONE: &str = "aaaaaaaa-0000-4000-8000-000000000001";
const TWO: &str = "aaaaaaaa-0000-4000-8000-000000000002";
const THREE: &str = "aaaaaaaa-0000-4000-8000-000000000003";
const SENT: &str = "2026-10-01T10:00:00Z";

pub fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "dashboard" => ("GET", "/admin/spam"),
        "reset" => ("DELETE", "/admin/spam/models/{userId}"),
        "disable" => ("POST", "/admin/spam/models/{userId}/disable"),
        "enable" => ("POST", "/admin/spam/models/{userId}/enable"),
        "senders-get" => ("GET", "/settings/senders"),
        "senders-put" => ("PUT", "/settings/senders"),
        "never-block" => ("POST", "/settings/senders/never-block"),
        "control-get" => ("GET", "/settings/sender-control"),
        "control-action" => ("POST", "/settings/sender-control/actions"),
        "trusted-list" => ("GET", "/settings/trusted-senders"),
        "trusted-add" => ("POST", "/settings/trusted-senders"),
        "trusted-remove" => ("DELETE", "/settings/trusted-senders/{sender}"),
        "external-get" => ("GET", "/settings/external-sender"),
        "external-put" => ("PUT", "/settings/external-sender"),
        "report" => ("POST", "/report"),
        _ => panic!("unknown spam action {action}"),
    }
}

pub fn granted(action: &str) -> Vec<&'static str> {
    match action {
        "reset" | "disable" | "enable" => vec!["security.write"],
        _ => vec!["mail.pipeline"],
    }
}

async fn message_at(
    owner: &tokio_postgres::Client,
    account: &Account,
    key: &str,
    from: &str,
) -> Result<i64, BoxError> {
    let id: i64 = owner
        .query_one(
            "INSERT INTO messages (mailbox_id, folder_id, message_id, subject, from_addr, size_bytes, thread_id, raw_ref, received_at, is_read) \
             VALUES ($1,$2,'<'||$3::text||'@oracle.test>','spam oracle',$4,10,'thr-'||$3::text,'raw-'||$3::text,$5::text::timestamptz,false) RETURNING id",
            &[&account.mailbox, &account.inbox, &key, &from, &SENT],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary) SELECT id, received_at, $2, 'system', true FROM messages WHERE id=$1",
            &[&id, &account.inbox],
        )
        .await?;
    Ok(id)
}

fn is_model(action: &str) -> bool {
    matches!(action, "dashboard" | "reset" | "disable" | "enable")
}

pub async fn seed(
    owner: &tokio_postgres::Client,
    a: &Account,
    b: &Account,
    action: &str,
    label: &str,
) -> Result<Seed, BoxError> {
    let mut vars = std::collections::BTreeMap::from([
        ("actor", a.user),
        ("other", b.user),
        ("actor_mailbox", a.mailbox),
        ("other_mailbox", b.mailbox),
    ]);
    let mut stash = vec![];
    if is_model(action) {
        // The model table is global: move every foreign row aside.
        stash = owner
            .query("SELECT to_jsonb(m)::text FROM user_spam_model m", &[])
            .await?
            .iter()
            .map(|r| r.get(0))
            .collect();
        owner.execute("DELETE FROM user_spam_model", &[]).await?;
        let none = matches!(label, "empty" | "norow" | "fresh" | "missing");
        if !none {
            let bytes = vec![7u8; 3000];
            let disabled_a = action == "enable";
            owner
                .execute(
                    "INSERT INTO user_spam_model (user_id, model_bytes, trained_at, sample_count, disabled, fp_count, fn_count, classified_count) \
                     VALUES ($1,$2,now(),120,$3,3,2,40)",
                    &[&a.user, &bytes, &disabled_a],
                )
                .await?;
            owner
                .execute(
                    "INSERT INTO user_spam_model (user_id, model_bytes, trained_at, sample_count, disabled, fp_count, fn_count, classified_count) \
                     VALUES ($1,$2,now() - interval '20 days',60,true,1,1,7)",
                    &[&b.user, &vec![9u8; 100]],
                )
                .await?;
        }
        if label == "incomplete" {
            owner
                .execute(
                    "UPDATE user_spam_model SET trained_at='-infinity' WHERE user_id=$1",
                    &[&b.user],
                )
                .await?;
        }
        return Ok(Seed {
            stash,
            directory: None,
            vars,
        });
    }
    // The user-facing routes: a message per tenant and the sender data.
    let ma = message_at(owner, a, "spam-a", "bulk@ext.test").await?;
    let mb = message_at(owner, b, "spam-b", "other@ext.test").await?;
    vars.insert("ma", ma);
    vars.insert("mb", mb);
    let lists: &[(&str, &str, &str)] = &[
        ("a", "x@ok.test", "safe"),
        ("a", "y@ok.test", "safe"),
        ("a", "bad@bad.test", "blocked"),
        ("b", "b-only@ok.test", "safe"),
        ("b", "b-bad@bad.test", "blocked"),
    ];
    let populate = matches!(
        action,
        "senders-get" | "senders-put" | "never-block" | "control-get" | "control-action"
    ) && !matches!(label, "empty" | "flag-on-empty" | "foreign-empty");
    if populate {
        for (who, sender, kind) in lists {
            let user = if *who == "a" { a.user } else { b.user };
            if label == "foreign" && action == "senders-get" && *who == "a" {
                continue;
            }
            owner
                .execute(
                    "INSERT INTO user_sender_list (user_id, sender, list_type) VALUES ($1,$2,$3)",
                    &[&user, sender, kind],
                )
                .await?;
        }
    }
    if label == "no-generation" {
        owner
            .execute(
                "DELETE FROM sender_control_state WHERE user_id=$1",
                &[&a.user],
            )
            .await?;
    }
    if action == "control-get" && label == "with-state" {
        owner
            .execute("INSERT INTO user_sender_list (user_id, sender, list_type) VALUES ($1,'bulk@ext.test','safe')", &[&a.user])
            .await?;
        owner
            .execute(
                "INSERT INTO vip_senders (user_id, sender_email) VALUES ($1,'bulk@ext.test')",
                &[&a.user],
            )
            .await?;
        owner
            .execute("INSERT INTO focus_sender_overrides (user_id, sender, focused) VALUES ($1,'bulk@ext.test',true)", &[&a.user])
            .await?;
    }
    if matches!(action, "trusted-list" | "trusted-add" | "trusted-remove") {
        let rows: &[(&str, &str, &str)] = &[
            ("a", "first@ok.test", "2026-10-01T10:00:01Z"),
            ("a", "second@ok.test", "2026-10-01T10:00:02Z"),
            ("b", "b-trusted@ok.test", "2026-10-01T10:00:03Z"),
        ];
        for (who, sender, at) in rows {
            if label == "empty" || (label == "foreign" && *who == "a") {
                continue;
            }
            let user = if *who == "a" { a.user } else { b.user };
            owner
                .execute(
                    "INSERT INTO user_image_allow (user_id, sender, created_at) VALUES ($1,$2,$3::text::timestamptz)",
                    &[&user, sender, at],
                )
                .await?;
        }
    }
    if action == "external-get" {
        match label {
            "domain" => {
                owner
                    .execute(
                        "INSERT INTO external_sender_config (domain_id, enabled, warn_text, warn_color) VALUES ($1,false,'Careful <ext> & co','#102030')",
                        &[&a.domain],
                    )
                    .await?;
            }
            "domain-null-text" => {
                owner
                    .execute(
                        "INSERT INTO external_sender_config (domain_id, enabled, warn_text, warn_color) VALUES ($1,true,NULL,'#a0b0c0')",
                        &[&a.domain],
                    )
                    .await?;
            }
            "foreign" => {
                owner
                    .execute(
                        "UPDATE users SET external_sender_warning=false WHERE id=$1",
                        &[&b.user],
                    )
                    .await?;
                owner
                    .execute(
                        "INSERT INTO external_sender_config (domain_id, enabled, warn_text, warn_color) VALUES ($1,false,'other tenant','#000000')",
                        &[&b.domain],
                    )
                    .await?;
            }
            "disabled" => {
                owner
                    .execute(
                        "UPDATE users SET external_sender_warning=false WHERE id=$1",
                        &[&a.user],
                    )
                    .await?;
                let original: Option<String> = owner
                    .query_opt(
                        "SELECT value::text FROM system_config WHERE key='external_sender.enabled'",
                        &[],
                    )
                    .await?
                    .map(|r| r.get(0));
                stash.push(original.unwrap_or_default());
                owner
                    .execute("UPDATE system_config SET value='false'::jsonb WHERE key='external_sender.enabled'", &[])
                    .await?;
            }
            _ => {}
        }
    }
    if action == "control-action" {
        let prior = |op: &'static str, act: &'static str, generation: i64| (op, act, generation);
        let seeded = match label {
            "undo" => Some(prior(ONE, "safe", 1)),
            "undo-stale" => Some(prior(ONE, "safe", 1)),
            "conflict" => Some(prior(TWO, "safe", 1)),
            _ => None,
        };
        if let Some((op, act, generation)) = seeded {
            let digest = "0".repeat(64);
            owner
                .execute(
                    "SELECT sender_control_action($1,$2,$3,$4::text::timestamptz,$5::text::uuid,$6,$7,$8,NULL)",
                    &[&a.user, &a.mailbox, &ma, &SENT, &op, &act, &generation, &digest],
                )
                .await?;
            if label == "undo-stale" {
                // A later change moves the generation on, so the undo target is stale.
                owner
                    .execute(
                        "UPDATE sender_control_state SET generation=generation+1 WHERE user_id=$1",
                        &[&a.user],
                    )
                    .await?;
            }
        }
    }
    Ok(Seed {
        stash,
        directory: None,
        vars,
    })
}

/// Restores the global tables a case touched and removes its operation rows.
pub async fn teardown(
    owner: &tokio_postgres::Client,
    action: &str,
    label: &str,
    seed: &Seed,
) -> Result<(), BoxError> {
    if is_model(action) {
        owner.execute("DELETE FROM user_spam_model", &[]).await?;
        for row in &seed.stash {
            owner
                .execute(
                    "INSERT INTO user_spam_model SELECT * FROM jsonb_populate_record(NULL::user_spam_model, $1::text::jsonb)",
                    &[row],
                )
                .await?;
        }
    }
    if action == "external-get" && label == "disabled" {
        if let Some(value) = seed.stash.first() {
            owner
                .execute("UPDATE system_config SET value=$1::text::jsonb WHERE key='external_sender.enabled'", &[value])
                .await?;
        }
    }
    // An undo refers back to the first operation with ON DELETE RESTRICT.
    // Drop only this actor's dependent rows before deleting the fixture account.
    owner.execute("DELETE FROM sender_control_operations WHERE user_id=$1 AND target_operation_id IS NOT NULL",&[&seed.vars["actor"]]).await?;
    Ok(())
}

pub fn request(action: &str, label: &str, seed: &Seed) -> Req {
    let (_, pattern) = route(action);
    let var = |k: &str| seed.vars.get(k).copied().unwrap_or(0);
    let mut req = Req {
        path: pattern.to_owned(),
        query: String::new(),
        body: String::new(),
        headers: vec![],
    };
    match action {
        "dashboard" => {
            if label == "ignored-query" {
                req.query = "?limit=-1&x=%zz".into();
            }
        }
        "reset" | "disable" | "enable" => {
            let target = match label {
                "bad-id" => "abc".to_string(),
                "zero-id" => "0".to_string(),
                "negative-id" => "-5".to_string(),
                "missing" => "999999999".to_string(),
                "scoped" => var("other").to_string(),
                _ => var("actor").to_string(),
            };
            req.path = pattern.replace("{userId}", &target);
        }
        "senders-put" => {
            let flag = label.starts_with("flag-on");
            req.body = match label {
                "success" => {
                    r#"{"safe":["A@Ok.test","new@ok.test"],"blocked":["bad@bad.test"]}"#.into()
                }
                "empty-lists" => r#"{"safe":[],"blocked":[]}"#.into(),
                "null-lists" => "{}".into(),
                "repeat" => r#"{"safe":["r@ok.test"],"blocked":[]}"#.into(),
                "duplicate" => r#"{"safe":["d@ok.test","d@ok.test"],"blocked":[]}"#.into(),
                "invalid-json" => "{bad".into(),
                "null-element" => r#"{"safe":[null,"n@ok.test"],"blocked":[]}"#.into(),
                "mixed-case-keys" => r#"{"SAFE":["c@ok.test"],"Blocked":["d@bad.test"]}"#.into(),
                "foreign" => r#"{"safe":["f@ok.test"],"blocked":[]}"#.into(),
                "flag-on-success" | "flag-on-repeat" | "flag-on-missing-headers" => {
                    format!(
                        r#"{{"safe":["Z@Ok.test","w@ok.test"],"blocked":["q@bad.test"],"expectedGeneration":"1","operationId":"{ONE}"}}"#
                    )
                }
                "flag-on-nil-lists" => {
                    format!(r#"{{"expectedGeneration":"1","operationId":"{ONE}"}}"#)
                }
                "flag-on-stale" => format!(
                    r#"{{"safe":["s@ok.test"],"blocked":[],"expectedGeneration":"7","operationId":"{ONE}"}}"#
                ),
                "flag-on-invalid" => format!(
                    r#"{{"safe":[""],"blocked":[],"expectedGeneration":"1","operationId":"{ONE}"}}"#
                ),
                "flag-on-overlap" => format!(
                    r#"{{"safe":["o@ok.test"],"blocked":["o@ok.test"],"expectedGeneration":"1","operationId":"{ONE}"}}"#
                ),
                _ => r#"{"safe":["m@ok.test"],"blocked":[]}"#.into(),
            };
            if flag && label != "flag-on-missing-headers" {
                let generation = if label == "flag-on-stale" { "7" } else { "1" };
                req.headers = vec![
                    ("idempotency-key".into(), ONE.into()),
                    ("if-match".into(), format!("\"{generation}\"")),
                ];
            }
        }
        "never-block" => {
            req.body = match label {
                "foreign" => r#"{"sender":"b-bad@bad.test"}"#.into(),
                "absent" => r#"{"sender":"new@ok.test"}"#.into(),
                "already-safe" => r#"{"sender":"x@ok.test"}"#.into(),
                "empty-sender" => r#"{"sender":""}"#.into(),
                "invalid-json" => "[".into(),
                _ => r#"{"sender":"bad@bad.test"}"#.into(),
            };
        }
        "control-get" => {
            let (mb, msg) = match label {
                "foreign" => (var("other_mailbox"), var("mb")),
                "missing-message" => (var("actor_mailbox"), 999_999_999),
                _ => (var("actor_mailbox"), var("ma")),
            };
            req.query = match label {
                "bad-mailbox" => format!("?mailboxId=0&messageId={}&receivedAt={SENT}", var("ma")),
                "bad-message" => format!(
                    "?mailboxId={}&messageId=abc&receivedAt={SENT}",
                    var("actor_mailbox")
                ),
                "bad-time" => format!(
                    "?mailboxId={}&messageId={}&receivedAt=yesterday",
                    var("actor_mailbox"),
                    var("ma")
                ),
                "missing-params" => String::new(),
                _ => format!("?mailboxId={mb}&messageId={msg}&receivedAt={SENT}"),
            };
        }
        "control-action" => {
            let (mb, msg) = match label {
                "foreign" => (var("other_mailbox"), var("mb")),
                "bad-target" => (0, var("ma")),
                _ => (var("actor_mailbox"), var("ma")),
            };
            let action_name = match label {
                "always-focus" => "always_focus",
                "never-focus" => "never_focus",
                "vip" => "vip",
                "not-vip" => "not_vip",
                "block" | "conflict" => "block",
                "never-block" => "never_block",
                "report-spam" => "report_spam",
                "report-phishing" => "report_phishing",
                "undo" | "undo-stale" | "undo-no-target" => "undo",
                "bad-action" => "explode",
                _ => "safe",
            };
            let generation = match label {
                "stale" => "9",
                "undo" => "2",
                "undo-stale" => "2",
                _ => "1",
            };
            let operation = match label {
                "undo" | "undo-stale" => TWO,
                "conflict" => TWO,
                _ => ONE,
            };
            let target = if matches!(label, "undo" | "undo-stale") {
                format!(r#","targetOperationId":"{ONE}""#)
            } else if label == "bad-target-operation" {
                r#","targetOperationId":"not-a-uuid""#.to_owned()
            } else {
                String::new()
            };
            req.body = format!(
                r#"{{"mailboxId":"{mb}","messageId":"{msg}","receivedAt":"{SENT}","operationId":"{operation}","action":"{action_name}","expectedGeneration":"{generation}"{target}}}"#
            );
            match label {
                "bad-json" => {
                    req.body = "{nope".into();
                }
                "unknown-field" => {
                    req.body = req.body.replacen('{', r#"{"extra":1,"#, 1);
                }
                "trailing" => {
                    req.body.push_str(" {}");
                }
                _ => {}
            }
            let operation_header = if label == "bad-operation" {
                THREE
            } else {
                operation
            };
            req.headers = vec![("idempotency-key".into(), operation_header.into())];
            if label != "missing-if-match" {
                req.headers
                    .push(("if-match".into(), format!("\"{generation}\"")));
            }
        }
        "trusted-add" => {
            req.body = match label {
                "normalized" => r#"{"sender":"  New@Ok.test "}"#.into(),
                "duplicate" => r#"{"sender":"first@ok.test"}"#.into(),
                "invalid" => r#"{"sender":"not-an-email"}"#.into(),
                "empty-sender" => r#"{"sender":""}"#.into(),
                "invalid-json" => "nope".into(),
                "unicode" => r#"{"sender":"Üser@Ok.test"}"#.into(),
                "display-name" => r#"{"sender":"Bob <Bob@Ok.test>"}"#.into(),
                _ => r#"{"sender":"added@ok.test"}"#.into(),
            };
        }
        "trusted-remove" => {
            let sender = match label {
                "missing" => "nobody@ok.test",
                "invalid" => "bad",
                "uppercase" => "FIRST@OK.TEST",
                "foreign" => "b-trusted@ok.test",
                "encoded" => "first%40ok.test",
                _ => "first@ok.test",
            };
            req.path = pattern.replace("{sender}", sender);
        }
        "external-put" => {
            req.body = match label {
                "enable" => r#"{"enabled":true}"#.into(),
                "missing" => "{}".into(),
                "null" => r#"{"enabled":null}"#.into(),
                "wrong-type" => r#"{"enabled":"yes"}"#.into(),
                "invalid-json" => "{".into(),
                _ => r#"{"enabled":false}"#.into(),
            };
        }
        "report" => {
            let ma = var("ma").to_string();
            let mb = var("mb").to_string();
            req.body = match label {
                "phishing" => format!(r#"{{"emailId":"{ma}","type":"phishing"}}"#),
                "concern" => format!(r#"{{"emailId":"{ma}","type":"concern"}}"#),
                "with-note" => {
                    format!(r#"{{"emailId":"{ma}","type":"spam","note":"looks <bad> & odd"}}"#)
                }
                "foreign" => format!(r#"{{"emailId":"{mb}","type":"spam"}}"#),
                "missing" => r#"{"emailId":"999999999","type":"spam"}"#.to_owned(),
                "bad-type" => format!(r#"{{"emailId":"{ma}","type":"junk"}}"#),
                "empty-id" => r#"{"type":"spam"}"#.to_owned(),
                "bad-id" => r#"{"emailId":"abc","type":"spam"}"#.to_owned(),
                "invalid-json" => "[".to_owned(),
                _ => format!(r#"{{"emailId":"{ma}","type":"spam"}}"#),
            };
        }
        _ => {}
    }
    if label == "ignored-query" && req.query.is_empty() {
        req.query = "?x=1&limit=-1&y=%zz".into();
    }
    req
}

pub async fn snapshot(
    owner: &tokio_postgres::Client,
    a: &Account,
    b: &Account,
    seed: &Seed,
) -> Result<Value, BoxError> {
    let ids = &[a.user, b.user];
    Ok(json!({
        "models":super::rows(owner,"SELECT to_jsonb(m)::text FROM user_spam_model m ORDER BY user_id").await?,
        "enabled":super::rows(owner,"SELECT to_jsonb(enabled)::text FROM feature_toggles WHERE key='feature.ml_spam'").await?,
        "global":super::rows(owner,"SELECT value::text FROM system_config WHERE key='external_sender.enabled'").await?,
        "domain":scoped_rows(owner,"SELECT to_jsonb(c)::text FROM external_sender_config c WHERE domain_id=ANY($1) ORDER BY domain_id",&[a.domain,b.domain]).await?,
        "users":scoped_rows(owner,"SELECT jsonb_build_object('id',id,'email',email,'warning',external_sender_warning,'updated',updated_at)::text FROM users WHERE id=ANY($1) ORDER BY id",ids).await?,
        "senders":scoped_rows(owner,"SELECT to_jsonb(l)::text FROM user_sender_list l WHERE user_id=ANY($1) ORDER BY user_id,list_type,sender",ids).await?,
        "trusted":scoped_rows(owner,"SELECT to_jsonb(t)::text FROM user_image_allow t WHERE user_id=ANY($1) ORDER BY user_id,sender",ids).await?,
        "state":scoped_rows(owner,"SELECT to_jsonb(s)::text FROM sender_control_state s WHERE user_id=ANY($1) ORDER BY user_id",ids).await?,
        "list_operations":scoped_rows(owner,"SELECT to_jsonb(o)::text FROM sender_list_operations o WHERE user_id=ANY($1) ORDER BY operation_id",ids).await?,
        "control_operations":scoped_rows(owner,"SELECT to_jsonb(o)::text FROM sender_control_operations o WHERE user_id=ANY($1) ORDER BY operation_id",ids).await?,
        "outbox":scoped_rows(owner,"SELECT to_jsonb(o)::text FROM sender_feedback_outbox o WHERE user_id=ANY($1) ORDER BY operation_id",ids).await?,
        "focus":scoped_rows(owner,"SELECT to_jsonb(f)::text FROM focus_sender_overrides f WHERE user_id=ANY($1) ORDER BY user_id,sender",ids).await?,
        "vip":scoped_rows(owner,"SELECT to_jsonb(v)::text FROM vip_senders v WHERE user_id=ANY($1) ORDER BY user_id,sender_email",ids).await?,
        "mail":super::quarantine::snapshot(owner,a,b,seed).await?
    }))
}

pub fn expect(case: &Case<'_>, effects: &mut Effects) -> Result<Reply, BoxError> {
    if case.label == "denied" {
        return Ok(case.denied(
            effects,
            if case.action == "dashboard" {
                MAIL_READ
            } else {
                "security.write"
            },
        ));
    }
    if case.label == "ignored-query" {
        return Ok(Reply::problem(400, "invalid URL encoding"));
    }
    let uid = json!(case.a.user);
    match case.action {
        "dashboard" if case.label == "incomplete" => {
            Ok(Reply::at(500, &case.req.path, "database error"))
        }
        "dashboard" => dashboard(case),
        "reset" | "disable" | "enable" => moderate(case, effects),
        "trusted-list" | "trusted-add" | "trusted-remove" => trusted(case, effects),
        "report" => Ok(Reply::problem(
            409,
            "use the message-bound sender control report action",
        )),
        "never-block" => Ok(Reply::problem(
            409,
            "use the message-bound sender control action",
        )),
        "external-put" => {
            let enabled = match case.label {
                "missing" | "null" => return Ok(Reply::problem(400, "enabled is required")),
                "wrong-type" | "invalid-json" => return Ok(Reply::problem(400, "invalid json")),
                "enable" => true,
                _ => false,
            };
            effects.receipt = Some("external_sender.set");
            row_mut(&mut effects.rows["users"], "id", &uid)?["warning"] = json!(enabled);
            Ok(Reply::json(200, json!({"status":"ok"})))
        }
        "senders-get" if case.label == "no-generation" => {
            Ok(Reply::problem(500, "sender list read failed"))
        }
        "control-get" if case.label == "no-generation" => {
            Ok(Reply::problem(500, "sender control read failed"))
        }
        "senders-get" | "senders-put" => lists(case, effects),
        "control-get" | "control-action" => control(case, effects),
        "external-get" => {
            let actor = unique(&case.before["users"], "id", &uid)?;
            let mut body = json!({"userEnabled":actor["warning"].as_bool().unwrap_or(true),"globalEnabled":case.before["global"][0]!=false});
            if matches!(case.label, "domain" | "domain-null-text") {
                let config = unique(&case.before["domain"], "domain_id", &json!(case.a.domain))?;
                body["domainEnabled"] = config["enabled"].clone();
                body["domainWarnColor"] = config["warn_color"].clone();
                if !config["warn_text"].is_null() {
                    body["domainWarnText"] = config["warn_text"].clone();
                }
            }
            Ok(Reply::json(200, body))
        }
        _ => Err(format!("unrecognized spam case {}/{}", case.action, case.label).into()),
    }
}

fn dashboard(case: &Case<'_>) -> Result<Reply, BoxError> {
    let mut top = Vec::new();
    let empty = case.label == "empty";
    if !empty {
        for (user, count, kb, off) in [(case.a.user, 120, 2, false), (case.b.user, 60, 0, true)] {
            let profile = unique(&case.before["users"], "id", &json!(user))?;
            let model = unique(&case.before["models"], "user_id", &json!(user))?;
            top.push(json!({"user_id":user,"email":profile["email"],"sample_count":count,"model_size_kb":kb,
                "disabled":off,"trained_at":stamp(&model["trained_at"])?.strftime("%Y-%m-%d %H:%M").to_string()}));
        }
    }
    let n = if empty { 0 } else { 1 };
    Ok(Reply::json(
        200,
        json!({
            "enabled":case.before["enabled"][0]==true,"total_models":2*n,"total_samples":180*n,"avg_samples":90*n,
            "active_week":n,"disabled_users":n,"total_fp":4*n,"total_fn":3*n,"total_classified":47*n,"fp_rate":if empty {json!(0)}else{json!(4.0/47.0)},
            "top_users":top,"feature_size":1_048_576,"min_samples":50,
            "batch_load_resident_models":0,"batch_load_resident_bytes":0,"batch_load_loads":0,"batch_load_hits":0
        }),
    ))
}

fn moderate(case: &Case<'_>, effects: &mut Effects) -> Result<Reply, BoxError> {
    if matches!(case.label, "negative-id" | "zero-id" | "bad-id") {
        return Ok(Reply::at(400, &case.req.path, "invalid userId"));
    }
    // The worker still records a successful reachability check when the
    // target is out of scope. A foreign-key failure rolls the transaction back.
    if case.label == "missing" && case.action == "disable" {
        return Ok(Reply::at(500, &case.req.path, "database error"));
    }
    let (command, state) = match case.action {
        "reset" => ("spam.model.reset", "reset"),
        "disable" => ("spam.model.disable", "disabled"),
        "enable" => ("spam.model.enable", "enabled"),
        _ => return Err("unknown moderation operation".into()),
    };
    effects.receipt = Some(command);
    if case.label == "unreachable" {
        return Ok(Reply::at(
            403,
            &case.req.path,
            "target user not within your administrative scope",
        ));
    }
    let user = if case.label == "scoped" {
        case.b.user
    } else {
        case.a.user
    };
    let models = &mut effects.rows["models"];
    match (case.action, case.label) {
        ("reset", _) => models
            .as_array_mut()
            .ok_or("missing models")?
            .retain(|r| r["user_id"] != user),
        ("disable", "fresh") => {
            let created = unique(&case.after["models"], "user_id", &json!(user))?;
            *models = json!([{"user_id":user,"model_bytes":"\\x","trained_at":case.generated(&created["trained_at"])?,
                "sample_count":0,"disabled":true,"fp_count":0,"fn_count":0,"classified_count":0}]);
        }
        ("enable", "norow") => {}
        _ => {
            row_mut(models, "user_id", &json!(user))?["disabled"] = json!(case.action == "disable")
        }
    }
    Ok(Reply::json(200, json!({"status":state})))
}

fn trusted(case: &Case<'_>, effects: &mut Effects) -> Result<Reply, BoxError> {
    let user = case.a.user;
    if case.action == "trusted-list" {
        let mut senders = Vec::new();
        for r in rows(&case.before["trusted"])?
            .iter()
            .rev()
            .filter(|r| r["user_id"] == user)
        {
            senders.push(json!({"sender":r["sender"],"createdAt":utc_seconds(&r["created_at"])?}));
        }
        return Ok(Reply::json(200, json!({"senders":senders})));
    }
    if matches!(case.label, "invalid" | "empty-sender") {
        return Ok(Reply::problem(400, "invalid sender address"));
    }
    if case.label == "invalid-json" {
        return Ok(Reply::problem(400, "invalid request body"));
    }
    let table = effects.rows["trusted"]
        .as_array_mut()
        .ok_or("missing trusted senders")?;
    if case.action == "trusted-remove" {
        effects.receipt = Some("trusted_senders.remove");
        if !matches!(case.label, "missing" | "foreign") {
            table.retain(|r| r["user_id"] != user || r["sender"] != "first@ok.test");
        }
        return Ok(Reply::empty(204));
    }
    effects.receipt = Some("trusted_senders.add");
    let sender = match case.label {
        "normalized" => "new@ok.test",
        "duplicate" => "first@ok.test",
        "unicode" => "üser@ok.test",
        "display-name" => "bob <bob@ok.test>",
        _ => "added@ok.test",
    };
    if case.label != "duplicate" && !case.repeat {
        let stored = unique(&case.after["trusted"], "sender", &json!(sender))?;
        table.push(json!({"user_id":user,"sender":sender,"created_at":case.generated(&stored["created_at"])?}));
        table.sort_by(|x, y| {
            (x["user_id"].as_i64(), x["sender"].as_str())
                .cmp(&(y["user_id"].as_i64(), y["sender"].as_str()))
        });
    }
    Ok(Reply::json(200, json!({"sender":sender})))
}

fn sender_problem(case: &Case<'_>, code: &str) -> Reply {
    let (status, detail) = match code {
        "BZ006" => (404, "accountId does not match an existing account"),
        "BZ301" => (400, "invalidArguments"),
        "BZ303" | "BZ304" => (409, "stateMismatch"),
        _ => panic!("unregistered sender problem {code}"),
    };
    Reply::json(
        status,
        crate::common::admin_cases::reducer(status, &case.req.path, code, detail),
    )
    .header("content-language", "en")
}

fn digest(bytes: impl AsRef<[u8]>) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}

fn sender_state(
    case: &Case<'_>,
    effects: &mut Effects,
    generation: i64,
) -> Result<Value, BoxError> {
    let user = json!(case.a.user);
    let stored = unique(&case.after["state"], "user_id", &user)?;
    let time = case.generated(&stored["updated_at"])?;
    let expected = row_mut(&mut effects.rows["state"], "user_id", &user)?;
    if expected["generation"] != generation - 1 {
        return Err("incorrect initial sender generation".into());
    }
    expected["generation"] = json!(generation);
    expected["updated_at"] = time.clone();
    effects.notify(
        "sender_control",
        json!({"user_id":user,"generation":generation}),
    );
    Ok(time)
}

fn lists(case: &Case<'_>, effects: &mut Effects) -> Result<Reply, BoxError> {
    if case.action == "senders-get" {
        let mut body = json!({"generation":"1","safe":[],"blocked":[]});
        if case.label != "flag-on-empty" {
            body["safe"] = json!(["x@ok.test", "y@ok.test"]);
            body["blocked"] = json!(["bad@bad.test"]);
        }
        return Ok(Reply::json(200, body).header("etag", "\"1\""));
    }
    match case.label {
        "invalid-json" => return Ok(Reply::problem(400, "invalid json")),
        "flag-on-missing-headers" => {
            return Ok(Reply::problem(
                428,
                "operationId/Idempotency-Key and expectedGeneration/If-Match are required",
            ))
        }
        "flag-on-invalid" | "flag-on-overlap" => return Ok(sender_problem(case, "BZ301")),
        "flag-on-stale" => return Ok(sender_problem(case, "BZ304")),
        "flag-on-nil-lists" | "flag-on-success" | "flag-on-repeat" => {}
        name => return Err(format!("unknown sender-list case {name}").into()),
    }
    let (safe, blocked): (&[&str], &[&str]) = if case.label == "flag-on-nil-lists" {
        (&[], &[])
    } else {
        (&["w@ok.test", "z@ok.test"], &["q@bad.test"])
    };
    let result = json!({"generation":"2","safe":safe,"blocked":blocked,"operationId":ONE,"replayed":case.repeat});
    effects.receipt = Some("senders.replace.generation");
    if !case.repeat {
        let user = case.a.user;
        let time = sender_state(case, effects, 2)?;
        let records = effects.rows["senders"]
            .as_array_mut()
            .ok_or("missing sender rows")?;
        records.retain(|r| r["user_id"] != user);
        for (kind, senders) in [("safe", safe), ("blocked", blocked)] {
            for sender in senders {
                let row = unique(&case.after["senders"], "sender", &json!(sender))?;
                records.push(json!({"user_id":user,"sender":sender,"list_type":kind,"added_at":case.generated(&row["added_at"])?}));
            }
        }
        sort_senders(records);
        // The operation digest covers the original order and case. Omitted
        // lists are encoded as null, distinct from the normalized empty lists.
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Intent<'a> {
            safe: &'a Value,
            blocked: &'a Value,
            expected_generation: &'a str,
            operation_id: &'a str,
        }
        let input: Value = serde_json::from_str(&case.req.body)?;
        let bytes = serde_json::to_vec(&Intent {
            safe: &input["safe"],
            blocked: &input["blocked"],
            expected_generation: "1",
            operation_id: ONE,
        })?;
        effects.rows["list_operations"] = json!([{"operation_id":ONE,"user_id":user,"generation":2,
            "request_digest":digest(bytes),"result":result,"created_at":time}]);
        effects.audit = Some(json!({
            "user_id":user,"ip":null,"action":"sender_list_replaced","target_type":"user","target_id":user,
            "before_state":null,"after_state":{"generation":2,"safeCount":safe.len(),"blockedCount":blocked.len()},"notes":null
        }));
    }
    Ok(Reply::json(200, result).header("etag", "\"2\""))
}

fn sort_senders(records: &mut [Value]) {
    records.sort_by(|x, y| {
        let key = |r: &Value| {
            (
                r["user_id"].as_i64(),
                r["list_type"].to_string(),
                r["sender"].to_string(),
            )
        };
        key(x).cmp(&key(y))
    });
}

const SENDER: &str = "bulk@ext.test";

fn control(case: &Case<'_>, effects: &mut Effects) -> Result<Reply, BoxError> {
    let malformed = |detail: &str| Ok(Reply::problem(400, detail));
    let action = match case.label {
        "bad-target" | "bad-mailbox" | "missing-params" => return malformed("invalid mailboxId"),
        "bad-message" => return malformed("invalid messageId"),
        "bad-time" => return malformed("invalid receivedAt"),
        "bad-json" | "unknown-field" => return malformed("invalid sender control request"),
        "trailing" => return malformed("sender control request must contain one JSON object"),
        "bad-operation" => return malformed("operationId must exactly match Idempotency-Key"),
        "bad-target-operation" => return malformed("invalid targetOperationId"),
        "missing-if-match" => {
            return Ok(Reply::problem(
                428,
                "expectedGeneration must exactly match If-Match",
            ))
        }
        "bad-action" | "undo-no-target" => return Ok(sender_problem(case, "BZ301")),
        "foreign" | "missing-message" => return Ok(sender_problem(case, "BZ006")),
        "conflict" => return Ok(sender_problem(case, "BZ303")),
        "stale" | "undo-stale" => return Ok(sender_problem(case, "BZ304")),
        "success" | "with-state" if case.action == "control-get" => "read",
        "success" | "repeat" => "safe",
        "always-focus" => "always_focus",
        "never-focus" => "never_focus",
        "vip" => "vip",
        "not-vip" => "not_vip",
        "block" => "block",
        "never-block" => "never_block",
        "report-spam" => "report_spam",
        "report-phishing" => "report_phishing",
        "undo" => "undo",
        other => return Err(format!("unknown sender control case {other}").into()),
    };
    let existing = case.label == "with-state";
    let undo = action == "undo";
    let generation = match action {
        "read" => 1,
        "undo" => 3,
        _ => 2,
    };
    let tag = format!("\"{generation}\"");
    let mut result = json!({
        "sender":SENDER,"senderDigest":digest(SENDER),"generation":generation.to_string(),
        "alwaysFocus":existing||action=="always_focus","neverFocus":action=="never_focus",
        "vip":existing||action=="vip","safe":existing||matches!(action,"safe"|"never_block"),
        "blocked":action=="block"
    });
    if action == "read" {
        return Ok(Reply::json(200, result).header("etag", tag));
    }
    let op = if undo { TWO } else { ONE };
    result["operationId"] = json!(op);
    result["action"] = json!(action);
    result["replayed"] = json!(case.repeat);
    effects.receipt = Some("sender_control.action");
    let reply = Reply::json(200, result.clone()).header("etag", tag);
    if case.repeat {
        return Ok(reply);
    }

    let user = case.a.user;
    let message = case.seed.vars["ma"];
    let message_row = unique(&case.before["mail"]["messages"], "id", &json!(message))?;
    let before =
        json!({"focusOverride":null,"messageFocused":true,"vip":false,"safe":undo,"blocked":false});
    if matches!(action, "always_focus" | "never_focus") {
        focus(case, effects, message_row, action == "always_focus")?;
    }
    let time = sender_state(case, effects, generation)?;
    match action {
        "always_focus" | "never_focus" => {
            effects.notify("sync", json!(format!("mailbox:{}:0:Email", case.a.mailbox)));
        }
        "vip" => {
            let stored = unique(&case.after["vip"], "user_id", &json!(user))?;
            effects.rows["vip"] = json!([{"user_id":user,"sender_email":SENDER,"created_at":case.generated(&stored["created_at"])?}]);
        }
        "safe" | "never_block" | "block" => {
            let row = unique(&case.after["senders"], "sender", &json!(SENDER))?;
            let senders = effects.rows["senders"]
                .as_array_mut()
                .ok_or("sender rows")?;
            let list = if action == "block" { "blocked" } else { "safe" };
            senders.push(json!({"user_id":user,"sender":SENDER,"list_type":list,"added_at":case.generated(&row["added_at"])?}));
            sort_senders(senders);
        }
        "undo" => effects.rows["senders"]
            .as_array_mut()
            .ok_or("sender rows")?
            .retain(|r| r["sender"] != SENDER || r["user_id"] != user),
        "report_spam" | "report_phishing" => {
            let stored = unique(&case.after["outbox"], "operation_id", &json!(op))?;
            let id = new_id(stored, &case.before["outbox"])?;
            let kind = if action == "report_spam" {
                "spam"
            } else {
                "phishing"
            };
            effects.rows["outbox"] = json!([{
                "id":id,"operation_id":op,"user_id":user,"mailbox_id":case.a.mailbox,"message_id":message,
                "received_at":message_row["received_at"],"feedback_kind":kind,"state":"pending",
                "attempts":0,"lease_until":null,"last_error":null,"created_at":time,"completed_at":null
            }]);
        }
        "not_vip" => {}
        _ => return Err("unexpected sender control write".into()),
    }
    // The idempotency digest uses the stored field order, including the
    // empty target ID on every operation except undo.
    #[derive(serde::Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct Intent<'a> {
        #[serde(rename = "MailboxID")]
        mailbox: String,
        #[serde(rename = "MessageID")]
        message: String,
        received_at: &'a str,
        #[serde(rename = "OperationID")]
        op: &'a str,
        action: &'a str,
        expected_generation: String,
        #[serde(rename = "TargetOperationID")]
        target: &'a str,
    }
    let intent = Intent {
        mailbox: case.a.mailbox.to_string(),
        message: message.to_string(),
        received_at: SENT,
        op,
        action,
        expected_generation: (generation - 1).to_string(),
        target: if undo { ONE } else { "" },
    };
    let request_digest = digest(serde_json::to_vec(&intent)?);
    effects.rows["control_operations"].as_array_mut().ok_or("sender operations")?.push(json!({
        "operation_id":op,"user_id":user,"generation":generation,"sender_address":SENDER,
        "sender_digest":digest(SENDER),"action":action,"request_digest":request_digest,"target_operation_id":undo.then_some(ONE),
        "before_state":before,"result":result,"created_at":time
    }));
    effects.audit = Some(json!({
        "user_id":user,"ip":null,"action":format!("sender_control_{action}"),"target_type":"message","target_id":message,
        "before_state":before,"after_state":result,"notes":null
    }));
    Ok(reply)
}

fn focus(
    case: &Case<'_>,
    effects: &mut Effects,
    message: &Value,
    focused: bool,
) -> Result<(), BoxError> {
    let mailbox = case.a.mailbox;
    let user = case.a.user;
    let pref = unique(&case.after["focus"], "user_id", &json!(user))?;
    let time = case.generated(&pref["updated_at"])?;
    effects.rows["focus"] =
        json!([{"user_id":user,"sender":SENDER,"focused":focused,"updated_at":time}]);
    let id = &message["id"];
    let mail = &mut effects.rows["mail"];
    let mb = row_mut(&mut mail["mailboxes"], "id", &json!(mailbox))?;
    let state = increment(mb, "jmap_email_state", 1)?;
    increment(mb, "jmap_tag_state", 1)?;
    let modseq = state + 1;
    row_mut(&mut mail["messages"], "id", id)?["imap_modseq"] = json!(modseq);
    let other = rows(&mail["tags"])?
        .iter()
        .find(|r| r["mailbox_id"] == mailbox && r["name"] == "Other")
        .ok_or("missing Other tag")?["id"]
        .clone();
    for tag_id in [&json!(case.a.inbox), &other] {
        row_mut(&mut mail["tags"], "id", tag_id)?["imap_modseq"] = json!(modseq);
    }
    row_mut(&mut mail["labels"], "message_id", id)?["imap_modseq"] = json!(modseq);
    if !focused {
        let tag = row_mut(&mut mail["tags"], "id", &other)?;
        increment(tag, "total_count", 1)?;
        increment(tag, "unread_count", 1)?;
        increment(tag, "size_bytes", 10)?;
        increment(tag, "jmap_state", 1)?;
        tag["updated_at"] = time.clone();
        let uid = increment(tag, "imap_uid_next", 1)? - 1;
        let labels = mail["labels"].as_array_mut().ok_or("missing labels")?;
        labels.push(json!({
            "message_id":id,"received_at":message["received_at"],"tag_id":other,
            "added_at":time,"added_by":"user","snooze_until":null,"scheduled_at":null,
            "is_primary":false,"imap_uid":uid,"imap_modseq":modseq
        }));
        labels.sort_by_key(|row| (row["message_id"].as_i64(), row["tag_id"].as_i64()));
        let ledger = mail["ledger"].as_array_mut().ok_or("missing ledger")?;
        ledger.push(json!({"tag_id":other,"imap_uid":uid,"message_id":id,"received_at":message["received_at"],
            "active":true,"allocated_at":time,"retired_at":null,"retired_modseq":null}));
        ledger.sort_by_key(|row| (row["tag_id"].as_i64(), row["imap_uid"].as_i64()));
    }
    let changes = mail["journal"]
        .as_array_mut()
        .ok_or("missing change journal")?;
    changes.push(json!({"mailbox_id":mailbox,"datatype":"email","state_seq":state,"entity_id":id,
        "op":"updated","created_at":time,"collection_id":other,"imap_uid":message["imap_uid"],"resource_uid":null}));
    changes.sort_by_key(|r| {
        (
            r["mailbox_id"].as_i64(),
            r["datatype"].to_string(),
            r["state_seq"].as_i64(),
            r["entity_id"].as_i64(),
        )
    });
    effects.notify(
        &format!("tag:{mailbox}"),
        json!({"event":"state_change","tag_id":other,"state":state}),
    );
    Ok(())
}
