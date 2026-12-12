//! Slice `settings-a` (#306): the eleven `/settings/*` routes.
use super::{Req, Seed};
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::fixture::Account;

fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "imap-get" => ("GET", "/settings/imap"),
        "imap-put" => ("PUT", "/settings/imap"),
        "view-get" => ("GET", "/settings/view"),
        "view-put" => ("PUT", "/settings/view"),
        "undo-get" => ("GET", "/settings/undo-send"),
        "undo-put" => ("PUT", "/settings/undo-send"),
        "newsletter-get" => ("GET", "/settings/newsletter-bundles"),
        "newsletter-put" => ("PUT", "/settings/newsletter-bundles"),
        "signature-list" => ("GET", "/settings/signatures-list"),
        "signature-put" => ("PUT", "/settings/signatures"),
        "signature-delete" => ("DELETE", "/settings/signatures/{id}"),
        _ => panic!("unknown settings-a action {action}"),
    }
}

const ACTOR_PREFS: &str = r#"{"defaultView":"list","offlineWindow":"90d","smartMute":true,"extra":{"n":[1,2.5,100],"s":"a<b"},"undoSendDelay":12,"bundleNewsletters":false,"newsletterOptouts":["list-a.test","list-b.test"]}"#;
const OTHER_PREFS: &str = r#"{"defaultView":"other","undoSendDelay":20,"bundleNewsletters":true,"newsletterOptouts":["other.test"]}"#;

/// The actor's `users.view_prefs` text for a label (`None` is SQL NULL).
fn actor_prefs(action: &str, label: &str) -> Option<&'static str> {
    match (action, label) {
        (_, "foreign" | "null-prefs") => None,
        (_, "array") => Some("[1,2]"),
        (_, "jsonnull") => Some("null"),
        ("view-get", "partial") => Some(r#"{"readingPane":"left"}"#),
        ("view-get", "precise") => {
            Some(r#"{"extension":18446744073709551617,"ratio":0.10000000000000000001}"#)
        }
        ("undo-get", "top-fraction") => Some(r#"{"undoSendDelay":9223372036854775807.1}"#),
        ("undo-get", "bottom-fraction") => Some(r#"{"undoSendDelay":-9223372036854775808.1}"#),
        ("undo-get", "max-integer") => Some(r#"{"undoSendDelay":9223372036854775807}"#),
        ("undo-get", "below-minimum") => Some(r#"{"undoSendDelay":-9223372036854775809}"#),
        ("view-get", "numbers") => Some(
            r#"{"undoSendDelay":7.0,"big":1e300,"huge":12345678901234567890,"small":1e-7,"mid":0.000001,"neg":-0.0,"exp":1.5e21}"#,
        ),
        ("view-get", "html") => Some(r#"{"defaultView":"<b>&</b>  é"}"#),
        ("undo-get", "float") => Some(r#"{"undoSendDelay":7.9}"#),
        ("undo-get", "negative") => Some(r#"{"undoSendDelay":-3}"#),
        ("undo-get", "string") => Some(r#"{"undoSendDelay":"x"}"#),
        ("undo-get", "huge") => Some(r#"{"undoSendDelay":1e30}"#),
        ("newsletter-get", "bad-types") => {
            Some(r#"{"bundleNewsletters":"x","newsletterOptouts":[1,"a"]}"#)
        }
        ("newsletter-get", "null-items") => {
            Some(r#"{"bundleNewsletters":true,"newsletterOptouts":["a",null,"<b>"]}"#)
        }
        ("newsletter-get", "null-list") => Some(r#"{"newsletterOptouts":null}"#),
        _ => Some(ACTOR_PREFS),
    }
}

struct Sig {
    key: &'static str,
    mine: bool,
    alias: &'static str,
    html: &'static str,
    text: &'static str,
    default: bool,
    role: &'static str,
    at: &'static str,
}
const SIGS: [Sig; 5] = [
    Sig {
        key: "s1",
        mine: true,
        alias: "work@sig.test",
        html: "<p>Work & co \u{2028}</p>",
        text: "Work <co>",
        default: true,
        role: "new",
        at: "2026-10-01T10:00:01Z",
    },
    Sig {
        key: "s2",
        mine: true,
        alias: "home@sig.test",
        html: "<i>Home</i>",
        text: "Home",
        default: false,
        role: "reply",
        at: "2026-10-01T10:00:02Z",
    },
    Sig {
        key: "s3",
        mine: true,
        alias: "Zed@sig.test",
        html: "",
        text: "",
        default: false,
        role: "none",
        at: "2026-10-01T10:00:03Z",
    },
    Sig {
        key: "o1",
        mine: false,
        alias: "work@sig.test",
        html: "<p>Other work</p>",
        text: "Other",
        default: true,
        role: "both",
        at: "2026-10-01T10:00:04Z",
    },
    Sig {
        key: "o2",
        mine: false,
        alias: "side@sig.test",
        html: "<p>Side</p>",
        text: "Side",
        default: false,
        role: "none",
        at: "2026-10-01T10:00:05Z",
    },
];

pub async fn seed(
    owner: &tokio_postgres::Client,
    a: &Account,
    b: &Account,
    action: &str,
    label: &str,
) -> Result<Seed, BoxError> {
    let mut vars = std::collections::BTreeMap::new();
    // users.view_prefs
    for (user, text) in [
        (a.user, actor_prefs(action, label)),
        (b.user, Some(OTHER_PREFS)),
    ] {
        owner
            .execute(
                "UPDATE users SET view_prefs = $2::text::jsonb WHERE id = $1",
                &[&user, &text],
            )
            .await?;
    }
    // user_imap_settings: the actor has none for `foreign` and `new-row`.
    if !matches!(label, "foreign" | "new-row" | "new-partial") {
        owner
            .execute(
                "INSERT INTO user_imap_settings(user_id,expose_all,show_subscribed_only,exposed_tag_ids,folder_separator,imap_enabled) VALUES($1,TRUE,FALSE,$2,'.',TRUE)",
                &[&a.user, &vec![101_i64, 102]],
            )
            .await?;
    }
    owner
        .execute(
            "INSERT INTO user_imap_settings(user_id,expose_all,show_subscribed_only,exposed_tag_ids,folder_separator,imap_enabled) VALUES($1,FALSE,TRUE,$2,'/',FALSE)",
            &[&b.user, &vec![103_i64]],
        )
        .await?;
    if label == "unreadable-tags" {
        // PostgreSQL accepts a NULL element, but that row cannot be exposed as
        // an array of tag IDs. A failed read must not masquerade as defaults.
        owner.execute("UPDATE user_imap_settings SET exposed_tag_ids=ARRAY[1::bigint,NULL,3] WHERE user_id=$1",&[&a.user]).await?;
    }
    // user_signatures: none for the actor on `foreign`.
    for sig in &SIGS {
        if sig.mine && label == "foreign" {
            continue;
        }
        let user = if sig.mine { a.user } else { b.user };
        let id: i64 = owner
            .query_one(
                "INSERT INTO user_signatures(user_id,alias_email,signature_html,signature_text,is_default,default_for,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7::text::timestamptz,$7::text::timestamptz) RETURNING id",
                &[&user, &sig.alias, &sig.html, &sig.text, &sig.default, &sig.role, &sig.at],
            )
            .await?
            .get(0);
        vars.insert(sig.key, id);
    }
    // 98 fillers on top of the actor's three (and the other's two stay apart): 101 rows
    // would exceed the cap, so `limit` seeds 100 for the actor in total.
    if matches!(label, "limit" | "limit-update") {
        owner
            .execute(
                "INSERT INTO user_signatures(user_id,alias_email,created_at,updated_at) SELECT $1,'fill-'||g||'@sig.test','2026-10-01T09:00:00Z','2026-10-01T09:00:00Z' FROM generate_series(1,97) g",
                &[&a.user],
            )
            .await?;
    }
    if action == "signature-list" {
        // Account for the database collation independently of the HTTP query.
        let upper_first: bool = owner
            .query_one("SELECT 'Zed@sig.test' < 'home@sig.test'", &[])
            .await?
            .get(0);
        vars.insert("upper_first", i64::from(upper_first));
    }
    if label == "insert-refused" {
        // Force the insert to fail after the reducer cleared the old default.
        owner.batch_execute(&format!("ALTER TABLE user_signatures ADD CONSTRAINT settings_reject_alias_{0} CHECK (user_id <> {0} OR alias_email <> 'refuse@sig.test')",a.user)).await?;
    }
    Ok(Seed {
        vars,
        extra_users: vec![],
    })
}

fn long(n: usize) -> String {
    "x".repeat(n)
}

pub fn request(action: &str, label: &str, seed: &Seed) -> Req {
    let (method, pattern) = route(action);
    let var = |k: &str| seed.vars[k];
    let query = if label == "ignored-query" {
        "?limit=-1&x=%zz"
    } else if label == "extra-query" {
        "?limit=-1&x=ignored"
    } else {
        ""
    };
    let imap = |expose: &str, tags: &str, sep: &str| {
        format!(
            r#"{{"exposeAll":{expose},"showSubscribedOnly":true,"exposedTagIds":{tags},"folderSeparator":{sep}}}"#
        )
    };
    let sig = |alias: &str, html: &str, default: &str, role: &str| {
        format!(
            r#"{{"alias_email":{},"signature_html":{},"signature_text":"txt","is_default":{},"default_for":{}}}"#,
            json!(alias),
            json!(html),
            json!(default),
            json!(role)
        )
    };
    let mut path = pattern.to_owned();
    let body = match (action, label) {
        ("imap-put", "bad-json") | ("view-put", "bad-json") | ("undo-put", "bad-json") | ("newsletter-put", "bad-json") | ("signature-put", "bad-json") => "{".to_owned(),
        ("imap-put", "null-entry") => imap("true", "[7,null,9]", "\"/\""),
        ("imap-put", "partial" | "new-partial") => r#"{"exposeAll":true}"#.to_owned(),
        ("imap-put", "wrong-type") => imap("\"yes\"", "[1]", "\"/\""),
        ("imap-put", "null-tags") => imap("true", "null", "\"/\""),
        ("imap-put", "empty-tags") => imap("false", "[]", "\".\""),
        ("imap-put", "fold") => r#"{"EXPOSEALL":true,"ShowSubscribedOnly":false,"EXPOSEDTAGIDS":[7,null,9],"FolderSeparator":"é<&>"}"#.to_owned(),
        ("imap-put", _) => imap("false", "[1,2,3]", "\".\""),
        ("view-put", "array-body") => "[1]".to_owned(),
        ("view-put", "null-body") => "null".to_owned(),
        ("view-put", "bad-window") => r#"{"offlineWindow":5}"#.to_owned(),
        ("view-put", "bad-window-value") => r#"{"offlineWindow":"2d"}"#.to_owned(),
        ("view-put", "empty") => "{}".to_owned(),
        ("view-put", "trailing") => r#"{"readingPane":"left"} trailing junk"#.to_owned(),
        ("view-put", "numbers") => r#"{"a":1e2,"b":1.50,"c":12345678901234567890,"d":1e-7,"e":-0.0,"f":1e300,"g":0.1,"h":[1,2.0,{"i":3e0}]}"#.to_owned(),
        ("view-put", "unicode") => r#"{"defaultView":"<b>&</b>\u2028 é","extension":null}"#.to_owned(),
        ("view-put", "html") => r#"{"offlineWindow":"all","defaultView":"<b>&</b>  é","dup":1,"dup":2,"\ud800":"lone \udc00 x"}"#.to_owned(),
        ("view-put", _) => r#"{"defaultView":"compact","offlineWindow":"7d","nested":{"k":[1,2.50,"<x>"]},"n":1e2,"keep":null}"#.to_owned(),
        ("undo-put", "string") => r#"{"undoSendDelay":"9"}"#.to_owned(),
        ("undo-put", "float") => r#"{"undoSendDelay":7.5}"#.to_owned(),
        ("undo-put", "low") => r#"{"undoSendDelay":1}"#.to_owned(),
        ("undo-put", "high") => r#"{"undoSendDelay":100}"#.to_owned(),
        ("undo-put", "missing") => "{}".to_owned(),
        ("undo-put", "null-body") => "null".to_owned(),
        ("undo-put", "fold") => r#"{"UNDOSENDDELAY":17}"#.to_owned(),
        ("undo-put", _) => r#"{"undoSendDelay":12}"#.to_owned(),
        ("newsletter-put", "wrong-type") => r#"{"bundleNewsletters":"x"}"#.to_owned(),
        ("newsletter-put", "bundle-only") => r#"{"bundleNewsletters":false}"#.to_owned(),
        ("newsletter-put", "lists-only") => r#"{"optedOutLists":["z.test"]}"#.to_owned(),
        ("newsletter-put", "empty-lists") => r#"{"optedOutLists":[]}"#.to_owned(),
        ("newsletter-put", "null-lists") => r#"{"bundleNewsletters":true,"optedOutLists":null}"#.to_owned(),
        ("newsletter-put", "nothing") => "{}".to_owned(),
        ("newsletter-put", "unicode") => r#"{"optedOutLists":["<a>&","\u2028"]}"#.to_owned(),
        ("newsletter-put", "html") => r#"{"optedOutLists":["<a>&"," ",null]}"#.to_owned(),
        ("newsletter-put", _) => r#"{"bundleNewsletters":false,"optedOutLists":["a.test","b.test"]}"#.to_owned(),
        ("signature-put", "bool-default") => r#"{"alias_email":"a@sig.test","is_default":true}"#.to_owned(),
        ("signature-put", "no-alias") => r#"{"signature_text":"x"}"#.to_owned(),
        ("signature-put", "null-body") => "null".to_owned(),
        ("signature-put", "long-alias") => sig(&format!("{}@sig.test", long(312)), "", "false", "none"),
        ("signature-put", "long-html") => {
            sig("big@sig.test", &long(64 * 1024 + 1), "false", "none")
        }
        ("signature-put", "long-text") => {
            format!(r#"{{"alias_email":"big@sig.test","signature_text":"{}"}}"#, long(8 * 1024 + 1))
        }
        ("signature-put", "too-big") => {
            format!(r#"{{"alias_email":"big@sig.test","signature_text":"{}"}}"#, long(129 * 1024))
        }
        ("signature-put", "invalid-default") => sig("a@sig.test", "", "maybe", "none"),
        ("signature-put", "insert-refused") => sig("refuse@sig.test", "", "true", "new"),
        ("signature-put", "bad-default-for") => sig("a@sig.test", "", "false", "sometimes"),
        ("signature-put", "update") => sig("home@sig.test", "<b>updated</b>", "true", "none"),
        ("signature-put", "role-flip") => sig("Zed@sig.test", "<b>z</b>", "false", "new"),
        ("signature-put", "default-both") => sig("work@sig.test", "<b>w</b>", "true", "both"),
        ("signature-put", "foreign") => sig("work@sig.test", "<b>mine</b>", "true", "new"),
        ("signature-put", "limit") => sig("over@sig.test", "", "false", "none"),
        ("signature-put", "limit-update") => sig("work@sig.test", "<b>at cap</b>", "false", "reply"),
        ("signature-put", "empty-role") => r#"{"alias_email":"plain@sig.test","signature_html":"<p>p</p>"}"#.to_owned(),
        ("signature-put", _) => sig("new@sig.test", "<p>New & <b>bold</b></p>", "true", "new"),
        _ => String::new(),
    };
    if action == "signature-delete" {
        let id = match label {
            "bad-id" => "abc".to_owned(),
            "missing" => "999999999".to_owned(),
            "foreign" => var("o1").to_string(),
            "repeat" | "second" => var("s2").to_string(),
            "plus" => format!("+{}", var("s3")),
            _ => var("s1").to_string(),
        };
        path = path.replace("{id}", &id);
    }
    Req {
        method,
        path,
        query: query.into(),
        body: body.into_bytes(),
    }
}

use super::live::{inserted_id, unique, Case, Changes, Reply};
use setjoin_conformance::check;

pub(super) fn imap(case: &Case<'_>, changes: &mut Changes) -> Result<Reply, BoxError> {
    let label = case.label;
    let id = case.actor.user;
    if case.action == "imap-get" {
        if label == "unreadable-tags" {
            return Ok(Reply::Problem(500, "database error"));
        }
        return Ok(Reply::Json(match label {
            "success" | "extra-query" => {
                json!({"exposeAll":true,"showSubscribedOnly":false,"exposedTagIds":[101,102],"folderSeparator":"."})
            }
            "foreign" => {
                json!({"exposeAll":false,"showSubscribedOnly":true,"exposedTagIds":[],"folderSeparator":"/"})
            }
            _ => return Err("unknown IMAP read".into()),
        }));
    }
    let (all, subscribed, tags, sep) = match label {
        "bad-json" | "wrong-type" | "null-entry" | "fold" => {
            return Ok(Reply::Problem(400, "invalid json"))
        }
        "partial" => (true, false, vec![101, 102], "."),
        "new-partial" => (true, true, vec![], "/"),
        "null-tags" => (true, true, vec![101, 102], "/"),
        "empty-tags" => (false, true, vec![], "."),
        "success" | "foreign" | "new-row" | "repeat" => (false, true, vec![1, 2, 3], "."),
        _ => return Err("unknown IMAP write".into()),
    };
    let imap = json!({"user_id":id,"expose_all":all,"show_subscribed_only":subscribed,
                    "exposed_tag_ids":tags,"folder_separator":sep,"imap_enabled":true});
    if matches!(label, "foreign" | "new-row" | "new-partial") {
        changes.rows["imap"]
            .as_array_mut()
            .ok_or("IMAP rows")?
            .insert(0, imap);
    } else {
        *check::row_mut(&mut changes.rows["imap"], "user_id", &json!(id))? = imap;
    }
    Ok(changes.committed("imap.put", Reply::TextOk))
}

pub(super) fn view(case: &Case<'_>, changes: &mut Changes) -> Result<Reply, BoxError> {
    let label = case.label;
    if case.action == "view-get" {
        let mut want = json!({"defaultView":"conversation","readingPane":"right","senderImages":true,
            "extSenderWarning":true,"smartMute":false,"undoSendDelay":5,"offlineWindow":"30d"});
        let saved = match label {
            "success" | "extra-query" => serde_json::from_str(ACTOR_PREFS)?,
            "foreign" | "array" | "jsonnull" => json!({}),
            "partial" => json!({"readingPane":"left"}),
            "precise" => {
                // A Value comparison alone can round both documents through
                // f64. Read the exact public numbers before checking all keys.
                let fields: std::collections::BTreeMap<String, &serde_json::value::RawValue> =
                    serde_json::from_slice(case.raw)?;
                if fields["extension"].get() != "18446744073709551617"
                    || fields["ratio"].get() != "0.10000000000000000001"
                {
                    return Err("preference extension lost numeric precision".into());
                }
                serde_json::from_str(
                    r#"{"extension":18446744073709551617,"ratio":0.10000000000000000001}"#,
                )?
            }
            "numbers" => json!({"undoSendDelay":7.0,"big":1e300,"huge":12345678901234567890_u64,
                "small":1e-7,"mid":0.000001,"neg":0.0,"exp":1.5e21}),
            "html" => json!({"defaultView":"<b>&</b>\u{2028} é"}),
            _ => return Err("unknown view read".into()),
        };
        want.as_object_mut()
            .unwrap()
            .extend(saved.as_object().unwrap().clone());
        return Ok(Reply::Json(want));
    }
    let doc = match label {
        "bad-json" | "array-body" | "trailing" | "html" => {
            return Ok(Reply::Problem(400, "invalid json"))
        }
        "bad-window" | "bad-window-value" => {
            return Ok(Reply::Problem(400, "invalid offlineWindow"))
        }
        "null-body" => Value::Null,
        "empty" => json!({}),
        "unicode" => json!({"defaultView":"<b>&</b>\u{2028} é","extension":null}),
        "numbers" => json!({"a":100,"b":1.5,"c":12345678901234567890_u64,"d":1e-7,
            "e":0.0,"f":1e300,"g":0.1,"h":[1,2.0,{"i":3}]}),
        "success" | "foreign" | "repeat" => json!({"defaultView":"compact","offlineWindow":"7d",
            "nested":{"k":[1,2.5,"<x>"]},"n":100,"keep":null}),
        _ => return Err("unknown view write".into()),
    };
    let actor = check::row_mut(&mut changes.rows["users"], "id", &json!(case.actor.user))?;
    actor["view_prefs"] = doc;
    actor["view_is_sql_null"] = json!(false);
    Ok(changes.committed("view.put", Reply::TextOk))
}

pub(super) fn undo(case: &Case<'_>, changes: &mut Changes) -> Result<Reply, BoxError> {
    let label = case.label;
    let delay = if case.action == "undo-get" {
        match label {
            "success" | "extra-query" => 12,
            "max-integer" | "top-fraction" => i64::MAX,
            "foreign" | "string" | "huge" | "array" | "below-minimum" | "bottom-fraction" => 5,
            "float" => 7,
            "negative" => -3,
            _ => return Err("unknown delay read".into()),
        }
    } else {
        let value = match label {
            "bad-json" | "string" | "float" | "missing" | "null-body" | "fold" => {
                return Ok(Reply::Problem(400, "invalid json"))
            }
            "low" => 5,
            "high" => 30,
            "success" | "repeat" | "foreign" | "array" | "null-prefs" => 12,
            _ => return Err("unknown delay write".into()),
        };
        let actor = check::row_mut(&mut changes.rows["users"], "id", &json!(case.actor.user))?;
        if matches!(label, "foreign" | "null-prefs" | "array") {
            actor["view_prefs"] = json!({});
        }
        actor["view_prefs"]["undoSendDelay"] = json!(value);
        actor["view_is_sql_null"] = json!(false);
        changes.receipt = Some("undo.put");
        value
    };
    Ok(Reply::Json(json!({"undoSendDelay":delay})))
}

pub(super) fn newsletters(case: &Case<'_>, changes: &mut Changes) -> Result<Reply, BoxError> {
    let label = case.label;
    if case.action == "newsletter-get" {
        let (bundle, lists) = match label {
            "success" | "extra-query" => (false, vec!["list-a.test", "list-b.test"]),
            "null-items" => (true, vec!["a", "", "<b>"]),
            "foreign" | "array" | "bad-types" | "null-list" => (true, vec![]),
            _ => return Err("unknown newsletter read".into()),
        };
        return Ok(Reply::Json(
            json!({"bundleNewsletters":bundle,"optedOutLists":lists}),
        ));
    }
    let patch = match label {
        "bad-json" | "wrong-type" | "html" => return Ok(Reply::Problem(400, "invalid json")),
        "nothing" => json!({}),
        "bundle-only" => json!({"bundleNewsletters":false}),
        "lists-only" => json!({"newsletterOptouts":["z.test"]}),
        "empty-lists" => json!({"newsletterOptouts":[]}),
        "null-lists" => json!({"bundleNewsletters":true}),
        "unicode" => json!({"newsletterOptouts":["<a>&","\u{2028}"]}),
        "success" | "foreign" | "repeat" | "null-prefs" | "array" => {
            json!({"bundleNewsletters":false,"newsletterOptouts":["a.test","b.test"]})
        }
        _ => return Err("unknown newsletter write".into()),
    };
    let actor = check::row_mut(&mut changes.rows["users"], "id", &json!(case.actor.user))?;
    match label {
        "foreign" | "null-prefs" => actor["view_prefs"] = patch,
        "array" => actor["view_prefs"] = json!([1, 2, patch]),
        _ => actor["view_prefs"]
            .as_object_mut()
            .ok_or("actor preferences")?
            .extend(patch.as_object().unwrap().clone()),
    }
    actor["view_is_sql_null"] = json!(false);
    Ok(changes.committed("newsletter.put", Reply::TextOk))
}

pub(super) fn signatures(case: &Case<'_>, changes: &mut Changes) -> Result<Reply, BoxError> {
    let label = case.label;
    let vars = &case.seed.vars;
    let id = case.actor.user;
    match case.action {
        "signature-list" => {
            if label == "foreign" {
                return Ok(Reply::Json(json!([])));
            }
            if !matches!(label, "success" | "extra-query") {
                return Err("unknown signature read".into());
            }
            let order = if vars["upper_first"] == 1 {
                [2, 1, 0]
            } else {
                [1, 0, 2]
            };
            let signatures = order.map(|i| {
                let sig = &SIGS[i];
                json!({"id":vars[sig.key],"alias_email":sig.alias,"signature_html":sig.html,
                    "signature_text":sig.text,"is_default":sig.default,"default_for":sig.role,
                    "created_at":sig.at,"updated_at":sig.at})
            });
            Ok(Reply::Json(json!(signatures)))
        }
        "signature-delete" => {
            let key = match label {
                "bad-id" => return Ok(Reply::Problem(400, "invalid signature id")),
                "foreign" | "missing" => None,
                "repeat" if case.second => None,
                "repeat" => Some("s2"),
                "plus" => Some("s3"),
                "success" => Some("s1"),
                _ => return Err("unknown signature deletion".into()),
            };
            let reply = if let Some(k) = key {
                let rows = changes.rows["signatures"]
                    .as_array_mut()
                    .ok_or("signature rows")?;
                let index = rows
                    .iter()
                    .position(|r| r["user_id"] == id && r["id"] == vars[k])
                    .ok_or("missing signature")?;
                rows.remove(index);
                Reply::Deleted
            } else {
                Reply::Problem(404, "signature not found")
            };
            Ok(changes.committed("signature.delete", reply))
        }
        "signature-put" => put_signature(case, changes),
        _ => Err("unknown signature action".into()),
    }
}

fn put_signature(case: &Case<'_>, changes: &mut Changes) -> Result<Reply, BoxError> {
    let id = case.actor.user;
    let label = case.label;
    // Each line describes the final default on the target, including the
    // existing default kept by a false update at the signature cap.
    let (alias, html, text, default, role) = match label {
        "bad-json" | "null-body" | "too-big" | "invalid-default" => {
            return Ok(Reply::Problem(400, "invalid json"))
        }
        "no-alias" => return Ok(Reply::Problem(400, "alias_email is required")),
        "long-alias" => return Ok(Reply::Problem(400, "alias_email is too long")),
        "long-html" => return Ok(Reply::Problem(400, "signature_html is too long")),
        "long-text" => return Ok(Reply::Problem(400, "signature_text is too long")),
        "bad-default-for" => return Ok(Reply::Problem(400, "invalid default_for")),
        "limit" => return Ok(Reply::Problem(400, "signature limit reached")),
        "insert-refused" => return Ok(Reply::Problem(500, "database error")),
        "bool-default" => ("a@sig.test", "", "", true, "none"),
        "foreign" => ("work@sig.test", "<b>mine</b>", "txt", true, "new"),
        "update" => ("home@sig.test", "<b>updated</b>", "txt", true, "none"),
        "role-flip" => ("Zed@sig.test", "<b>z</b>", "txt", false, "new"),
        "default-both" => ("work@sig.test", "<b>w</b>", "txt", true, "both"),
        "empty-role" => ("plain@sig.test", "<p>p</p>", "", false, "none"),
        "limit-update" => ("work@sig.test", "<b>at cap</b>", "txt", true, "reply"),
        "success" | "repeat" => (
            "new@sig.test",
            "<p>New & <b>bold</b></p>",
            "txt",
            true,
            "new",
        ),
        _ => return Err("unknown signature update".into()),
    };
    let target = unique(&case.after["signatures"], |r| {
        r["user_id"] == id && r["alias_email"] == alias
    })?;
    let at = case.generated(&target["updated_at"])?;
    let before = &mut changes.rows["signatures"];
    let is_insert = !case.second
        && matches!(
            label,
            "bool-default" | "foreign" | "empty-role" | "success" | "repeat"
        );
    let (sig_id, created) = if is_insert {
        (inserted_id(before, target)?, at.clone())
    } else {
        let old = unique(before, |r| r["user_id"] == id && r["alias_email"] == alias)?;
        (
            old["id"].as_i64().ok_or("signature id")?,
            old["created_at"].clone(),
        )
    };
    let signatures = before.as_array_mut().ok_or("signature rows")?;
    for row in signatures
        .iter_mut()
        .filter(|r| r["user_id"] == id && r["id"] != sig_id)
    {
        if default {
            row["is_default"] = json!(false);
        }
        if role != "none" {
            row["updated_at"] = at.clone();
        }
        if matches!(label, "success" | "repeat" | "role-flip")
            && row["alias_email"] == "work@sig.test"
            || matches!(label, "default-both" | "limit-update")
                && row["alias_email"] == "home@sig.test"
        {
            row["default_for"] = json!("none");
        }
    }
    let wanted = json!({"id":sig_id,"user_id":id,"alias_email":alias,
        "signature_html":html,"signature_text":text,"is_default":default,"default_for":role,
        "created_at":created,"updated_at":at});
    if is_insert {
        signatures.push(wanted);
    } else {
        *check::row_mut(before, "id", &json!(sig_id))? = wanted;
    }
    Ok(changes.committed("signature.put", Reply::TextOk))
}
