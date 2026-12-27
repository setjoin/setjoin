//! Slice `settings-b` (#307): notification preferences, VIP senders, automatic replies and
//! approval delegation (GET and PUT each) plus `PUT /user/offline/sync-preferences`.
use super::{Req, Seed};
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::fixture::Account;

fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "notif-get" => ("GET", "/user/notification-preferences"),
        "notif-put" => ("PUT", "/user/notification-preferences"),
        "vip-get" => ("GET", "/user/vip-senders"),
        "vip-put" => ("PUT", "/user/vip-senders"),
        "vacation-get" => ("GET", "/user/automatic-replies"),
        "vacation-put" => ("PUT", "/user/automatic-replies"),
        "delegation-get" => ("GET", "/user/approval-delegation"),
        "delegation-put" => ("PUT", "/user/approval-delegation"),
        "sync-put" => ("PUT", "/user/offline/sync-preferences"),
        _ => panic!("unknown settings-b action {action}"),
    }
}

const G1: &str = "11111111-1111-4111-8111-111111111111";
const G2: &str = "22222222-2222-4222-8222-222222222222";

pub async fn seed(
    owner: &tokio_postgres::Client,
    a: &Account,
    b: &Account,
    action: &str,
    label: &str,
) -> Result<Seed, BoxError> {
    let mut vars = std::collections::BTreeMap::new();
    let mut extra_users = vec![];
    let foreign = label == "foreign";
    // ---- notification preferences ----
    let insert = "INSERT INTO user_notification_prefs(user_id,device_fingerprint,push_enabled,push_sound,stop_push_when_desktop_online,dnd_start,dnd_end,dnd_days,mail_notifications,calendar_reminders,task_reminders,read_receipt_policy,chat_notifications,created_at,updated_at) VALUES($1,$2::text::uuid,$3,$4,$5,$6::text::time,$7::text::time,$8,$9,$10,$11,$12,$13,'2026-10-01T10:00:00Z','2026-10-01T10:00:00Z')";
    for (user, mine) in [(a.user, true), (b.user, false)] {
        if mine && foreign {
            continue;
        }
        let none: Option<&str> = None;
        owner
            .execute(
                insert,
                &[
                    &user, &none, &true, &"default", &false, &none, &none, &127_i16, &"all", &true,
                    &true, &"ask", &"all",
                ],
            )
            .await?;
        owner
            .execute(
                insert,
                &[
                    &user,
                    &Some(G1),
                    &true,
                    &"chime",
                    &true,
                    &Some("22:00"),
                    &Some("07:30:15"),
                    &62_i16,
                    &"important",
                    &false,
                    &true,
                    &"always",
                    &"mentions",
                ],
            )
            .await?;
    }
    if label == "policy-preserve" {
        owner.execute("UPDATE user_notification_prefs SET read_receipt_policy='always',chat_notifications='mentions' WHERE user_id=$1 AND device_fingerprint IS NULL",&[&a.user]).await?;
    }
    if label == "null-cols" {
        owner
            .execute(
                "INSERT INTO user_notification_prefs(user_id,device_fingerprint,push_enabled,push_sound,created_at,updated_at) VALUES($1,$2::text::uuid,NULL,NULL,'2026-10-01T10:00:00Z','2026-10-01T10:00:00Z')",
                &[&a.user, &G2],
            )
            .await?;
    }
    // ---- VIP senders ----
    let vip = "INSERT INTO vip_senders(user_id,sender_email,created_at) VALUES($1,$2,$3::text::timestamptz)";
    if !foreign && label != "empty-list" {
        owner
            .execute(vip, &[&a.user, &"zed@vip.test", &"2026-10-01T10:00:01Z"])
            .await?;
        owner
            .execute(vip, &[&a.user, &"amy@vip.test", &"2026-10-01T10:00:02Z"])
            .await?;
    }
    owner
        .execute(vip, &[&b.user, &"amy@vip.test", &"2026-10-01T10:00:03Z"])
        .await?;
    owner
        .execute(vip, &[&b.user, &"other@vip.test", &"2026-10-01T10:00:04Z"])
        .await?;
    // ---- automatic replies ----
    let vac = "INSERT INTO vacation_settings(mailbox_id,enabled,subject,body_text,body_html,body_external,body_external_html,start_date,end_date,external_audience,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8::text::date,$9::text::date,$10,'2026-10-01T10:00:00Z')";
    if !foreign {
        let html: Option<&str> = if label == "null-html" {
            None
        } else {
            Some("<p>Back & soon</p>")
        };
        let (start, end): (Option<&str>, Option<&str>) = if label == "no-dates" {
            (None, None)
        } else {
            (Some("2026-10-05"), Some("2026-10-12"))
        };
        owner
            .execute(
                vac,
                &[
                    &a.mailbox,
                    &true,
                    &"Away <now>",
                    &"Back soon",
                    &html,
                    &html.map(|_| "External text"),
                    &html.map(|_| "<i>ext</i>"),
                    &start,
                    &end,
                    &"contacts",
                ],
            )
            .await?;
    }
    owner
        .execute(
            vac,
            &[
                &b.mailbox,
                &true,
                &"Other away",
                &"Other body",
                &Some("<p>o</p>"),
                &None::<&str>,
                &None::<&str>,
                &Some("2026-10-06"),
                &Some("2026-10-09"),
                &"all",
            ],
        )
        .await?;
    // ---- approval delegation ----
    let delegate: i64 = owner
        .query_one(
            "INSERT INTO users (username, domain_id, email, display_name, password_hash) \
             SELECT 'delegate@'||d.name, d.id, 'delegate@'||d.name, 'Delegate <C>', 'x' FROM domains d WHERE d.id=$1 RETURNING id",
            &[&a.domain],
        )
        .await?
        .get(0);
    extra_users.push(delegate);
    vars.insert("delegate", delegate);
    vars.insert("actor", a.user);
    vars.insert("other", b.user);
    if !foreign {
        owner
            .execute(
                "INSERT INTO approval_delegations(delegator_user_id,delegate_user_id,starts_at,ends_at,created_at) VALUES($1,$2,'2026-10-05T09:00:00Z','2026-10-12T17:30:00Z','2026-10-01T10:00:00Z')",
                &[&a.user, &delegate],
            )
            .await?;
    }
    owner
        .execute(
            "INSERT INTO approval_delegations(delegator_user_id,delegate_user_id,starts_at,ends_at,created_at) VALUES($1,$2,'2026-10-06T09:00:00Z','2026-10-08T17:30:00Z','2026-10-01T10:00:00Z')",
            &[&b.user, &delegate],
        )
        .await?;
    if action == "sync-put" {
        for (user, fp, mine) in [(a.user, ACTOR_DEVICE, true), (b.user, OTHER_DEVICE, false)] {
            if mine && matches!(label, "foreign" | "unregistered") {
                continue;
            }
            let device: i64 = owner.query_one("INSERT INTO user_devices(user_id,device_name,platform,fingerprint_hash,offline_approval,offline_opt_in,offline_window_days,background_sync_enabled,automatic_network_pref,attachment_prefetch_pref) VALUES($1,$2,'desktop',sha256(convert_to($3,'UTF8')),'approved',TRUE,7,TRUE,'unmetered','never') RETURNING id", &[&user, &"settings2 device", &fp]).await?.get(0);
            if mine {
                vars.insert("device", device);
            }
        }
        if label != "no-policy" {
            let policy_id: i64 = owner
                .query_one(
                    "INSERT INTO offline_policies(name,scope_type,scope_id,enabled,max_offline_days,require_approval,priority,background_sync_allowed,automatic_network_max,attachment_prefetch_max) VALUES('settings2-user','user',$1,TRUE,14,FALSE,5,TRUE,'any','always') RETURNING id",
                    &[&a.user],
                )
                .await?
                .get(0);
            vars.insert("policy", policy_id);
        }
    }
    Ok(Seed { vars, extra_users })
}

const ACTOR_DEVICE: &str = "gofree-settings2-actor-device";
const OTHER_DEVICE: &str = "gofree-settings2-other-device";

/// Sync writes bind to the device selected by the test fixture.
pub fn token(action: &str, label: &str, user: i64) -> String {
    if action != "sync-put" || label == "no-device-claim" {
        return crate::common::recovery_token(user);
    }
    let fp = match label {
        "foreign" => OTHER_DEVICE,
        "unregistered" => "gofree-settings2-unknown-device",
        _ => ACTOR_DEVICE,
    };
    crate::common::recovery_token_with(
        user,
        json!({"device":{"id":fp,"platform":"desktop","trust_tier":"trusted","compliance_status":"ok","wipe_requested":false}}),
    )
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
    let prefs = |extra: &str| {
        format!(
            r#"{{"push_enabled":false,"push_sound":"ping","stop_push_when_desktop_online":true,"dnd_start":"21:30","dnd_end":"06:45","dnd_days":31,"mail_notifications":"off","calendar_reminders":false,"task_reminders":false,"read_receipt_policy":"never","chat_notifications":"off"{extra}}}"#
        )
    };
    let notif = |fp: &str, p: &str| format!(r#"{{"device_fingerprint":{fp},"preferences":{p}}}"#);
    let global = prefs("");
    let body = match (action, label) {
        (_, "bad-json") => "{".to_owned(),
        (_, "array-body") => "[1]".to_owned(),
        ("notif-put", "bad-wrapper")=>notif(&format!("\"({G2})\""),&global),
        ("notif-put", "invalid-close")=>notif(&format!("\"{{{G2})\""),&global),
        ("notif-put", "bad-policy-value")=>notif("null",&global.replace("never","sometimes")),
        ("notif-put", "bad-chat-value")=>notif("null",&global.replace(r#""chat_notifications":"off""#,r#""chat_notifications":"loud""#)),
        ("notif-put", "bad-dnd-value")=>notif("null",&global.replace("21:30","25:99")),
        ("notif-put", "overflow-value")=>notif("null",&global.replace(":31",":70000")),
        ("notif-put", "bad-mail-value")=>notif("null",&global.replace(r#""mail_notifications":"off""#,r#""mail_notifications":"sometimes""#)),
        ("notif-put", "unknown")=>notif("null",&prefs(r#","unknown":true"#)),
        ("notif-put", "nested-array")=>notif("null",r#"[false,"ping",true,"21:30","06:45",31,"off",false,false,"never","off"]"#),
        ("notif-put", "wrong-type") => notif("null", r#"{"push_enabled":"yes"}"#),
        ("notif-put", "bad-fp") => notif(r#""not-a-uuid""#, &global),
        ("notif-put", "fp-short") => notif(r#""1111""#, &global),
        ("notif-put", "fp-empty") => notif(r#""""#, &global),
        ("notif-put", "fp-int") => notif("5", &global),
        ("notif-put", "device") => notif(&format!("\"{G2}\""), &global),
        ("notif-put", "device-update") => notif(&format!("\"{G1}\""), &global),
        ("notif-put", "fp-upper") => notif(&format!("\"{}\"", G1.replace('1', "A").replace('4', "B")), &global),
        ("notif-put", "fp-urn") => notif(&format!("\"urn:uuid:{G2}\""), &global),
        ("notif-put", "fp-braces") => notif(&format!("\"{{{G2}}}\""), &global),
        ("notif-put", "fp-plain") => notif(&format!("\"{}\"", G2.replace('-', "")), &global),
        ("notif-put", "bad-policy") => notif("null", &prefs(r#","read_receipt_policy":"sometimes""#)),
        ("notif-put", "bad-chat") => notif("null", &prefs(r#","chat_notifications":"loud""#)),
        ("notif-put", "policy-keep" | "policy-preserve") => notif("null", r#"{"push_enabled":true,"push_sound":"default","dnd_days":127,"mail_notifications":"all","calendar_reminders":true,"task_reminders":true}"#),
        ("notif-put", "bad-dnd") => notif("null", &prefs(r#","dnd_start":"25:99""#)),
        ("notif-put", "dnd-days-overflow") => notif("null", &prefs(r#","dnd_days":70000"#)),
        ("notif-put", "bad-mail") => notif("null", &prefs(r#","mail_notifications":"sometimes""#)),
        ("notif-put", "null-body") => "null".to_owned(),
        ("notif-put", "no-dnd") => notif("null", r#"{"push_enabled":true,"push_sound":"s","dnd_days":3,"mail_notifications":"all","calendar_reminders":true,"task_reminders":true,"dnd_start":null}"#),
        ("notif-put", "fold") => notif("null", r#"{"PUSH_ENABLED":true,"Push_Sound":"<b>","DND_DAYS":9,"MAIL_NOTIFICATIONS":"important","unknown":[1,2],"calendar_reminders":null}"#),
        ("notif-put", "trailing") => format!("{} trailing", notif("null", &global)),
        ("notif-put", _) => notif("null", &global),
        ("vip-put", "extra-field") => r#"{"email":"new@vip.test","vip":true,"unknown":false}"#.to_owned(),
        ("vip-put", "empty") => r#"{"email":"","vip":true}"#.to_owned(),
        ("vip-put", "blank") => "{\"email\":\"  \\t \",\"vip\":true}".to_owned(),
        ("vip-put", "nbsp") => "{\"email\":\"\\u00a0\\u3000\",\"vip\":true}".to_owned(),
        ("vip-put", "wrong-type") => r#"{"email":"x@vip.test","vip":"yes"}"#.to_owned(),
        ("vip-put", "off" | "repeat") => r#"{"email":"zed@vip.test","vip":false}"#.to_owned(),
        ("vip-put", "off-missing") => r#"{"email":"nobody@vip.test","vip":false}"#.to_owned(),
        ("vip-put", "missing-vip") => r#"{"email":"zed@vip.test"}"#.to_owned(),
        ("vip-put", "shared") => r#"{"email":"amy@vip.test","vip":false}"#.to_owned(),
        ("vip-put", "case") => "{\"email\":\"  New.User@VIP.Test \\u00a0\",\"vip\":true}".to_owned(),
        ("vip-put", "unicode") => r#"{"email":"ÄÖ@vip.test","vip":true}"#.to_owned(),
        ("vip-put", "existing") => r#"{"email":"AMY@vip.test","vip":true}"#.to_owned(),
        ("vip-put", "fold") => r#"{"EMAIL":"fold@vip.test","VIP":true}"#.to_owned(),
        ("vip-put", _) => r#"{"email":"new@vip.test","vip":true}"#.to_owned(),
        ("vacation-put", "missing-enabled")=>r#"{"subject":"Still away"}"#.to_owned(),
        ("vacation-put", "bad-audience") => r#"{"external_audience":"everyone"}"#.to_owned(),
        ("vacation-put", "empty-audience") => r#"{"enabled":true,"subject":"S","external_audience":""}"#.to_owned(),
        ("vacation-put", "bad-order") => r#"{"enabled":true,"subject":"S","start_date":"2026-10-12","end_date":"2026-10-05"}"#.to_owned(),
        ("vacation-put", "bad-date") => r#"{"enabled":true,"subject":"S","start_date":"someday"}"#.to_owned(),
        ("vacation-put", "empty-date") => r#"{"enabled":true,"subject":"S","start_date":""}"#.to_owned(),
        ("vacation-put", "wrong-type") => r#"{"enabled":"yes"}"#.to_owned(),
        ("vacation-put", "null-body") => "null".to_owned(),
        ("vacation-put", "disable") => r#"{"enabled":false,"subject":"Back","body_internal":"in","external_audience":"none"}"#.to_owned(),
        ("vacation-put", "clear-dates") => r#"{"enabled":true,"subject":"S","start_date":null,"end_date":null}"#.to_owned(),
        ("vacation-put", "loose-date") => r#"{"enabled":true,"subject":"S","start_date":"Oct 7 2026","end_date":"2026-10-09 23:00"}"#.to_owned(),
        ("vacation-put", "html") => r#"{"enabled":true,"subject":"<S> & é","body_internal":"in <b>","body_internal_html":"<p>in</p>","body_external":"ex","body_external_html":"<p>ex</p>","external_audience":"all"}"#.to_owned(),
        ("vacation-put", "fold") => r#"{"ENABLED":true,"Subject":"Folded","BODY_INTERNAL":"b","unknown":{"a":1}}"#.to_owned(),
        ("vacation-put", "nul") => "{\"enabled\":true,\"subject\":\"a\\u0000b\"}".to_owned(),
        ("vacation-put", "long") => format!(r#"{{"enabled":true,"subject":"S","body_internal":"{}"}}"#, long(200_000)),
        ("vacation-put", _) => r#"{"enabled":true,"subject":"Out until Monday","body_internal":"Inside text","body_internal_html":"<p>Inside</p>","body_external":"Outside text","body_external_html":"<p>Outside</p>","start_date":"2026-11-02","end_date":"2026-11-09","external_audience":"contacts"}"#.to_owned(),
        ("sync-put", _) => {
            let ok = r#"{"optIn":true,"windowDays":10,"backgroundSyncEnabled":false,"automaticNetwork":"unmetered","attachmentPrefetch":"never"}"#;
            match label {
                "bad-json" => "{".into(),
                "array-body" => "[1]".into(),
                "empty-body" => String::new(),
                "scheduling-only" => r#"{"backgroundSyncEnabled":false,"automaticNetwork":"any","attachmentPrefetch":"always"}"#.into(),
                "switch-only" => r#"{"optIn":false}"#.into(),
                "null-window" => r#"{"optIn":true,"windowDays":null}"#.into(),
                "null-background" => ok.replace("false","null"),
                "no-background" => ok.replace(r#""backgroundSyncEnabled":false,"#,""),
                "at-limit" => format!("{ok:4096}"),
                "over-limit" => format!("{ok:4097}"),
                "unknown-field" => r#"{"optIn":true,"windowDays":1,"backgroundSyncEnabled":true,"automaticNetwork":"any","attachmentPrefetch":"always","extra":1}"#.into(),
                "trailing" => format!("{ok} {{}}"),
                "negative-window" => r#"{"optIn":true,"windowDays":-1,"backgroundSyncEnabled":true,"automaticNetwork":"any","attachmentPrefetch":"always"}"#.into(),
                "bad-network" => r#"{"optIn":true,"windowDays":1,"backgroundSyncEnabled":true,"automaticNetwork":"wifi","attachmentPrefetch":"always"}"#.into(),
                "bad-prefetch" => r#"{"optIn":true,"windowDays":1,"backgroundSyncEnabled":true,"automaticNetwork":"any","attachmentPrefetch":"sometimes"}"#.into(),
                "wrong-type" => r#"{"optIn":"yes","windowDays":1,"automaticNetwork":"any","attachmentPrefetch":"always"}"#.into(),
                "float-window" => r#"{"optIn":true,"windowDays":1.5,"automaticNetwork":"any","attachmentPrefetch":"always"}"#.into(),
                "missing" => r#"{"optIn":true}"#.into(),
                "too-big" => format!(r#"{{"optIn":true,"windowDays":1,"automaticNetwork":"any","attachmentPrefetch":"always","pad":"{}"}}"#, long(5000)),
                "clamp" => r#"{"optIn":true,"windowDays":100,"backgroundSyncEnabled":true,"automaticNetwork":"any","attachmentPrefetch":"always"}"#.into(),
                "int-overflow" => r#"{"optIn":true,"windowDays":3000000000,"backgroundSyncEnabled":true,"automaticNetwork":"any","attachmentPrefetch":"always"}"#.into(),
                "opt-out" => r#"{"optIn":false,"windowDays":0,"backgroundSyncEnabled":false,"automaticNetwork":"never","attachmentPrefetch":"never"}"#.into(),
                "fold" => r#"{"OPTIN":true,"WindowDays":3,"BACKGROUNDSYNCENABLED":true,"AutomaticNetwork":"any","attachmentprefetch":"unmetered","windowDays":null}"#.into(),
                "null-body" => "null".into(),
                _ => ok.to_owned(),
            }
        }
        ("delegation-put", "webmail") => format!(r#"{{"enabled":true,"delegate_user_id":{},"delegate_name":"","delegate_email":"","starts_at":"2026-11-02T09:00","ends_at":"2026-11-09T17:30"}}"#,var("delegate")),
        ("delegation-put", "missing-enabled") => r#"{"delegate_user_id":0}"#.to_owned(),
        ("delegation-put", label) => {
            let times = r#""starts_at":"2026-11-02T09:00","ends_at":"2026-11-09T17:30""#;
            let d = |id: String| format!(r#"{{"enabled":true,"delegate_user_id":{id},{times}}}"#);
            match label {
                "self" => d(var("actor").to_string()),
                "cross-domain" => d(var("other").to_string()),
                "missing-user" => d("999999999".into()),
                "bad-range" => {
                    format!(r#"{{"enabled":true,"delegate_user_id":{},"starts_at":"2026-11-09T09:00","ends_at":"2026-11-02T09:00"}}"#, var("delegate"))
                }
                "equal-range" => {
                    format!(r#"{{"enabled":true,"delegate_user_id":{},"starts_at":"2026-11-09T09:00","ends_at":"2026-11-09T09:00"}}"#, var("delegate"))
                }
                "no-times" => {
                    format!(r#"{{"enabled":true,"delegate_user_id":{}}}"#, var("delegate"))
                }
                "bad-time" => {
                    format!(r#"{{"enabled":true,"delegate_user_id":{},"starts_at":"soon","ends_at":"2026-11-09T09:00"}}"#, var("delegate"))
                }
                "offset" => {
                    format!(r#"{{"enabled":true,"delegate_user_id":{},"starts_at":"2026-11-02T09:00:00+02:00","ends_at":"2026-11-09 17:30:00Z"}}"#, var("delegate"))
                }
                "clear" => r#"{"enabled":false,"delegate_user_id":0}"#.into(),
                "disabled-with-delegate" => {
                    format!(r#"{{"enabled":false,"delegate_user_id":{},{times}}}"#, var("delegate"))
                }
                "zero-delegate" => format!(r#"{{"enabled":true,"delegate_user_id":0,{times}}}"#),
                "wrong-type" => r#"{"enabled":true,"delegate_user_id":"7"}"#.into(),
                "float-id" => r#"{"enabled":true,"delegate_user_id":1.5}"#.into(),
                "fold" => {
                    format!(r#"{{"ENABLED":true,"Delegate_User_ID":{},"STARTS_AT":"2026-11-02T09:00","ends_at":"2026-11-09T17:30","delegate_name":"ignored","unknown":1}}"#, var("delegate"))
                }
                "null-body" => "null".into(),
                _ => d(var("delegate").to_string()),
            }
        }
        _ => String::new(),
    };
    Req {
        method,
        path: pattern.to_owned(),
        query: query.into(),
        body: body.into_bytes(),
    }
}

use super::live::{inserted_id, unique, Case, Changes, Reply};
use setjoin_conformance::check;

fn saved() -> Reply {
    Reply::Json(json!({"status":"saved"}))
}

pub(super) fn notifications(case: &Case<'_>, changes: &mut Changes) -> Result<Reply, BoxError> {
    let label = case.label;
    if case.action == "notif-get" {
        return Ok(match label {
            "foreign" => Reply::Json(json!({"preferences":[]})),
            // A late incomplete device must fail the entire response. Returning
            // only the first two valid rows makes the client drop preferences.
            "null-cols" => Reply::Problem(500, "database error"),
            "success" | "dnd" | "extra-query" => Reply::Json(json!({"preferences":[
                {"push_enabled":true,"push_sound":"default","stop_push_when_desktop_online":false,
                "dnd_days":127,"mail_notifications":"all","calendar_reminders":true,
                "task_reminders":true,"read_receipt_policy":"ask","chat_notifications":"all"},
                {"device_fingerprint":G1,"push_enabled":true,"push_sound":"chime",
                "stop_push_when_desktop_online":true,"dnd_start":"22:00:00.000000",
                "dnd_end":"07:30:15.000000","dnd_days":62,"mail_notifications":"important",
                "calendar_reminders":false,"task_reminders":true,"read_receipt_policy":"always",
                "chat_notifications":"mentions"}
            ]})),
            _ => return Err("unknown notification read".into()),
        });
    }
    let fp = match label {
        // The five original malformed-value inputs contain a repeated property.
        // Also exercise each business rejection with a single occurrence below.
        "bad-json" | "wrong-type" | "fp-int" | "null-body" | "trailing" | "fold" | "bad-policy"
        | "bad-chat" | "bad-dnd" | "dnd-days-overflow" | "bad-mail" | "unknown"
        | "nested-array" => return Ok(Reply::Problem(400, "invalid JSON")),
        "bad-fp" | "fp-short" | "bad-wrapper" | "invalid-close" => {
            return Ok(Reply::Problem(400, "invalid device_fingerprint"))
        }
        "bad-policy-value" => return Ok(Reply::Problem(400, "invalid read_receipt_policy")),
        "bad-chat-value" => return Ok(Reply::Problem(400, "invalid chat_notifications")),
        "bad-dnd-value" | "overflow-value" | "bad-mail-value" => {
            return Ok(Reply::Problem(500, "database error"))
        }
        "device-update" => Some(G1),
        "device" | "fp-urn" | "fp-braces" | "fp-plain" => Some(G2),
        "fp-upper" => Some("aaaaaaaa-aaaa-baaa-8aaa-aaaaaaaaaaaa"),
        "success" | "foreign" | "fp-empty" | "policy-keep" | "policy-preserve" | "no-dnd"
        | "repeat" => None,
        _ => return Err("unknown notification write".into()),
    };
    let user = case.actor.user;
    let matched = |r: &Value| r["user_id"] == user && r["device_fingerprint"] == json!(fp);
    let written = unique(&case.after["notifications"], matched)?;
    let updated = case.generated(&written["updated_at"])?;
    let rows = &mut changes.rows["notifications"];
    let insert = label == "foreign" || fp.is_some_and(|key| key != G1);
    let (id, created) = if insert {
        (inserted_id(rows, written)?, updated.clone())
    } else {
        let old = unique(rows, matched)?;
        (
            old["id"].as_i64().ok_or("notification id")?,
            old["created_at"].clone(),
        )
    };
    let mut row = match label {
        "policy-keep" | "policy-preserve" | "no-dnd" => json!({
            "push_enabled":true,"push_sound":if label=="no-dnd"{"s"}else{"default"},
            "stop_push_when_desktop_online":false,"dnd_start":null,"dnd_end":null,
            "dnd_days":if label=="no-dnd"{3}else{127},"mail_notifications":"all",
            "calendar_reminders":true,"task_reminders":true,
            "read_receipt_policy":if label=="policy-preserve"{"always"}else{"ask"},
            "chat_notifications":if label=="policy-preserve"{"mentions"}else{"all"}
        }),
        _ => json!({"push_enabled":false,"push_sound":"ping","stop_push_when_desktop_online":true,
            "dnd_start":"21:30:00","dnd_end":"06:45:00","dnd_days":31,"mail_notifications":"off",
            "calendar_reminders":false,"task_reminders":false,"read_receipt_policy":"never",
            "chat_notifications":"off"}),
    };
    row["user_id"] = json!(user);
    row["id"] = json!(id);
    row["device_fingerprint"] = json!(fp);
    row["created_at"] = created;
    row["updated_at"] = updated;
    if insert {
        rows.as_array_mut().ok_or("notification rows")?.push(row);
    } else {
        *check::row_mut(rows, "id", &json!(id))? = row;
    }
    Ok(saved())
}

pub(super) fn vip(case: &Case<'_>, changes: &mut Changes) -> Result<Reply, BoxError> {
    let label = case.label;
    if case.action == "vip-get" {
        return Ok(Reply::Json(match label {
            "success" | "extra-query" => json!({"senders":["zed@vip.test","amy@vip.test"]}),
            "foreign" => json!({"senders":[]}),
            _ => return Err("unknown VIP read".into()),
        }));
    }
    let user = case.actor.user;
    let rows = changes.rows["vip"].as_array_mut().ok_or("VIP rows")?;
    match label {
        "bad-json" | "wrong-type" | "fold" | "extra-field" => {
            return Ok(Reply::Problem(400, "invalid JSON"))
        }
        "empty" | "blank" | "nbsp" => return Ok(Reply::Problem(400, "email required")),
        "off-missing" | "existing" => {}
        "repeat" if case.second => {}
        "off" | "repeat" | "missing-vip" | "shared" => {
            let sender = if label == "shared" {
                "amy@vip.test"
            } else {
                "zed@vip.test"
            };
            let i = rows
                .iter()
                .position(|r| r["user_id"] == user && r["sender_email"] == sender)
                .ok_or("expected VIP sender")?;
            rows.remove(i);
        }
        "success" | "foreign" | "case" | "unicode" => {
            let sender = match label {
                // SQL trim removes spaces. A trailing nonbreaking space is data.
                "case" => "new.user@vip.test \u{a0}",
                "unicode" => "äö@vip.test",
                _ => "new@vip.test",
            };
            let row = unique(&case.after["vip"], |r| {
                r["user_id"] == user && r["sender_email"] == sender
            })?;
            rows.push(json!({"user_id":user,"sender_email":sender,"created_at":case.generated(&row["created_at"])?}));
            rows.sort_by(|a, b| {
                (a["user_id"].as_i64(), a["sender_email"].as_str())
                    .cmp(&(b["user_id"].as_i64(), b["sender_email"].as_str()))
            });
        }
        _ => return Err("unknown VIP update".into()),
    }
    Ok(saved())
}

pub(super) fn vacation(case: &Case<'_>, changes: &mut Changes) -> Result<Reply, BoxError> {
    let label = case.label;
    if case.action == "vacation-get" {
        let mut doc = json!({"enabled":true,"subject":"Away <now>","body_internal":"Back soon",
            "body_internal_html":"<p>Back & soon</p>","body_external":"External text",
            "body_external_html":"<i>ext</i>","start_date":"2026-10-05","end_date":"2026-10-12",
            "external_audience":"contacts"});
        match label {
            "success" | "extra-query" => {}
            "null-html" => {
                doc["body_internal_html"] = json!("");
                doc["body_external"] = json!("");
                doc["body_external_html"] = json!("");
            }
            "no-dates" => {
                doc["start_date"] = Value::Null;
                doc["end_date"] = Value::Null;
            }
            "foreign" => {
                doc = json!({"enabled":false,"subject":"","body_internal":"","body_internal_html":"",
                "body_external":"","body_external_html":"","start_date":null,"end_date":null,"external_audience":"all"})
            }
            _ => return Err("unknown vacation read".into()),
        }
        return Ok(Reply::Json(doc));
    }
    let mut row = json!({"mailbox_id":case.actor.mailbox,"enabled":true,"subject":"S","body_text":"",
        "body_html":"","body_external":"","body_external_html":"","start_date":null,"end_date":null,
        "external_audience":"all","only_contacts":false});
    match label {
        "bad-json" | "wrong-type" | "null-body" | "fold" | "missing-enabled" => {
            return Ok(Reply::Problem(400, "invalid JSON"))
        }
        "bad-audience" => return Ok(Reply::Problem(400, "invalid external_audience")),
        "bad-date" | "empty-date" | "bad-order" => {
            return Ok(Reply::Problem(400, "invalid automatic-reply settings"))
        }
        "nul" => return Ok(Reply::Problem(500, "database error")),
        "disable" => {
            row["enabled"] = json!(false);
            row["subject"] = json!("Back");
            row["body_text"] = json!("in");
            row["external_audience"] = json!("none");
        }
        "clear-dates" | "empty-audience" => {}
        "loose-date" => {
            row["start_date"] = json!("2026-10-07");
            row["end_date"] = json!("2026-10-09");
        }
        "html" => {
            row["subject"] = json!("<S> & é");
            row["body_text"] = json!("in <b>");
            row["body_html"] = json!("<p>in</p>");
            row["body_external"] = json!("ex");
            row["body_external_html"] = json!("<p>ex</p>");
        }
        "long" => row["body_text"] = json!("x".repeat(200_000)),
        "success" | "foreign" | "repeat" => {
            row["subject"] = json!("Out until Monday");
            row["body_text"] = json!("Inside text");
            row["body_html"] = json!("<p>Inside</p>");
            row["body_external"] = json!("Outside text");
            row["body_external_html"] = json!("<p>Outside</p>");
            row["start_date"] = json!("2026-11-02");
            row["end_date"] = json!("2026-11-09");
            row["external_audience"] = json!("contacts");
        }
        _ => return Err("unknown vacation update".into()),
    }
    let id = case.actor.mailbox;
    let written = unique(&case.after["vacation"], |r| r["mailbox_id"] == id)?;
    row["updated_at"] = case.generated(&written["updated_at"])?;
    let before = &mut changes.rows["vacation"];
    if label == "foreign" {
        row["created_at"] = row["updated_at"].clone();
        before.as_array_mut().ok_or("vacation rows")?.insert(0, row);
    } else {
        let old = check::row_mut(before, "mailbox_id", &json!(id))?;
        row["created_at"] = old["created_at"].clone();
        *old = row;
    }
    Ok(saved())
}

pub(super) fn delegation(case: &Case<'_>, changes: &mut Changes) -> Result<Reply, BoxError> {
    let label = case.label;
    let delegate = case.seed.vars["delegate"];
    if case.action == "delegation-get" {
        if label == "worker-unavailable" {
            return Ok(Reply::Problem(500, "database error"));
        }
        let person = unique(&changes.rows["users"], |u| u["id"] == delegate)?;
        return Ok(Reply::Json(match label {
            "foreign" => json!({"enabled":false,"delegate_user_id":0,"delegate_name":"",
            "delegate_email":"","starts_at":null,"ends_at":null}),
            "success" | "extra-query" => {
                json!({"enabled":true,"delegate_user_id":delegate,"delegate_name":"Delegate <C>",
                "delegate_email":person["email"],"starts_at":"2026-10-05T09:00","ends_at":"2026-10-12T17:30"})
            }
            _ => return Err("unknown delegation read".into()),
        }));
    }
    let new_start = match label {
        "bad-json" | "array-body" | "wrong-type" | "float-id" | "fold" | "null-body"
        | "missing-enabled" => return Ok(Reply::Problem(400, "invalid JSON")),
        "self" | "cross-domain" | "missing-user" | "bad-range" | "equal-range" | "no-times"
        | "bad-time" => return Ok(Reply::Problem(400, "invalid approval-delegation settings")),
        "clear" | "disabled-with-delegate" | "zero-delegate" => None,
        "success" | "repeat" | "foreign" | "webmail" => Some("2026-11-02T09:00:00+00:00"),
        "offset" => Some("2026-11-02T07:00:00+00:00"),
        _ => return Err("unknown delegation write".into()),
    };
    let actor = case.actor.user;
    let before = &mut changes.rows["delegation"];
    let replacement = if let Some(start) = new_start {
        let added = unique(&case.after["delegation"], |d| {
            d["delegator_user_id"] == actor && d["delegate_user_id"] == delegate
        })?;
        Some(
            json!({"id":inserted_id(before,added)?,"delegator_user_id":actor,
            "delegate_user_id":delegate,"starts_at":start,"ends_at":"2026-11-09T17:30:00+00:00",
            "created_at":case.generated(&added["created_at"])?}),
        )
    } else {
        None
    };
    let audit_state = |v: &Value| {
        json!({
            "delegate_user_id": v["delegate_user_id"],
            "starts_at": v["starts_at"],
            "ends_at": v["ends_at"],
        })
    };
    let rows = before.as_array_mut().ok_or("delegation rows")?;
    let prior = rows
        .iter()
        .find(|d| d["delegator_user_id"] == actor)
        .map(audit_state);
    let current = replacement.as_ref().map(audit_state);
    if label != "foreign" {
        let old = rows
            .iter()
            .position(|d| d["delegator_user_id"] == actor)
            .ok_or("missing prior delegation")?;
        rows.remove(old);
    }
    rows.extend(replacement);
    let user = check::row_mut(&mut changes.rows["users"], "id", &json!(actor))?;
    let revision = user["approval_delegation_revision"]
        .as_i64()
        .ok_or("missing delegation revision")?
        + 1;
    user["approval_delegation_revision"] = json!(revision);
    let action = if current.is_some() {
        "approval_delegation_set"
    } else {
        "approval_delegation_clear"
    };
    changes.audit = Some(json!({
        "user_id":actor,"ip":null,"action":action,"target_type":"approval_delegation",
        "target_id":actor,"before_state":prior,"after_state":current,"notes":null,
    }));
    changes.event = Some((
        "approval_delegation_changed".into(),
        json!({
            "user_id":actor,"revision":revision,"active":current.is_some(),
        }),
    ));
    Ok(saved())
}

pub(super) fn sync(case: &Case<'_>, changes: &mut Changes) -> Result<Reply, BoxError> {
    let label = case.label;
    let (opt_in, mut days, background, network, prefetch) = match label {
        "unregistered" | "foreign" | "no-device-claim" => {
            return Ok(Reply::Problem(404, "not found"))
        }
        "bad-json" | "array-body" | "empty-body" | "unknown-field" | "trailing"
        | "negative-window" | "bad-network" | "bad-prefetch" | "wrong-type" | "float-window"
        | "too-big" | "fold" | "null-body" | "null-window" | "null-background" | "over-limit" => {
            return Ok(Reply::Problem(400, "invalid sync preferences"))
        }
        "int-overflow" => return Ok(Reply::Problem(500, "sync preferences update failed")),
        "success" | "mode-off" | "repeat" | "no-policy" | "no-background" | "at-limit"
        | "refresh-error" => (true, 10, false, "unmetered", "never"),
        "clamp" => (true, 14, true, "any", "always"),
        "opt-out" => (false, 0, false, "never", "never"),
        "missing" => (true, 7, true, "unmetered", "never"),
        "switch-only" => (false, 7, true, "unmetered", "never"),
        "scheduling-only" => (true, 7, false, "any", "always"),
        _ => return Err("unknown sync update".into()),
    };
    // Bind the independently created policy to its public source ID. A device
    // without a user policy is still writable, under the global ceiling.
    let policy = if label == "no-policy" {
        unique(&changes.rows["policies"], |p| p["scope_type"] == "global")?
    } else {
        unique(&changes.rows["policies"], |p| {
            p["id"] == case.seed.vars["policy"] && p["scope_id"] == case.actor.user
        })?
    };
    let source = json!({"policyId":policy["id"].as_i64().ok_or("expected policy ID")?.to_string(),
        "scope":policy["scope_type"]});
    let (allowed, approval) = if label == "no-policy" {
        days = days.min(
            policy["max_offline_days"]
                .as_i64()
                .ok_or("expected global ceiling")?,
        );
        (false, true)
    } else {
        (opt_in, false)
    };
    let offline = json!({
        "allowed":allowed,"approvalState":"approved","maxOfflineDays":days,
        "wipeOnLogout":"admin_default","requireApproval":approval,
        "biometricUnlock":false,"windowsSsoUnlock":false,
        "syncQoS":{"schemaVersion":1,"backgroundAllowed":allowed && background,
          "requested":{"optIn":opt_in,"backgroundSyncEnabled":background,
              "automaticNetwork":network,"attachmentPrefetch":prefetch},
          "effective":{"automaticNetwork":if allowed {network} else {"never"},
             "attachmentPrefetch":if allowed {prefetch} else {"never"}},
          "sources":{"automaticNetwork":source,"attachmentPrefetch":source}}
    });
    let row = check::row_mut(
        &mut changes.rows["offline"],
        "id",
        &json!(case.seed.vars["device"]),
    )?;
    row["offline_opt_in"] = json!(opt_in);
    row["offline_window_days"] = json!(days);
    row["background_sync_enabled"] = json!(background);
    row["automatic_network_pref"] = json!(network);
    row["attachment_prefetch_pref"] = json!(prefetch);
    changes.event = Some((
        format!("tag:{}", case.actor.mailbox),
        json!({"type":"capsChanged"}),
    ));
    if label == "refresh-error" {
        // The write and notification are already committed before the refresh.
        return Ok(Reply::Problem(500, "database error"));
    }
    let caps = json!({"apps":{"mail":true,"calendar":true,"contacts":true,"tasks":true,
        "drive":true,"chat":true,"meet":false,"notes":false,"approvals":false},
        "features":{"device_lockdown":false,"external_labels":true,"guest_accounts":false,"guest_invite":false},
        "offline":offline});
    Ok(Reply::Json(json!({"effectiveCapabilities":caps})))
}
