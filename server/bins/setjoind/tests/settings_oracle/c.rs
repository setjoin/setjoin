//! Slice `settings-c` (#308): sessions (list, revoke one, revoke all), devices, login history,
//! "this wasn't me" account securing and the security score. Every case presents a token whose
//! `jti` is `CURRENT_JTI`, so a seeded web session with that id is the `current` one.
#![allow(clippy::too_many_arguments, clippy::type_complexity)]
use super::{Req, Seed};
use crate::common::BoxError;
use serde_json::json;
use setjoin_conformance::fixture::Account;

pub const CURRENT_JTI: &str = "settings3-current";

fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "sessions-list" => ("GET", "/user/sessions"),
        "session-revoke" => ("DELETE", "/user/sessions/{id}"),
        "sessions-revoke-all" => ("POST", "/user/sessions/revoke-all"),
        "devices-list" => ("GET", "/user/devices"),
        "login-history" => ("GET", "/user/login-history"),
        "secure-account" => ("POST", "/user/sign-ins/secure-account"),
        "security-score" => ("GET", "/user/security-score"),
        _ => panic!("unknown settings-c action {action}"),
    }
}

/// A second revoke-all needs a token the first one's `all` watermark (`not_before >= iat`)
/// does not revoke, so that case issues its token from the future.
pub fn token(action: &str, label: &str, user: i64) -> String {
    let mut claims = json!({"jti": CURRENT_JTI});
    if (action, label) == ("sessions-revoke-all", "repeat") {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        claims["iat"] = json!(now + 300);
    }
    crate::common::recovery_token_with(user, claims)
}

const F1: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1";
const F2: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2";
const F3: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3";
const F4: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa4";
const DEV1: &str = "11111111-1111-4111-8111-111111111111";
const DEV3: &str = "33333333-3333-4333-8333-333333333333";

async fn token_row(
    owner: &tokio_postgres::Client,
    user: i64,
    label: &str,
    kind: &str,
    client: Option<&str>,
    family: Option<&str>,
    rotated: bool,
    state: &str,
    last_used: Option<&str>,
    protocol: Option<&str>,
    issued: &str,
) -> Result<i64, BoxError> {
    // `state`: live | revoked | expired
    let (revoked, expires) = match state {
        "revoked" => ("now() - interval '1 hour'", "now() + interval '1 day'"),
        "expired" => ("NULL", "now() - interval '1 hour'"),
        _ => ("NULL", "now() + interval '1 day'"),
    };
    let sql = format!(
        "INSERT INTO oauth_tokens(user_id,client_id,token_hash,token_type,issued_at,expires_at,revoked_at,previous_token_hash,last_used_at,last_used_protocol,family_id) \
         VALUES($1,$2,convert_to($3,'UTF8'),$4,$5::text::timestamptz,{expires},{revoked},CASE WHEN $6 THEN convert_to('prev-'||$3,'UTF8') END,$7::text::timestamptz,$8,$9::text::uuid) RETURNING id"
    );
    let hash = format!("settings3-{user}-{label}");
    Ok(owner
        .query_one(
            &sql,
            &[
                &user, &client, &hash, &kind, &issued, &rotated, &last_used, &protocol, &family,
            ],
        )
        .await?
        .get(0))
}

async fn web(
    owner: &tokio_postgres::Client,
    user: i64,
    id: &str,
    expiry: &str,
    seen: &str,
    ip: Option<&str>,
    agent: Option<&str>,
    method: Option<&str>,
) -> Result<(), BoxError> {
    owner
        .execute(
            &format!("INSERT INTO sessions(id,user_id,token_hash,expires_at,last_seen_at,ip,user_agent,auth_method) VALUES($1,$2,convert_to($1,'UTF8'),now() + interval '{expiry}',$3::text::timestamptz,$4::text::inet,$5,$6)"),
            &[&id, &user, &seen, &ip, &agent, &method],
        )
        .await?;
    Ok(())
}

pub async fn seed(
    owner: &tokio_postgres::Client,
    a: &Account,
    b: &Account,
    action: &str,
    label: &str,
) -> Result<Seed, BoxError> {
    let mut vars = std::collections::BTreeMap::new();
    let foreign = label == "foreign";
    let sessionish = matches!(
        action,
        "sessions-list" | "session-revoke" | "sessions-revoke-all" | "secure-account"
    );
    if sessionish {
        // The other tenant's sessions and tokens: never visible to or touched by the actor.
        web(
            owner,
            b.user,
            "settings3-other-web",
            "1 day",
            "2026-10-01T10:00:06Z",
            Some("198.51.100.9"),
            Some("OtherBrowser"),
            Some("password"),
        )
        .await?;
        let o1 = token_row(
            owner,
            b.user,
            "o1",
            "refresh",
            Some("other-app"),
            Some(F3),
            false,
            "live",
            Some("2026-10-01T10:00:07Z"),
            Some("imap"),
            "2026-10-01T10:00:00Z",
        )
        .await?;
        vars.insert("o1", o1);
        if !foreign {
            web(
                owner,
                a.user,
                CURRENT_JTI,
                "1 day",
                "2026-10-01T10:00:05Z",
                Some("203.0.113.5"),
                Some("Firefox <b>"),
                Some("password"),
            )
            .await?;
            web(
                owner,
                a.user,
                "settings3-web2",
                "1 day",
                "2026-10-01T10:00:03Z",
                None,
                None,
                Some("webauthn"),
            )
            .await?;
            web(
                owner,
                a.user,
                "settings3-expired",
                "-1 hour",
                "2026-10-01T10:00:09Z",
                Some("203.0.113.6"),
                Some("Old"),
                Some("totp"),
            )
            .await?;
            let rows: [(
                &str,
                &str,
                Option<&str>,
                Option<&str>,
                bool,
                &str,
                Option<&str>,
                Option<&str>,
                &str,
            ); 9] = [
                (
                    "ta",
                    "refresh",
                    Some("mobile"),
                    Some(F1),
                    false,
                    "live",
                    Some("2026-10-01T10:00:04Z"),
                    Some("imap"),
                    "2026-10-01T10:00:00Z",
                ),
                (
                    "ta2",
                    "refresh",
                    Some("mobile"),
                    Some(F1),
                    true,
                    "live",
                    Some("2026-10-01T10:00:08Z"),
                    Some("imap"),
                    "2026-10-01T10:00:00Z",
                ),
                (
                    "tb",
                    "xoauth2",
                    None,
                    None,
                    false,
                    "live",
                    None,
                    None,
                    "2026-10-01T10:00:01Z",
                ),
                (
                    "tc",
                    "app_password",
                    Some("Thunderbird"),
                    Some(F2),
                    false,
                    "live",
                    Some("2026-10-01T10:00:02Z"),
                    Some("smtp"),
                    "2026-10-01T10:00:00Z",
                ),
                (
                    "td",
                    "access",
                    Some("web"),
                    Some(F4),
                    false,
                    "live",
                    Some("2026-10-01T10:00:10Z"),
                    None,
                    "2026-10-01T10:00:00Z",
                ),
                (
                    "te",
                    "refresh",
                    Some("old-app"),
                    Some(F4),
                    false,
                    "revoked",
                    Some("2026-10-01T10:00:11Z"),
                    None,
                    "2026-10-01T10:00:00Z",
                ),
                (
                    "tf",
                    "refresh",
                    Some("lapsed"),
                    None,
                    false,
                    "expired",
                    Some("2026-10-01T10:00:12Z"),
                    None,
                    "2026-10-01T10:00:00Z",
                ),
                (
                    "tg",
                    "authorization_code",
                    Some("code"),
                    None,
                    false,
                    "live",
                    None,
                    None,
                    "2026-10-01T10:00:13Z",
                ),
                (
                    "th",
                    "refresh",
                    None,
                    None,
                    false,
                    "live",
                    None,
                    None,
                    "2026-10-01T10:00:00.5Z",
                ),
            ];
            for (key, kind, client, family, rotated, state, used, protocol, issued) in rows {
                let id = token_row(
                    owner, a.user, key, kind, client, family, rotated, state, used, protocol,
                    issued,
                )
                .await?;
                vars.insert(key, id);
            }
        }
    }
    if matches!(action, "devices-list" | "security-score") {
        let registry = "INSERT INTO device_registry(user_id,device_hash,user_agent,first_seen,last_seen,trust_tier,device_fingerprint) VALUES($1,$2,$3,$4::text::timestamptz,$5::text::timestamptz,$6,$7::text::uuid)";
        let none: Option<&str> = None;
        let count = match (action, label) {
            ("devices-list", "foreign") => 0,
            ("security-score", "baseline") => 6,
            ("security-score", "five") => 5,
            ("security-score", "foreign") => 0,
            ("security-score", _) => 2,
            _ => 3,
        };
        if action == "devices-list" {
            if !foreign {
                owner
                    .execute(
                        registry,
                        &[
                            &a.user,
                            &"hash-aaa",
                            &Some("Mail/1.0"),
                            &"2026-10-01T10:00:01Z",
                            &"2026-10-01T10:00:09.123456Z",
                            &"known",
                            &Some(DEV1),
                        ],
                    )
                    .await?;
                owner
                    .execute(
                        registry,
                        &[
                            &a.user,
                            &"hash-bbb",
                            &Some(""),
                            &"2026-10-01T10:00:02Z",
                            &"2026-10-01T10:00:08Z",
                            &"risky",
                            &none,
                        ],
                    )
                    .await?;
                owner
                    .execute(
                        registry,
                        &[
                            &a.user,
                            &"hash-ccc",
                            &Some("Agent/2 <x>"),
                            &"2026-10-01T10:00:03.5Z",
                            &"2026-10-01T10:00:07Z",
                            &"managed",
                            &Some(DEV3),
                        ],
                    )
                    .await?;
                owner.execute("INSERT INTO devices(user_id,device_name,platform,fingerprint) VALUES($1,'Pixel & co','android',$2)", &[&a.user, &DEV1]).await?;
                owner.execute("INSERT INTO devices(user_id,device_name,platform,fingerprint) VALUES($1,NULL,'ios',$2)", &[&a.user, &DEV3]).await?;
            }
            owner
                .execute(
                    registry,
                    &[
                        &b.user,
                        &"hash-other",
                        &Some("OtherAgent"),
                        &"2026-10-01T10:00:04Z",
                        &"2026-10-01T10:00:10Z",
                        &"known",
                        &Some(DEV1),
                    ],
                )
                .await?;
            owner.execute("INSERT INTO devices(user_id,device_name,platform,fingerprint) VALUES($1,'Other phone','android',$2)", &[&b.user, &DEV1]).await?;
        } else {
            for n in 0..count {
                owner
                    .execute(
                        registry,
                        &[
                            &a.user,
                            &format!("hash-{n}"),
                            &none,
                            &"2026-10-01T10:00:01Z",
                            &"2026-10-01T10:00:02Z",
                            &"unknown",
                            &none,
                        ],
                    )
                    .await?;
            }
            for n in 0..8 {
                owner
                    .execute(
                        registry,
                        &[
                            &b.user,
                            &format!("other-{n}"),
                            &none,
                            &"2026-10-01T10:00:01Z",
                            &"2026-10-01T10:00:02Z",
                            &"unknown",
                            &none,
                        ],
                    )
                    .await?;
            }
        }
    }
    if matches!(action, "login-history" | "security-score") {
        if label == "late-decode" {
            // The normal monthly partitions cannot hold a non-finite date.
            // This test-only partition is private to the exclusive case DB.
            owner.batch_execute(&format!("CREATE TABLE login_events_settings_{} PARTITION OF login_events FOR VALUES FROM (MINVALUE) TO ('0001-01-01 00:00:00+00')",a.user)).await?;
        }
        let event = "INSERT INTO login_events(user_id,success,occurred_at,source_ip,location,device_name,platform,client,protocol,auth_method,fail_reason,session_id) VALUES($1,$2,now() - $3::text::interval,$4::text::inet,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id";
        let insert = |user: i64,
                      ok: bool,
                      ago: &'static str,
                      ip: Option<&'static str>,
                      loc: Option<&'static str>,
                      dev: Option<&'static str>,
                      client: Option<&'static str>,
                      method: Option<&'static str>,
                      reason: Option<&'static str>,
                      session: Option<&'static str>| {
            async move {
                let row = owner
                    .query_one(
                        event,
                        &[
                            &user,
                            &ok,
                            &ago,
                            &ip,
                            &loc,
                            &dev,
                            &Some("linux"),
                            &client,
                            &client.map(|_| "http"),
                            &method,
                            &reason,
                            &session,
                        ],
                    )
                    .await?;
                Ok::<i64, BoxError>(row.get(0))
            }
        };
        if action == "login-history" {
            if !foreign && label != "empty" {
                let e1 = insert(
                    a.user,
                    true,
                    "5 minutes",
                    Some("203.0.113.7"),
                    Some("Berlin, DE"),
                    Some("Pixel"),
                    Some("web"),
                    Some("password"),
                    None,
                    Some(CURRENT_JTI),
                )
                .await?;
                let e2 = insert(
                    a.user,
                    false,
                    "10 minutes",
                    Some("203.0.113.8"),
                    Some("Paris"),
                    Some("Laptop"),
                    Some("imap"),
                    Some("password"),
                    Some("bad <password>"),
                    Some("someone-else"),
                )
                .await?;
                let e3 = insert(
                    a.user,
                    true,
                    "15 minutes",
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .await?;
                let e4 = insert(
                    a.user,
                    false,
                    "20 minutes",
                    Some("2001:db8::7"),
                    Some("Paris"),
                    None,
                    Some("smtp"),
                    Some("app_password"),
                    None,
                    None,
                )
                .await?;
                let e5 = insert(
                    a.user,
                    false,
                    "25 minutes",
                    Some("203.0.113.8"),
                    Some("Oslo"),
                    Some("Laptop"),
                    Some("web"),
                    Some("totp"),
                    Some("expired code"),
                    None,
                )
                .await?;
                let e6 = insert(
                    a.user,
                    true,
                    "30 minutes",
                    Some("203.0.113.9"),
                    Some("Berlin, DE"),
                    Some("Pixel"),
                    Some("web"),
                    Some("webauthn"),
                    None,
                    None,
                )
                .await?;
                vars.extend([
                    ("e1", e1),
                    ("e2", e2),
                    ("e3", e3),
                    ("e4", e4),
                    ("e5", e5),
                    ("e6", e6),
                ]);
                if label == "late-decode" {
                    // PostgreSQL renders a non-finite timestamp as NULL via
                    // to_char. It sorts last, behind five readable rows.
                    owner.execute("UPDATE login_events SET occurred_at='-infinity' WHERE user_id=$1 AND id=$2",&[&a.user,&e6]).await?;
                }
            }
            insert(
                b.user,
                false,
                "7 minutes",
                Some("198.51.100.1"),
                Some("Madrid"),
                None,
                Some("web"),
                Some("password"),
                Some("other failure"),
                None,
            )
            .await?;
            insert(
                b.user,
                true,
                "8 minutes",
                Some("198.51.100.2"),
                Some("Rome"),
                None,
                Some("web"),
                Some("password"),
                None,
                Some(CURRENT_JTI),
            )
            .await?;
        } else {
            let fails = match label {
                "baseline" => 2,
                "success" => 1,
                _ => 0,
            };
            for n in 0..fails {
                insert(
                    a.user,
                    false,
                    if n == 0 { "1 hour" } else { "2 hours" },
                    Some("203.0.113.8"),
                    Some("Paris"),
                    None,
                    Some("web"),
                    Some("password"),
                    Some("bad"),
                    None,
                )
                .await?;
            }
            for _ in 0..4 {
                insert(
                    b.user,
                    false,
                    "3 hours",
                    Some("198.51.100.1"),
                    Some("Madrid"),
                    None,
                    Some("web"),
                    Some("password"),
                    Some("bad"),
                    None,
                )
                .await?;
            }
        }
    }
    if action == "security-score" {
        let codes = |has: bool| -> Option<Vec<String>> {
            has.then(|| vec!["c1".into(), "c2".into(), "c3".into()])
        };
        let (totp, backup): (bool, Option<Vec<String>>) = match label {
            "success" | "perfect" => (true, codes(true)),
            "empty-codes" => (true, Some(vec![])),
            "totp-only" => (true, None),
            "codes-only" => (false, codes(true)),
            _ => (false, None),
        };
        owner
            .execute(
                "UPDATE users SET totp_enabled=$2, totp_backup_codes_enc=$3 WHERE id=$1",
                &[&a.user, &totp, &backup],
            )
            .await?;
        owner
            .execute(
                "UPDATE users SET totp_enabled=TRUE, totp_backup_codes_enc=$2 WHERE id=$1",
                &[&b.user, &codes(true)],
            )
            .await?;
    }
    // Force a real rejection after the reducer has changed account rows.
    // Both checks are limited to the test actor and dropped in cleanup.
    if label == "audit-refused" {
        owner.batch_execute(&format!("ALTER TABLE admin_audit_log ADD CONSTRAINT settings_reject_audit_{0} CHECK (user_id IS DISTINCT FROM {0} OR action<>'revoke_user_sessions') NOT VALID",a.user)).await?;
    }
    if label == "notify-refused" {
        owner.batch_execute(&format!("ALTER TABLE notify_intents ADD CONSTRAINT settings_reject_notice_{0} CHECK (CASE WHEN channel='session_revoke' THEN payload::jsonb->>'user_id' IS DISTINCT FROM '{0}' ELSE TRUE END) NOT VALID",a.user)).await?;
    }
    Ok(Seed {
        vars,
        extra_users: vec![],
    })
}

pub fn request(action: &str, label: &str, seed: &Seed) -> Req {
    let (method, pattern) = route(action);
    let var = |k: &str| seed.vars[k];
    let mut path = pattern.to_owned();
    let mut query = String::new();
    let mut body = String::new();
    if action == "session-revoke" {
        let id = match label {
            "success" | "repeat" | "audit-refused" | "notify-refused" => {
                "settings3-web2".to_owned()
            }
            "current" => CURRENT_JTI.to_owned(),
            "oauth-family" => var("ta").to_string(),
            "rotated-child" => var("ta2").to_string(),
            "oauth-legacy" => var("tb").to_string(),
            "app-password" => var("tc").to_string(),
            "revoked-token" => var("te").to_string(),
            "expired-token" => var("tf").to_string(),
            "foreign" => "settings3-other-web".to_owned(),
            "foreign-token" => var("o1").to_string(),
            "revoke-all-word" => "revoke-all".to_owned(),
            "encoded" => "settings3%2Dweb2".to_owned(),
            _ => "no-such-session".to_owned(),
        };
        path = format!("/user/sessions/{id}");
    }
    match (action, label) {
        (_, "extra-query") => query = "?x=ignored&n=2".into(),
        (_, "ignored-query") => query = "?limit=-1&x=%zz&outcome=failed".into(),
        ("login-history", "outcome-success") => query = "?outcome=success".into(),
        ("login-history", "outcome-failed") => query = "?outcome=failed".into(),
        ("login-history", "outcome-other") => query = "?outcome=bogus".into(),
        ("login-history", "limit") => query = "?limit=2".into(),
        ("login-history", "offset") => query = "?limit=2&offset=2".into(),
        ("login-history", "offset-past-end") => query = "?offset=50".into(),
        ("login-history", "bad-limit") => query = "?limit=abc".into(),
        ("login-history", "big-limit") => query = "?limit=500".into(),
        ("login-history", "zero-limit") => query = "?limit=0".into(),
        ("login-history", "negative-offset") => query = "?limit=3&offset=-5".into(),
        ("login-history", "plus-limit") => query = "?limit=%2B3".into(),
        ("login-history", "range-limit") => query = "?limit=99999999999999999999".into(),
        ("login-history", "range-offset") => query = "?limit=2&offset=99999999999999999999".into(),
        ("login-history", "encoded-outcome") => query = "?outcome=succ%65ss".into(),
        (_, "bad-body") => body = "{not json".into(),
        _ => {}
    }
    Req {
        method,
        path,
        query,
        body: body.into_bytes(),
    }
}

use super::live::{stamp, unique, Case, Changes, Reply};
use jiff::Timestamp;

pub(super) fn sessions(case: &Case<'_>, _: &mut Changes) -> Result<Reply, BoxError> {
    let ids = &case.seed.vars;
    let list = match case.label {
        "foreign" => json!([]),
        "success" | "extra-query" => json!([
            {"id":CURRENT_JTI,"kind":"web","client_id":"","device":"Firefox <b>","location":"203.0.113.5",
             "last_used_at":"2026-10-01T10:00:05Z","auth_method":"password","current":true},
            {"id":ids["ta"].to_string(),"kind":"oauth","client_id":"mobile","device":"","location":"",
             "last_used_at":"2026-10-01T10:00:04Z","auth_method":"imap","current":false},
            {"id":"settings3-web2","kind":"web","client_id":"","device":"","location":"",
             "last_used_at":"2026-10-01T10:00:03Z","auth_method":"webauthn","current":false},
            {"id":ids["tc"].to_string(),"kind":"oauth","client_id":"Thunderbird","device":"","location":"",
             "last_used_at":"2026-10-01T10:00:02Z","auth_method":"smtp","current":false},
            {"id":ids["tb"].to_string(),"kind":"oauth","client_id":"","device":"","location":"",
             "last_used_at":"2026-10-01T10:00:01Z","auth_method":"","current":false},
            {"id":ids["th"].to_string(),"kind":"oauth","client_id":"","device":"","location":"",
             "last_used_at":"2026-10-01T10:00:00Z","auth_method":"","current":false}
        ]),
        _ => return Err("unknown sessions request".into()),
    };
    Ok(Reply::Json(json!({"sessions":list})))
}

pub(super) fn devices(case: &Case<'_>, _: &mut Changes) -> Result<Reply, BoxError> {
    let list = match case.label {
        "foreign" => json!([]),
        "success" | "extra-query" => json!([
            {"device_fingerprint":"hash-aaa","device_name":"Pixel & co","platform":"android",
             "last_seen":"2026-10-01 10:00:09.123456 +0000 UTC","trust_tier":"known",
             "created_at":"2026-10-01 10:00:01 +0000 UTC","has_active_session":false,"is_current_device":false},
            {"device_fingerprint":"hash-bbb","device_name":"hash-bbb","platform":"",
             "last_seen":"2026-10-01 10:00:08 +0000 UTC","trust_tier":"risky",
             "created_at":"2026-10-01 10:00:02 +0000 UTC","has_active_session":false,"is_current_device":false},
            {"device_fingerprint":"hash-ccc","device_name":"Agent/2 <x>","platform":"ios",
             "last_seen":"2026-10-01 10:00:07 +0000 UTC","trust_tier":"managed",
             "created_at":"2026-10-01 10:00:03.5 +0000 UTC","has_active_session":false,"is_current_device":false}
        ]),
        _ => return Err("unknown devices request".into()),
    };
    Ok(Reply::Json(json!({"devices":list})))
}

pub(super) fn history(case: &Case<'_>, changes: &mut Changes) -> Result<Reply, BoxError> {
    let (indices, total): (&[usize], usize) = match case.label {
        "empty" | "foreign" => {
            return Ok(Reply::Json(
                json!({"failed_distinct":{"count":0,"locations":0,"since":""},"items":[],"total":0}),
            ))
        }
        "late-decode" => return Ok(Reply::Problem(500, "database error")),
        "outcome-success" | "encoded-outcome" => (&[0, 2, 5], 3),
        "outcome-failed" | "outcome-other" => (&[1, 3, 4], 3),
        "limit" => (&[0, 1], 6),
        "offset" => (&[2, 3], 6),
        // Total is supplied by the page's window function. An empty page
        // has no count row. The failure summary still covers the whole week.
        "offset-past-end" | "range-offset" => (&[], 0),
        "negative-offset" | "plus-limit" => (&[0, 1, 2], 6),
        "success" | "extra-query" | "bad-limit" | "big-limit" | "zero-limit" | "range-limit" => {
            (&[0, 1, 2, 3, 4, 5], 6)
        }
        _ => return Err("unknown history request".into()),
    };
    let mut all = Vec::new();
    for (name, ip, location, device, client, method, ok, reason) in [
        (
            "e1",
            "203.0.113.7",
            "Berlin, DE",
            "Pixel",
            "web",
            "password",
            true,
            "",
        ),
        (
            "e2",
            "203.0.113.8",
            "Paris",
            "Laptop",
            "imap",
            "password",
            false,
            "bad <password>",
        ),
        ("e3", "", "", "", "", "", true, ""),
        (
            "e4",
            "2001:db8::7",
            "Paris",
            "",
            "smtp",
            "app_password",
            false,
            "",
        ),
        (
            "e5",
            "203.0.113.8",
            "Oslo",
            "Laptop",
            "web",
            "totp",
            false,
            "expired code",
        ),
        (
            "e6",
            "203.0.113.9",
            "Berlin, DE",
            "Pixel",
            "web",
            "webauthn",
            true,
            "",
        ),
    ] {
        let id = case.seed.vars[name];
        let row = unique(&changes.rows["events"], |r| {
            r["id"] == id && r["user_id"] == case.actor.user
        })?;
        let when = Timestamp::from_second(stamp(&row["occurred_at"])?.as_second())?.to_string();
        let mut item = json!({"id":id,"occurred_at":when,"source_ip":ip,"location":location,
            "device_name":device,"platform":"linux","client":client,"protocol":if client.is_empty(){""}else{"http"},
            "auth_method":method,"success":ok,"current":name=="e1"});
        if !reason.is_empty() {
            item["fail_reason"] = json!(reason);
        }
        all.push(item);
    }
    let items = indices.iter().map(|i| &all[*i]).collect::<Vec<_>>();
    Ok(Reply::Json(
        json!({"failed_distinct":{"count":3,"locations":2,"since":all[4]["occurred_at"]},"items":items,"total":total}),
    ))
}

pub(super) fn score(case: &Case<'_>, _: &mut Changes) -> Result<Reply, BoxError> {
    let (score, totp, codes, failures, devices) = match case.label {
        "success" => (90, true, true, 1, 2),
        "perfect" => (100, true, true, 0, 2),
        "baseline" => (50, false, false, 2, 6),
        "foreign" => (65, false, false, 0, 0),
        "five" => (65, false, false, 0, 5),
        "empty-codes" | "totp-only" => (85, true, false, 0, 2),
        "codes-only" => (80, false, true, 0, 2),
        "extra-query" => (65, false, false, 0, 2),
        _ => return Err("unknown score request".into()),
    };
    let checks = [
        if totp {
            json!({"name":"TOTP enabled","pass":true,"points":20})
        } else {
            json!({"action":"Enable two-factor authentication","name":"TOTP enabled","pass":false,"points":0})
        },
        if codes {
            json!({"name":"Backup codes","pass":true,"points":15,"remaining":3})
        } else {
            json!({"action":"Generate backup codes","name":"Backup codes","pass":false,"points":0})
        },
        if failures == 0 {
            json!({"name":"No recent failed logins","pass":true,"points":10})
        } else {
            json!({"name":"No recent failed logins","pass":false,"points":0,"recent_fails":failures})
        },
        if devices == 6 {
            json!({"action":"Review and remove unused devices","device_count":6,"name":"Device count <= 5","pass":false,"points":0})
        } else {
            json!({"device_count":devices,"name":"Device count <= 5","pass":true,"points":5})
        },
    ];
    Ok(Reply::Json(json!({"score":score,"checks":checks})))
}

use super::live::inserted_id;
use setjoin_conformance::check;

enum Scope {
    One(&'static str),
    Family(&'static str),
    All,
}

fn revoke_tokens(case: &Case<'_>, changes: &mut Changes, keys: &[&str]) -> Result<(), BoxError> {
    let mut at = None;
    for key in keys {
        let id = case.seed.vars[key];
        let row = check::row_mut(&mut changes.rows["tokens"], "id", &json!(id))?;
        if row["user_id"] != case.actor.user || !row["revoked_at"].is_null() {
            return Err("unexpected prior token state".into());
        }
        let new = unique(&case.after["tokens"], |t| t["id"] == id)?;
        let when = case.generated(&new["revoked_at"])?;
        // Each group is changed by one statement in one transaction.
        if let Some(first) = &at {
            check::same("revoked timestamp", first, &when)?;
        }
        at = Some(when.clone());
        row["revoked_at"] = when;
        row["revoked_by"] = json!(case.actor.user);
    }
    Ok(())
}

fn remove_session(case: &Case<'_>, changes: &mut Changes, id: &str) -> Result<(), BoxError> {
    let rows = changes.rows["sessions"].as_array_mut().ok_or("sessions")?;
    let old = rows
        .iter()
        .position(|s| s["user_id"] == case.actor.user && s["id"] == id)
        .ok_or("missing account session")?;
    rows.remove(old);
    Ok(())
}

fn assert_revocation(case: &Case<'_>, changes: &mut Changes, which: Scope) -> Result<(), BoxError> {
    let user = case.actor.user;
    let (scope, jti, family, reason) = match which {
        Scope::One(id) => ("jti", Some(id), None, "user_revoke_one"),
        Scope::Family(family) => ("family", None, Some(family), "user_revoke_one"),
        Scope::All => ("all", None, None, "user_revoke_all"),
    };
    let before = &mut changes.rows["revocations"];
    let new = unique(&case.after["revocations"], |r| r["user_id"] == user)?;
    let id = inserted_id(before, new)?;
    let at = case
        .intent_time
        .as_ref()
        .ok_or("missing revocation intent")?;
    let expiry = stamp(&new["expires_at"])?;
    let lifetime = jiff::SignedDuration::from_hours(31 * 24);
    if !(case.start..=case.end).contains(&expiry.checked_sub(lifetime)?) {
        return Err("expected a 31-day revocation".into());
    }
    let payload = json!({"user_id":user,"scope":scope,"not_before":at,"jti":jti,"family_id":family,"expires_at":new["expires_at"]});
    let mut row = payload.clone();
    row["id"] = json!(id);
    row["reason"] = json!(reason);
    row["created_by"] = json!(user);
    row["created_at"] = at.clone();
    let rows = before.as_array_mut().ok_or("revocations")?;
    if case.second {
        // A repeated revoke-all replaces the previous watermark.
        let old = rows
            .iter()
            .position(|r| r["user_id"] == user && r["scope"] == "all")
            .ok_or("missing earlier revocation")?;
        rows.remove(old);
    }
    rows.push(row);
    changes.audit = Some(
        json!({"user_id":user,"ip":null,"action":"revoke_user_sessions","target_type":"user",
                              "target_id":user,"before_state":null,"after_state":payload,"notes":null}),
    );
    changes.event = Some(("session_revoke".into(), payload));
    Ok(())
}

fn single(case: &Case<'_>, changes: &mut Changes) -> Result<Reply, BoxError> {
    let scope = match case.label {
        "audit-refused" | "notify-refused" => return Ok(Reply::Problem(500, "database error")),
        "unknown" | "foreign" | "foreign-token" | "revoke-all-word" => None,
        "repeat" if case.second => None,
        "success" | "repeat" | "encoded" => Some(Scope::One("settings3-web2")),
        "current" => Some(Scope::One(CURRENT_JTI)),
        "oauth-family" | "rotated-child" => Some(Scope::Family(F1)),
        "app-password" => Some(Scope::Family(F2)),
        "revoked-token" => Some(Scope::Family(F4)),
        "oauth-legacy" | "expired-token" => {
            // Legacy records have no family, so the direct update has
            // neither a revocation watermark nor a notification.
            let key = if case.label == "oauth-legacy" {
                "tb"
            } else {
                "tf"
            };
            revoke_tokens(case, changes, &[key])?;
            return Ok(
                changes.committed("session.revoke", Reply::Json(json!({"status":"revoked"})))
            );
        }
        _ => return Err("unknown single revoke".into()),
    };
    let Some(scope) = scope else {
        return Ok(changes.committed("session.revoke", Reply::Problem(404, "not found")));
    };
    match scope {
        Scope::One(id) => remove_session(case, changes, id)?,
        Scope::Family(F1) => revoke_tokens(case, changes, &["ta", "ta2"])?,
        Scope::Family(F2) => revoke_tokens(case, changes, &["tc"])?,
        Scope::Family(F4) => revoke_tokens(case, changes, &["td"])?,
        _ => return Err("unknown revoke scope".into()),
    }
    assert_revocation(case, changes, scope)?;
    Ok(changes.committed("session.revoke", Reply::Json(json!({"status":"revoked"}))))
}

pub(super) fn commands(case: &Case<'_>, changes: &mut Changes) -> Result<Reply, BoxError> {
    if case.action == "session-revoke" {
        return single(case, changes);
    }
    if !matches!(
        case.label,
        "success" | "foreign" | "repeat" | "bad-body" | "extra-query"
    ) {
        return Err("unexpected account command".into());
    }
    if case.label != "foreign" && !case.second {
        for id in [CURRENT_JTI, "settings3-web2", "settings3-expired"] {
            remove_session(case, changes, id)?;
        }
        // Include the expired and rotated rows. Preserve the pre-revoked one.
        revoke_tokens(
            case,
            changes,
            &["ta", "ta2", "tb", "tc", "td", "tf", "tg", "th"],
        )?;
    }
    if case.action == "sessions-revoke-all" {
        assert_revocation(case, changes, Scope::All)?;
        return Ok(changes.committed(
            "sessions.revoke_all",
            Reply::Json(json!({"status":"revoked-all"})),
        ));
    }
    let user = case.actor.user;
    let row = check::row_mut(&mut changes.rows["users"], "id", &json!(user))?;
    row["must_change_password"] = json!(true);
    let at = case
        .intent_time
        .as_ref()
        .ok_or("missing account notification")?;
    changes.audit = Some(
        json!({"user_id":user,"ip":"127.0.0.1","action":"secure_account","target_type":"user",
                              "target_id":user,"before_state":null,"after_state":null,"notes":"user_self_report"}),
    );
    changes.event = Some((
        "admin:alert".into(),
        json!({"kind":"secure_account","user_id":user,"actor":user,
                            "reason":"user_self_report","at":at}),
    ));
    Ok(changes.committed("account.secure", Reply::Json(json!({"status":"secured"}))))
}
