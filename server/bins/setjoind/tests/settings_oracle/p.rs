//! Slice `profile` (#309): `POST /user/profile` (display name) and `GET /user/quota` (the
//! actor's own mailbox storage totals). Both routes are gated by `requireAuth` only.
use super::{Req, Seed};
use crate::common::BoxError;
use serde_json::json;
use setjoin_conformance::fixture::Account;

fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "profile-update" => ("POST", "/user/profile"),
        "quota-get" => ("GET", "/user/quota"),
        _ => panic!("unknown profile action {action}"),
    }
}

/// `(used, quota, enabled)` of the actor's extra mailboxes for a label.
fn extras(label: &str) -> Vec<(i64, i64, bool)> {
    match label {
        "overflow" => vec![(0, i64::MAX, true), (0, i64::MAX, true)],
        "single" => vec![],
        "zero" => vec![(0, 0, true)],
        _ => vec![(2500, 20_000, true), (40, 60, false)],
    }
}

const STAMP: &str = "2026-10-01T10:00:00Z";

pub async fn seed(
    owner: &tokio_postgres::Client,
    a: &Account,
    b: &Account,
    action: &str,
    label: &str,
) -> Result<Seed, BoxError> {
    for (user, name) in [(a.user, "Actor Original"), (b.user, "Other Original")] {
        owner
            .execute(
                "UPDATE users SET display_name=$2, updated_at=$3::text::timestamptz WHERE id=$1",
                &[&user, &name, &STAMP],
            )
            .await?;
    }
    if action == "quota-get" {
        let set="UPDATE mailboxes SET used_bytes=$3, quota_bytes=$4, enabled=TRUE WHERE id=$1 AND user_id=$2";
        owner
            .execute(set, &[&a.mailbox, &a.user, &1000_i64, &5000_i64])
            .await?;
        owner
            .execute(set, &[&b.mailbox, &b.user, &777_777_i64, &888_888_i64])
            .await?;
        let add="INSERT INTO mailboxes(user_id,domain_id,email,display_name,used_bytes,quota_bytes,enabled) VALUES($1,$2,$3,'Extra',$4,$5,$6)";
        for (n, (used, quota, enabled)) in extras(label).into_iter().enumerate() {
            let email = format!("profile-extra-{}-{n}@profile-quota.test", a.user);
            owner
                .execute(add, &[&a.user, &a.domain, &email, &used, &quota, &enabled])
                .await?;
        }
        if label == "foreign" {
            let email = format!("profile-extra-{}-x@profile-quota.test", b.user);
            owner
                .execute(
                    add,
                    &[
                        &b.user,
                        &b.domain,
                        &email,
                        &123_456_i64,
                        &654_321_i64,
                        &true,
                    ],
                )
                .await?;
        }
    }
    Ok(Seed {
        vars: std::collections::BTreeMap::from([("other", b.user)]),
        extra_users: vec![],
    })
}

pub fn request(action: &str, label: &str, seed: &Seed) -> Req {
    let (method, pattern) = route(action);
    let other = seed.vars["other"];
    let query = if label == "ignored-query" {
        "?display_name=Query%20Name&x=%zz"
    } else if label == "extra-query" {
        "?display_name=Query%20Name&x=ignored"
    } else {
        ""
    };
    let body = if action == "quota-get" {
        String::new()
    } else {
        match label {
            "bad-json" => "{".to_owned(),
            "array-body" => r#"["Name"]"#.to_owned(),
            "scalar-body" => r#""Name""#.to_owned(),
            "empty-body" => String::new(),
            "null-body" => "null".to_owned(),
            "wrong-type" => r#"{"display_name":5}"#.to_owned(),
            "null-name" => r#"{"display_name":null}"#.to_owned(),
            "empty" => r#"{"display_name":""}"#.to_owned(),
            "blank" => r#"{"display_name":" \t\n "}"#.to_owned(),
            "nbsp" => "{\"display_name\":\"\\u00a0\\u2003\\u3000\"}".to_owned(),
            "unicode-space" => "{\"display_name\":\"\\u0085\\u2028\\u2029\\u200b\"}".to_owned(),
            "padded" => "{\"display_name\":\"  \\u00a0Padded Name\\u2003 \"}".to_owned(),
            "too-long" => format!("{{\"display_name\":\"{}\"}}", "x".repeat(256)),
            "at-limit" => format!("{{\"display_name\":\"{}\"}}", "é".repeat(255)),
            "limit-padded" => format!("{{\"display_name\":\"  {}  \"}}", "x".repeat(255)),
            "html" => r#"{"display_name":"<b>Tom & \"Jerry\"</b> \u2028 é"}"#.to_owned(),
            "fold" => r#"{"DISPLAY_NAME":"Folded Name"}"#.to_owned(),
            "unknown-field" => {
                format!(
                    r#"{{"display_name":"Known","email":"x@y.test","id":{other},"user_id":{other}}}"#
                )
            }
            "foreign" => format!(
                r#"{{"display_name":"Hijack Attempt","user_id":{other},"id":{other},"email":"other@x.test"}}"#
            ),
            "pair" => r#"{"display_name":"\ud83d\ude00 Smile"}"#.to_owned(),
            "long-s" => r#"{"di\u017fplay_name":"Name"}"#.to_owned(),
            "escaped-duplicate" => r#"{"display_name":"A","\u0064isplay_name":"B"}"#.to_owned(),
            "paragraph" => r#"{"display_name":"A\u2029B"}"#.to_owned(),
            "duplicate" => r#"{"display_name":"First","display_name":"Second"}"#.to_owned(),
            "trailing" => r#"{"display_name":"Trailing"} trailing junk"#.to_owned(),
            "two-values" => r#"{"display_name":"One"}{"display_name":"Two"}"#.to_owned(),
            "nul" => "{\"display_name\":\"a\\u0000b\"}".to_owned(),
            "emoji" => "{\"display_name\":\"\\ud83d\\ude00 Smile \\ud800\"}".to_owned(),
            _ => r#"{"display_name":"New Display Name"}"#.to_owned(),
        }
    };
    Req {
        method,
        path: pattern.to_owned(),
        query: query.into(),
        body: if label == "malformed-utf8" {
            b"{\"display_name\":\"broken\xff\"}".to_vec()
        } else {
            body.into_bytes()
        },
    }
}

fn profile_name(label: &str) -> Result<String, (u16, &'static str)> {
    match label {
        "success" | "repeat" | "extra-query" => Ok("New Display Name".into()),
        "pair" => Ok("\u{1f600} Smile".into()),
        "paragraph" => Ok("A\u{2029}B".into()),
        "padded" => Ok("Padded Name".into()),
        "at-limit" => Ok("é".repeat(255)),
        "limit-padded" => Ok("x".repeat(255)),
        "unicode-space" => Ok("\u{200b}".into()),
        "html" => Ok("<b>Tom & \"Jerry\"</b> \u{2028} é".into()),
        "bad-json" | "array-body" | "scalar-body" | "empty-body" | "null-body" | "wrong-type"
        | "null-name" | "fold" | "foreign" | "unknown-field" | "malformed-utf8" | "long-s"
        | "escaped-duplicate" | "duplicate" | "trailing" | "two-values" | "emoji" => {
            Err((400, "invalid JSON"))
        }
        "empty" | "blank" | "nbsp" => Err((400, "display name is required")),
        "too-long" => Err((400, "display name is too long")),
        "nul" => Err((500, "failed to update profile")),
        _ => panic!("unspecified profile case {label}"),
    }
}

use super::live::{unique, Case, Changes, Reply};
use setjoin_conformance::check;

pub(super) fn expected(case: &Case<'_>, changes: &mut Changes) -> Result<Reply, BoxError> {
    Ok(match case.action {
        "quota-get" => match case.label {
            "overflow" => Reply::Problem(500, "database error"),
            "single" | "zero" => Reply::Json(json!({"quotaBytes":5000,"usedBytes":1000})),
            "success" | "foreign" | "extra-query" => {
                Reply::Json(json!({"quotaBytes":25060,"usedBytes":3540}))
            }
            _ => return Err("unknown quota case".into()),
        },
        "profile-update" => match profile_name(case.label) {
            Err((code, detail)) => Reply::Problem(code, detail),
            Ok(name) => {
                let user =
                    check::row_mut(&mut changes.rows["users"], "id", &json!(case.actor.user))?;
                let committed = unique(&case.after["users"], |u| u["id"] == case.actor.user)?;
                user["display_name"] = json!(name);
                user["updated_at"] = case.generated(&committed["updated_at"])?;
                changes.committed("profile.update", Reply::Json(json!({"display_name":name})))
            }
        },
        _ => return Err("unknown profile action".into()),
    })
}
