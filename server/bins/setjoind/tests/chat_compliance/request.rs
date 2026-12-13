//! HTTP inputs, including malformed wire bytes and legacy extra identity fields.
use super::*;
pub(crate) const ROUTES: &[crate::compliance_routes::Registration] = &[
    ("policies", "GET", "/admin/chat-retention-policies"),
    ("create", "POST", "/admin/chat-retention-policies"),
    ("update", "PUT", "/admin/chat-retention-policies/{id}"),
    ("delete", "DELETE", "/admin/chat-retention-policies/{id}"),
    ("cases", "GET", "/admin/chat-ediscovery/cases"),
    ("holds", "GET", "/admin/chat-ediscovery/holds"),
    ("hold", "POST", "/admin/chat-ediscovery/holds"),
    (
        "release",
        "POST",
        "/admin/chat-ediscovery/holds/{id}/release",
    ),
    ("search", "POST", "/admin/chat-ediscovery/search"),
    (
        "read",
        "GET",
        "/admin/chat-ediscovery/channels/{id}/messages",
    ),
    ("export", "GET", "/admin/chat-ediscovery/export"),
    ("preview", "GET", "/admin/chat-purge/preview"),
    ("overview", "GET", "/admin/chat-compliance/overview"),
];

pub(super) fn route(action: &str) -> (&'static str, &'static str) {
    crate::compliance_routes::endpoint(ROUTES, action)
}

pub(super) fn uri(action: &str, label: &str) -> String {
    let (_, path) = route(action);
    if action == "holds" && label == "fresh" {
        return format!("/api{path}?caseId=970002");
    }
    let mut external = format!(
        "/api{}{}",
        path.replace(
            "{id}",
            if matches!(action, "update" | "delete" | "release") && label == "invalid" {
                "bad"
            } else if action == "update" && label == "missing" {
                "962999"
            } else if action == "release" && label == "missing" {
                "965999"
            } else if action == "release" {
                "965101"
            } else if action == "read" {
                "961001"
            } else {
                "962001"
            }
        ),
        if label == "invalid" {
            "?limit=wat&offset=-1"
        } else {
            ""
        }
    );
    if matches!(action, "holds" | "read") && label != "invalid" {
        external.push_str("?caseId=970001");
    }
    if action == "delete" && label == "confirm" {
        external.push_str("?confirm=DESTROY");
    }
    if action == "delete" && label == "wrong-confirm" {
        external.push_str("?confirm=destroy");
    }
    if action == "read" {
        let base = "/api/admin/chat-ediscovery/channels/961001/messages";
        match label {
            "missing-case" => external = format!("{base}?caseId=99999999"),
            "missing-channel" => {
                external =
                    "/api/admin/chat-ediscovery/channels/99999999/messages?caseId=970001".into()
            }
            "bad-case" => external = format!("{base}?caseId=bad"),
            "bad-before" => external = format!("{base}?caseId=970001&beforeId=bad"),
            "bad-limit" => external = format!("{base}?caseId=970001&limit=bad"),
            "zero-limit" => external = format!("{base}?caseId=970001&limit=0"),
            "before" => external = format!("{base}?caseId=970001&beforeId=966001"),
            "encoded-id" => {
                external =
                    "/api/admin/chat-ediscovery/channels/%39%36%31%30%30%31/messages?caseId=970001"
                        .into()
            }
            "encoded-mount" => {
                external =
                    "/%61pi/admin/chat-ediscovery/channels/961001/messages?caseId=970001".into()
            }
            _ => {}
        }
    }
    if action == "export" {
        external = "/api/admin/chat-ediscovery/export?caseId=970001&channels=961001".into();
        if label.starts_with("attachments") {
            external.push_str(if label == "attachments-false" {
                "&includeAttachments=true"
            } else {
                "&includeAttachments=1"
            });
        }
        let query = match label {
            "invalid" | "locale" => Some("caseId=bad&channels=961001"),
            "missing-case" => Some("caseId=99999999&channels=961001"),
            "missing-channel" => Some("caseId=970001&channels=99999999"),
            "mixed-missing" => Some("caseId=970001&channels=961001,99999999"),
            "bad-channel" => Some("caseId=970001&channels=wat"),
            "channel-bytes" => Some("caseId=970001&channels=%FF%ED%A0%80"),
            "channel-control" => Some("caseId=970001&channels=%07%0B%00%7F"),
            "channel-unicode" => Some("caseId=970001&channels=%E2%80%A8%F3%B0%80%80"),
            "channel-syntax-after-signed-overflow" => {
                Some("caseId=970001&channels=9223372036854775808x")
            }
            "channel-overflow" => Some("caseId=970001&channels=9223372036854775808"),
            "empty-channels" => Some("caseId=970001&channels=,,%20"),
            "duplicate-channels" => Some("caseId=970001&channels=%20,961001,,961001,%20"),
            _ => None,
        };
        if let Some(query) = query {
            external = format!("/api/admin/chat-ediscovery/export?{query}");
        }
    }
    external
}

pub(super) fn body(action: &str, label: &str, a: &fixture::Account) -> String {
    if label == "bad-json" {
        return "{".into();
    }
    if label == "body-cap" {
        return format!(r#"{{"reason":"{}"}}"#, "a".repeat(1 << 20));
    }
    let raw = match (action, label) {
        ("hold" | "create" | "search", "invalid")
        | ("search", "locale" | "locale-invalid")
        | ("release", "empty-reason") => "{}",
        ("hold", "custodian") => {
            return json!({"caseId":970001,"custodianUserId":a.user,"reason":"Custodian evidence"})
                .to_string()
        }
        ("hold", "trailing") => r#"{"caseId":970001,"channelId":961001,"reason":"x"} trailing"#,
        ("hold", "folded") => {
            r#"{"CASEID":970001,"ChannelID":961001,"REASON":"First","reason":null}"#
        }
        ("hold", "empty-reason") => r#"{"caseId":970001,"channelId":961001}"#,
        ("hold", "missing-channel") => {
            r#"{"caseId":970001,"channelId":99999999,"reason":"Missing"}"#
        }
        ("hold", "unreachable-custodian") => {
            r#"{"caseId":970001,"custodianUserId":0,"reason":"Not reachable"}"#
        }
        ("hold", "identity") => {
            r#"{"caseId":970001,"channelId":961001,"reason":"Hold <evidence>","createdBy":-1}"#
        }
        ("hold", "duplicate") => {
            r#"{"caseId":970001,"c\u0061seId":970002,"channelId":961001,"reason":"Hold"}"#
        }
        ("hold", _) => r#"{"caseId":970001,"channelId":961001,"reason":"Hold <evidence>"}"#,
        ("release", "null") => "null",
        ("release", "identity") => r#"{"reason":"Release <evidence>","releasedBy":-1}"#,
        ("release", "surrogate") => r#"{"reason":"\ud800"}"#,
        ("release", _) => r#"{"reason":"Release <evidence>"}"#,
        ("update", "grace-lengthen") => {
            r#"{"name":"Longer","appliesTo":"channel","durationDays":180,"enabled":true}"#
        }
        ("update", "grace-disable-shield") => {
            r#"{"name":"Disabled","appliesTo":"channel","durationDays":90,"enabled":false}"#
        }
        ("update", "alias") => {
            r#"{"name":"Updated <P>","appliesTo":"channel","durationDays":45,"Enabled":true}"#
        }
        ("update", _) => {
            r#"{"name":"Updated <P>","appliesTo":"channel","durationDays":45,"enabled":true}"#
        }
        ("create", "identity") => {
            r#"{"name":"Policy <A>","appliesTo":"all","durationDays":30,"enabled":true,"actorId":-1}"#
        }
        ("create", _) => {
            r#"{"name":"Policy <A>","appliesTo":"all","durationDays":30,"enabled":true}"#
        }
        ("search", "folded") => {
            r#"{"CASEID":970001,"TERMS":"oracle","terms":null,"CHANNELIDS":[961001]}"#
        }
        ("search", "identity") => {
            r#"{"caseId":970001,"terms":"oracle","channelIds":[961001],"actorId":-1}"#
        }
        ("search", _) => r#"{"caseId":970001,"terms":"oracle","channelIds":[961001]}"#,
        _ => return String::new(),
    };
    let (key, value) = match (action, label) {
        ("create", "null-name") => ("name", Value::Null),
        ("update", "null-enabled") => ("enabled", Value::Null),
        ("hold", "null-case") => ("caseId", Value::Null),
        ("release", "null-reason") => ("reason", Value::Null),
        ("search", "null-terms") => ("terms", Value::Null),
        ("create" | "update", "zero-days") => ("durationDays", json!(0)),
        ("create", "empty-name") => ("name", json!("")),
        ("update", "invalid-kind") => ("appliesTo", json!("bad")),
        ("search", "locale-reducer" | "missing-case") => ("caseId", json!(99999999)),
        ("search", "revision") => ("terms", json!("Prior")),
        ("search", "han") => ("terms", json!("机")),
        ("search", "han-mark") => ("terms", json!("々")),
        ("search", "date-offset24") => ("dateFrom", json!("2026-01-01T00:00:00+24:00")),
        ("search", "date-comma") => ("dateTo", json!("2026-01-01T00:00:00,1Z")),
        ("search", "invalid-date") => ("dateFrom", json!("not-a-date")),
        ("search", "date-from") => ("dateFrom", json!("2021-01-01")),
        ("search", "date-to") => ("dateTo", json!("2019-01-01T00:00:00Z")),
        ("search", "date-precision") => ("dateTo", json!("2026-01-01T00:00:00.1234567890Z")),
        ("search", "date-offset") => ("dateFrom", json!("2020-01-01T08:00:00.000000000+08:00")),
        ("search", "null-channels") => ("channelIds", Value::Null),
        ("search", "null-channel-entry") => ("channelIds", json!([null])),
        ("search", "limit-overflow") => ("limit", json!(2147483648_i64)),
        _ => return raw.into(),
    };
    let mut input: Value = serde_json::from_str(raw).expect("valid base request");
    input[key] = value;
    input.to_string()
}
