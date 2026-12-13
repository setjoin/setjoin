//! Inputs include the original malformed JSON, raw UTF-16 escapes, unknown
//! identity fields, non-canonical mount and malformed path/query parameters.
use super::BoxError;
pub(super) const CHANNEL_ROUTES: &[(&str, &str, &str)] = &[
    ("browse", "GET", "/chat/channels/browse"),
    ("conversations", "GET", "/chat/conversations"),
    ("roster", "GET", "/chat/channels/{id}/members"),
    (
        "mention_search",
        "GET",
        "/chat/channels/{id}/members/search",
    ),
    ("pins", "GET", "/chat/channels/{id}/pins"),
    ("readers", "GET", "/chat/channels/{id}/readers"),
    ("messages", "GET", "/chat/channels/{id}/messages"),
    ("changes", "GET", "/chat/channels/{id}/changes"),
    ("since", "GET", "/chat/channels/{id}/messages/since"),
    ("create", "POST", "/chat/channels"),
    ("join", "POST", "/chat/channels/{id}/join"),
    ("typing", "POST", "/chat/channels/{id}/typing"),
    ("mark_read", "POST", "/chat/channels/{id}/read"),
    ("notif", "PUT", "/chat/channels/{id}/notif"),
    ("add_member", "POST", "/chat/channels/{id}/members"),
    ("update", "PATCH", "/chat/channels/{id}"),
    (
        "remove_member",
        "DELETE",
        "/chat/channels/{id}/members/{userId}",
    ),
    ("dm", "POST", "/chat/dm"),
    ("space", "POST", "/chat/channels/{id}/space"),
    (
        "preview",
        "POST",
        "/chat/channels/{id}/members/guest-preview",
    ),
    ("send", "POST", "/chat/channels/{id}/messages"),
    ("poll", "POST", "/chat/channels/{id}/polls"),
    ("schedule", "POST", "/chat/channels/{id}/messages/schedule"),
    ("federated_dm", "POST", "/chat/dm/federated"),
    ("federation_bind", "POST", "/chat/channels/{id}/federation"),
    ("federation_roster", "GET", "/chat/channels/{id}/federation"),
    (
        "federation_invite",
        "POST",
        "/chat/channels/{id}/federation/invite",
    ),
    (
        "federation_remove",
        "POST",
        "/chat/channels/{id}/federation/remove",
    ),
];
pub(super) fn route_info(route: &str) -> Result<(&'static str, &'static str), BoxError> {
    CHANNEL_ROUTES
        .iter()
        .find(|(name, _, _)| *name == route)
        .map(|(_, method, path)| (*method, *path))
        .ok_or_else(|| "unknown channel route".into())
}

pub(super) fn path(
    canonical: &str,
    case: &str,
    writing: bool,
    channel: i64,
    user: i64,
    other: i64,
) -> String {
    let mut request_path = if canonical.contains("{id}") {
        format!(
            "/api{}",
            canonical.replace(
                "{id}",
                &if case == "invalid" {
                    "bad".into()
                } else {
                    channel.to_string()
                }
            )
        )
    } else {
        format!(
            "{}{}",
            if case == "invalid" && !writing {
                "/%61pi"
            } else {
                "/api"
            },
            canonical
        )
    };
    if canonical.contains("{userId}") {
        request_path = request_path.replace(
            "{userId}",
            &if case.starts_with("foreign") {
                user.to_string()
            } else {
                other.to_string()
            },
        );
    }
    if case == "invalid_user" {
        request_path = request_path.replace(&format!("/members/{}", other), "/members/bad");
    }
    if let Some(query) = match case {
        "bad_before" => Some("beforeSeq"),
        "bad_limit" => Some("limit"),
        "bad_around" => Some("aroundSeq"),
        "bad_seq" => Some("seq"),
        _ => None,
    } {
        request_path.push_str(&format!("?{query}=bad"));
    }
    match case {
        "negative_since" => request_path.push_str("?since=-1"),
        "duplicate_since" => request_path.push_str("?since=0&since=1"),
        "zero_limit" => request_path.push_str("?limit=0"),
        _ => {}
    }
    request_path
}

pub(super) fn body(route: &str, case: &str, writing: bool, user: i64, other: i64) -> String {
    let request_body = if route == "federation_remove" {
        r#"{"memberDomain":"chat2-peer.test","actorId":0,"mailboxId":0}"#.into()
    } else if route == "federation_invite" {
        r#"{"memberDomain":"chat2-peer.test","contactAddr":"remote@chat2-peer.test","actorId":0,"mailboxId":0}"#.into()
    } else if route == "federation_bind" {
        String::new()
    } else if route == "federated_dm" {
        if case == "invalid" {
            "{".into()
        } else {
            r#"{"remoteAddr":"remote@chat2-peer.test","actorId":0,"mailboxId":0}"#.into()
        }
    } else if route == "schedule" {
        r#"{"body":"scheduled fixture","fireAt":"2099-01-01T00:00:00Z","mentions":[],"actorId":0,"mailboxId":0}"#.into()
    } else if route == "poll" {
        r#"{"question":"fixture poll","options":["yes","no"],"multi":false,"actorId":0,"mailboxId":0}"#.into()
    } else if matches!(route, "send" | "poll") {
        r#"{"body":"fixture hello","mentions":[],"actorId":0,"mailboxId":0}"#.into()
    } else if route == "preview" {
        r#"{"email":"not-found@chat2.test"}"#.into()
    } else if route == "space" {
        String::new()
    } else if route == "dm" {
        if case == "invalid" {
            "{".into()
        } else {
            format!(
                r#"{{"userIds":[{}],"actorId":0,"mailboxId":0}}"#,
                if case.starts_with("foreign") {
                    user
                } else {
                    other
                }
            )
        }
    } else if route == "remove_member" {
        String::new()
    } else if route == "update" {
        r#"{"name":"chat2-renamed","topic":"updated topic","archived":false,"postPermission":"admins","broadcastPermission":"all","actorId":0,"mailboxId":0}"#.into()
    } else if route == "add_member" {
        r#"{"userId":__FOREIGN__,"actorId":0,"mailboxId":0}"#
            .replace("__FOREIGN__", &other.to_string())
    } else if route == "notif" {
        r#"{"level":"mentions","actorId":0,"mailboxId":0}"#.to_owned()
    } else if route == "mark_read" {
        r#"{"seq":35,"actorId":0,"mailboxId":0}"#.to_owned()
    } else if route == "join" {
        String::new()
    } else if writing {
        if case == "invalid" {
            "{".to_owned()
        } else if case == "invalid_name" {
            r#"{"name":" "}"#.to_owned()
        } else {
            r#"{"name":"chat2-created","topic":"fixture topic","visibility":"private","actorId":0,"mailboxId":0}"#.to_owned()
        }
    } else {
        String::new()
    };

    let request_body = if route == "send" && case.starts_with("commit-") {
        r#"{"body":"https://example.test/path"}"#.into()
    } else if case == "body_cap" {
        format!(r#"{{"body":"{}"}}"#, "x".repeat(1 << 20))
    } else if case == "bad_json" {
        "{".into()
    } else {
        request_body
    };
    match case {
        "folded"=>r#"{"BODY":"message"}"#.into(),
        "duplicate"=>r#"{"body":"one","bo\u0064y":"two"}"#.into(),
        "duplicate_payload"=>r#"{"body":"one","payload":{"n":2,"n":3}}"#.into(),
        "null_mention"=>r#"{"body":"one","mentions":[null]}"#.into(),
        "null_option"=>r#"{"question":"one","options":["ok",null]}"#.into(),
        "ambiguous_patch"=>r#"{"topic":"one","TOPIC":"two"}"#.into(),
        "unknown"=>r#"{"name":"valid","extra":"no"}"#.into(),
        "raw_object"=>r#"{"body":"<b>&","payload":{"nested":[{"quote":"},\"","html":"<>&","wide":1234567890123456789012345678901234567890}]},"msgType":"question"}"#.into(),
        "raw_attachment"=>r#"{"body":"fixture","attachments":[{"name":"\ud800","sha256":"SHA","size":0,"manifest":[]}]}"#.replace("SHA",&"a".repeat(64)),
        "ambiguous"=>r#"{"BODY":"\ud800","body":null,"MeNtIoNs":[null],"MSGTYPE":"question","PAYLOAD":{"raw":"<&>","nested":[{"quote":"},\""}]},"unknown":1e1000}"#.into(),
        "trailing"=>r#"{"email":"unknown@test"} {}"#.into(),
        "raw_payload"=>r#"{"body":"fixture","payload":{"value":"\ud800"}}"#.into(),
        "url_raw_query"=>r#"{"body":"https://chat4-unfurl.invalid/article?q=%zz","actorId":0}"#.into(),
        "url_malformed"=>r#"{"body":"https://chat4-unfurl.invalid/%zz","actorId":0}"#.into(),
        "url_invalid_type"=>r#"{"body":"https://example.test/path","msgType":"poll","actorId":0}"#.into(),
        "url_claim"=>r#"{"body":"https://chat4-unfurl.invalid/article","actorId":0}"#.into(),
        "url_native"|"url_cached"|"foreign_url"|"url_repeat"|"url_budget"=>r#"{"body":"https://example.test/path","actorId":0}"#.into(),
        "empty_body"=>r#"{"body":""}"#.into(),"bad_options"=>r#"{"question":"fixture poll","options":[]}"#.into(),"missing_fire"=>r#"{"body":"scheduled fixture"}"#.into(),"invalid_fire"=>r#"{"body":"scheduled fixture","fireAt":"bad"}"#.into(),
        "empty_remote"|"empty_email"|"empty_dm"=>"{}".into(),"preview_unknown"=>r#"{"email":"unknown@test","unexpected":1}"#.into(),
        "invalid_attachments"=>r#"{"body":"fixture","attachments":{}}"#.into(),"attachment_shape"|"drive_disabled"=>if route=="send"{r#"{"body":"fixture","attachments":[{}]}"#.into()}else{request_body},
        "invalid_msg_type"=>r#"{"body":"fixture","msgType":"poll"}"#.into(),"invalid_closes"=>r#"{"question":"fixture poll","options":["yes","no"],"closesAt":"bad"}"#.into(),_=>request_body}
}
