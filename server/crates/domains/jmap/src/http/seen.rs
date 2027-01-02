//! Recognise exact Seen-only calls after batch validation and reference resolution.
//! The capability receives typed booleans only. Mixed or malformed patches
//! stay on the general Email/set path with its ordinary mutation gate.

use serde_json::Value;
use setjoin_authz::principals::SetSeenUpdates;
use setjoin_contracts::ids::MessageId;

use super::envelope::{canonical_id, exact_keys, single_call};

/// A `POST /jmap` body that is exactly one `$seen` update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenRequest {
    /// Account selector. The verified owner or delegate supplies the scope.
    pub account_id: i64,
    pub message_id: i64,
    pub seen: SeenValue,
    /// The method call id, echoed back in the response.
    pub client_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeenValue {
    Flag(bool),
    EmptyString,
}

/// The standalone single-call adapter also recognises the legacy empty string.
pub fn classify(body: &[u8]) -> Option<SeenRequest> {
    let call = single_call(body, "Email/set")?;
    classify_call("Email/set", &call.raw_args, &call.client_id)
}

/// Unconditional, single-message compatibility adapter.
pub fn classify_call(method: &str, raw_args: &str, client_id: &str) -> Option<SeenRequest> {
    if method != "Email/set" {
        return None;
    }
    let parsed: Value = setjoin_http_wire::input::parse_json(raw_args.as_bytes()).ok()?;
    let args = exact_keys(&parsed, &["accountId", "update"], &["create", "destroy"])?;
    for optional in ["create", "destroy"] {
        if args.get(optional).is_some_and(|v| !v.is_null()) {
            return None;
        }
    }
    let account_id = canonical_id(args.get("accountId")?.as_str()?)?;
    let update = args.get("update")?.as_object()?;
    if update.len() != 1 {
        return None;
    }
    let (id, patch) = update.iter().next()?;
    let message_id = canonical_id(id)?;
    let seen = parse_patch(patch)?;

    Some(SeenRequest {
        account_id,
        message_id,
        seen,
        client_id: client_id.to_owned(),
    })
}

fn parse_patch(patch: &Value) -> Option<SeenValue> {
    if let Some(path) = exact_keys(patch, &["keywords/$seen"], &[]) {
        // jmap_email_set_update treats JSON Pointer removal as clearing the flag.
        return match path.get("keywords/$seen")? {
            Value::Bool(value) => Some(SeenValue::Flag(*value)),
            Value::Null => Some(SeenValue::Flag(false)),
            _ => None,
        };
    }
    let patch = exact_keys(patch, &["keywords"], &[])?;
    let keywords = exact_keys(patch.get("keywords")?, &["$seen"], &[])?;
    match keywords.get("$seen")? {
        Value::Bool(value) => Some(SeenValue::Flag(*value)),
        Value::String(value) if value.is_empty() => Some(SeenValue::EmptyString),
        _ => None,
    }
}

pub(super) struct SeenBatch {
    pub account_id: i64,
    pub updates: SetSeenUpdates,
}

/// Admit the entire method or none of it. Never split off an allowed subset.
pub(super) fn classify_batch(raw_args: &str) -> Option<SeenBatch> {
    let parsed: Value = setjoin_http_wire::input::parse_json(raw_args.as_bytes()).ok()?;
    let args = exact_keys(
        &parsed,
        &["accountId", "update"],
        &["create", "destroy", "ifInState"],
    )?;
    if ["create", "destroy"]
        .iter()
        .any(|key| args.get(*key).is_some_and(|v| !v.is_null()))
    {
        return None;
    }
    let account_id = canonical_id(args.get("accountId")?.as_str()?)?;
    let if_in_state = match args.get("ifInState") {
        None | Some(Value::Null) => None,
        Some(Value::String(state)) => Some(state.clone()),
        _ => return None,
    };
    let patches = args.get("update")?.as_object()?;
    if !(1..=SetSeenUpdates::MAX_MESSAGES).contains(&patches.len()) {
        return None;
    }
    let mut flags = std::collections::BTreeMap::new();
    for (raw_id, patch) in patches {
        let id = MessageId::new(canonical_id(raw_id)?).ok()?;
        let SeenValue::Flag(flag) = parse_patch(patch)? else {
            return None;
        };
        flags.insert(id, flag);
    }
    Some(SeenBatch {
        account_id,
        updates: SetSeenUpdates { flags, if_in_state },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const WEBMAIL: &str = r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{"accountId":"12","create":null,"update":{"345":{"keywords":{"$seen":true}}},"destroy":null},"0"]]}"#;

    fn with_patch(patch: &str) -> String {
        format!(
            r#"{{"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{{"accountId":"12","update":{{"345":{patch}}}}},"0"]]}}"#
        )
    }

    #[test]
    fn webmail_mark_read_is_a_seen_request() {
        assert_eq!(
            classify(WEBMAIL.as_bytes()),
            Some(SeenRequest {
                account_id: 12,
                message_id: 345,
                seen: SeenValue::Flag(true),
                client_id: "0".into()
            })
        );
        let unread = with_patch(r#"{"keywords":{"$seen":false}}"#);
        assert_eq!(
            classify(unread.as_bytes()).map(|r| r.seen),
            Some(SeenValue::Flag(false))
        );
    }

    #[test]
    fn seen_batch_accepts_only_boolean_flags_and_path_removal() {
        let batch = classify_batch(
            r#"{"accountId":"12","ifInState":"001","create":null,
            "update":{"2":{"keywords":{"$seen":true}},"5":{"keywords/$seen":false},
            "12":{"keywords/$seen":null},"17":{"keywords/$seen":true}},"destroy":null}"#,
        )
        .unwrap();
        assert_eq!(batch.account_id, 12);
        assert_eq!(batch.updates.if_in_state.as_deref(), Some("001"));
        assert_eq!(
            batch
                .updates
                .flags
                .into_iter()
                .map(|(id, flag)| (id.get(), flag))
                .collect::<Vec<_>>(),
            [(2, true), (5, false), (12, false), (17, true)]
        );
        let clear = with_patch(r#"{"keywords/$seen":null}"#);
        assert_eq!(
            classify(clear.as_bytes()).unwrap().seen,
            SeenValue::Flag(false)
        );
    }

    #[test]
    fn a_mixed_method_never_becomes_a_partial_seen_write() {
        for patch in [
            r#"{"keywords":{"$seen":true,"$flagged":true}}"#,
            r#"{"keywords/$seen":true,"keywords/$flagged":null}"#,
            r#"{"keywords":{"$seen":true},"keywords/$seen":false}"#,
            r#"{"keywords/$seen":false,"mailboxIds/1":true}"#,
            r#"{"keywords/$seen":true,"pinned":true}"#,
            r#"{"keywords/$seen":1}"#,
            r#"{"keywords":{"$seen":null}}"#,
            r#"{"keywords":{"$seen":""}}"#,
            r#"{"keywords":{"$seen":"true"}}"#,
            r#"{"keywords":{"$seen":true,"$seen":false}}"#,
            r#"{"snoozeUntil":null}"#,
        ] {
            let call = format!(
                r#"{{"accountId":"12","update":{{"2":{{"keywords/$seen":true}},"3":{patch}}}}}"#
            );
            assert!(classify_batch(&call).is_none(), "{call}");
        }
        for extra in [
            r#""ifInState":4"#,
            r#""destroy":["3"]"#,
            r#""create":{"c":{}}"#,
            r#""update":{"2":{"keywords/$seen":false}}"#,
        ] {
            let call = format!(
                r#"{{"accountId":"12","update":{{"2":{{"keywords/$seen":true}}}},{extra}}}"#
            );
            assert!(classify_batch(&call).is_none(), "{call}");
        }
        let mut call = serde_json::json!({"accountId":"12","update":{}});
        assert!(classify_batch(&call.to_string()).is_none());
        for id in 1..=SetSeenUpdates::MAX_MESSAGES {
            call["update"][id.to_string()] = serde_json::json!({"keywords/$seen":true});
        }
        assert!(classify_batch(&call.to_string()).is_some());
        call["update"]["129"] = serde_json::json!({"keywords/$seen":true});
        assert!(classify_batch(&call.to_string()).is_none());
    }

    #[test]
    fn any_other_patch_is_not_a_seen_request() {
        for patch in [
            r#"{"keywords":{"$seen":true,"$flagged":true}}"#,
            r#"{"keywords":{"$seen":"true"}}"#,
            r#"{"keywords":{"$seen":1}}"#,
            r#"{"keywords":{"$seen":null}}"#,
            r#"{"keywords":{}}"#,
            r#"{"keywords/$seen":"true"}"#,
            r#"{"keywords":{"$seen":true},"mailboxIds":{"1":true}}"#,
            r#"{"keywords":{"$seen":true},"snoozeUntil":null}"#,
            r#"{"Keywords":{"$seen":true}}"#,
        ] {
            assert_eq!(classify(with_patch(patch).as_bytes()), None, "{patch}");
        }
    }

    #[test]
    fn any_other_request_shape_is_not_a_seen_request() {
        let cases = [
            // two updates
            r#"{"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{"accountId":"12","update":{"1":{"keywords":{"$seen":true}},"2":{"keywords":{"$seen":true}}}},"0"]]}"#,
            // two method calls
            r#"{"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{"accountId":"12","update":{"1":{"keywords":{"$seen":true}}}},"0"],["Email/get",{"accountId":"12"},"1"]]}"#,
            // create alongside
            r#"{"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{"accountId":"12","create":{},"update":{"1":{"keywords":{"$seen":true}}}},"0"]]}"#,
            // destroy alongside
            r#"{"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{"accountId":"12","destroy":["9"],"update":{"1":{"keywords":{"$seen":true}}}},"0"]]}"#,
            // result reference
            r##"{"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{"accountId":"12","#update":{},"update":{"1":{"keywords":{"$seen":true}}}},"0"]]}"##,
            // Conditional calls require the locked batch adapter.
            r#"{"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{"accountId":"12","ifInState":"3","update":{"1":{"keywords":{"$seen":true}}}},"0"]]}"#,
            // missing mail capability
            r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Email/set",{"accountId":"12","update":{"1":{"keywords":{"$seen":true}}}},"0"]]}"#,
            // createdIds in the request
            r#"{"using":["urn:ietf:params:jmap:mail"],"createdIds":{},"methodCalls":[["Email/set",{"accountId":"12","update":{"1":{"keywords":{"$seen":true}}}},"0"]]}"#,
            // non-canonical ids
            r#"{"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{"accountId":"012","update":{"1":{"keywords":{"$seen":true}}}},"0"]]}"#,
            r#"{"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{"accountId":"12","update":{"+1":{"keywords":{"$seen":true}}}},"0"]]}"#,
            r#"{"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{"accountId":12,"update":{"1":{"keywords":{"$seen":true}}}},"0"]]}"#,
            // another method
            r#"{"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Mailbox/set",{"accountId":"12","update":{"1":{"keywords":{"$seen":true}}}},"0"]]}"#,
            // client id needing escaping, wrong arity
            r#"{"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{"accountId":"12","update":{"1":{"keywords":{"$seen":true}}}},"<a>"]]}"#,
            r#"{"using":["urn:ietf:params:jmap:mail"],"methodCalls":[["Email/set",{"accountId":"12","update":{"1":{"keywords":{"$seen":true}}}}]]}"#,
            // trailing data, not JSON
            r#"{"using":["urn:ietf:params:jmap:mail"],"methodCalls":[]} x"#,
            "not json",
        ];
        for body in cases {
            assert_eq!(classify(body.as_bytes()), None, "{body}");
        }
    }
}
