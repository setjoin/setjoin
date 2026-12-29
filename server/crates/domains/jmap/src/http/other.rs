//! Mailbox, Thread, and SearchSnippet translation (#316, #356). Account IDs
//! are resolved against the caller or an explicit delegate grant before
//! reaching the domain adapter.
use super::envelope::{i64_field, single_call, string_array_field, string_field, struct_arguments};
use crate::mailbox::Read;
use serde_json::value::RawValue;

pub enum OtherArgs {
    Valid {
        read: Read,
        bad: Vec<String>,
        too_many: bool,
    },
    Invalid(String),
}

pub struct OtherRequest {
    pub raw_account_id: String,
    pub client_id: String,
    pub method: &'static str,
    pub max_changes: Option<usize>,
    pub args: OtherArgs,
}

pub fn classify(body: &[u8]) -> Option<OtherRequest> {
    for method in [
        "Mailbox/get",
        "Mailbox/query",
        "Mailbox/changes",
        "Mailbox/queryChanges",
        "Thread/get",
        "Thread/changes",
        "SearchSnippet/get",
    ] {
        if let Some(call) = single_call(body, method) {
            return classify_call(method, &call.raw_args, &call.client_id);
        }
    }
    None
}

pub fn classify_call(method: &str, raw_args: &str, client_id: &str) -> Option<OtherRequest> {
    let method: &'static str = match method {
        "Mailbox/get" => "Mailbox/get",
        "Mailbox/query" => "Mailbox/query",
        "Mailbox/changes" => "Mailbox/changes",
        "Mailbox/queryChanges" => "Mailbox/queryChanges",
        "Thread/get" => "Thread/get",
        "Thread/changes" => "Thread/changes",
        "SearchSnippet/get" => "SearchSnippet/get",
        _ => return None,
    };
    let fields = struct_arguments(
        raw_args,
        &[
            "accountId",
            "ids",
            "properties",
            "filter",
            "sort",
            "position",
            "limit",
            "sinceState",
            "maxChanges",
            "sinceQueryState",
            "emailIds",
        ],
    )?;
    let invalid = |raw_account_id: String, msg: String| {
        Some(OtherRequest {
            raw_account_id,
            client_id: client_id.to_owned(),
            method,
            max_changes: None,
            args: OtherArgs::Invalid(msg),
        })
    };
    let raw_account_id = match fields.get("accountId") {
        None => String::new(),
        Some(raw) => match string_field(raw.get()) {
            Ok(opt) => opt.unwrap_or_default(),
            Err(msg) => return invalid(String::new(), msg),
        },
    };
    let get_string = |key: &str| -> Result<String, String> {
        match fields.get(key) {
            None => Ok(String::new()),
            Some(raw) => Ok(string_field(raw.get())?.unwrap_or_default()),
        }
    };
    let get_strings = |key: &str| -> Result<Option<Vec<String>>, String> {
        match fields.get(key) {
            None => Ok(None),
            Some(raw) => string_array_field(raw.get()),
        }
    };
    let get_i64 = |key: &str| -> Result<i64, String> {
        match fields.get(key) {
            None => Ok(0),
            Some(raw) => Ok(i64_field(raw.get())?.unwrap_or(0)),
        }
    };

    let max_changes = match (method, fields.get("maxChanges")) {
        ("Thread/changes" | "Mailbox/changes" | "Mailbox/queryChanges", Some(raw)) => {
            match i64_field(raw.get()) {
                Ok(None) => None,
                Ok(Some(n)) => match usize::try_from(n) {
                    Ok(limit) if limit > 0 => Some(limit),
                    _ => return invalid(raw_account_id, "maxChanges must be positive".into()),
                },
                Err(msg) => return invalid(raw_account_id, msg),
            }
        }
        _ => None,
    };
    let (mut bad, mut too_many) = (Vec::new(), false);
    let mut get_ids = |key: &str| -> Result<Option<Vec<String>>, String> {
        let ids = get_strings(key)?;
        too_many = ids
            .as_ref()
            .is_some_and(|ids| ids.len() > super::get::MAX_IDS);
        Ok(ids)
    };
    let read = match method {
        "Thread/get" => match get_ids("ids") {
            Ok(ids) => Read::ThreadGet(ids),
            Err(msg) => return invalid(raw_account_id, msg),
        },
        "Thread/changes" => match get_string("sinceState") {
            Ok(since) => Read::ThreadChanges(since),
            Err(msg) => return invalid(raw_account_id, msg),
        },
        "SearchSnippet/get" => {
            let raw_ids = match get_ids("emailIds") {
                Ok(ids) => ids,
                Err(msg) => return invalid(raw_account_id, msg),
            };
            let ids = raw_ids.filter(|v| !v.is_empty()).map(|items| {
                items
                    .into_iter()
                    .filter_map(|id| match super::get::parse_id(&id) {
                        Some(id) => Some(id),
                        None => {
                            bad.push(id);
                            None
                        }
                    })
                    .collect()
            });
            Read::SearchSnippet {
                filter: raw_json(fields.get("filter").map(Box::as_ref)),
                ids,
            }
        }
        "Mailbox/get" => {
            let raw_ids = match get_ids("ids") {
                Ok(ids) => ids,
                Err(msg) => return invalid(raw_account_id, msg),
            };
            let properties = match get_strings("properties") {
                Ok(props) => props,
                Err(msg) => return invalid(raw_account_id, msg),
            };
            let ids = raw_ids.map(|raw| {
                raw.into_iter()
                    .filter_map(|id| match super::get::parse_id(&id) {
                        Some(id) => Some(id),
                        None => {
                            bad.push(id);
                            None
                        }
                    })
                    .collect()
            });
            Read::Get { ids, properties }
        }
        "Mailbox/query" => {
            let position = match get_i64("position") {
                Ok(n) => match i32::try_from(n) {
                    Ok(position) => position,
                    Err(_) => return invalid(raw_account_id, "position out of range".into()),
                },
                Err(msg) => return invalid(raw_account_id, msg),
            };
            let limit = match get_i64("limit") {
                Ok(n) if n <= 0 => None,
                Ok(n) => Some(i32::try_from(n).unwrap_or(i32::MAX)),
                Err(msg) => return invalid(raw_account_id, msg),
            };
            Read::Query {
                filter: raw_json(fields.get("filter").map(Box::as_ref)),
                sort: raw_json(fields.get("sort").map(Box::as_ref)),
                position,
                limit,
            }
        }
        "Mailbox/changes" => match get_string("sinceState") {
            Ok(since) => Read::Changes(since),
            Err(msg) => return invalid(raw_account_id, msg),
        },
        "Mailbox/queryChanges" => match get_string("sinceQueryState") {
            Ok(since) => Read::QueryChanges {
                filter: raw_json(fields.get("filter").map(Box::as_ref)),
                sort: raw_json(fields.get("sort").map(Box::as_ref)),
                since,
            },
            Err(msg) => return invalid(raw_account_id, msg),
        },
        _ => unreachable!(),
    };
    Some(OtherRequest {
        raw_account_id,
        client_id: client_id.to_owned(),
        method,
        max_changes,
        args: OtherArgs::Valid {
            read,
            bad,
            too_many,
        },
    })
}

/// The reducers return complete deltas. Never truncate a delta and publish
/// a state that skips the remaining IDs.
pub(super) fn check_change_limit(
    method: &str,
    raw: &str,
    max_changes: Option<usize>,
) -> Result<(), String> {
    let Some(limit) = max_changes else {
        return Ok(());
    };
    let page: serde_json::Value = setjoin_contracts::json::parse_json(raw.as_bytes())
        .map_err(|_| super::ws_request::server_fail())?;
    let (keys, error): (&[&str], _) = match method {
        "Mailbox/queryChanges" => (&["removed", "added"], "tooManyChanges"),
        "Thread/changes" | "Mailbox/changes" => (
            &["created", "updated", "destroyed"],
            "cannotCalculateChanges",
        ),
        _ => return Err(super::ws_request::server_fail()),
    };
    let mut count = 0;
    for &key in keys {
        count += page[key]
            .as_array()
            .ok_or_else(super::ws_request::server_fail)?
            .len();
    }
    if count > limit {
        return Err(super::reply::jmap_error_json(
            error,
            400,
            "change set exceeds maxChanges",
        ));
    }
    Ok(())
}

/// A root listing has a versioned state specific to Mailbox/queryChanges.
/// Leave the token intact so the reducer can compare it with the live state.
pub(super) fn valid_since_state(read: &Read) -> bool {
    let Some(since) = read.since_state() else {
        return true;
    };
    if super::changes::since_state_is_well_formed(since) {
        return true;
    }
    let Read::QueryChanges {
        filter: Some(filter),
        ..
    } = read
    else {
        return false;
    };
    let Some(counter) = since.strip_prefix("root1-") else {
        return false;
    };
    if counter != "0" && super::envelope::canonical_id(counter).is_none() {
        return false;
    }
    struct_arguments(filter, &["parentId"])
        .and_then(|mut fields| fields.remove("parentId"))
        .is_some_and(|parent| parent.get().trim() == "null")
}

fn raw_json(value: Option<&RawValue>) -> Option<String> {
    value
        .filter(|v| v.get().trim() != "null")
        .map(|v| v.get().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn accepted(method: &str, args: Value) -> bool {
        let request = classify_call(method, &args.to_string(), "t").unwrap();
        let OtherArgs::Valid { read, .. } = request.args else {
            panic!("unexpected argument error");
        };
        valid_since_state(&read)
    }

    #[test]
    fn mailbox_query_keeps_the_account_for_out_of_range_positions() {
        for position in [i64::from(i32::MIN) - 1, i64::from(i32::MAX) + 1] {
            let args = json!({"accountId":"12","position":position});
            let request = classify_call("Mailbox/query", &args.to_string(), "c").unwrap();
            assert_eq!(request.raw_account_id, "12");
            assert!(matches!(request.args, OtherArgs::Invalid(_)));
        }
    }

    #[test]
    fn change_limits_cover_the_complete_delta_without_releasing_a_partial_state() {
        let page = r#"{"newState":"9","created":["a"],"updated":["b"],"destroyed":["c"]}"#;
        for method in ["Thread/changes", "Mailbox/changes"] {
            let call = |limit: Value| {
                let args = json!({"accountId":"12","sinceState":"5","maxChanges":limit});
                classify_call(method, &args.to_string(), "c").unwrap()
            };
            for bad in [json!(0), json!(-1), json!(1.5), json!("1")] {
                assert!(matches!(call(bad).args, OtherArgs::Invalid(_)));
            }
            assert_eq!(call(Value::Null).max_changes, None);
            let check = |limit| check_change_limit(method, page, call(limit).max_changes);
            assert_eq!(check(json!(3)), Ok(()));
            let error = check(json!(2)).unwrap_err();
            let error: Value = serde_json::from_str(&error).unwrap();
            assert_eq!(
                error["type"],
                "urn:ietf:params:jmap:error:cannotCalculateChanges"
            );
            assert!(error.get("newState").is_none());
        }
        assert_eq!(
            check_change_limit("Thread/changes", r#"{"created":[],"updated":[]}"#, Some(1)),
            Err(super::super::ws_request::server_fail())
        );
    }

    #[test]
    fn mailbox_query_changes_counts_both_sides_of_a_move_before_returning_state() {
        let method = "Mailbox/queryChanges";
        let page = r#"{"newQueryState":"9","removed":["a"],"added":[{"id":"a","index":1}]}"#;
        let call = |limit: Value| {
            let args = json!({"accountId":"12","sinceQueryState":"5","maxChanges":limit});
            classify_call(method, &args.to_string(), "c").unwrap()
        };
        for bad in [json!(0), json!(-1), json!(1.5), json!("1")] {
            let request = call(bad);
            assert_eq!(request.raw_account_id, "12");
            assert!(matches!(request.args, OtherArgs::Invalid(_)));
        }
        assert_eq!(call(Value::Null).max_changes, None);
        let check = |limit| check_change_limit(method, page, call(limit).max_changes);
        assert_eq!(check(json!(2)), Ok(()));
        let error: Value = serde_json::from_str(&check(json!(1)).unwrap_err()).unwrap();
        assert_eq!(error["type"], "urn:ietf:params:jmap:error:tooManyChanges");
        assert!(error.get("newQueryState").is_none());
        assert_eq!(
            check_change_limit(method, r#"{"added":[]}"#, Some(1)),
            Err(super::super::ws_request::server_fail())
        );
    }

    #[test]
    fn mailbox_query_changes_requires_a_supplied_state_even_at_zero() {
        for args in [
            json!({}),
            json!({"sinceQueryState":null}),
            json!({"sinceQueryState":""}),
        ] {
            assert!(!accepted("Mailbox/queryChanges", args));
        }
        assert!(accepted(
            "Mailbox/queryChanges",
            json!({"sinceQueryState":"0"})
        ));
    }

    #[test]
    fn versioned_state_is_specific_to_root_mailbox_query_changes() {
        let root = |since: &str| {
            accepted(
                "Mailbox/queryChanges",
                json!({"filter":{"parentId":null,"name":"Tree"},"sinceQueryState":since}),
            )
        };
        assert!(root("root1-0"));
        assert!(root("root1-9223372036854775807"));
        for invalid in [
            "root1-",
            "root1-+1",
            "root1-01",
            "root1--1",
            "root1-9223372036854775808",
            "root2-1",
        ] {
            assert!(!root(invalid), "{invalid}");
        }

        let token = "root1-1";
        let mut args = json!({"sinceQueryState":token});
        assert!(!accepted("Mailbox/queryChanges", args.clone()));
        for filter in [
            json!(null),
            json!({}),
            json!({"parentId":"7"}),
            json!({"parentId":"null"}),
            json!({"parentID":null}),
        ] {
            args["filter"] = filter;
            assert!(!accepted("Mailbox/queryChanges", args.clone()));
        }
        for method in ["Mailbox/changes", "Thread/changes"] {
            assert!(!accepted(method, json!({"sinceState":token})));
            assert!(accepted(method, json!({"sinceState":"0007"})));
        }
        let legacy = json!({"sinceQueryState":"+5"});
        assert!(accepted("Mailbox/queryChanges", legacy));
    }
}
