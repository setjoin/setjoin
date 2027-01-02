use super::envelope::{max_changes_field, string_array_field, string_field, struct_arguments};
use super::reply;
use serde_json::{json, Value};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use std::collections::HashSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Args {
    Get {
        ids: Option<Vec<String>>,
        properties: Option<Vec<String>>,
    },
    Changes {
        since: String,
    },
    Invalid(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub method: &'static str,
    pub raw_account_id: String,
    pub args: Args,
}

pub fn classify_call(method: &str, raw_args: &str, _client_id: &str) -> Option<Request> {
    let method: &'static str = match method {
        "Identity/get" => "Identity/get",
        "Identity/changes" => "Identity/changes",
        _ => return None,
    };
    let val: Value = serde_json::from_str(raw_args).ok()?;
    if !val.is_object() && !val.is_null() {
        return None;
    }
    let invalid = |msg: String| {
        Some(Request {
            method,
            raw_account_id: String::new(),
            args: Args::Invalid(msg),
        })
    };
    if val.is_null() {
        return Some(Request {
            method,
            raw_account_id: String::new(),
            args: if method == "Identity/changes" {
                Args::Changes {
                    since: String::new(),
                }
            } else {
                Args::Get {
                    ids: None,
                    properties: None,
                }
            },
        });
    }
    if method == "Identity/changes" {
        let fields = struct_arguments(raw_args, &["accountId", "sinceState", "maxChanges"])?;
        let raw_account_id = match fields.get("accountId") {
            None => String::new(),
            Some(raw) => match string_field(raw.get()) {
                Ok(opt) => opt.unwrap_or_default(),
                Err(msg) => return invalid(msg),
            },
        };
        let since = match fields.get("sinceState") {
            None => String::new(),
            Some(raw) => match string_field(raw.get()) {
                Ok(opt) => opt.unwrap_or_default(),
                Err(msg) => return invalid(msg),
            },
        };
        if let Some(raw) = fields.get("maxChanges") {
            if let Err(msg) = max_changes_field(raw.get()) {
                return invalid(msg);
            }
        }
        Some(Request {
            method,
            raw_account_id,
            args: Args::Changes { since },
        })
    } else {
        let fields = struct_arguments(raw_args, &["accountId", "ids", "properties"])?;
        let raw_account_id = match fields.get("accountId") {
            None => String::new(),
            Some(raw) => match string_field(raw.get()) {
                Ok(opt) => opt.unwrap_or_default(),
                Err(msg) => return invalid(msg),
            },
        };
        let ids = match fields.get("ids") {
            None => None,
            Some(raw) => match string_array_field(raw.get()) {
                Ok(opt) => opt,
                Err(msg) => return invalid(msg),
            },
        };
        let properties = match fields.get("properties") {
            None => None,
            Some(raw) => match string_array_field(raw.get()) {
                Ok(opt) => opt,
                Err(msg) => return invalid(msg),
            },
        };
        Some(Request {
            method,
            raw_account_id,
            args: Args::Get { ids, properties },
        })
    }
}

fn changes(since: &str, state: &str) -> (&'static str, String) {
    // The user timestamp covers primary and alias edits without recording which IDs changed.
    if since != state {
        return (
            "error",
            reply::failure_or_server_fail(crate::Failure::CannotCalculateChanges),
        );
    }
    (
        "Identity/changes",
        json!({
            "created": [], "destroyed": [], "updated": [], "hasMoreChanges": false,
            "newState": state, "oldState": since,
        })
        .to_string(),
    )
}

pub async fn response_call(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    r: &Request,
) -> (&'static str, String) {
    let state = crate::identity::state(tx_factory, user).await;
    let uid = user.user().get();
    let value = match &r.args {
        Args::Invalid(msg) => {
            return (
                "error",
                reply::jmap_error_json("invalidArguments", 400, msg),
            );
        }
        Args::Changes { since } => {
            let Some(state) = state else {
                return (
                    "error",
                    reply::jmap_error_json("serverFail", 500, "user not found"),
                );
            };
            return changes(since, &state);
        }
        Args::Get { ids, properties } => {
            let unavailable = || {
                (
                    "error",
                    reply::jmap_error_json("serverFail", 500, "identity unavailable"),
                )
            };
            let Some(state_str) = state else {
                return unavailable();
            };
            let Ok(primary) = crate::identity::primary(tx_factory, user).await else {
                return unavailable();
            };
            let mut p = json!({"id":format!("i{uid}"),"name":primary.name,"email":primary.email,"isDefault":true,"mayDelete":false});
            for (name, value) in [
                ("givenName", primary.given),
                ("familyName", primary.family),
                (
                    "avatar",
                    primary.avatar.map(|s| {
                        if s.is_empty() {
                            s
                        } else {
                            format!("/blobs/{s}")
                        }
                    }),
                ),
            ] {
                if let Some(value) = value.filter(|s| !s.is_empty()) {
                    p[name] = json!(value);
                }
            }
            let mut list = vec![p];
            let Ok(entries) = crate::identity::aliases(tx_factory, user).await else {
                return unavailable();
            };
            for a in entries {
                let mut row = json!({"id":format!("a{}",a.id),"name":a.name,"email":a.email,"isDefault":false,"mayDelete":true});
                for (name, value) in [("signature", a.signature), ("replyTo", a.reply)] {
                    if let Some(value) = value.filter(|s| !s.is_empty()) {
                        row[name] = json!(value);
                    }
                }
                list.push(row);
            }
            let not_found: Option<Vec<String>> = ids.as_ref().map(|req_ids| {
                let want: HashSet<&str> = req_ids.iter().map(String::as_str).collect();
                list.retain(|item| {
                    item.get("id")
                        .and_then(Value::as_str)
                        .is_some_and(|id| want.contains(id))
                });
                let found: HashSet<&str> = list
                    .iter()
                    .filter_map(|item| item.get("id").and_then(Value::as_str))
                    .collect();
                req_ids
                    .iter()
                    .filter(|id| !found.contains(id.as_str()))
                    .cloned()
                    .collect()
            });
            if let Some(props) = properties {
                let keep: HashSet<&str> = props.iter().map(String::as_str).collect();
                for item in &mut list {
                    if let Some(obj) = item.as_object_mut() {
                        obj.retain(|k, _| k == "id" || keep.contains(k.as_str()));
                    }
                }
            }
            match not_found {
                Some(nf) => json!({"list":list,"notFound":nf,"state":state_str}),
                None => json!({"list":list,"state":state_str}),
            }
        }
    };
    (r.method, value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_changes_requires_resync_when_alias_edits_cannot_be_identified() {
        for since in ["100", "102", ""] {
            let (method, raw) = changes(since, "101");
            assert_eq!(method, "error");
            let problem: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(
                problem["type"],
                "urn:ietf:params:jmap:error:cannotCalculateChanges"
            );
            assert!(problem.get("updated").is_none());
        }
        let (method, raw) = changes("101", "101");
        assert_eq!(method, "Identity/changes");
        let result: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(result["oldState"], "101");
        assert_eq!(result["newState"], "101");
        for field in ["created", "updated", "destroyed"] {
            assert_eq!(result[field], json!([]));
        }
    }

    #[test]
    fn identity_changes_validates_max_changes_even_for_an_empty_delta() {
        let classify = |limit: Value| {
            let args = json!({"sinceState":"100","maxChanges":limit});
            classify_call("Identity/changes", &args.to_string(), "c")
                .unwrap()
                .args
        };
        for bad in [
            json!(0),
            json!(-1),
            json!(1.5),
            json!("1"),
            json!(1_u64 << 53),
        ] {
            assert!(matches!(classify(bad), Args::Invalid(_)));
        }
        for limit in [Value::Null, json!(1)] {
            assert!(matches!(classify(limit), Args::Changes { .. }));
        }
    }

    #[test]
    fn identity_classifies_selectors_and_rejects_malformed_types() {
        let g = classify_call(
            "Identity/get",
            r#"{"accountId":"12","ids":["i1","a2"],"properties":["email"]}"#,
            "c0",
        )
        .unwrap();
        assert_eq!(g.raw_account_id, "12");
        assert_eq!(
            g.args,
            Args::Get {
                ids: Some(vec!["i1".into(), "a2".into()]),
                properties: Some(vec!["email".into()]),
            }
        );

        let bad_get = classify_call("Identity/get", r#"{"ids":123}"#, "c0").unwrap();
        assert!(matches!(bad_get.args, Args::Invalid(_)));

        let bad_changes = classify_call("Identity/changes", r#"{"sinceState":123}"#, "c0").unwrap();
        assert!(matches!(bad_changes.args, Args::Invalid(_)));

        let ok_changes = classify_call(
            "Identity/changes",
            r#"{"accountId":"12","sinceState":"100","maxChanges":50}"#,
            "c0",
        )
        .unwrap();
        assert_eq!(ok_changes.raw_account_id, "12");
        assert_eq!(
            ok_changes.args,
            Args::Changes {
                since: "100".into()
            }
        );
    }
}
