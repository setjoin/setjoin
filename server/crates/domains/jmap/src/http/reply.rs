//! The bytes and headers Go writes for the `Email/set` the route serves.
//!
//! Body: `httputil.WriteJSON` of `jmap.Response` — `json.Encoder` output with
//! a trailing newline, `sessionState` before `methodResponses`, no
//! `createdIds`. The `Email/set` arguments are Go's re-marshalled map of the
//! reducer's JSONB, so keys are sorted (`accountId`, `newState`,
//! `notUpdated`, `oldState`, `updated`) and `updated` is the reducer's array
//! of numeric ids. Every interpolated value is a decimal or a client id the
//! classifier restricted to `[A-Za-z0-9._:-]`, so no JSON escaping arises.
//!
//! Headers: those Go's HTTP listener chain sets on this response
//! (`RequestID`, `CacheControl`, `SecurityHeaders`, `WriteJSON`); `HSTS` is
//! only on Go's TLS listener, which the gateway never fronts.

use hyper::{Response, StatusCode};

use super::Body;

/// What the command did, in the reducer's terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome<'a> {
    /// The message was updated (changed or already in that state).
    Updated { old_state: i64, new_state: i64 },
    /// No such message in the caller's mailbox.
    NotFound { state: i64 },
    /// The reducer's per-item error for the message (committed, no state
    /// change): `set_error` is its `notUpdated` entry as JSONB text, which
    /// Go passes through as a `json.RawMessage`.
    NotUpdated { state: i64, set_error: &'a str },
    /// Known not committed: Go's `mapReducerErr` default arm.
    Failed,
    /// Commit outcome unknown: never success; carries the operation id.
    Unknown { operation: [u8; 16] },
}

pub(super) fn seen_call(
    mailbox: i64,
    message: i64,
    outcome: Outcome<'_>,
) -> (&'static str, String) {
    match outcome {
        Outcome::Updated {
            old_state,
            new_state,
        } => (
            "Email/set",
            format!(
                r#"{{"accountId":"{mailbox}","newState":"{new_state}","notUpdated":{{}},"oldState":"{old_state}","updated":{{"{message}":null}}}}"#
            ),
        ),
        Outcome::NotFound { state } => (
            "Email/set",
            format!(
                r#"{{"accountId":"{mailbox}","newState":"{state}","notUpdated":{{"{message}":{{"type":"notFound"}}}},"oldState":"{state}","updated":{{}}}}"#
            ),
        ),
        Outcome::NotUpdated { state, set_error } => match compact_json(set_error) {
            Some(entry) => (
                "Email/set",
                format!(
                    r#"{{"accountId":"{mailbox}","newState":"{state}","notUpdated":{{"{message}":{entry}}},"oldState":"{state}","updated":{{}}}}"#
                ),
            ),
            // Not JSON (never from a JSONB column): no partial answer.
            None => ("error", server_fail("database error")),
        },
        Outcome::Failed => ("error", server_fail("database error")),
        Outcome::Unknown { operation } => {
            let hex = hex(&operation);
            (
                "error",
                server_fail(&format!("commit outcome unknown; look up operation {hex}")),
            )
        }
    }
}

pub fn body(
    session_state: &str,
    mailbox: i64,
    message: i64,
    client_id: &str,
    outcome: Outcome<'_>,
) -> String {
    let (name, args) = seen_call(mailbox, message, outcome);
    format!(
        r#"{{"sessionState":"{session_state}","methodResponses":[["{name}",{args},"{client_id}"]]}}"#
    ) + "\n"
}

/// Compact JSON while preserving string contents, key order and numeric spelling.
pub use setjoin_http_wire::input::compact_json;

/// Encode sorted keys as UTF-8 JSON and compact each raw value without
/// rewriting string contents or numeric literals.
pub fn marshal_sorted(
    object: &std::collections::BTreeMap<String, Box<serde_json::value::RawValue>>,
) -> Option<String> {
    let mut out = String::from("{");
    for (i, (key, value)) in object.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&compact_json(&serde_json::to_string(key).ok()?)?);
        out.push(':');
        out.push_str(&compact_json(value.get())?);
    }
    out.push('}');
    Some(out)
}

/// Lower-case hex of an operation id (the form clients and logs see).
pub fn hex(operation: &[u8; 16]) -> String {
    operation.iter().map(|b| format!("{b:02x}")).collect()
}

/// Go's answer to a method that returned a reducer-backed object: the
/// response envelope around the reducer JSONB compacted as `json.RawMessage`.
/// `None` when `raw` is not JSON (the caller forwards).
pub fn method_response(
    session_state: &str,
    name: &str,
    raw: &str,
    client_id: &str,
) -> Option<String> {
    let args = compact_json(raw)?;
    Some(
        format!(
            r#"{{"sessionState":"{session_state}","methodResponses":[["{name}",{args},"{client_id}"]]}}"#
        ) + "\n",
    )
}

/// Go's method-level error (`jmap.Error`): an RFC 7807 object whose `status`
/// is `errorStatus(type)`, inside HTTP 200. `detail` is plain ASCII here.
pub fn method_error(
    session_state: &str,
    error_type: &str,
    status: u16,
    detail: &str,
    client_id: &str,
) -> String {
    let problem = setjoin_http_wire::problem::jmap(status, error_type, detail);
    format!(
        r#"{{"sessionState":"{session_state}","methodResponses":[["error",{problem},"{client_id}"]]}}"#
    ) + "\n"
}

/// Go's method error for a deterministic reducer failure
/// ([`crate::Failure`]); `None` for `Forward`.
pub fn failure_error(
    session_state: &str,
    failure: crate::Failure,
    client_id: &str,
) -> Option<String> {
    use crate::Failure;
    let (kind, status, detail) = match failure {
        Failure::AccountNotFound => (
            "accountNotFound",
            400,
            "accountId does not match an existing account",
        ),
        Failure::CannotCalculateChanges => (
            "cannotCalculateChanges",
            400,
            "client must resync (sinceState too old)",
        ),
        Failure::Forbidden => ("forbidden", 500, "access denied"),
        Failure::ServerFail => ("serverFail", 500, "database error"),
        Failure::Forward => return None,
    };
    Some(method_error(session_state, kind, status, detail, client_id))
}

fn server_fail(detail: &str) -> String {
    format!(
        r#"{{"type":"urn:ietf:params:jmap:error:serverFail","status":500,"detail":"{detail}"}}"#
    )
}

pub(super) fn jmap_error_json(kind: &str, status: u16, detail: &str) -> String {
    setjoin_http_wire::problem::jmap(status, kind, detail)
}

pub(super) fn failure_json(failure: crate::Failure) -> Option<String> {
    use crate::Failure;
    let (kind, status, detail) = match failure {
        Failure::AccountNotFound => (
            "accountNotFound",
            400,
            "accountId does not match an existing account",
        ),
        Failure::CannotCalculateChanges => (
            "cannotCalculateChanges",
            400,
            "client must resync (sinceState too old)",
        ),
        Failure::Forbidden => ("forbidden", 500, "access denied"),
        Failure::ServerFail => ("serverFail", 500, "database error"),
        Failure::Forward => return None,
    };
    Some(jmap_error_json(kind, status, detail))
}

pub(super) fn failure_or_server_fail(failure: crate::Failure) -> String {
    failure_json(failure).unwrap_or_else(|| jmap_error_json("serverFail", 500, "database error"))
}

pub(super) fn collect_created_ids(
    calls: &[super::ws_request::Call],
) -> std::collections::BTreeMap<String, String> {
    #[derive(serde::Deserialize)]
    struct Creation {
        id: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct SetResult {
        created: Option<std::collections::BTreeMap<String, Option<Creation>>>,
    }
    let mut created_ids = std::collections::BTreeMap::new();
    for call in calls.iter().filter(|call| call.name.ends_with("/set")) {
        if let Ok(SetResult {
            created: Some(created),
        }) = serde_json::from_str(call.args.get())
        {
            for (key, creation) in created {
                created_ids.insert(key, creation.and_then(|entry| entry.id).unwrap_or_default());
            }
        }
    }
    created_ids
}

pub(super) fn http_batch_response(
    session_state: &str,
    calls: &[super::ws_request::Call],
) -> String {
    let mut out = format!(
        "{{\"sessionState\":{},\"methodResponses\":[",
        setjoin_http_wire::json_string(session_state)
    );
    for (index, call) in calls.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "[{},{},{}]",
            setjoin_http_wire::json_string(&call.name),
            call.args.get(),
            setjoin_http_wire::json_string(&call.id)
        ));
    }
    out.push(']');
    let created_ids = collect_created_ids(calls);
    if !created_ids.is_empty() {
        out.push_str(",\"createdIds\":");
        out.push_str(
            &compact_json(&serde_json::to_string(&created_ids).expect("created IDs"))
                .expect("created IDs JSON"),
        );
    }
    out.push_str("}\n");
    out
}

pub use setjoin_http_wire::response::request_id;
pub use setjoin_http_wire::response::security_headers;

pub fn response(body: String, scheme: &str, request_id: String) -> Response<Body> {
    setjoin_http_wire::response::json_response(body, StatusCode::OK, scheme, &request_id)
}

/// Go's JMAP ProblemDetails has its own body projection.
pub fn problem_response(
    status: u16,
    kind: &str,
    detail: &str,
    scheme: &str,
    request_id: String,
) -> Response<Body> {
    let body = setjoin_http_wire::problem::jmap(status, kind, detail) + "\n";
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    setjoin_http_wire::response::problem_response(body, status, None, scheme, &request_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    #[test]
    fn mark_read_acknowledges_exactly_one_item_or_reports_a_method_error() {
        use serde_json::{json, Value};
        let expected = |old, updated, failed| {
            json!({
                "accountId":"37","oldState":format!("{old}"),"newState":"70",
                "updated":updated,"notUpdated":failed
            })
        };
        let cases = [
            (
                11,
                Outcome::Updated {
                    old_state: 69,
                    new_state: 70,
                },
                "Email/set",
                expected(69, json!({"11":null}), json!({})),
            ),
            (
                11,
                Outcome::Updated {
                    old_state: 70,
                    new_state: 70,
                },
                "Email/set",
                expected(70, json!({"11":null}), json!({})),
            ),
            (
                999_999_999,
                Outcome::NotFound { state: 70 },
                "Email/set",
                expected(70, json!({}), json!({"999999999":{"type":"notFound"}})),
            ),
            (
                13,
                Outcome::NotUpdated {
                    state: 70,
                    set_error: r#"{"type": "invalidArguments", "description": "Update failed"}"#,
                },
                "Email/set",
                expected(
                    70,
                    json!({}),
                    json!({"13":{"type":"invalidArguments","description":"Update failed"}}),
                ),
            ),
            (
                12,
                Outcome::Failed,
                "error",
                json!({"type":"urn:ietf:params:jmap:error:serverFail","status":500,"detail":"database error"}),
            ),
        ];
        for (message, outcome, method, args) in cases {
            let response = body("session-42", 37, message, "s1", outcome);
            assert!(response.ends_with('\n'));
            assert_eq!(
                serde_json::from_str::<Value>(&response).unwrap(),
                json!({"sessionState":"session-42","methodResponses":[[method,args,"s1"]]})
            );
        }
    }

    #[test]
    fn raw_entries_are_compacted_without_rewriting_strings() {
        assert_eq!(
            compact_json(r#"{"type": "x", "description": "a <b> & \"c\"   d"}"#).as_deref(),
            Some(r#"{"type":"x","description":"a <b> & \"c\"   d"}"#)
        );
        assert_eq!(
            compact_json("{\"d\": \"line\u{2028}sep\"}").as_deref(),
            Some("{\"d\":\"line\u{2028}sep\"}")
        );
        assert_eq!(compact_json("{not json"), None);
    }

    #[test]
    fn method_envelope_preserves_decimal_spelling_and_literal_text() {
        let raw = r#" { "total": 1.20e+3, "name": "a < b  & c", "entries": [1, null] } "#;
        let wire = method_response("s37", "Blob/get", raw, "c.1").unwrap();
        assert_eq!(
            wire,
            concat!(
                r#"{"sessionState":"s37","methodResponses":[["Blob/get",{"total":1.20e+3,"name":"a < b  & c","entries":[1,null]},"c.1"]]}"#,
                "\n"
            )
        );
        for invalid in ["", "{", "{} []", r#"{"entries":[1,]}"#] {
            assert!(method_response("s37", "Blob/get", invalid, "c.1").is_none());
        }
    }

    #[test]
    fn standalone_and_batched_method_failures_agree() {
        use crate::Failure;
        use serde_json::{json, Value};

        for (failure, kind, status, detail) in [
            (
                Failure::AccountNotFound,
                "accountNotFound",
                400,
                "accountId does not match an existing account",
            ),
            (
                Failure::CannotCalculateChanges,
                "cannotCalculateChanges",
                400,
                "client must resync (sinceState too old)",
            ),
            (Failure::Forbidden, "forbidden", 500, "access denied"),
            (Failure::ServerFail, "serverFail", 500, "database error"),
        ] {
            let problem = json!({
                "type":format!("urn:ietf:params:jmap:error:{kind}"),
                "status":status, "detail":detail,
            });
            let item = failure_json(failure).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&item).unwrap(), problem);
            let full = failure_error("s1", failure, "c1").unwrap();
            assert!(full.ends_with('\n'));
            assert_eq!(
                serde_json::from_str::<Value>(&full).unwrap(),
                json!({"sessionState":"s1","methodResponses":[["error",problem,"c1"]]})
            );
            assert_eq!(failure_or_server_fail(failure), item);
        }
        assert!(failure_json(Failure::Forward).is_none());
        assert!(failure_error("s1", Failure::Forward, "c1").is_none());
        assert_eq!(
            serde_json::from_str::<Value>(&failure_or_server_fail(Failure::Forward)).unwrap(),
            json!({"type":"urn:ietf:params:jmap:error:serverFail","status":500,"detail":"database error"})
        );
    }

    #[test]
    fn unreadable_set_result_and_uncertain_commit_are_distinct_errors() {
        use serde_json::{json, Value};

        let mut op = [0; 16];
        op[0] = 0x0f;
        op[15] = 0xab;
        for (outcome, detail) in [
            (
                Outcome::NotUpdated {
                    state: 22,
                    set_error: "[broken",
                },
                "database error",
            ),
            (
                Outcome::Unknown { operation: op },
                "commit outcome unknown; look up operation 0f0000000000000000000000000000ab",
            ),
        ] {
            let response = body("s42", 37, 11, "c2", outcome);
            assert_eq!(
                serde_json::from_str::<Value>(&response).unwrap(),
                json!({"sessionState":"s42","methodResponses":[["error",{
                    "type":"urn:ietf:params:jmap:error:serverFail","status":500,"detail":detail
                },"c2"]]})
            );
        }
    }

    #[test]
    fn request_ids_follow_go() {
        assert_eq!(
            request_id(Some(&HeaderValue::from_static("abc-1")), [0; 16]),
            "abc-1"
        );
        assert_eq!(
            request_id(Some(&HeaderValue::from_static("has space")), [0xff; 16]),
            "ffffffff-ffff-4fff-bfff-ffffffffffff"
        );
    }
}
