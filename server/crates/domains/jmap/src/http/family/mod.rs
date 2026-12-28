//! Registered JMAP methods and their family handlers (#369-#377).
//! Each family exposes METHODS. HTTP and WebSocket share the registry,
//! capability declarations, entitlement checks and dispatch order.
//! All database and identity access goes through [`seam`].
#![allow(dead_code, unused_imports, unused_macros)]

use std::future::Future;
use std::pin::Pin;

use serde_json::value::RawValue;
use serde_json::Value;

pub(crate) mod args;
pub(crate) mod reducer_error;
pub(crate) mod seam;

mod address_book;
mod calendar;
mod calendar_delegate;
pub(crate) mod calendar_event;
mod contact_card;
mod mail_draft;
mod mail_work;
mod reminder;
mod task;
mod task_list;
mod vendor_mail;

pub(crate) use crate::http::get::parse_id;
pub(crate) use seam::Cx;

/// Go's `parseArg` (`parse.go:32`): positive int64 id, or `invalidArguments`
/// `"invalid <property>"`.
pub(crate) fn parse_arg(id: &str, property: &str) -> Result<i64, MethodError> {
    parse_id(id).ok_or_else(|| MethodError::new("invalidArguments", &format!("invalid {property}")))
}

/// Every family's registry rows. Names are unique across families.
const REGISTRY: &[&[Method]] = &[
    address_book::METHODS,
    calendar::METHODS,
    calendar_delegate::METHODS,
    calendar_event::METHODS,
    contact_card::METHODS,
    mail_draft::METHODS,
    mail_work::METHODS,
    reminder::METHODS,
    task::METHODS,
    task_list::METHODS,
    vendor_mail::METHODS,
];

/// The family files, in REGISTRY order; the source guard scans exactly these.
pub(crate) const FAMILY_FILES: &[&str] = &[
    "address_book.rs",
    "calendar.rs",
    "calendar_delegate.rs",
    "calendar_event.rs",
    "contact_card.rs",
    "mail_draft.rs",
    "mail_work.rs",
    "reminder.rs",
    "task.rs",
    "task_list.rs",
    "vendor_mail.rs",
];

/// Largest argument object claimed (Go and ws_request's per-call limit).
const MAX_ARGS: usize = 2_000_000;

/// Go's `gateClass` for a delegated (shared-mailbox) `accountId`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gate {
    /// `reg`: primary account only.
    Personal,
    Read,
    Mutate,
    Submit,
    Collaborate,
}

impl Gate {
    /// Check delegated grants with V025's explicit send permissions.
    pub(crate) fn allows(self, grants: &[String]) -> bool {
        grants.iter().any(|grant| match self {
            Gate::Personal => false,
            Gate::Read => matches!(grant.as_str(), "read" | "full_access"),
            Gate::Mutate => grant == "full_access",
            Gate::Submit => matches!(grant.as_str(), "send_as" | "send_on_behalf"),
            Gate::Collaborate => {
                matches!(grant.as_str(), "send_as" | "send_on_behalf" | "full_access")
            }
        })
    }

    /// jmap_methods.tsv's gate column.
    pub(crate) fn word(self) -> &'static str {
        match self {
            Gate::Personal => "personal",
            Gate::Read => "read",
            Gate::Mutate => "mutate",
            Gate::Submit => "submit",
            Gate::Collaborate => "collaborate",
        }
    }
}

/// A method response: Go's `(name, json.RawMessage)`.
pub(crate) struct Answer {
    pub name: &'static str,
    /// Raw JSON, compacted on output like Go's `json.RawMessage`.
    pub args: String,
}

/// Go's `jmap.Error`: the error type without its URN prefix, plus the detail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MethodError {
    pub kind: String,
    pub detail: String,
}

impl MethodError {
    pub(crate) fn new(kind: &str, detail: &str) -> Self {
        Self {
            kind: kind.to_owned(),
            detail: detail.to_owned(),
        }
    }

    /// Go's default `mapReducerErr` arm.
    pub(crate) fn server_fail() -> Self {
        Self::new("serverFail", "database error")
    }

    /// Go's `Error.MarshalJSON`.
    pub(crate) fn json(&self) -> String {
        crate::problem::jmap(error_status(&self.kind), &self.kind, &self.detail)
    }
}

pub(crate) type Handled = Result<Answer, MethodError>;
pub(crate) type Reply<'a> = Pin<Box<dyn Future<Output = Handled> + Send + 'a>>;

/// One method declaration shared by the HTTP and WebSocket dispatchers.
pub(crate) struct Method {
    pub name: &'static str,
    pub capability: &'static str,
    /// Family-specific gate. The shared dispatcher already checks mail capabilities.
    pub app: &'static str,
    pub gate: Gate,
    /// Resolves a mailbox account. User-scoped task list handlers omit it.
    pub account: bool,
    /// Writes, advances state or sends notifications.
    pub mutator: bool,
    /// Accepts a state, lease or revision precondition.
    pub state: bool,
    pub run: for<'a> fn(&'a Cx<'a>) -> Reply<'a>,
}

/// A single call to a registered family method.
pub(crate) struct Request {
    pub method: &'static Method,
    pub args: String,
    pub client_id: String,
}

pub(super) fn registered() -> impl Iterator<Item = &'static Method> {
    REGISTRY.iter().flat_map(|family| family.iter())
}

pub(crate) fn find(name: &str) -> Option<&'static Method> {
    registered().find(|method| method.name == name)
}

/// `Some` only for `{"using":[..],"methodCalls":[[name,args,id]]}` naming a
/// registered family method whose capability `using` declares, with
/// args that are JSON (`null`, an object without result references, or any
/// other value `serve` rejects) of at most 2 MB and depth 128. The shared
/// batch executor resolves `#key` references before dispatch.
pub(crate) fn classify(body: &[u8]) -> Option<Request> {
    classify_with(body, find)
}

pub(super) fn classify_call(name: &str, raw: &str, client_id: &str) -> Option<Request> {
    let method = find(name)?;
    Some(Request {
        method,
        args: raw.to_owned(),
        client_id: client_id.to_owned(),
    })
}

fn classify_with(body: &[u8], find: impl Fn(&str) -> Option<&'static Method>) -> Option<Request> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        using: Vec<String>,
        #[serde(rename = "methodCalls")]
        calls: Vec<(String, Box<RawValue>, String)>,
    }
    let body: Body = serde_json::from_slice(body).ok()?;
    let [(name, args, client_id)] = body.calls.as_slice() else {
        return None;
    };
    let method = find(name.as_str())?;
    if !body.using.iter().any(|c| c == method.capability) {
        return None;
    }
    let raw = args.get();
    if raw.len() > MAX_ARGS {
        return None;
    }
    if let Value::Object(map) = serde_json::from_str::<Value>(raw).ok()? {
        if map.keys().any(|key| key.starts_with('#')) {
            return None;
        }
    }
    Some(Request {
        method,
        args: raw.to_owned(),
        client_id: client_id.clone(),
    })
}

/// Go's `errorStatus` (handler.go:125).
pub(crate) fn error_status(kind: &str) -> u16 {
    match kind {
        "invalidArguments"
        | "invalidPatch"
        | "invalidProperties"
        | "notJSON"
        | "notRequest"
        | "unknownMethod"
        | "unknownCapability"
        | "invalidResultReference" => 400,
        "accountNotFound"
        | "accountNotSupportedByMethod"
        | "anchorNotFound"
        | "blobNotFound"
        | "calendarEventNotFound"
        | "emailNotFound"
        | "mailboxNotFound"
        | "stateMismatch"
        | "singleton"
        | "cannotCalculateChanges"
        | "requestTooLarge" => 400,
        "accountReadOnly" => 403,
        "tooLarge" => 413,
        "rateLimit" => 429,
        _ => 500,
    }
}

/// Go's `json.RawMessage` output: compacted, HTML-escaped strings.
pub(crate) use crate::http::reply::compact_json;

/// Go's `json.Marshal(map[string]any)`: sorted keys, HTML-escaped strings.
pub(crate) fn go_map(entries: Vec<(&str, Value)>) -> String {
    let map: std::collections::BTreeMap<&str, Value> = entries.into_iter().collect();
    compact_json(&serde_json::to_string(&map).expect("map JSON")).expect("map JSON")
}

/// Go `ExecuteBatch` `extractCreatedIDs` (`handler.go:742`): collect `/set` creations.
fn created_ids(name: &str, args: &str) -> Option<String> {
    if !name.ends_with("/set") {
        return None;
    }
    #[derive(serde::Deserialize)]
    struct Creation {
        #[serde(default)]
        id: String,
    }
    #[derive(serde::Deserialize)]
    struct SetResult {
        created: Option<std::collections::BTreeMap<String, Option<Creation>>>,
    }
    let SetResult {
        created: Some(created),
    } = serde_json::from_str(args).ok()?
    else {
        return None;
    };
    if created.is_empty() {
        return None;
    }
    let ids: std::collections::BTreeMap<String, String> = created
        .into_iter()
        .map(|(k, v)| (k, v.map_or_else(String::new, |c| c.id)))
        .collect();
    compact_json(&serde_json::to_string(&ids).ok()?)
}

pub(super) fn app_forbidden() -> MethodError {
    MethodError::new("forbidden", "access to this app is not permitted")
}

/// Go's `dispatchInvocation` (handler.go:1527), returning `(name, compacted_args)`.
pub(super) async fn serve_call(cx: &Cx<'_>) -> (&'static str, String) {
    let method = cx.method();
    let handled = if !matches!(
        serde_json::from_str::<Value>(cx.args()),
        Ok(Value::Object(_) | Value::Null)
    ) {
        Err(MethodError::new(
            "invalidArguments",
            "args must be a JSON object",
        ))
    } else if !method.app.is_empty() && !cx.app_allowed().await {
        Err(app_forbidden())
    } else {
        (method.run)(cx).await
    };
    match handled {
        Ok(answer) => match compact_json(&answer.args) {
            Some(args) => (answer.name, args),
            None => ("error", MethodError::server_fail().json()),
        },
        Err(error) => ("error", error.json()),
    }
}

/// Go's `dispatchInvocation` (handler.go:1527) and the HTTP envelope.
pub(super) async fn serve(cx: &Cx<'_>, client_id: &str, session: &str) -> String {
    let (name, args) = serve_call(cx).await;
    match created_ids(name, &args) {
        Some(ids) => format!(
            "{{\"sessionState\":{},\"methodResponses\":[[{},{},{}]],\"createdIds\":{}}}\n",
            seam::json_string(session),
            seam::json_string(name),
            args,
            seam::json_string(client_id),
            ids
        ),
        None => format!(
            "{{\"sessionState\":{},\"methodResponses\":[[{},{},{}]]}}\n",
            seam::json_string(session),
            seam::json_string(name),
            args,
            seam::json_string(client_id)
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use crate::ports::JmapScope;
    use serde_json::json;
    use setjoin_contracts::ids::{ActorId, Generation, MailboxId};

    use super::*;

    const METHOD_METADATA: &str =
        include_str!("../../../../../../bins/setjoind/data/jmap_methods.tsv");

    fn run_answer<'a>(_: &'a Cx<'a>) -> Reply<'a> {
        Box::pin(async {
            Ok(Answer {
                name: "Test/get",
                args: "{\"a\": 1}".into(),
            })
        })
    }

    static TESTS: [Method; 2] = [
        Method {
            name: "Test/get",
            capability: "urn:test",
            app: "",
            gate: Gate::Personal,
            account: true,
            mutator: false,
            state: false,
            run: run_answer,
        },
        Method {
            name: "Test/set",
            capability: "urn:test",
            app: "tests",
            gate: Gate::Read,
            account: true,
            mutator: true,
            state: true,
            run: run_answer,
        },
    ];

    fn test_find(name: &str) -> Option<&'static Method> {
        TESTS.iter().find(|method| method.name == name)
    }

    fn body(using: &str, name: &str, args: &str) -> Vec<u8> {
        format!(r#"{{"using":["{using}"],"methodCalls":[["{name}",{args},"c1"]]}}"#).into_bytes()
    }

    #[test]
    fn calendar_availability_is_a_personal_read_on_both_transports() {
        let name = "CalendarEvent/queryAvailability";
        let capability = "urn:ietf:params:jmap:calendars";
        let args = r#"{"personIds":[null,"9007199254740993"],"durationMinutes":30}"#;
        let raw = body(capability, name, args);
        let single = classify(&raw).expect("calendar availability must be registered");
        let socket =
            classify_call(name, args, "socket-923").expect("classify the same socket call");
        for request in [&single, &socket] {
            assert_eq!(request.method.name, name);
            assert_eq!(request.method.capability, capability);
            assert_eq!(request.method.app, "calendar");
            assert_eq!(request.method.gate.word(), "personal");
            assert!(request.method.account && !request.method.mutator && !request.method.state);
            assert_eq!(request.args, args);
        }
        assert_eq!(single.client_id, "c1");
        assert_eq!(socket.client_id, "socket-923");
        assert_eq!(crate::http::ws_request::metadata(name), Some(capability));
        assert!(METHOD_METADATA
            .lines()
            .any(|row| row == format!("{name}\t{capability}\tcalendar\tpersonal")));
        assert!(classify(&body("urn:ietf:params:jmap:mail", name, args)).is_none());
        let reference = r##"{"#personIds":{"resultOf":"p","name":"ContactCard/directorySearch","path":"/list/*/id"}}"##;
        assert!(classify(&body(capability, name, reference)).is_none());
        let mut trailing = raw;
        trailing.extend_from_slice(b"{}");
        assert!(classify(&trailing).is_none());
    }

    #[test]
    fn classify_claims_only_registered_single_calls() {
        assert!(classify_with(&body("urn:test", "Test/get", "{}"), test_find).is_some());
        assert!(classify_with(&body("urn:test", "Test/get", "null"), test_find).is_some());
        assert!(classify_with(&body("urn:test", "Test/get", "[1]"), test_find).is_some());
        assert!(classify_with(&body("urn:other", "Test/get", "{}"), test_find).is_none());
        assert!(classify_with(&body("urn:test", "Test/none", "{}"), test_find).is_none());
        let two =
            br#"{"using":["urn:test"],"methodCalls":[["Test/get",{},"a"],["Test/get",{},"b"]]}"#;
        assert!(classify_with(two, test_find).is_none());
        let extra =
            br#"{"using":["urn:test"],"methodCalls":[["Test/get",{},"a"]],"createdIds":{}}"#;
        assert!(classify_with(extra, test_find).is_none());
    }

    #[test]
    fn single_call_shortcut_excludes_references_and_large_or_deep_arguments() {
        let reference = r##"{"#ids":{"resultOf":"a","name":"Test/get","path":"/ids"}}"##;
        assert!(classify_with(&body("urn:test", "Test/get", reference), test_find).is_none());
        let large = format!(r#"{{"x":"{}"}}"#, "a".repeat(MAX_ARGS));
        assert!(classify_with(&body("urn:test", "Test/get", &large), test_find).is_none());
        let deep = format!(r#"{{"x":{}{}}}"#, "[".repeat(200), "]".repeat(200));
        assert!(classify_with(&body("urn:test", "Test/get", &deep), test_find).is_none());
    }

    #[test]
    fn delegated_grants_follow_the_method_gate() {
        let grants = |g: &[&str]| g.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(!Gate::Personal.allows(&grants(&["full_access"])));
        assert!(Gate::Read.allows(&grants(&["read"])));
        assert!(Gate::Read.allows(&grants(&["full_access"])));
        assert!(!Gate::Read.allows(&grants(&["send_as"])));
        assert!(!Gate::Read.allows(&grants(&["send_on_behalf"])));
        assert!(!Gate::Read.allows(&grants(&["manage_calendar"])));
        assert!(Gate::Mutate.allows(&grants(&["full_access"])));
        assert!(!Gate::Mutate.allows(&grants(&["send_as"])));
        assert!(Gate::Collaborate.allows(&grants(&["send_on_behalf"])));
        assert!(Gate::Collaborate.allows(&grants(&["full_access"])));
        assert!(!Gate::Submit.allows(&grants(&["full_access"])));
        assert!(Gate::Submit.allows(&grants(&["send_as"])));
        assert!(Gate::Submit.allows(&grants(&["send_on_behalf"])));
        assert!(!Gate::Submit.allows(&grants(&["read"])));
        assert_eq!(error_status("notFound"), 500);
        assert_eq!(error_status("forbidden"), 500);
        assert_eq!(error_status("accountNotFound"), 400);
        assert_eq!(error_status("invalidArguments"), 400);
    }

    #[test]
    fn map_sorts_keys_and_preserves_json_strings() {
        assert_eq!(
            go_map(vec![("b", json!("<")), ("a", json!(1))]),
            r#"{"a":1,"b":"<"}"#
        );
    }

    #[tokio::test]
    async fn serve_answers_jmap_shapes_without_a_database() {
        fn run_set<'a>(_: &'a Cx<'a>) -> Reply<'a> {
            Box::pin(async {
                Ok(Answer {
                    name: "Test/set",
                    args: r#"{"created":{"c1":{"id":"19000001"}}}"#.into(),
                })
            })
        }
        static SET_METHOD: Method = Method {
            name: "Test/set",
            mutator: true,
            state: true,
            run: run_set,
            ..TESTS[0]
        };
        let exec =
            setjoin_conformance::harness::request_tx("host=127.0.0.1 port=1 user=x dbname=x", 1)
                .expect("lazy pool");
        let auth = JmapScope::for_mailbox(
            ActorId::new(1).expect("actor"),
            MailboxId::new(2).expect("mailbox"),
            Generation(1),
        );
        let cx = Cx::new(exec.clone(), None, &auth, 1, 2, &TESTS[0], "[1]");
        assert_eq!(
            serve(&cx, "c1", "s").await,
            "{\"sessionState\":\"s\",\"methodResponses\":[[\"error\",{\"type\":\"urn:ietf:params:jmap:error:invalidArguments\",\"status\":400,\"detail\":\"args must be a JSON object\"},\"c1\"]]}\n"
        );
        let cx = Cx::new(exec.clone(), None, &auth, 1, 2, &TESTS[0], "null");
        assert_eq!(
            serve(&cx, "c1", "s").await,
            "{\"sessionState\":\"s\",\"methodResponses\":[[\"Test/get\",{\"a\":1},\"c1\"]]}\n"
        );
        fn run_created<'a>(_: &'a Cx<'a>) -> Reply<'a> {
            Box::pin(async {
                Ok(Answer {
                    name: "Test/set",
                    args: r#"{"created":{"b<":{"id":"2"},"a":{"id":"1"}}}"#.into(),
                })
            })
        }
        static CREATED: Method = Method {
            name: "Test/set",
            capability: "urn:test",
            app: "",
            gate: Gate::Personal,
            account: true,
            mutator: true,
            state: false,
            run: run_created,
        };
        let cx = Cx::new(exec.clone(), None, &auth, 1, 2, &CREATED, "{}");
        assert_eq!(
            serve(&cx, "c1", "s").await,
            "{\"sessionState\":\"s\",\"methodResponses\":[[\"Test/set\",{\"created\":{\"b<\":{\"id\":\"2\"},\"a\":{\"id\":\"1\"}}},\"c1\"]],\"createdIds\":{\"a\":\"1\",\"b<\":\"2\"}}\n"
        );
        let cx = Cx::new(exec.clone(), None, &auth, 1, 2, &SET_METHOD, "null");
        assert_eq!(
            serve(&cx, "c1", "s").await,
            "{\"sessionState\":\"s\",\"methodResponses\":[[\"Test/set\",{\"created\":{\"c1\":{\"id\":\"19000001\"}}},\"c1\"]],\"createdIds\":{\"c1\":\"19000001\"}}\n"
        );
        assert_eq!(
            created_ids("Test/set", r#"{"created":{"c1":{"id":"19000001"}}}"#).as_deref(),
            Some(r#"{"c1":"19000001"}"#)
        );
        assert_eq!(created_ids("Test/set", r#"{"created":{}}"#), None);
        assert_eq!(
            created_ids("Test/get", r#"{"created":{"c1":{"id":"1"}}}"#),
            None
        );
    }

    #[test]
    fn reminder_requires_its_own_capability() {
        for name in ["Reminder/get", "Reminder/dismiss", "Reminder/snooze"] {
            assert!(
                classify(&body("urn:setjoin:params:jmap:reminders", name, "{}")).is_some(),
                "{name} should be claimed with reminder capability"
            );
            assert!(
                classify(&body("urn:ietf:params:jmap:mail", name, "{}")).is_none(),
                "{name} requires reminders capability"
            );
        }
    }

    #[test]
    fn registry_owns_each_family_method_and_agrees_with_websocket_metadata() {
        let mut metadata = BTreeMap::new();
        for line in METHOD_METADATA.lines() {
            let fields: Vec<_> = line.split('\t').collect();
            assert_eq!(fields.len(), 4, "jmap_methods.tsv row {line:?}");
            let name = fields[0];
            assert!(
                metadata.insert(name, fields).is_none(),
                "{name} listed twice"
            );
        }
        assert!(metadata.contains_key("Reminder/get"));
        let mut seen = BTreeSet::new();
        for method in registered() {
            assert!(seen.insert(method.name), "{} registered twice", method.name);
            let row = metadata
                .get(method.name)
                .unwrap_or_else(|| panic!("{} is not in jmap_methods.tsv", method.name));
            assert_eq!(
                (method.capability, method.app, method.gate.word()),
                (row[1], row[2], row[3]),
                "{}",
                method.name
            );
            assert_eq!(
                crate::http::ws_request::metadata(method.name),
                Some(method.capability),
                "{}",
                method.name
            );
            assert_eq!(
                method.account,
                !seam::WORKER_TASK_METHODS.contains(&method.name),
                "{} account flag",
                method.name
            );
        }
    }

    /// Keep the three flags independent of the dispatcher and of the shared
    /// capability table. Sorting the rows retains duplicate registrations.
    #[test]
    fn family_methods_preserve_account_mutation_and_state_contracts() {
        let expected = include_str!("../../../tests/family_methods.tsv");
        let mut rows: Vec<_> = registered()
            .map(|method| {
                format!(
                    "{}\t{}\t{}\t{}",
                    method.name, method.account, method.mutator, method.state
                )
            })
            .collect();
        rows.sort_unstable();
        assert_eq!(
            format!("method\taccount\tmutator\tstate\n{}\n", rows.join("\n")),
            expected
        );
    }
}
