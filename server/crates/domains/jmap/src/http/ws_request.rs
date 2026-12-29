//! RFC 8887's typed envelope and RFC 8620 batch projection.
use serde::de::{MapAccess, Visitor};
use serde_json::{value::RawValue, Value};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RawScope {
    pub scope_kind: String,
    pub scope_id: String,
}

impl<'de> serde::Deserialize<'de> for RawScope {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = RawScope;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("Scope descriptor")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<RawScope, E> {
                Ok(RawScope::default())
            }
            fn visit_map<M: MapAccess<'de>>(self, mut m: M) -> Result<RawScope, M::Error> {
                let mut scope = RawScope::default();
                while let Some(key) = m.next_key::<String>()? {
                    match key.as_str() {
                        "scopeKind" | "kind" => {
                            if let Some(v) = m.next_value::<Option<String>>()? {
                                scope.scope_kind = v;
                            }
                        }
                        "scopeId" | "id" => {
                            if let Some(v) = m.next_value::<Option<String>>()? {
                                scope.scope_id = v;
                            }
                        }
                        _ => {
                            m.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(scope)
            }
        }
        d.deserialize_any(Fields)
    }
}

#[derive(Default)]
pub struct Envelope {
    pub kind: String,
    pub id: Option<String>,
    pub using: Vec<String>,
    pub calls: Option<Vec<Call>>,
    pub scopes: Option<Vec<RawScope>>,
}
#[derive(Clone)]
pub struct Call {
    pub name: String,
    pub args: Box<RawValue>,
    pub id: String,
}

impl<'de> serde::Deserialize<'de> for Call {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (name, args, id) = <(String, Box<RawValue>, String)>::deserialize(d)?;
        Ok(Self { name, args, id })
    }
}

impl<'de> serde::Deserialize<'de> for Envelope {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = Envelope;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("WebSocket envelope")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut m: M) -> Result<Envelope, M::Error> {
                let mut env = Envelope::default();
                while let Some(key) = m.next_key::<String>()? {
                    match key.as_str() {
                        "@type" => env.kind = m.next_value()?,
                        "id" => env.id = Some(m.next_value()?),
                        "using" => {
                            env.using = m.next_value::<Option<Vec<String>>>()?.unwrap_or_default();
                        }
                        "methodCalls" => {
                            env.calls = m.next_value()?;
                        }
                        "dataTypes" => {
                            m.next_value::<Option<Vec<Option<String>>>>()?;
                        }
                        "methodResponses" => {
                            m.next_value::<Option<Vec<Call>>>()?;
                        }
                        "sessionState" | "requestId" | "type" | "detail" | "pushState" => {
                            m.next_value::<Option<String>>()?;
                        }
                        "status" => {
                            m.next_value::<Option<i64>>()?;
                        }
                        "createdIds" => {
                            m.next_value::<BTreeMap<String, String>>()?;
                        }
                        "changed" => {
                            m.next_value::<Option<BTreeMap<String,Option<BTreeMap<String,Option<String>>>>>>()?;
                        }
                        "scopes" => {
                            env.scopes = m.next_value::<Option<Vec<RawScope>>>()?;
                        }
                        _ => {
                            m.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                if env.kind.is_empty() {
                    return Err(serde::de::Error::missing_field("@type"));
                }
                Ok(env)
            }
        }
        d.deserialize_map(Fields)
    }
}

pub fn decode(data: &[u8]) -> Result<Envelope, String> {
    super::decode_request(data).map_err(|error| {
        // A malformed method tuple may come before the id. Read only the
        // correlation field on error, never a partial batch (RFC 8887 §4.3.4).
        #[derive(serde::Deserialize)]
        struct Correlation {
            id: String,
        }
        let id = serde_json::from_slice::<setjoin_http_wire::input::Object<Correlation>>(data)
            .ok()
            .map(|object| object.0.id);
        error.websocket(id.as_deref())
    })
}

pub const CORE: &str = "urn:ietf:params:jmap:core";
pub const MAIL: &str = "urn:ietf:params:jmap:mail";

pub(super) async fn authorize(
    commands: &super::JmapCommands,
    identity: &setjoin_authz::push::PushIdentity,
    ctx: &crate::RequestContext,
    mailbox: setjoin_contracts::ids::MailboxId,
    preflight: Option<super::push::SessionPreflight>,
) -> Option<setjoin_authz::Authorized> {
    let authorized = commands.admission.command_authorization(identity).await?;
    if let Some(check) = preflight {
        // The primary mailbox must still match the one bound to the socket.
        if authorized.context().mailbox_id() != mailbox.get() {
            return None;
        }
        check(&commands.tx_factory, &authorized, ctx).await?;
    }
    Some(authorized)
}

pub(super) async fn execute(
    commands: &super::JmapCommands,
    identity: &setjoin_authz::push::PushIdentity,
    env: &Envelope,
    ctx: &crate::RequestContext,
    mailbox: setjoin_contracts::ids::MailboxId,
    preflight: Option<super::push::SessionPreflight>,
) -> String {
    let id = env.id.as_deref();
    let Some(authorized) = authorize(commands, identity, ctx, mailbox, preflight).await else {
        return if preflight.is_some() {
            request_error_status(id, "forbidden", 403, "")
        } else {
            request_error_status(id, "serverFail", 500, "internal error")
        };
    };
    let batch = match super::Batch::validate(&env.using, env.calls.as_deref()) {
        Ok(batch) => batch,
        Err(error) => return error.websocket(id),
    };
    if !batch.permits(&authorized) {
        return request_error_status(id, "forbidden", 403, "");
    }
    let session = authorized.session_state().encode();
    let (_, outcome) = commands
        .execute_batch_verified(&authorized, "", batch, false)
        .await;
    match outcome {
        super::BatchOutcome::ServerFail => {
            request_error_status(id, "serverFail", 500, "internal error")
        }
        super::BatchOutcome::Response(batch) => response(&session, &batch.calls, id),
    }
}

pub fn response(session: &str, calls: &[Call], id: Option<&str>) -> String {
    let mut out = format!(
        "{{\"@type\":\"Response\",\"sessionState\":{}",
        setjoin_http_wire::json_string(session)
    );
    out.push_str(",\"methodResponses\":[");
    for (index, call) in calls.iter().enumerate() {
        if index > 0 {
            out.push(',')
        }
        out.push_str(&format!(
            "[{},{},{}]",
            setjoin_http_wire::json_string(&call.name),
            call.args.get(),
            setjoin_http_wire::json_string(&call.id)
        ));
    }
    out.push(']');
    let created_ids = super::reply::collect_created_ids(calls);
    if !created_ids.is_empty() {
        out.push_str(",\"createdIds\":");
        out.push_str(
            &super::reply::compact_json(&serde_json::to_string(&created_ids).expect("created IDs"))
                .expect("created IDs JSON"),
        );
    }
    if let Some(id) = id {
        out.push_str(&format!(
            ",\"requestId\":{}",
            setjoin_http_wire::json_string(id)
        ))
    }
    out.push('}');
    out
}

pub fn request_error(id: Option<&str>, kind: &str, detail: &str) -> String {
    request_error_status(id, kind, 400, detail)
}

pub fn request_error_status(id: Option<&str>, kind: &str, status: u16, detail: &str) -> String {
    let mut out = "{\"@type\":\"RequestError\"".to_owned();
    if let Some(id) = id {
        out.push_str(&format!(
            ",\"requestId\":{}",
            setjoin_http_wire::json_string(id)
        ))
    }
    out.push_str(&format!(
        ",\"type\":\"urn:ietf:params:jmap:error:{kind}\",\"status\":{status}"
    ));
    if !detail.is_empty() {
        out.push_str(&format!(
            ",\"detail\":{}",
            setjoin_http_wire::json_string(detail)
        ))
    }
    out.push('}');
    out
}

pub fn method_error(kind: &str, detail: &str) -> String {
    let mut out = format!("{{\"type\":\"urn:ietf:params:jmap:error:{kind}\",\"status\":400");
    if !detail.is_empty() {
        out.push_str(&format!(
            ",\"detail\":{}",
            setjoin_http_wire::json_string(detail)
        ))
    }
    out.push('}');
    out
}

// RFC 8620 §§3.2, 3.7. An empty call ID and a root pointer are valid
// strings, but neither can stand in for an absent or null property.
#[derive(serde::Deserialize)]
struct ResultReference {
    #[serde(rename = "resultOf")]
    result_of: String,
    name: String,
    path: String,
}

pub(super) fn references(raw: &str, prior: &[Call]) -> Result<String, (&'static str, String)> {
    use setjoin_http_wire::input::Object;

    // Decode only the referenced values.
    // Preserve every ordinary nested object's order and numeric spelling.
    let Ok(mut args) = serde_json::from_str::<BTreeMap<String, Box<RawValue>>>(raw) else {
        return Ok(raw.into());
    };
    let keys: Vec<_> = args
        .keys()
        .filter(|k| k.starts_with('#'))
        .cloned()
        .collect();
    if keys.is_empty() {
        return Ok(raw.into());
    }
    for key in keys {
        let name = &key[1..];
        if args.contains_key(name) {
            return Err((
                "invalidArguments",
                format!(
                    "argument {} given in both plain and referenced (#{name}) form",
                    setjoin_http_wire::json_string(name)
                ),
            ));
        }
        let value = args.remove(&key).expect("reference key");
        let error = |detail: String| ("invalidResultReference", format!("{key}: {detail}"));
        let reference = serde_json::from_str::<Object<ResultReference>>(value.get())
            .ok()
            .map(|Object(reference)| reference)
            .filter(|r| !r.name.is_empty())
            .ok_or_else(|| {
                (
                    "invalidResultReference",
                    format!("malformed ResultReference for {key}"),
                )
            })?;
        let Some(call) = prior.iter().find(|c| c.id == reference.result_of) else {
            return Err(error(format!(
                "no prior response with resultOf {}",
                setjoin_http_wire::json_string(&reference.result_of)
            )));
        };
        if call.name != reference.name {
            return Err(error(format!(
                "response name {} does not match referenced name {}",
                setjoin_http_wire::json_string(&call.name),
                setjoin_http_wire::json_string(&reference.name)
            )));
        }
        let doc: Value = serde_json::from_str(call.args.get())
            .map_err(|_| error("referenced response cannot be represented as JSON".to_owned()))?;
        check_float64(&doc).map_err(|_| error("referenced number is out of range".to_owned()))?;
        let value = pointer(&doc, &reference.path).map_err(error)?;
        args.insert(
            name.to_owned(),
            RawValue::from_string(resolved_json(&value)).expect("resolved JSON"),
        );
    }
    let rewritten = format!(
        "{{{}}}",
        args.iter()
            .map(|(key, value)| format!(
                "{}:{}",
                setjoin_http_wire::json_string(key),
                super::reply::compact_json(value.get()).expect("raw JSON")
            ))
            .collect::<Vec<_>>()
            .join(",")
    );
    Ok(rewritten)
}
fn check_float64(value: &Value) -> Result<(), ()> {
    match value {
        Value::Number(n) if n.as_f64().is_none_or(|n| !n.is_finite()) => return Err(()),
        Value::Array(items) => {
            for item in items {
                check_float64(item)?
            }
        }
        Value::Object(map) => {
            for item in map.values() {
                check_float64(item)?
            }
        }
        _ => {}
    }
    Ok(())
}
/// Re-encode resolved JSON result-reference values while preserving exact
/// 64-bit integer precision (#263). Non-integer floats keep fixed/exponent
/// formatting with explicit positive exponent signs.
fn resolved_json(value: &Value) -> String {
    match value {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                return i.to_string();
            }
            if let Some(u) = n.as_u64() {
                return u.to_string();
            }
            let n = n.as_f64().expect("checked float64");
            if n != 0.0 && !(1e-6..1e21).contains(&n.abs()) {
                let text = format!("{n:e}");
                let (mantissa, exponent) = text.split_once('e').expect("exponent");
                let exponent: i32 = exponent.parse().expect("exponent number");
                format!("{mantissa}e{exponent:+}")
            } else {
                format!("{n}")
            }
        }
        Value::String(text) => setjoin_http_wire::json_string(text),
        Value::Array(items) => format!(
            "[{}]",
            items
                .iter()
                .map(resolved_json)
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Object(map) => {
            let sorted: BTreeMap<_, _> = map.iter().collect();
            format!(
                "{{{}}}",
                sorted
                    .iter()
                    .map(|(key, value)| format!(
                        "{}:{}",
                        setjoin_http_wire::json_string(key),
                        resolved_json(value)
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        _ => value.to_string(),
    }
}

fn pointer(doc: &Value, path: &str) -> Result<Value, String> {
    if path.is_empty() {
        return Ok(doc.clone());
    }
    if !path.starts_with('/') {
        return Err(format!(
            "invalid JSON Pointer {}: must be empty or begin with '/'",
            setjoin_http_wire::json_string(path)
        ));
    }
    // Check the entire pointer even if a wildcard matches an empty array.
    if path
        .split('~')
        .skip(1)
        .any(|tail| !tail.starts_with(['0', '1']))
    {
        return Err("invalid JSON Pointer escape".into());
    }
    tokens(doc, &path[1..].split('/').collect::<Vec<_>>())
}
fn tokens(doc: &Value, path: &[&str]) -> Result<Value, String> {
    let Some((head, rest)) = path.split_first() else {
        return Ok(doc.clone());
    };
    if *head == "*" {
        let Some(array) = doc.as_array() else {
            return Err("'*' applied to non-array value".into());
        };
        let mut out = Vec::new();
        for item in array {
            match tokens(item, rest)? {
                Value::Array(items) => out.extend(items),
                value => out.push(value),
            }
        }
        return Ok(Value::Array(out));
    }
    let key = head.replace("~1", "/").replace("~0", "~");
    let quoted = setjoin_http_wire::json_string(&key);
    let next = match doc {
        Value::Object(object) => object
            .get(&key)
            .ok_or_else(|| format!("pointer token {quoted} not found in object"))?,
        Value::Array(array) => key
            .parse::<usize>()
            .ok()
            .filter(|_| !key.starts_with('+') && (key == "0" || !key.starts_with('0')))
            .and_then(|i| array.get(i))
            .ok_or_else(|| {
                format!(
                    "pointer token {quoted} is not a valid index into array of length {}",
                    array.len()
                )
            })?,
        _ => {
            return Err(format!(
                "pointer token {quoted} applied to non-container value"
            ))
        }
    };
    tokens(next, rest)
}

pub(super) fn server_fail() -> String {
    r#"{"type":"urn:ietf:params:jmap:error:serverFail","status":500,"detail":"database error"}"#
        .into()
}

/// A capability belongs only to a registered method.
pub(super) fn metadata(name: &str) -> Option<&'static str> {
    Some(match name {
        "Core/echo" => "urn:ietf:params:jmap:core",
        "Mailbox/get"
        | "Mailbox/changes"
        | "Mailbox/query"
        | "Mailbox/queryChanges"
        | "Mailbox/set"
        | "Email/get"
        | "Email/query"
        | "Email/changes"
        | "Email/set"
        | "Email/deletedQuery"
        | "Email/recover"
        | "Email/purge"
        | "Email/bundles"
        | "Email/nudges"
        | "Email/nudgeDismiss"
        | "Thread/get"
        | "Thread/changes"
        | "SearchSnippet/get"
        | "MailWork/get"
        | "MailWork/changes"
        | "MailWork/set"
        | "MailWork/action"
        | "MailWorkCollaborators/get"
        | "MailWorkPolicy/get"
        | "MailWorkPolicy/set"
        | "MailWorkNotificationPreferences/get"
        | "MailWorkNotificationPreferences/set"
        | "MailWorkMetrics/get"
        | "MailComment/get"
        | "MailComment/set"
        | "MailDraft/get"
        | "MailDraft/open"
        | "MailDraft/lease"
        | "MailDraft/save"
        | "MailDraft/replace" => "urn:ietf:params:jmap:mail",
        "EmailSubmission/set"
        | "EmailSubmission/cancel"
        | "EmailSubmission/get"
        | "EmailSubmission/query"
        | "Identity/get"
        | "Identity/changes"
        | "Identity/set" => "urn:ietf:params:jmap:submission",
        "Calendar/get"
        | "Calendar/changes"
        | "Calendar/set"
        | "Calendar/getShared"
        | "Calendar/shareGet"
        | "Calendar/shareSet"
        | "Calendar/delegateList"
        | "CalendarEvent/get"
        | "CalendarEvent/query"
        | "CalendarEvent/changes"
        | "CalendarEvent/set"
        | "CalendarEvent/import"
        | "CalendarEvent/freeBusy"
        | "CalendarEvent/queryAvailability"
        | "CalendarEvent/queryFreeSlots"
        | "CalendarEvent/rsvp"
        | "CalendarEvent/counter"
        | "CalendarEvent/getShared"
        | "CalendarEvent/setOccurrence"
        | "CalendarEvent/resourceList"
        | "CalendarEvent/sendUpdate" => "urn:ietf:params:jmap:calendars",
        "AddressBook/get"
        | "AddressBook/changes"
        | "AddressBook/set"
        | "ContactCard/get"
        | "ContactCard/query"
        | "ContactCard/changes"
        | "ContactCard/set"
        | "ContactCard/findDuplicates"
        | "ContactCard/merge"
        | "ContactCard/galSearch"
        | "ContactCard/directoryTree"
        | "ContactCard/directoryMembers"
        | "ContactCard/directorySearch"
        | "ContactGroup/get"
        | "ContactGroup/query"
        | "ContactGroup/set"
        | "ContactGroup/expand" => "urn:ietf:params:jmap:contacts",
        "Task/get"
        | "Task/query"
        | "Task/changes"
        | "Task/set"
        | "TaskComment/get"
        | "TaskComment/set"
        | "TaskList/get"
        | "TaskList/set"
        | "TaskListMember/set"
        | "TaskList/tasks"
        | "TaskList/taskSet"
        | "TaskAssigned/get"
        | "TaskAssigned/setStatus" => "urn:ietf:params:jmap:tasks",
        "Reminder/get" | "Reminder/dismiss" | "Reminder/snooze" => {
            "urn:setjoin:params:jmap:reminders"
        }
        "QuickStep/get"
        | "QuickStep/set"
        | "QuickStep/apply"
        | "SavedSearch/list"
        | "SavedSearch/set"
        | "SavedSearch/delete"
        | "EmailTemplate/list"
        | "EmailTemplate/set"
        | "EmailTemplate/delete" => "urn:setjoin:params:jmap:mail",
        "Blob/get" | "Blob/copy" | "Blob/lookup" => "urn:ietf:params:jmap:blob",
        _ => return None,
    })
}
pub(super) fn registered(name: &str) -> bool {
    metadata(name).is_some()
}

/// Use the method's registered owner, independent of the client's batch-wide `using`.
/// The three Blob methods read message attachments through BLOB_OWNED.
/// VacationResponse has no mounted handler yet. Reserve its mail gate as well.
pub(super) fn requires_mail(name: &str) -> bool {
    matches!(
        metadata(name),
        Some(MAIL | super::submission::CAPABILITY | "urn:setjoin:params:jmap:mail")
    ) || matches!(name, "Blob/get" | "Blob/lookup" | "Blob/copy")
        || name.starts_with("VacationResponse/")
}

#[cfg(test)]
mod family_tests {
    use super::*;

    #[test]
    fn mail_gate_covers_the_method_catalog_on_both_transports() {
        let catalog = include_str!("../../../../../bins/setjoind/data/jmap_methods.tsv");
        for row in catalog.lines() {
            let fields: Vec<_> = row.split('\t').collect();
            assert_eq!(fields.len(), 4, "{row}");
            let (name, capability) = (fields[0], fields[1]);
            assert_eq!(metadata(name), Some(capability), "{name}");
            assert_eq!(
                requires_mail(name),
                matches!(
                    capability,
                    "urn:ietf:params:jmap:mail"
                        | "urn:ietf:params:jmap:submission"
                        | "urn:setjoin:params:jmap:mail"
                        | "urn:ietf:params:jmap:blob"
                ),
                "{name}"
            );
        }
        assert!(requires_mail("VacationResponse/get"));
        assert!(requires_mail("VacationResponse/set"));
    }

    #[test]
    fn null_family_args_classify_natively_by_call() {
        assert!(crate::http::family::classify_call("Test/get", "null", "c").is_none());
        assert_eq!(
            metadata("CalendarEvent/get"),
            Some("urn:ietf:params:jmap:calendars")
        );
        let call = Call {
            name: "Core/echo".into(),
            args: RawValue::from_string("null".into()).expect("null"),
            id: "c".into(),
        };
        assert_eq!(metadata(&call.name), Some(CORE));
        assert!(registered(&call.name));
        assert_eq!(
            request_error_status(Some("r1"), "serverFail", 500, "internal error"),
            r#"{"@type":"RequestError","requestId":"r1","type":"urn:ietf:params:jmap:error:serverFail","status":500,"detail":"internal error"}"#
        );
    }

    #[test]
    fn empty_batch_returns_an_explicit_method_responses_array() {
        let reply: Value = serde_json::from_str(&response("s", &[], Some("r"))).unwrap();
        assert_eq!(reply["methodResponses"], serde_json::json!([]));
        assert_eq!(reply["requestId"], "r");
    }

    #[test]
    fn empty_call_id_selects_the_first_response_before_checking_its_name() {
        // RFC 8620 §3.7 steps 1 and 2. Multiple responses may share a call ID.
        let prior: Vec<Call> = serde_json::from_str(
            r#"[["Core/echo",{"label":"first"},""],["Email/query",{"ids":["42"]},""]]"#,
        )
        .unwrap();
        let first = r##"{"#copy":{"resultOf":"","name":"Core/echo","path":""}}"##;
        assert_eq!(
            references(first, &prior).unwrap(),
            r#"{"copy":{"label":"first"}}"#
        );

        let later = r##"{"#ids":{"resultOf":"","name":"Email/query","path":"/ids"}}"##;
        let (kind, detail) = references(later, &prior).unwrap_err();
        assert_eq!(kind, "invalidResultReference");
        assert_eq!(
            detail,
            r#"#ids: response name "Core/echo" does not match referenced name "Email/query""#
        );
    }

    #[test]
    fn result_references_require_rfc6901_escapes_and_array_indices() {
        let prior: Vec<Call> = serde_json::from_str(
            r#"[["Core/echo",{"ids":[7,8],"01":9,"~2":10,"a/b~":11,"empty":[]},"a"]]"#,
        )
        .unwrap();
        let resolve = |path: &str| {
            let args = serde_json::json!({"#id":{"name":"Core/echo","resultOf":"a","path":path}});
            references(&args.to_string(), &prior)
        };
        for path in [
            "/ids/01",
            "/ids/+1",
            "/ids/-0",
            "/~2",
            "/a~1b~",
            "/empty/*/~2",
        ] {
            assert_eq!(
                resolve(path).unwrap_err().0,
                "invalidResultReference",
                "{path}"
            );
        }
        for (path, id) in [
            ("/ids/0", 7),
            ("/ids/1", 8),
            ("/01", 9),
            ("/~02", 10),
            ("/a~1b~0", 11),
        ] {
            assert_eq!(resolve(path).unwrap(), format!(r#"{{"id":{id}}}"#));
        }
    }

    #[test]
    fn resolved_json_preserves_exact_64bit_integers() {
        let big: Value = serde_json::from_str("9007199254740993").unwrap();
        assert_eq!(resolved_json(&big), "9007199254740993");
        let neg: Value = serde_json::from_str("-9007199254740993").unwrap();
        assert_eq!(resolved_json(&neg), "-9007199254740993");
        let exp: Value = serde_json::from_str("1e21").unwrap();
        assert_eq!(resolved_json(&exp), "1e+21");
    }
}
