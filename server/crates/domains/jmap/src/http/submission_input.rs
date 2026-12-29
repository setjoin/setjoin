//! Exact EmailSubmission field names and method-local argument errors.
use serde::de::{MapAccess, Visitor};
use serde_json::value::RawValue;
use std::fmt;

#[derive(Debug)]
pub(crate) struct Failure {
    pub kind: &'static str,
    pub status: u16,
    pub detail: String,
}
impl Failure {
    pub fn invalid(detail: impl Into<String>) -> Self {
        Self {
            kind: "invalidArguments",
            status: 400,
            detail: detail.into(),
        }
    }
    #[allow(dead_code)]
    pub fn account(detail: &str) -> Self {
        Self {
            kind: "accountNotFound",
            status: 400,
            detail: detail.into(),
        }
    }
}
#[derive(Default)]
pub(super) struct Input {
    pub account: String,
    pub email: String,
    pub ids: Option<Vec<String>>,
    pub properties: Option<Vec<String>>,
    pub create: Option<String>,
    pub on_success_update_email: Option<String>,
    pub filter: Option<String>,
    pub position: i64,
    pub limit: i64,
}

struct Fields(Vec<(String, Box<RawValue>)>);
impl<'de> serde::Deserialize<'de> for Fields {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Object;
        impl<'de> Visitor<'de> for Object {
            type Value = Fields;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Fields, E> {
                Ok(Fields(Vec::new()))
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Fields, M::Error> {
                let mut fields = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    fields.push(entry);
                }
                Ok(Fields(fields))
            }
        }
        d.deserialize_any(Object)
    }
}
fn string(raw: &str, field: &str) -> Result<Option<String>, Failure> {
    if raw == "null" {
        return Ok(None);
    }
    serde_json::from_str::<String>(raw)
        .map(Some)
        .map_err(|_| Failure::invalid(format!("{field} must be a string")))
}
fn integer(raw: &str, field: &str) -> Result<Option<i64>, Failure> {
    if raw == "null" {
        return Ok(None);
    }
    raw.parse::<i64>()
        .map(Some)
        .map_err(|_| Failure::invalid(format!("{field} must be an integer")))
}

pub(super) fn decode(method: &str, raw: &str) -> Result<Input, Failure> {
    let fields: Fields =
        serde_json::from_str(raw).map_err(|_| Failure::invalid("args must be a JSON object"))?;
    let mut input = Input::default();
    for (name, value) in fields.0 {
        let key = &name;
        let raw = value.get();
        match key.as_str() {
            "accountId" => {
                if let Some(v) = string(raw, "accountId")? {
                    input.account = v;
                }
            }
            "emailId" if method == "EmailSubmission/cancel" => {
                if let Some(v) = string(raw, "emailId")? {
                    input.email = v;
                }
            }
            // The submission writer has no locked state comparison. Never
            // turn a conditional send into an unconditional one.
            "ifInState" if method == "EmailSubmission/set" && raw != "null" => {
                return Err(Failure::invalid(
                    "EmailSubmission/set does not support ifInState",
                ))
            }
            "create" if method == "EmailSubmission/set" => input.create = Some(raw.into()),
            "onSuccessUpdateEmail" if method == "EmailSubmission/set" => {
                input.on_success_update_email = (raw != "null").then(|| raw.to_owned())
            }
            "filter" if method == "EmailSubmission/query" => {
                if raw != "null" && !raw.starts_with('{') {
                    return Err(Failure::invalid("filter must be an object"));
                }
                input.filter = (raw != "null").then(|| raw.to_owned())
            }
            "position" if method == "EmailSubmission/query" => {
                if let Some(v) = integer(raw, "position")? {
                    input.position = v;
                }
            }
            "limit" if method == "EmailSubmission/query" => {
                if let Some(v) = integer(raw, "limit")? {
                    input.limit = v;
                }
            }
            "properties" if method == "EmailSubmission/get" => {
                let properties: Option<Vec<String>> = serde_json::from_str(raw)
                    .map_err(|_| Failure::invalid("properties must be an array of strings"))?;
                if properties.iter().flatten().any(|name| {
                    !matches!(
                        name.as_str(),
                        "id" | "identityId"
                            | "emailId"
                            | "threadId"
                            | "envelope"
                            | "sendAt"
                            | "undoStatus"
                            | "deliveryStatus"
                            | "dsnBlobIds"
                            | "mdnBlobIds"
                            | "undoSendBefore"
                    )
                }) {
                    return Err(Failure::invalid("unknown EmailSubmission property"));
                }
                input.properties = properties;
            }
            "ids" if method == "EmailSubmission/get" => {
                if raw == "null" {
                    input.ids = None;
                    continue;
                }
                let items: Vec<Box<RawValue>> = serde_json::from_str(raw)
                    .map_err(|_| Failure::invalid("ids must be an array of strings"))?;
                let mut ids = Vec::new();
                for (index, item) in items.iter().enumerate() {
                    ids.push(
                        serde_json::from_str::<Option<String>>(item.get())
                            .map_err(|_| {
                                Failure::invalid(format!("ids[{index}] must be a string"))
                            })?
                            .unwrap_or_default(),
                    );
                }
                input.ids = Some(ids);
            }
            _ => {}
        }
    }
    Ok(input)
}

#[cfg(test)]
mod tests {
    use super::super::submission::{classify_call, Arguments};
    use serde_json::{json, Value};

    #[test]
    fn conditional_submission_is_rejected_before_send() {
        let classify = |token: Value| {
            let args = json!({
                "accountId":"12", "ifInState":token, "create":{"a":{"emailId":"5"}}
            });
            classify_call("EmailSubmission/set", &args.to_string(), "s").unwrap()
        };
        for token in [json!("0"), json!(""), json!(7), json!(false)] {
            let request = classify(token);
            let error = request.early_error().unwrap();
            assert_eq!(error.kind, "invalidArguments");
            assert_eq!(error.status, 400);
            assert_eq!(
                error.detail,
                "EmailSubmission/set does not support ifInState"
            );
        }
        assert!(matches!(
            classify(Value::Null).args,
            Arguments::Set(Ok(Some(_)))
        ));
    }
}
