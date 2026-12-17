//! Strict, single-value Go struct request decoding for Exchange handlers.
use crate::Body;
use hyper::Request;
use serde::{
    de::{MapAccess, Visitor},
    Deserialize,
};
use serde_json::{value::RawValue, Value};
use setjoin_http_wire::{
    input::{parse_json, read_body},
    json_string,
};
use std::collections::BTreeMap;
#[derive(Clone, Copy)]
pub enum Kind {
    Int,
    Text,
    OptionalText,
    OptionalInt,
    Json,
}
pub struct Fields {
    values: BTreeMap<&'static str, Value>,
    order: Vec<&'static str>,
    raw: BTreeMap<&'static str, String>,
}
impl Fields {
    pub fn raw_json(&self, k: &str) -> Option<&str> {
        self.raw.get(k).map(String::as_str)
    }
    pub fn optional_int(&self, k: &str) -> Option<i64> {
        self.values[k].as_i64()
    }
    pub fn int(&self, k: &str) -> i64 {
        self.values[k].as_i64().unwrap_or(0)
    }
    pub fn text(&self, k: &str) -> &str {
        self.values[k].as_str().unwrap_or("")
    }
    pub fn optional_text(&self, k: &str) -> Option<&str> {
        self.values[k].as_str()
    }
    pub fn canonical(&self) -> String {
        let fields: Vec<_> = self
            .order
            .iter()
            .map(|k| format!("{}:{}", json_string(k), self.values[*k]))
            .collect();
        format!("{{{}}}", fields.join(","))
    }
}
struct Members(Vec<(String, Box<RawValue>)>);
impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Members;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut m: M) -> Result<Members, M::Error> {
                let mut out = vec![];
                while let Some(k) = m.next_key::<String>()? {
                    out.push((k, m.next_value()?));
                }
                Ok(Members(out))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Members, E> {
                Ok(Members(vec![]))
            }
        }
        d.deserialize_any(V)
    }
}
pub async fn read(
    r: &mut Request<Body>,
    schema: &[(&'static str, Kind)],
) -> Result<Fields, String> {
    let bytes = read_body(r, 1 << 20).await.map_err(|status| match status {
        413 => "http: request body too large",
        _ => "unexpected EOF",
    })?;
    let members: Members = parse_json(&bytes).map_err(|_| "invalid JSON object".to_owned())?;
    let mut values = BTreeMap::new();
    let mut order = vec![];
    let mut raw_values = BTreeMap::new();
    for (key, kind) in schema {
        values.insert(
            *key,
            match kind {
                Kind::Int => Value::from(0),
                Kind::Text => Value::from(""),
                Kind::OptionalText | Kind::OptionalInt | Kind::Json => Value::Null,
            },
        );
        order.push(*key);
    }
    for (key, raw) in members.0 {
        let Some((name, kind)) = schema.iter().find(|(name, _)| **name == key) else {
            return Err(format!("json: unknown field {}", json_string(&key)));
        };
        let v: Value = serde_json::from_str(raw.get()).map_err(|_| "invalid JSON")?;
        if matches!(kind, Kind::Json) {
            raw_values.insert(*name, raw.get().to_owned());
        }
        if v.is_null() {
            if matches!(kind, Kind::OptionalText | Kind::OptionalInt | Kind::Json) {
                values.insert(*name, v);
            }
            continue;
        }
        let valid = match kind {
            Kind::Int | Kind::OptionalInt => v.as_i64().is_some(),
            Kind::Text | Kind::OptionalText => v.is_string(),
            Kind::Json => true,
        };
        if !valid {
            let typ = if v.is_string() {
                "string".into()
            } else if v.is_number() {
                format!("number {}", raw.get())
            } else if v.is_array() {
                "array".into()
            } else if v.is_boolean() {
                "bool".into()
            } else {
                "object".into()
            };
            let wanted = if matches!(kind, Kind::Int | Kind::OptionalInt) {
                if matches!(*name, "registryVersion" | "catalogVersion") {
                    "int"
                } else {
                    "int64"
                }
            } else {
                "string"
            };
            return Err(format!("invalid {name}: expected {wanted}, got {typ}"));
        }
        values.insert(*name, v);
    }
    Ok(Fields {
        values,
        order,
        raw: raw_values,
    })
}

#[cfg(test)]
mod tests {
    use super::{read, Kind};
    use bytes::Bytes;
    use http_body_util::{BodyExt, StreamBody};
    use hyper::{body::Frame, Request};

    #[tokio::test]
    async fn exchange_preserves_body_errors_and_quoted_fields() {
        let request = |last: Result<Frame<Bytes>, crate::BoxError>| {
            let frames = [
                Ok(Frame::data(Bytes::from_static(br#"{"a\"b":"<&>"}"#))),
                Ok(Frame::trailers(hyper::HeaderMap::new())),
                last,
            ];
            Request::new(StreamBody::new(futures_util::stream::iter(frames)).boxed())
        };
        let schema = &[("a\"b", Kind::Text)];
        let ok = || request(Ok(Frame::data(Bytes::new())));
        let fields = read(&mut ok(), schema).await.unwrap();
        assert_eq!(fields.canonical(), r#"{"a\"b":"<&>"}"#);
        assert_eq!(
            read(&mut ok(), &[]).await.err().as_deref(),
            Some(r#"json: unknown field "a\"b""#)
        );
        let mut broken = request(Err("broken stream".into()));
        assert_eq!(
            read(&mut broken, schema).await.err().as_deref(),
            Some("unexpected EOF")
        );
        let mut large = request(Ok(Frame::data(Bytes::from(vec![b' '; 1 << 20]))));
        assert_eq!(
            read(&mut large, schema).await.err().as_deref(),
            Some("http: request body too large")
        );
    }
}
