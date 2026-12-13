//! Exact, bounded JSON fields for device policy and administration requests.

use serde_json::{Map, Value};

pub(crate) fn object(body: &[u8]) -> Result<Map<String, Value>, String> {
    setjoin_http_wire::input::parse_json(body).map_err(|_| "invalid JSON object".to_owned())
}

#[derive(Debug, Clone, PartialEq)]
pub enum V {
    Str(String),
    Bool(bool),
    Int(i64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Str,
    Bool,
    Int,
}

/// Return typed fields in schema order. Only explicitly nullable fields may
/// be reset to null. Missing fields remain absent for partial updates.
pub fn fields(
    body: &[u8],
    schema: &[(&str, Kind)],
    nullable: &[&str],
) -> Result<Vec<Option<V>>, String> {
    let mut values = object(body)?;
    let mut out = Vec::with_capacity(schema.len());
    for &(name, kind) in schema {
        let field = match (kind, values.remove(name)) {
            (_, None) => None,
            (_, Some(Value::Null)) if nullable.contains(&name) => None,
            (Kind::Str, Some(Value::String(s))) => Some(V::Str(s)),
            (Kind::Bool, Some(Value::Bool(b))) => Some(V::Bool(b)),
            (Kind::Int, Some(Value::Number(n))) if n.is_i64() => n.as_i64().map(V::Int),
            _ => return Err(format!("invalid field {name}")),
        };
        out.push(field);
    }
    if !values.is_empty() {
        return Err("unknown field".into());
    }
    Ok(out)
}

pub fn ids(body: &[u8]) -> Result<Vec<i64>, String> {
    let mut fields = object(body)?;
    let Some(ids) = fields.remove("ids") else {
        return Err("ids array is required".into());
    };
    if !fields.is_empty() {
        return Err("unknown field".into());
    }
    serde_json::from_value(ids).map_err(|_| "invalid ids".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_malformed_documents_and_non_objects() {
        for body in [
            "",
            "  \n",
            "{",
            "{\"a\":",
            "x",
            "{a:1}",
            "{\"a\" 1}",
            "{\"a\":1 \"b\"}",
            "[1 2]",
            "{\"a\":01}",
            "-x",
            "1.x",
            "1ex",
            "tru!",
            "\"a\u{1}\"",
            "\"\\q\"",
            "\"\\u12g4\"",
            r#"{"key":"\udfff"}"#,
            "null",
            "[1]",
        ] {
            assert!(object(body.as_bytes()).is_err(), "{body:?}");
        }
        assert!(object(b"{\"name\":\"\xc3\xc3\"}").is_err());
    }

    #[test]
    fn rejects_trailing_values_and_duplicate_keys() {
        assert!(object(b"{} trailing").is_err());
        assert!(object(b"null junk").is_err());
        assert!(object(br#"{"level":"account","level":null}"#).is_err());
        assert!(object(br#"{"scope_id":5,"scope_id":null}"#).is_err());
    }

    #[test]
    fn exact_names_and_integer_fields_reject_ambiguous_inputs() {
        let schema = [
            ("name", Kind::Str),
            ("priority", Kind::Int),
            ("enabled", Kind::Bool),
        ];
        for raw in [
            r#"{"priority":"x"}"#,
            r#"{"priority":1.5}"#,
            r#"{"PRIORITY":2}"#,
            r#"{"name":null}"#,
        ] {
            assert!(fields(raw.as_bytes(), &schema, &[]).is_err());
        }
        assert_eq!(ids(br#"{"ids":[1,2]}"#).unwrap(), [1, 2]);
        assert!(ids(br#"{"ids":[1,null]}"#).is_err());
    }

    #[test]
    fn only_nullable_fields_can_be_reset() {
        let schema = [("level", Kind::Str), ("scope_id", Kind::Int)];
        let body = br#"{"level":"account","scope_id":null}"#;
        assert!(fields(body, &schema, &[]).is_err());
        assert_eq!(
            fields(body, &schema, &["scope_id"]).unwrap(),
            vec![Some(V::Str("account".into())), None],
        );
    }
}
