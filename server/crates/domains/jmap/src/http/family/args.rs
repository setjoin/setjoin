//! JMAP method argument decoding. Match declared names exactly, ignore
//! unrelated extensions, and reject duplicate keys throughout the document.
use serde_json::value::RawValue;

use super::MethodError;

/// Expected JSON shape of a declared method argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Str,
    Int,
    Bool,
    Strings,
    Ints,
    Raw,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Field {
    Str(String),
    Int(i64),
    Bool(bool),
    Strings(Vec<String>),
    Ints(Vec<i64>),
    Raw(String),
}

/// A decoded request struct.
pub(crate) struct Args {
    fields: &'static [(&'static str, Kind)],
    values: Vec<Option<Field>>,
}

impl Args {
    fn get(&self, name: &str) -> Option<&Field> {
        let index = self
            .fields
            .iter()
            .position(|(declared, _)| *declared == name)
            .unwrap_or_else(|| panic!("argument {name} is not declared"));
        self.values[index].as_ref()
    }

    /// String value, `""` when absent or null.
    pub(crate) fn str(&self, name: &str) -> &str {
        match self.get(name) {
            Some(Field::Str(value)) => value,
            _ => "",
        }
    }

    /// Optional string, `None` when absent or null, `Some` when a string was given.
    pub(crate) fn opt_str(&self, name: &str) -> Option<&str> {
        match self.get(name) {
            Some(Field::Str(value)) => Some(value),
            _ => None,
        }
    }

    /// Integer value, `0` when absent or null.
    pub(crate) fn int(&self, name: &str) -> i64 {
        match self.get(name) {
            Some(Field::Int(value)) => *value,
            _ => 0,
        }
    }

    pub(crate) fn bool(&self, name: &str) -> bool {
        matches!(self.get(name), Some(Field::Bool(true)))
    }

    /// `None` when absent or null.
    pub(crate) fn strings(&self, name: &str) -> Option<&[String]> {
        match self.get(name) {
            Some(Field::Strings(values)) => Some(values),
            _ => None,
        }
    }

    /// `None` when absent or null.
    pub(crate) fn ints(&self, name: &str) -> Option<&[i64]> {
        match self.get(name) {
            Some(Field::Ints(values)) => Some(values),
            _ => None,
        }
    }

    /// The raw JSON (a literal `null` included); `None` when the key was absent.
    pub(crate) fn raw(&self, name: &str) -> Option<&str> {
        match self.get(name) {
            Some(Field::Raw(value)) => Some(value),
            _ => None,
        }
    }
}

pub(crate) fn decode(
    raw: &str,
    fields: &'static [(&'static str, Kind)],
) -> Result<Args, MethodError> {
    let members: super::seam::Fields = super::seam::parse_json(raw.as_bytes())
        .map_err(|_| MethodError::new("invalidArguments", "args must be a JSON object"))?;
    let mut values: Vec<Option<Field>> = vec![None; fields.len()];
    for (key, value) in members.0 {
        let Some(index) = fields.iter().position(|(name, _)| *name == key) else {
            continue;
        };
        let (name, kind) = fields[index];
        values[index] = field(value.get(), name, kind)?;
    }
    Ok(Args { fields, values })
}

fn field(raw: &str, name: &str, kind: Kind) -> Result<Option<Field>, MethodError> {
    if raw == "null" && kind != Kind::Raw {
        return Ok(None);
    }
    let invalid = |expected: &str| {
        MethodError::new("invalidArguments", &format!("{name} must be {expected}"))
    };
    Ok(Some(match kind {
        Kind::Str => Field::Str(serde_json::from_str(raw).map_err(|_| invalid("a string"))?),
        Kind::Int => Field::Int(raw.parse().map_err(|_| invalid("an integer"))?),
        Kind::Bool => Field::Bool(raw.parse().map_err(|_| invalid("a boolean"))?),
        Kind::Strings => Field::Strings(list(raw, name, "strings", "a string")?),
        Kind::Ints => Field::Ints(list(raw, name, "integers", "an integer")?),
        Kind::Raw => Field::Raw(raw.to_owned()),
    }))
}

fn list<T: serde::de::DeserializeOwned + Default>(
    raw: &str,
    name: &str,
    plural: &str,
    single: &str,
) -> Result<Vec<T>, MethodError> {
    let items: Vec<Box<RawValue>> = serde_json::from_str(raw).map_err(|_| {
        MethodError::new(
            "invalidArguments",
            &format!("{name} must be an array of {plural}"),
        )
    })?;
    items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            serde_json::from_str::<Option<T>>(item.get())
                .map(Option::unwrap_or_default)
                .map_err(|_| {
                    MethodError::new(
                        "invalidArguments",
                        &format!("{name}[{index}] must be {single}"),
                    )
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: &[(&str, Kind)] = &[("accountId", Kind::Str), ("limit", Kind::Int)];

    fn detail(result: Result<Args, MethodError>) -> String {
        let error = result.err().expect("a decode error");
        assert_eq!(error.kind, "invalidArguments");
        error.detail
    }

    #[test]
    fn invalid_arguments_identify_the_public_field_and_list_index() {
        assert_eq!(
            detail(decode(r#"{"accountId":7}"#, ACCOUNT)),
            "accountId must be a string"
        );
        assert_eq!(
            detail(decode(r#"{"limit":"5"}"#, ACCOUNT)),
            "limit must be an integer"
        );
        assert_eq!(
            detail(decode(r#"{"limit":1.5}"#, ACCOUNT)),
            "limit must be an integer"
        );
        const SET: &[(&str, Kind)] = &[("destroy", Kind::Strings)];
        assert_eq!(
            detail(decode(r#"{"destroy":["one",1]}"#, SET)),
            "destroy[1] must be a string"
        );
        assert_eq!(
            detail(decode(r#"{"accountId":true,"limit":"x"}"#, ACCOUNT)),
            "accountId must be a string"
        );
    }

    #[test]
    fn arguments_match_exact_names_and_reject_duplicates() {
        let args =
            decode(r#"{"accountId":"5","ACCOUNTID":"6","other":1}"#, ACCOUNT).expect("decoded");
        assert_eq!(args.str("accountId"), "5");
        assert!(decode(r#"{"accountId":"5","accountId":"6"}"#, ACCOUNT).is_err());
        const SINCE: &[(&str, Kind)] = &[("sinceState", Kind::Str), ("keywords", Kind::Raw)];
        let args = decode(
            "{\"\u{17f}inceState\":\"3\",\"\u{212a}eywords\":{\"a\":true}}",
            SINCE,
        )
        .expect("decoded");
        assert_eq!(args.str("sinceState"), "");
        assert_eq!(args.raw("keywords"), None);
    }

    #[test]
    fn null_keeps_zero_values() {
        const ALL: &[(&str, Kind)] = &[
            ("a", Kind::Str),
            ("b", Kind::Int),
            ("c", Kind::Bool),
            ("d", Kind::Strings),
            ("e", Kind::Raw),
            ("f", Kind::Ints),
        ];
        assert!(decode("null", ALL).is_err());
        let args = decode("{}", ALL).expect("empty args");
        assert_eq!(
            (args.str("a"), args.int("b"), args.bool("c")),
            ("", 0, false)
        );
        assert!(args.strings("d").is_none() && args.raw("e").is_none() && args.ints("f").is_none());
        let args = decode(r#"{"a":null,"d":null,"e":null,"f":[1,null]}"#, ALL).expect("decoded");
        assert_eq!(args.str("a"), "");
        assert_eq!(args.opt_str("a"), None);
        assert!(args.strings("d").is_none());
        assert_eq!(args.raw("e"), Some("null"));
        assert_eq!(args.ints("f"), Some(&[1, 0][..]));
        assert!(decode(r#"{"a":"","b":1,"a":null}"#, ALL).is_err());
        let args = decode(r#"{"a":""}"#, ALL).expect("empty string");
        assert_eq!(args.opt_str("a"), Some(""));
    }

    #[test]
    fn invalid_surrogates_and_non_objects_are_errors() {
        assert!(decode(r#"{"accountId":"\ud800"}"#, ACCOUNT).is_err());
        assert!(decode("[1]", ACCOUNT).is_err());
    }
}
