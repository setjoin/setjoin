//! Authenticated control commands. Names and JSON types are exact.

use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Start {
    pub room: String,
    pub token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stop {
    pub room: String,
}

pub fn decode<T: serde::de::DeserializeOwned>(body: Option<Vec<u8>>) -> Option<T> {
    let bytes = body.filter(|b| b.len() <= crate::control::MAX_CONTROL_BODY_BYTES)?;
    use setjoin_http_wire::input::{parse_json, Object};
    parse_json::<Object<T>>(&bytes).ok().map(|object| object.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start(input: &str) -> Option<Start> {
        decode(Some(input.as_bytes().to_vec()))
    }

    #[test]
    fn start_and_stop_require_distinct_command_shapes() {
        assert!(start(r#"{"room":"a"}"#).is_none());
        assert!(
            start(r#"{"ROOM":"a","Token":"t","room":"b","extra":{"x":[1,2.5e3,true,null]}}"#)
                .is_none()
        );
        assert!(start(r#"{"room":"a","to\u212Aen":"t"}"#).is_none());
        assert!(start(r#"{} extra"#).is_none());
        assert!(start(r#"null 123"#).is_none());
        assert!(decode::<Stop>(Some(br#"{"room":"a","token":"t"}"#.to_vec())).is_none());
        assert!(decode::<Stop>(Some(br#"{"room":"a"}"#.to_vec())).is_some());
    }

    #[test]
    fn null_missing_and_non_string_fields_are_invalid() {
        assert!(start(r#"{"room":null}"#).is_none());
        assert!(start("null").is_none());
        assert!(start(r#"{"room":5,"token":"t"}"#).is_none());
        assert!(start(r#"{"room":{"a":1}}"#).is_none());
        assert!(start("[]").is_none());
        assert!(start("").is_none());
        assert!(start("  \n").is_none());
    }

    #[test]
    fn syntax_errors_fail_even_after_the_wanted_fields() {
        assert!(start(r#"{"room":"a","token":"t","x":}"#).is_none());
        assert!(start(r#"{"room":"a","token":"t",}"#).is_none());
        assert!(start(r#"{"room":"a""#).is_none());
        assert!(start(r#"{"room":"a\x"}"#).is_none());
        assert!(start("{\"room\":\"a\nb\"}").is_none());
        assert!(start(r#"{"room":01}"#).is_none());
    }

    #[test]
    fn accepts_utf8_and_paired_surrogates() {
        let command = start(r#"{"room":"\ud83d\ude00é","token":"t"}"#).expect("valid command");
        assert_eq!(command.room, "\u{1f600}\u{e9}");
        assert_eq!(command.token, "t");
    }

    #[test]
    fn excessive_nesting_is_rejected() {
        for n in [256, 8000, 10_001] {
            let input = format!(
                r#"{{"room":"a","token":"t","x":{}{}}}"#,
                "[".repeat(n),
                "]".repeat(n)
            );
            assert!(start(&input).is_none());
        }
    }

    #[test]
    fn json_strings_escape_control_bytes_and_preserve_utf8() {
        assert_eq!(
            setjoin_http_wire::json_string("a<b>&\u{2028}\u{7f}\u{1}\"\\\n\u{8}\u{c}é"),
            "\"a<b>&\u{2028}\u{7f}\\u0001\\\"\\\\\\n\\b\\fé\""
        );
    }
}
