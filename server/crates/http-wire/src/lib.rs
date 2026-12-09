//! Shared HTTP wire representations.
#![forbid(unsafe_code)]

pub mod problem;

/// Apply Go encoding/json's HTML and line separator escapes to serialized JSON.
pub fn go_escape(text: &str) -> String {
    text.replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// Encode a JSON string with Go's HTML and line separator escaping.
pub fn go_string(value: &str) -> String {
    go_escape(&serde_json::Value::from(value).to_string())
}

/// Encode a JSON value with the trailing newline emitted by Go's json.Encoder.
pub fn go_json(value: &serde_json::Value) -> String {
    go_escape(&value.to_string()) + "\n"
}

/// Escape HTML text as Go's html.EscapeString does.
pub fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}
