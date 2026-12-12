//! Shared HTTP wire representations.
#![forbid(unsafe_code)]

#[cfg(feature = "artifact")]
pub mod artifact;
#[cfg(feature = "wire")]
pub mod input;
#[cfg(feature = "wire")]
pub mod problem;
pub mod query;
#[cfg(feature = "wire")]
pub mod range;
#[cfg(feature = "wire")]
pub mod response;

#[cfg(feature = "wire")]
pub use range::{parse_ranges, preconditions};

/// Go's encoding/json replaces each malformed UTF-8 byte with one replacement character.
pub fn go_utf8(input: &[u8]) -> String {
    let mut text = String::with_capacity(input.len());
    for chunk in input.utf8_chunks() {
        text.push_str(chunk.valid());
        text.extend(std::iter::repeat_n('\u{fffd}', chunk.invalid().len()));
    }
    text
}

/// Apply Go encoding/json's HTML and line separator escapes to serialized JSON.
pub fn go_escape(text: &str) -> String {
    text.replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// Encode a JSON string with Go's HTML and line separator escaping.
#[cfg(feature = "wire")]
pub fn go_string(value: &str) -> String {
    go_escape(&serde_json::Value::from(value).to_string())
}

/// Encode a JSON value with the trailing newline emitted by Go's json.Encoder.
#[cfg(feature = "wire")]
pub fn go_json(value: &serde_json::Value) -> String {
    go_escape(&value.to_string()) + "\n"
}

/// Escape HTML text as Go's html.EscapeString does.
pub fn html_escape(value: &str) -> String {
    escape_html(value, "&#34;")
}

/// HTML templates use a named double quote entity for placeholders.
pub fn html_template_escape(value: &str) -> String {
    escape_html(value, "&quot;")
}

fn escape_html(value: &str, quote: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', quote)
        .replace('\'', "&#39;")
}
