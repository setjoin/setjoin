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

/// Quote a string for inclusion in JSON. HTML output uses separate escaping.
#[cfg(feature = "wire")]
pub fn json_string(value: &str) -> String {
    serde_json::Value::from(value).to_string()
}

/// Serialize one JSON value with a terminating newline.
#[cfg(feature = "wire")]
pub fn json_line(value: &serde_json::Value) -> String {
    value.to_string() + "\n"
}

/// Escape text in HTML.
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
