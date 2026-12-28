//! Shared HTTP wire representations.
#![forbid(unsafe_code)]

#[cfg(feature = "artifact")]
pub mod artifact;
pub mod autodiscover;
#[cfg(feature = "wire")]
pub mod autodiscover_conformance;
pub mod autodiscover_mobile_config;
pub mod autodiscover_scp_plan;
pub mod autodiscover_srv_lookup;
pub mod eas_activesync_air_filter;
pub mod eas_attachment_fetch;
pub mod eas_folder_sync;
pub mod eas_meeting_response;
pub mod eas_oof_and_settings;
pub mod eas_policy;
pub mod eas_provision;
pub mod eas_search;
pub mod eas_session_engine;
pub mod eas_smart_reply_mime;
pub mod eas_sync;
pub mod eas_wbxml_vectors;
pub mod ews_availability;
pub mod ews_batch_item_ops;
pub mod ews_conversation;
pub mod ews_create_item;
pub mod ews_delegate_ops;
pub mod ews_dispatch;
pub mod ews_folder_perms;
pub mod ews_impersonation_guard;
pub mod ews_oof_settings;
pub mod ews_soap;
pub mod ews_streaming_notify;
pub mod ews_subscription;
pub mod ews_sync_hierarchy;
pub mod exchange_gateway_dispatch_codec;
#[cfg(feature = "wire")]
pub mod input;
pub mod mapi_emsmdb_rop_table;
pub mod mapi_freebusy;
pub mod mapi_http;
pub mod mapi_ics_sync_state;
pub mod mapi_notification;
pub mod mapi_nspi;
pub mod mapi_oof_rule_props;
pub mod mapi_rop;
pub mod mapi_rop_bounds;
pub mod mapi_rop_codec;
pub mod mapi_session_engine;
pub mod mapi_submit_message;
pub mod oab_binpatch;
pub mod oab_manifest_verifier;
pub mod outlook_ltsc_interop;
#[cfg(feature = "wire")]
pub mod problem;
pub mod query;
#[cfg(feature = "wire")]
pub mod range;
#[cfg(feature = "wire")]
pub mod response;
#[cfg(feature = "wire")]
pub mod security_headers;
pub mod wbxml;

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
    json_text_line(value.to_string())
}

/// Append a line feed to already-rendered JSON without parsing or reordering it.
#[cfg(feature = "wire")]
pub fn json_text_line(mut text: String) -> String {
    text.push('\n');
    text
}

/// Escape XML 1.0 text and quoted attribute values, preserving whitespace
/// through XML normalization and replacing characters outside the Char production.
pub fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c if c < ' ' || matches!(c, '\u{fffe}' | '\u{ffff}') => out.push('\u{fffd}'),
            c => out.push(c),
        }
    }
    out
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
