//! Shared HTTP wire primitives for Setjoin Rust binaries and domain crates (#681).
//!
//! Consolidates RFC 9457 / Go `httputil.Problem` encoding, Go `encoding/json`
//! string/byte/HTML escaping and key folding, Go `url.ParseQuery` / percent-unescaping,
//! and shared `hyper` JSON / Problem / plain / no-content response builders.
//! Keeps `setjoin-contracts` 100% HTTP-free.
#![forbid(unsafe_code)]

pub mod gojson;
pub mod problem;
pub mod query;
pub mod range;
pub mod response;
pub mod time;

pub use gojson::{
    fold, go_compact, go_escape, go_json, go_json_bytes, go_utf8, html_escape,
    html_template_escape, read_json_body, read_json_first,
};
pub use problem::{
    full_body, go_string, jmap, middleware, runtime_binding, runtime_block, set_body, title,
    Problem, KEY_ORDER,
};
pub use query::{
    atoi, decode_query_component, decode_query_component_bytes, decode_query_component_strict,
    parse_query, parse_uuid, query_param, query_param_bytes, unescape_percent,
};
pub use range::{parse_ranges, preconditions};
pub use response::{
    accept_language, bare_problem, framed_body, instance_problem, json_response, no_content,
    plain_line, plain_response, problem_response, quoted_printable, reducer_problem, request_id,
    security_headers, unknown_outcome,
};
pub use time::{domain, lower, parse_time, timestamp};
