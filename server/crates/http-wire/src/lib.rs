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
pub mod response;

pub use gojson::{
    fold, go_compact, go_escape, go_json, go_json_bytes, go_utf8, html_escape,
    html_template_escape, read_json_body,
};
pub use problem::{
    full_body, go_string, jmap, middleware, runtime_binding, runtime_block, set_body, title,
    Problem, KEY_ORDER,
};
pub use query::{
    decode_query_component, decode_query_component_bytes, decode_query_component_strict,
    parse_query, query_param, query_param_bytes, unescape_percent,
};
pub use response::{
    bare_problem, framed_body, instance_problem, json_response, no_content, plain_line,
    plain_response, problem_response, reducer_problem, request_id, security_headers,
};
