# HTTP wire primitives (`setjoin-http-wire`, #681)

Owning implementation: `src/`.

## Purpose

Single shared crate for Go-compatible HTTP wire encoding, decoding, and
`hyper` response framing across `setjoin-server`, `setjoin-auth`, `setjoin-asrbot`,
`setjoin-calendar-format`, and `crates/domains/*`. Keeps `setjoin-contracts`
100% HTTP-free.

## Public surface

- `problem`: canonical `Problem<'a>` (`about:blank` / reducer / error RFC 9457
  JSON with Go `http.StatusText` on 413/414/416, `KEY_ORDER`, HTML escapes, and
  trailing newline), `go_string`, `jmap`, `full_body`, `set_body`, `middleware`,
  `runtime_block`, and `runtime_binding`.
- `gojson`: `go_escape`, `go_json`, `go_compact`, `go_utf8`, `go_json_bytes`,
  `fold`, `html_escape` (`html.EscapeString`), `html_template_escape`
  (`html/template`), and `read_json_body`.
- `query`: `unescape_percent`, `decode_query_component`,
  `decode_query_component_bytes`, `decode_query_component_strict`, `parse_query`,
  `query_param`, and `query_param_bytes`.
- `response`: `framed_body` (2 KiB `Full`/`StreamBody` framing),
  `security_headers`, `request_id`, `json_response`, `problem_response`,
  `bare_problem`, `instance_problem`, `reducer_problem`, `no_content`,
  `plain_response`, and `plain_line`.

## License & isolation

Depends only on workspace-locked `bytes`, `futures-util`, `http-body-util`,
`hyper`, `serde`, and `serde_json` (`#![forbid(unsafe_code)]`, zero database or
domain dependencies).

## Verification

- `cargo test --locked -p setjoin-http-wire`
