# HTTP wire representations

## Errors and JSON output

The shared `problem::Problem` builder wraps [Edge `ProblemDetails`](../edge-contract/DOX.md).
Use `response::status_problem` for a status-only error. It emits
`application/problem+json` with `type` set to `about:blank`, the HTTP status,
a canonical title, public detail and an empty instance. Use `instance_problem`
for a request path or `render_problem` for a typed or translated problem.
The reducer adapter retains typed business codes. Preserve optional
`remediation`, `remediation_tou_id`, `holderId` and `retryable`, including
explicit false. On an unknown commit, `unknown_outcome` and `unknown_commit`
return HTTP 503 with the request ID. Only `unknown_effect` adds
`X-Operation-ID` for a durable effect with an authorized lookup.
Never project database messages, hints, tokens or private input into error text.

A typed response may flatten the shared problem into a fixed extension
schema. Keep the standard fields intact. The [conditional access preview](../domains/conditional-access/DOX.md)
adds impact counts and users to the promotion conflict for Webmail.

JMAP request errors carry their registered URN, status and optional detail.
Method errors, OAuth, DAV and other protocols retain their own formats.
Challenge, Allow and retry headers survive body replacement. Replacing a
body always uses fixed-length framing. JSON uses UTF-8 with standard string
escapes. Only HTML rendering uses the HTML and template escapers.

## Input

`input::read_body` checks the cumulative frame length before copying bytes.
`read_bounded_json` distinguishes invalid, trailing and oversized input.
`read_json_body` combines those errors for handlers with one refusal.
`read_json_object` and `Object<T>` require named fields. Use `Vec<Object<T>>`
for lists of objects so a positional array cannot stand in for a row.
Both read through the document end and fail on transport errors.
HTTP re-exports the [shared decoder](../contracts/DOX.md#json-documents-760). `parse_json`
and `json_text` reject malformed UTF-8, unpaired surrogate escapes, repeated
decoded keys and trailing values anywhere in the document. `Fields` keeps
the order and raw values of an object. Match property names exactly. Optional
extensions are endpoint-specific. `compact_json` preserves numeric spelling
and strings. `input::time` uses the strict RFC 3339 parser in the contracts crate.
It requires two-digit hours, a decimal point for fractional seconds and a
valid offset. PostgreSQL binds truncate to whole microseconds after validation.
The optional `multipart` feature validates the boundary and entire body limit.

`query` preserves repeated pairs in order and reports decoding errors.
`valid_url_text` checks percent escapes and UTF-8 before dispatch. `segment`
splits before decoding. `segment_path` strips an exact `/api` mount for logging
and Problem instances. A path plus sign stays literal. Byte-oriented helpers
preserve opaque octets. The [Edge router](../edge-contract/DOX.md) owns the
shared percent decoder.

## Responses

Gateway response builders apply the listener security headers, request ID and cache policy. On HTTP/1, GET responses up to 2048 bytes carry Content-Length and larger responses use chunked transfer. HEAD responses suppress the body. The separate replacement-body helper keeps fixed-length framing.

The `wire` feature exports `range::{preconditions, parse_ranges}`. Callers check
authority and set representation validators before evaluating a request.
The helpers distinguish malformed from disjoint ranges, apply validators before
ranges and require strong entity tags for If-Range. Callers open the selected
bytes only after those checks. The query-only build keeps HTTP and date
dependencies optional.

The optional `artifact` feature shares a bounded response producer between
mail exports, ZIP downloads and compliance exports. A complete prefix through
2 KiB stays buffered. Larger responses stream with backpressure. HEAD drains
the producer and suppresses an overflowing body. Dropping a consumer cancels
the producer and releases its snapshot and socket.
