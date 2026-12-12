# HTTP wire representations

The gateway and standalone auth process share the Problem encoder. Domain crates and calendar-format use the JSON encoders, and asrbot, auth, and gateway use the HTML text escaper. The Problem builder preserves the field order, Go status titles, HTML escaping and trailing newline described in the [workspace contract](../../DOX.md#problem-bodies-364-394). JMAP and middleware retain their separate wire representations.

Replacing a response body preserves its status and headers. Hyper receives a fixed-length body for the replacement, including bodies larger than 2 KiB. The HTTP/1 regression test covers GET and HEAD on both sides of that boundary.

The query helpers preserve repeated pairs in encounter order and report malformed pairs. The strict query-component decoder rejects invalid UTF-8. Raw-byte lookup and path decoding preserve octets, and a plus sign in a path stays literal. `query::segment` splits the raw path before decoding one segment. `query::segment_path` removes an exact `/api` mount before decoding the full path for logging and Problem instances.

`read_json_body` and `read_first_json` check the cumulative data-frame size before appending bytes. The strict reader requires a complete document. The first-value reader accepts trailing syntax after a successfully decoded value while still enforcing transport errors and the size limit on the entire body. Field-name matching and malformed UTF-8/UTF-16 handling follow the Go wire contract. Raw JSON compaction preserves numeric spelling.

`input::read_prefix_json` preserves the limited-reader behavior of
Platform endpoints that stop at their byte limit. `read_capped` reports
whether more bytes followed, so strict routes can preserve their own
error messages. The optional `multipart` feature adds `read_multipart`,
which checks the boundary and entire body limit before exposing fields.

With the `wire` feature, `input::Fields` keeps ordered raw fields for
case-insensitive lookup, repeated keys and explicit nulls. `input::time`
shares timestamp parsing and serialization. `html_template_escape`
preserves the template spelling `&quot;` where the standard HTML escaper
uses a numeric entity.

`response` defines the request context, body and future aliases, operation
ID generation, bare and instance problems and reducer errors. An unknown
commit returns HTTP 503 and the operation ID for receipt lookup.
`unknown_commit` retains the Office-specific detail. `Problem::json_body`
uses plain JSON escaping for Office, including literal ampersands in the
decoded instance. The default `Problem::body` keeps Go's HTML escaping.
`empty_response` and `no_content` keep security headers and the request ID
while omitting the media type on empty successes.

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
