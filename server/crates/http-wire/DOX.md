# HTTP wire representations

The gateway and standalone auth process share the Problem encoder. Domain crates and calendar-format use the JSON encoders, and asrbot, auth, and gateway use the HTML text escaper. The Problem builder preserves the field order, Go status titles, HTML escaping and trailing newline described in the [workspace contract](../../DOX.md#problem-bodies-364-394). JMAP and middleware retain their separate wire representations.

Replacing a response body preserves its status and headers. Hyper receives a fixed-length body for the replacement, including bodies larger than 2 KiB. The HTTP/1 regression test covers GET and HEAD on both sides of that boundary.

The query helpers preserve repeated pairs in encounter order and report malformed pairs. The strict query-component decoder rejects invalid UTF-8. Raw-byte lookup and path decoding preserve octets, and a plus sign in a path stays literal.

Both JSON readers check the cumulative data-frame size before appending bytes. The strict reader requires a complete document. The first-value reader accepts trailing syntax after a successfully decoded value while still enforcing transport errors and the size limit on the entire body. Field-name matching and malformed UTF-8/UTF-16 handling follow the Go wire contract. Raw JSON compaction preserves numeric spelling.

Gateway response builders apply the listener security headers, request ID and cache policy. On HTTP/1, GET responses up to 2048 bytes carry Content-Length and larger responses use chunked transfer. HEAD responses suppress the body. The separate replacement-body helper keeps fixed-length framing.

The `wire` feature exports `range::{preconditions, parse_ranges}`. Callers check
authority and set representation validators before evaluating a request.
The helpers distinguish malformed from disjoint ranges, apply validators before
ranges and require strong entity tags for If-Range. Callers open the selected
bytes only after those checks. The query-only build keeps HTTP and date
dependencies optional.
