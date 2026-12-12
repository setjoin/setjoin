# EventSource tests

Run `suite_jmap_family` in the [isolated JMAP lane](../README.md).
Send requests to the gateway's `GET /jmap/eventsource`. Check the status and
the complete API header policy, including `text/event-stream`, `no-cache`,
`keep-alive` and `X-Accel-Buffering: no`. Check chunked framing on GET and
an empty response on HEAD. For `closeafter=state`, require an exact, clean
end with no trailing bytes.

Compare each event as bytes. The initial state carries the fixture mailbox
ID and current cursors. Exercise type filters, empty results, duplicate
parameters, pings, invalid escapes and `Last-Event-ID`. The cookie cases
distinguish a deliberately mismatched host from a matching authority.

Inject notifications through PostgreSQL. Ignore malformed and foreign
events. Require control events before the next state update, and compare
multiline JSON with a separate `data` field per line. Preserve whitespace,
Unicode, large exponents and every final blank line. A guest with no mailbox
has no mailbox event. Drive and Meet delivery depend on the app grants and
global switches. With Meet disabled, the next expected event is a heartbeat.

A [WebSocket](../push/README.md) and an event stream count toward the same
1,000-client budget. Keep the first SSE stream and 998 sockets open, add
one more stream and check that both transports reject client 1,001.
Releasing a socket must allow another stream. Presence stays true until the
last connection closes. The registry also supports user and mailbox
eviction, body-drop cleanup and permanent shutdown.

The deadline test configures a 120-second whole-stream write deadline and
advances Tokio time by 121 seconds. The separate periodic test opens three
streams for an expiring session, a Drive admin and a guest. Confirm guest
readiness through presence, withdraw the two grants, wait for wall-clock
expiry and advance past the latest revalidation tick. Check interrupted
chunk framing for these deadline cases. Ordinary targeted revocations close
cleanly. Keep the default keepalive and large-ping tests separate.

Verify complete scoped database rows and audit records around each action.
Treat explicitly injected notifications and grant changes as fixture inputs.
The executable case checks the same initial event and headers from a running
`setjoind` process.
