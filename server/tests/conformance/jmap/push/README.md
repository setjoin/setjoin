# WebSocket and presence tests

Run the [JMAP suite](../README.md) with `suite_jmap_family`.
The gateway accepts a WebSocket upgrade at `GET /jmap/ws` and reports
presence at `GET /api/chat/presence`. The same process owns both transports
and the [EventSource](../sse/README.md) registry. Tests use the public
[sign-in fixtures](../push-profiles/README.md) and disposable accounts.

The [case list](CASES.md) identifies the protocol boundaries. Check the
upgrade response and the first reply before acting on a live socket.
A JMAP request must preserve its outer request ID, ordered method tuples,
created IDs and pre-dispatch session state. Result references must preserve
the original integer precision, exponent spelling and key order in raw values.

The write test changes a message to read, repeats the write, then clears
`keywords/$seen` with a patch path. The two changes each produce one
`StateChange` and one response. Their order can vary because the worker
delivers committed notifications independently. The repeat adds a second
audit entry without advancing state. Each step checks full rows, journal
entries, mailbox counts and notification payloads for both fixture mailboxes.

Use Tokio time for ping, idle timeout and periodic checks. Let the short-lived
test session expire on the wall clock. The capacity test keeps 1,000 actual
sockets registered and verifies a 503 refusal on the next upgrade.
The executable case starts `setjoind --subsystems=http` with test-only
loopback peers and checks presence through the running host.
