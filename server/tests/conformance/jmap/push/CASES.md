# WebSocket and presence coverage

| Case group | Expected observations |
| --- | --- |
| Upgrade | HTTP 101, handshake headers and a live reply, or the exact refusal status, headers and body |
| Controls | Push enable stays silent. Unknown types return a correlated protocol error. Malformed frames cause no command effects. |
| JMAP request | Ordered responses, capability and size limits, created IDs, result references, mailbox ownership and session state |
| Mailbox pushes | Coalesced changes for four mailbox channels. Control events precede the state event. Database cursors determine its values. |
| Application events | User-scoped chat, Meet and Drive subscriptions, entitlements and Drive admin permissions |
| Lifetime | Last disconnect, user and mailbox eviction, targeted revocation, expiry, message and connection limits, idle timeout and keepalive |
| Presence | Raw numeric ID spellings, invalid IDs, guest co-membership, multiple sockets, mixed SSE/WS lifetimes and audit effects of denied access |

The [WebSocket checks](README.md) and [EventSource checks](../sse/README.md)
use the shared connection registry. Include an unrelated account in eviction
tests and prove that its connection keeps working.
