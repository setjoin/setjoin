# Push profile integration

Run `suite_misc` in the [isolated JMAP lane](../README.md).
Use the established public sign-in fixtures across the standard, hybrid
and SMX profiles. All requests go through the same in-process gateway.
The test uses the public identity fixture directly.

| Transport | Accepted response |
| --- | --- |
| `GET /jmap/ws` | A valid upgrade followed by the exact reply to the readiness frame |
| `GET /jmap/eventsource?closeafter=state` | Event-stream headers and an exact state event for the fixture mailbox |
| `GET /api/chat/presence?userIds=0` | JSON with the single requested key and a false value |

ES256 works across the configured profiles. SM2 requires the hybrid or SMX
profile. The retired sign-in fixtures remain refused. Verify the protocol's
complete refusal response, including the presence challenge when applicable.
Date and nested field cases exercise the same public transports.

Check the scoped rows and notifications after each operation. In the
revocation case, keep an active socket and stream, withdraw the session,
and check the WebSocket notice and both terminal states. The gateway
without the optional profile also has its own upgrade check.
