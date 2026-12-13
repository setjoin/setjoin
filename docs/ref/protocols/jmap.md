## JMAP Protocol Requirements
> [RFC 8620](../rfc/rfc8620.txt) (JMAP Core), **RFC 8621** (JMAP Mail), [RFC 8887](../rfc/rfc8887.txt) (JMAP over WebSocket)

### MANDATORY — Error Handling (RFC 8620 §3.6)
- Request-level errors use RFC 7807 Problem Details JSON with a
  `urn:ietf:params:jmap:error:` type. Use `notJSON` for invalid I-JSON,
  including duplicate decoded keys. Use `notRequest` when valid JSON
  fails the Request signature, including a malformed call tuple.
- Reject a request exceeding a limit with `urn:ietf:params:jmap:error:limit`.
  The `limit` property MUST name the applied limit. Session discovery advertises
  `maxSizeRequest` (10,000,000 bytes), `maxCallsInRequest` (32 calls), and
  Setjoin's `maxSizeMethodArguments` (2,000,000 bytes per raw argument object).
  Each applies to the entire batch before any method runs.
- Check the entire `using` array against the Session capabilities. Even an
  empty `methodCalls` list or an unused extra capability requires validation.
  Reject unsupported entries with `unknownCapability` before executing any call.
- An unregistered method yields `unknownMethod` in its own response slot
  (§3.6.2). Continue processing subsequent calls.

### MANDATORY — Protocol Features (RFC 8620)
- ResultReference (`#id` back-reference) MUST be supported for method chaining (§3.7)
- Request `createdIds` MUST be propagated into response
- `downloadUrl` MUST include required `type` URI template variable (§2.5)
- `eventSourceUrl` MUST include `types`, `closeafter`, `ping` template variables

### MANDATORY — Method Coverage
- `Mailbox/query` and `Mailbox/queryChanges` MUST be implemented (§5.1, §5.2)
- `Identity/get` and `Identity/changes` MUST be implemented (§4.1, §4.2)
- Empty `using` array MUST be rejected per Errata 6606

### WebSocket (RFC 8887)
- WebSocket Request handling MUST enforce the same capability validation and limits as HTTP
- A request-level error MUST have `@type` set to `RequestError` and echo a
  supplied request `id`, including an empty string, as `requestId` (§4.3.4).
  Return an error for invalid JSON text and keep the connection usable.
  The WebSocket transport has a separate 10 MiB frame and message cap.

### Account IDs
- Account IDs SHOULD use base64url-safe format, not numeric strings (§2)

### ✅ DONE — Blob Management (RFC 9404)
- `urn:ietf:params:jmap:blob` capability advertised in session + accountCapabilities
- [Blob methods](../../../server/crates/domains/jmap/src/http/blob.rs) implement `Blob/get`, `Blob/copy` and `Blob/lookup`.
- `POST /jmap/upload/{accountId}` — content-hash computed server-side, stored to MinIO + `blobs` table
- `GET /jmap/download/{accountId}/{blobId}/{name}` — streams from MinIO with Content-Disposition
- Legacy REST `/blobs/{sha256}` endpoints preserved for backward compat

### DO NOT
- Do NOT return method-level errors for request-level violations
- Do NOT omit `type` variable from `downloadUrl` template
- Do NOT bypass capability validation on WebSocket requests
- Do NOT use numeric account IDs — use base64url-safe strings

### Verification
Run the [live JMAP suites](../../../server/tests/conformance/jmap/README.md)
with isolated PostgreSQL databases. Check both transports and verify that
request errors leave no changes to mailbox state, audit rows or notifications.
