# Chat compliance console HTTP cases (#266, #760)

The [Chat domain](../../../crates/domains/chat/DOX.md) owns these six registrations.
Use the `chat_admin::` tests in `suite_chat`. Each case calls the integrated host
through `/api` using the same adapter and database roles as the executable.

| Registration under `/api` | Test prefix | Principal cases |
| --- | --- | --- |
| POST `/admin/chat-channels/{id}/hold` | `hold_` | Set a hold, deny a foreign caller, reject an invalid release and repeat the same matter |
| PUT `/admin/chat-channels/{id}/retention` | `retention_` | Set days, deny a foreign caller, reject zero days and audit a repeat |
| POST `/admin/chat-channels/{id}/classification` | `classification_` | Classify, deny a foreign caller and reject invalid and repeated transitions |
| GET `/admin/chat-channels` | `list_` | Read a participant, deny a foreign caller, reject invalid user IDs and audit each read |
| GET `/admin/chat-channels/{id}/audit` | `audit_` | Read a populated chain, deny a foreign caller, reject invalid bounds and audit each read |
| GET `/admin/chat-channels/{id}/audit/verify` | `verify_` | Verify a populated chain, deny a foreign caller and reject invalid channel IDs |

## Fixture and authority

Two principals with distinct user and primary-mailbox IDs are created in one
transaction. Only the administrator has a current database grant. A signed
permission claim alone cannot confer it. The granted actor may administer
another user's channel across domains. Members without a grant receive 403
and a separate `console.denied` audit with the actual channel path.

The request pool runs as the constrained application role. Organization-wide
reads and the entire classification command use the explicit worker pool.
The test executor binds protected audit keys on both pools. The owner fixture
creates and removes local data, including temporary fault triggers and schemas.

## Independent checks

Each request has its own pre-call row snapshot, receipt set, audit high-water
mark and notification listeners. Tests compare the complete response,
participant IDs and names, unmodified columns, channel sequence and settings,
membership, chain acts, administrative audits and both principals' mailbox
state. Operation receipts must remain unchanged. The verifier must account
for every chain row. These routes emit no
notifications. Repeats get a second comparison with the new baseline.

Additional cases cover disabled features, malformed JSON including literal
invalid UTF-8 and unpaired escapes, ambiguous fields, integer bounds, GxP
retention floors, federation, placeholder IDs, query errors and rollback.
Malformed UTF-8 in a query fails with 400 at the router. An encoded API
mount returns a plain 404. CSV cases validate formula handling, row content
and the chain summary. Verification exercises broken and truncated chains,
notarized heads, mismatches, anchors and read failures.

The six COMMIT cuts exercise both sides of hold, retention and classification.
Each returns 503 without an operation ID. Check durable effects once, then use
fresh pools to read the channel list as the administrator and set retention
to 60 days. Never repeat the uncertain write.

Classification tests check concurrent transitions with different presets, a
grant revoked while waiting for the channel lock, a refused audit insert and
a refused COMMIT. Failed transitions preserve both settings and the audit
chain. Blocking receipt inserts must leave an existing effect marker intact
and allow classification to commit. The suite also checks generated UUIDs,
all six local routes with a remote authentication endpoint configured and
host metrics.
