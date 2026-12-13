# Member HTTP cases (#268, #760)

Use the `chat_messages::` group in `suite_chat`. It starts the production
member adapter on loopback. The constrained application role runs the
request with distinct user and primary-mailbox IDs. See the
[Chat domain](../../../crates/domains/chat/DOX.md) for authority and
[worker cases](WORKERS.md) for enrichment and expiry.

| Registration under `/api/chat` | Behavior |
| --- | --- |
| GET `/saves` | Personal saves, membership filtering and a payload integer beyond the floating-point precision range |
| POST `/messages/{id}/save` | Toggle a personal save and check each repeat |
| PATCH `/messages/{id}` | Author edit, revision, sequence, content and JSON validation |
| DELETE `/messages/{id}` | Author or moderator authority, soft deletion, retained evidence and sequence |
| POST `/messages/{id}/reactions` | Member emoji toggle and notification |
| POST `/messages/{id}/pin` | Curation authority and sequence changes |
| GET `/messages/{id}/thread` | Root, replies, membership and invalid message ID |
| GET `/my-threads` | Current membership, replies, mentions and limit handling |
| GET `/search` | Query, numeric filters, Han substring and Latin full text |
| GET `/scheduled` | Caller-owned pending and failed actions |
| DELETE `/scheduled/{actionId}` | Owner and status checks, strict UUID parsing and cancellation |
| POST `/polls/{id}/vote` | Exact `optionId`, membership and repeated vote |
| POST `/polls/{id}/close` | Creator or moderator authority and repeated closure |
| GET `/polls/{id}/results` | Member-only results with voter projection |
| GET `/unfurl/image/{sha256}` | Chat admission, global cache predicate, signed object GET, headers and HEAD |

## Requests and effects

Keep the original malformed body and URI bytes. Edits, reactions and votes
first test refusal of extra identity fields, then submit a separate request
using the documented schema. Exercise uppercase names, escaped duplicate
keys, trailing input, null, oversized data, unpaired escapes and a wrapped
UUID. Preserve numeric payload text in addition to parsed JSON. Self-scoped
reads may legitimately return an empty collection to another principal.

Each call compares all visible fields, mailbox state, memberships, messages,
revisions, pins, saves, reactions, poll options
and votes, scheduled actions, preview and blob rows. Bind generated IDs,
UUIDs and timestamps to the actual inserts. Check chain validity,
administrative audit and ordered notifications for both principals.
Operation receipts must remain unchanged. The entitlement denial case
enables routine auditing, verifies the `app_blocked` audit, then restores
the prior policy.

The dispatch test exercises all 17 member registrations plus the bare
`/chat/` mount with an independently configured authentication endpoint.
The member-only host challenges each supported route, including translation.
It leaves the bare mount and the separately registered presence path to
the local 404 handler. The authentication peer receives no requests.
Presence uses the shared connection registry in its own host.

## Image behavior

A successful global preview-cache entry allows another Chat-capable member
to fetch the same image. Missing cache entries and failed cache lookups
return an opaque 404 without a storage request. The local object peer checks
the region request, signature, key and body of each fresh GET. HEAD also
fetches the object. Range is ignored. An active SVG verifies sandbox headers.
Small responses carry the correct length. Large GETs use chunked framing and
large HEADs omit both length and chunking. After a successful cache check,
missing and interrupted object reads must return HTTP 500. Check the complete
problem response and the corresponding empty HEAD, with no image prefix.
