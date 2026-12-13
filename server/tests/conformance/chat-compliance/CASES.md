# Chat compliance HTTP cases (#291, #760)

Run `suite_chat` with the `chat_compliance::` filter and the disposable database
configuration from the [verification guide](../../../../docs/guides/VERIFICATION_COMMANDS.md).
The [Compliance domain](../../../crates/domains/compliance/DOX.md) owns these
13 registrations. Per-channel administration, chain and purge cron tasks
remain with [Chat](../../../crates/domains/chat/DOX.md).

| Registration under `/api/admin` | Checks |
| --- | --- |
| GET and POST `/chat-retention-policies` | Policy listing, validation, create and exposure |
| PUT and DELETE `/chat-retention-policies/{id}` | Existing and absent policies, confirmation, pending grace window, repeats and write failure |
| GET `/chat-ediscovery/cases` | Case fields, active and closed cases, read failure and HEAD |
| GET and POST `/chat-ediscovery/holds` | Case scoping, custodian reach, channel and custodian placement, coverage and auditing |
| POST `/chat-ediscovery/holds/{id}/release` | Reasons, closed cases, overlapping holds, final coverage and repeated release |
| POST `/chat-ediscovery/search` | Terms, Han search, revision matches, channel and author filters, strict dates, cursor and limit |
| GET `/chat-ediscovery/channels/{id}/messages` | Case binding, channel identity, ordered content and large raw JSON numbers |
| GET `/chat-ediscovery/export` | Active case, channels, evidence ZIP, attachment deduplication, object errors, provenance and HEAD |
| GET `/chat-purge/preview` | Dry-run counts, held content and unchanged rows |
| GET `/chat-compliance/overview` | Next purge time, prior runs, counters and query failure |

## Admission and effects

Resolve current `chat.compliance_view` or `chat.compliance_manage` grants for
metadata. Management requires the manage grant. Content search, read and
export require `chat.ediscovery` separately. Membership and case creation
do not grant access. Check denial before feature admission, including its
administrative audit. The route probe keeps opaque body, header and query
bytes. Invalid URL text fails at the router. With a valid URL the local
host issues the authentication challenge. Both the complete and F04-only
route tables leave the authentication peer untouched.

Every request compares status, headers, body, application and worker effects,
audit chains, case policy and hold rows, both principals' mailbox state,
ordered notifications and an unchanged receipt set. Verify the GET before HEAD
and each call of a repeat separately. Keep the client-specific 409 object
with `code` equal to `exposure` and the exact `exposedChannels` count.
A repeated unchanged policy update preserves the existing deadline.
Shortening and disabling cases distinguish necessary grace resets.
A global actor may place a custodian hold with no matching channels.
A failed mandatory chain insert rolls back the hold. Optional audit failures
leave the authorized operation intact.

Sixteen before/after COMMIT cases require HTTP 503 without an operation ID.
Check durable state once. On a fresh connection, verify the caller's view
of the affected resource and issue a different request. An uncertain
export may produce neither an archive response nor object requests.

## Evidence ZIP

[The independent ZIP reader](zip_observation.py) uses Python's standard
library and reads in memory. Reject duplicate filenames. Verify CRCs, entry
order, compression methods, decompressed bytes, message SHA-256 and every
attachment digest. The manifest must be last. Rust compares JSON Lines
against fixture content, including scheduled sends, duplicate channels and
a 1,001-digit JSON number. It validates provenance against committed chain
pins, federation coverage intervals and role-specific notices. An empty gap
history exports an empty interval list. Check closed and open gaps, reject a
null list or record, a missing start or reason, or an unknown reason. A bad
second record fails the export even when the first record is valid.

The object peer verifies every signed region lookup and GET. Two versions
of identical content produce two attachment references, two chunk reads
and a single content-addressed member. Before headers, malformed data,
missing chunks and digest errors must return a 500 problem. Another case
waits until the HTTP client has read over 2 KiB, then supplies corrupt
content. The client must observe a stream error.

HEAD runs the export command again. Its new timestamp, search ID and chain
pin can change compressed size. Require an empty body and the GET framing
class. Small archives have a bounded, structurally plausible length.
Large archives omit the length and transfer-encoding headers.
