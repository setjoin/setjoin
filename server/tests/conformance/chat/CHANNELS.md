# Channel HTTP cases (#267, #553, #760)

Run the `chat_channels::` group of `suite_chat` on disposable PostgreSQL.
The [Chat domain](../../../crates/domains/chat/DOX.md) and the executable use
the same application-role transactions and local route registrations.
The route sweep checks 28 channel registrations, including the change feed.

| Registration under `/api/chat` | Test prefix |
| --- | --- |
| GET `/conversations`, `/channels/browse` | `conversations`, `browse` |
| POST `/channels`, PATCH `/channels/{id}` | `create`, `update` |
| POST `/dm`, `/dm/federated` | `dm`, `federated_dm` |

For the remaining routes, append the listed suffix to `/api/chat/channels/{id}`.

| Method and suffix | Test prefix |
| --- | --- |
| POST `/join`, `/typing`, `/read`, PUT `/notif` | `join`, `typing`, `mark_read`, `notif` |
| GET `/members`, `/members/search` | `roster`, `mention_search` |
| POST `/members`, DELETE `/members/{userId}` | `add_member`, `remove_member` |
| POST `/members/guest-preview`, `/space` | `preview`, `space` |
| GET `/messages`, `/messages/since`, `/changes`, `/pins`, `/readers` | `messages`, `since`, `changes`, `pins`, `readers` |
| POST `/messages`, `/messages/schedule`, `/polls` | `send`, `schedule`, `poll` |
| GET and POST `/federation`, POST `/federation/invite`, `/federation/remove` | `federation_roster`, `federation_bind`, `federation_invite`, `federation_remove` |

## Required behavior

Use distinct local principals. Public discovery, creation and local DMs
allow organization-wide access. Private content checks membership.
Guest preview is a read despite the POST method. A valid federated DM
returns 200 under `setjoin_app` (#295). Room binding takes its local domain
from trusted configuration. The tests observe peer records, the outbox
and cursor movement without launching a federation listener.

Explicit actor or mailbox fields outside the documented request schema fail
before mutation. Keep the original ambiguous, malformed and oversized inputs.
Where an identity-bearing body used to exercise a write, submit the documented
body as its own step after checking the refusal. Preserve raw JSON payload
precision. The change-feed cases cover an empty result, foreign membership,
bad channel IDs and duplicate, negative or zero query bounds.

Read both users' complete rows before the request. Derive each change from
the fixture and compare all columns. Include memberships, messages, mentions,
attachments, changes, counters, push intents, polls and votes, scheduled
actions, Drive spaces, ACL generations, members, audits, federation and
preview state as applicable. Verify channel audit chains, an unchanged set of
operation receipts, admin actions and ordered notification payloads after every
step, including repeats and refused requests. Typing remains local when
federation is enabled (#347).

The `send_url_` cases check disabled enrichment, cache hits, failed claims,
foreign and invalid-type denials, malformed path escapes, raw query escapes
and repeats (#418). After 30 ordinary sends, the first sender must skip
enrichment while a second member can still enrich. The test waits for
detached cache and apply effects before comparing them.

The budget case keeps its eleven PostgreSQL subscriptions for all 32 requests.
Each request takes fresh snapshots and checks its own audit and receipt window.
Drain every subscription through its sentinel, including quiet channels.
The next request must see late notifications. Verify the channel set when
handing it back. Keep the first 31 sends inside one SQL minute and the
60-second admission window. Before the federation sender runs, the outbox row
must have a null `sent_operation` as well as a null `acked_at`.

Both COMMIT cuts
send a cached URL and require 503 without an operation ID or enrichment.
On a fresh connection, verify the sender's conversation list and send a
typing request.
See [worker cases](../chat-b/WORKERS.md) for the independent fetch tests.
