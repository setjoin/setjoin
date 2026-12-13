# JMAP integration tests

Use the [host tests](../../../bins/setjoind/tests/) to drive the public gateway.
Run them from `server/` with the [isolated database lane](../../../DOX.md#parallel-full-lane-550)
and the [conformance harness](../DOX.md). The lane supplies a disposable schema,
separate application and worker pools, and a direct connection for LISTEN.
The [HTTP batch](../../../bins/setjoind/tests/jmap_batch_delegate.rs) and
[WebSocket](../../../bins/setjoind/tests/jmap_push_lifetime/calls.rs) cases
cover missing, null, misnamed and explicitly empty method lists. Both
listeners enforce [one batch contract](../../../crates/domains/jmap/DOX.md#http-push-and-synchronization-685).
Check unsupported entries in `using` with an empty batch and with a valid
`Email/set` first. On rejection, verify that both mailboxes keep the same
messages, state, journal, receipts and audit rows and send no tag notifications.

Keep all peers on the local test host. The executable tests serve the public
[test JWKS](test-jwks.json) on loopback.

```sh
cargo nextest run --profile lane --locked -p setjoin-jmap
cargo nextest run --profile lane --locked -p setjoind \
  --test suite_jmap_family --test suite_serial_mailsec_jmap --test suite_misc \
  -E 'test(/^jmap_/)'
```

## What to check

| Suite | Behavior |
| --- | --- |
| `suite_jmap_family` | Calendar, contacts, tasks, drafts, mail work, reminders, vendor mail and continuity. [WebSocket and presence](push/README.md) share a connection budget with [EventSource](sse/README.md). |
| `suite_serial_mailsec_jmap` | Email, mailbox, thread, identity, discovery, blob transfers, REST actions, submissions and interrupted commits |
| `suite_misc` | Public batch execution, delegation, read state, filters, recovery receipts, MIME processing and [push profiles](push-profiles/README.md) |

A test owns its request templates, seed rows, app grants and any intermediate
changes. Give the user and mailbox different IDs. Keep foreign and delegated
records in scope. Check every setup call before using a returned ID. For a
repeat, start a fresh observation using the same request. A read-only family
case also exercises a WebSocket request with its own request ID and session.

Use [jmap_checks](../../../bins/setjoind/tests/jmap_checks.rs) for the
pre-dispatch session token, ordered method responses, correlation IDs,
created IDs, status, media type and message framing. The shared
[header assertions](../src/check.rs) check exact values, cardinality and the
absence of unexpected fields. Downloads have separate policies for untrusted
content. Check the actual byte range, ETag, MIME or ZIP members as applicable.
The [ZIP reader](zip_listing.py) checks the archive independently.

Subscribe before sending each request. [jmap_effects](../../../bins/setjoind/tests/jmap_effects.rs)
starts with complete rows from the scoped fixtures and builds the expected
committed rows. Unchanged columns and unrelated records remain in the
comparison. Link a generated ID to its owner and logical key, check timestamps
against the transaction window, and verify the same values on the wire.
Check mailbox counters, journal keys, audit details, application records and
per-channel notification order. Use a listening barrier to finish collection.
A running notification worker must be the sole drainer.

## Examples

* A first `Email/set` read change updates unread counts, writes a journal
  entry and sends a tag change. Repeating it preserves state and writes
  another audit entry. A foreign message stays unchanged.
* `EmailSubmission/query` counts all matching rows before paging.
  `EmailSubmission/get` distinguishes omitted and empty ID lists.
  Submission and recall check the affected recipients, scheduled actions,
  mail queues and audit records. A repeated recall cannot write a second stub.
* Interrupt the live worker connection at each [COMMIT boundary](../../../bins/setjoind/tests/common/commit.rs).
  Both replies must report an unknown outcome with a lookup ID. Before
  COMMIT the lookup is absent and rows stay unchanged. After COMMIT the
  lookup confirms a single operation and its exact effects. A fresh request
  verifies the worker can still serve writes.

The [domain contract](../../../crates/domains/jmap/DOX.md) describes method
ownership. Keep the [method table](../../../bins/setjoind/data/jmap_methods.tsv)
in sync with the client and server. The [family contract](../../../crates/domains/jmap/tests/family_methods.tsv)
tracks mailbox scope, mutating methods and methods with state preconditions.
