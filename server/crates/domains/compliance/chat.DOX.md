# Chat compliance and case holds

## Chat compliance (#291)

`src/chat.rs` and `crates/http-adapters/src/chat_compliance.rs` own the
[13 organization-wide console routes](../../../tests/conformance/chat-compliance/CASES.md).
Resolve live admin grants before checking the feature toggle. Metadata reads
admit view or manage grants. Content access requires the separate
`chat.ediscovery` permission. The middleware audits denied access.
Per-channel F12 administration stays with [Chat](../chat/DOX.md).

Policy and case reads use the request pool. Hold, preview and overview reads
use the explicit worker pool. Listing holds adds a separate best-effort
core audit. Preview calls the existing purge reducer with dry-run enabled
and preserves all content. JSON commands require one complete UTF-8 object
within 1 MiB. Use exact field names. Duplicate or unknown keys, null list
elements, invalid scalar types and trailing input fail before mutation.

### Policy exposure and case holds

Create, update and delete call `rust_compliance_chat_policy` with the request
credential. The worker-owned definer function reads organization-wide
exposure, checks the authenticated manage grant in each mutation and isolates
core audit failures in a savepoint. The client consumes the typed 409 JSON
object with `code: "exposure"` and `exposedChannels`. An explicit
`confirm=DESTROY` permits the protected action. A more destructive change
re-arms a seven-day grace window. The pre-update baseline includes the
target when its `effective_at` is still pending. Repeating an unchanged
update preserves the deadline and returns `moreDestructive=false` (#220).
The policy mutation emits no mailbox state bump or notification.
See `sql/tests/rust_compliance_chat.pg`.

Case-bound holds use `rust_compliance_chat_command`. The authenticated manage
grant gates the canonical set or release reducer. A mandatory channel-chain
error rolls back the change. The global audit is best effort.
Custodian placement checks `admin_can_reach`. A global grant can create a
hold with no current channel coverage, including the zero-custodian fixture.
Channel placement is organization-wide. Release permits an empty reason and
a closed case, refuses a repeated release and audits the end of coverage
when the last applicable hold ends. See `sql/tests/rust_compliance_chat_holds.pg`.

### Content and evidence

Chat search and channel reads require `chat.ediscovery`. The oversight command
calls the canonical search or read reducer and attempts a core audit in one
request-owned transaction on the explicit worker credential. Auth supplies the
actor. The typed command selects the query fields. Han search uses
`setjoin_contracts::han`. JSON compaction preserves large numeric tokens,
including the 1,001-digit stored payload in the HTTP tests. Time bounds must
pass `setjoin_contracts::rfc3339` before the adapter sends them to PostgreSQL.
A malformed offset such as `+24:00` is invalid. Use a literal API mount.

ZIP export commits `chat_ediscovery_export_begin` through the oversight reducer
with a live content grant and best-effort core audit. Only a known commit can
start the download. One worker-owned, read-only repeatable-read snapshot binds
counts, JSON Lines, attachment references, provenance and manifest chain pins.
Federation coverage follows V140. An empty array means no known gaps. Each
entry needs a valid `parkedAt` and a reason of `backpressure`, `removed` or
`revoked`. An open gap omits `resumedAt`. Reject malformed histories before
completing the manifest.
The HTTP adapter waits for the ZIP writer and snapshot close as well as EOF.
An error in any of them fails the transfer.

Both ZIP and MBOX buffer the first 2 KiB. A producer error before the headers
returns a 500 problem response. After the first flush it terminates the HTTP
body with a transport error. Cancellation drops pending work. HEAD drains
the same producer and advertises a length only for small complete outputs.
The tests independently open ZIP archives, verify CRCs, member order, message
and attachment hashes, and compare the manifest with the committed chains.
