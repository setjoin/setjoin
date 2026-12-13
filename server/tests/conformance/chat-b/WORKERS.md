# Chat worker checks

The setjoind suite_misc target runs chat_worker_recorded and chat_cron_recorded
against isolated PostgreSQL databases. The worker role runs maintenance. The
preview tests exercise the application role and inspect the committed effects
from a separate connection.

## Preview processing

Twenty inputs cover metadata and cached results, fetches, redirects, gzip, page
and image limits, destination policy, and pending and error cache hits. Local
HTTP peers check request order. The tests verify the preview row, full message
payload, sequence number, channel notification and unchanged set of operation
receipts across claims, cache writes, message updates and blob operations. A rejected
page leaves an error cache entry. A rejected image preserves the available text.

The image case checks the uploaded bytes and content type, temporary and final
keys, request authentication and cleanup sequence. The stored image hash comes
from the fixture bytes. The hourly reaper exercises expired ok, pending and error
entries alongside a fresh entry and verifies blob reference changes, deferred
cleanup and an idempotent second pass. A clock test checks that the first tick
waits a full hour. Advancing by one extra millisecond accounts for Tokio timer
rounding.

## Cron callbacks

The scheduler runs chat-chain-anchor at 02:40 and chat-purge-expired at 02:50
under separate task locks. A seeded channel exercises disabled compliance,
anchor, purge and a second anchor. Assertions check the surviving messages,
chain data and effects using their actual database identities.
