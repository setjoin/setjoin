## Slice `trace`

- Admin list and timeline require `requireMailPerm`. CSV export requires
  `requireMailExport`. All accept domain-scoped grants. The gateway uses
  admin read transactions and mailbox-scoped user reads. Reject invalid
  UTF-8 before querying. Verify every selected row and complete the CSV
  before responding. A failed query, unrepresentable required database
  timestamp or row decoding error returns 500 with no partial data.
  List filters: `ILIKE %v%` for from/to/subject, `=` for event/status (`details->>'status'`),
  and a limit of 1 through 200 (default 50). List and CSV export apply
  inclusive `dateFrom` and `dateTo` bounds using the [HTTP timestamp parser](../../../http-wire/DOX.md#input).
  Supplied values must be complete RFC 3339 timestamps. Invalid bounds,
  including empty values and comma fractions, return 400 before either
  query. Truncate nanoseconds to PostgreSQL microseconds.
  `details` is compact JSON preserving strings. Omit it for SQL NULL and retain JSON null.
  `remoteHost` is absent for SQL NULL. CSV exports use a fixed header,
  formula-escaped cells, PostgreSQL jsonb text, UTC seconds, a 10,000-row
  limit and `Cache-Control: no-store`.
- Timeline: latest `outbound_queue` row per `message_id` by `queued_at`; with a `message_pk` it adds
  the cross-mailbox recipients (problems first). `recipients` is `omitempty`, so the retention-skew
  case answers only `detailExpired:true`.
- Both timelines keep one row per remaining [recipient position](../../../protocols/smtp/src/outbound/DOX.md#commit-and-retry).
  Copies of an address share history. One row carries the diagnostics, ordered
  by attempt number and then log ID. A settled delivery with an accepted
  result covers repeated copies. Only Sent can supply the queue settlement time
  for another copy. While sending, one acceptance covers only one position.
  On an ordinary pending or deferred envelope, positions without address history
  stay queued.
- On partial delivery, remaining positions with address history show `deferred`
  even after an admin retry returns the queue to `pending`. A bounce ends retries
  for all remaining positions. Keep a previous acceptance in the history alone
  when reporting a retry or bounce.
- Both timelines report `uncertain` for held positions, including pending or deferred
  rows with [legacy recovery markers](../../../protocols/smtp/src/outbound/DOX.md#claims-and-recovery)
  before the sweep. Keep attempt history and return null delivery and retry
  times for those positions. The admin queue also shows `uncertain` with a null `nextAttemptAt`
  and retains the original diagnostic. Sent never exposes that diagnostic.
- User trace (`GET /messages/{emailId}/trace`, token only): the message must sit in one of the
  user's mailboxes (`mb.user_id`; else 404). A `Sent` system tag means the per-recipient outbound view
  (queue row by `message_pk`+mailbox, attempts by mailbox); otherwise Rust fetches the header block from
  the loopback `<jmap_base>/<mailbox>/<raw_ref>/<subject>.eml` with the request's Authorization and
  Cookie (1 MiB cap, any failure degrades to the empty inbound trace), deriving `<jmap_base>` from the
  gateway's configured HTTP listen address (`jmap_base_from_listen_addr`, falling back to
  `http://127.0.0.1/jmap/download`, `#248`).
- `src/received.rs` unfolds the newest 100 `Received` fields and reports
  them from origin to destination. The first 4,096 bytes of each field
  end on a UTF-8 boundary. Match ASCII hostnames and protocol names
  case-insensitively. Unicode lookalikes remain visible in `rawLine`
  without becoming host or protocol aliases. Only the contiguous final
  run of configured receivers counts as local infrastructure.
- Four-digit numeric zone offsets shift timestamps to UTC. Named zones
  and the short `+00` zone leave wall time unchanged. Unreadable dates
  leave the timestamp absent (JSON null). Clamp each signed delay to the
  range of a 64-bit nanosecond count, truncate to milliseconds and sum
  only positive delays. `tests/received_vectors.rs`
  checks every field across 265 distinct messages, including folded headers,
  clock skew and the line and hop limits.
- Invalid UTF-8 in any retained field or a UTC timestamp outside years
  0 through 9999 yields the complete empty inbound trace. Invalid octets
  in an unrelated field or the message body do not invalidate a trace.
  Database read failures, including direction, queue and delivery history
  reads, still return 500.
- `tests/mailsec_oracle/trace.rs` starts its download peer at `127.0.0.1:0`
  through `TraceConfig::with_jmap_base`. It checks the request path, forwarded
  headers and call count alongside the complete response and persisted rows.
