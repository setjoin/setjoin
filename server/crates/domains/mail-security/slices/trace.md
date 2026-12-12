## Slice `trace`

- Admin list and timeline require `requireMailPerm`. CSV export requires
  `requireMailExport`. All accept domain-scoped grants. The gateway uses
  admin read transactions and mailbox-scoped user reads. Reject invalid
  UTF-8 before querying. Verify every selected row and complete the CSV
  before responding. A failed query, unrepresentable required database
  timestamp or row decoding error returns 500 with no partial data.
  List filters: `ILIKE %v%` for from/to/subject, `=` for event/status (`details->>'status'`),
  `dateFrom/dateTo` only when `time.Parse(RFC3339)` accepts them (`go_rfc3339`); `limit` 1..200 else 50.
  `details` is compact JSON preserving strings. Omit it for SQL NULL and retain JSON null.
  `remoteHost` is absent for SQL NULL. CSV exports use a fixed header,
  formula-escaped cells, PostgreSQL jsonb text, UTC seconds, a 10,000-row
  limit and `Cache-Control: no-store`.
- Timeline: latest `outbound_queue` row per `message_id` by `queued_at`; with a `message_pk` it adds
  the cross-mailbox recipients (problems first). `recipients` is `omitempty`, so the retention-skew
  case answers only `detailExpired:true`.
- User trace (`GET /messages/{emailId}/trace`, token only): the message must sit in one of the
  user's mailboxes (`mb.user_id`; else 404). A `Sent` system tag means the per-recipient outbound view
  (queue row by `message_pk`+mailbox, attempts by mailbox); otherwise Rust fetches the header block from
  the loopback `<jmap_base>/<mailbox>/<raw_ref>/<subject>.eml` with the request's Authorization and
  Cookie (1 MiB cap, any failure degrades to the empty inbound trace), deriving `<jmap_base>` from the
  gateway's configured HTTP listen address (`jmap_base_from_listen_addr`, falling back to
  `http://127.0.0.1/jmap/download`, `#248`). `src/received.rs` ports
  `textproto.ReadMIMEHeader`, `mail.ParseDate` over `time.Parse` (48 layouts, `Local` read as UTC),
  and the header patterns, covered by `tests/received_vectors.json`.
  Hostnames and internal domains come from gateway startup settings.
  A header date outside years 0..9999 cannot be rendered as RFC 3339.
  The public response then uses the valid empty inbound trace document.
  This fallback applies to the downloaded header. Database read failures,
  including direction, queue and delivery history reads, still return 500.
- `tests/mailsec_oracle/trace.rs` starts its download peer at `127.0.0.1:0`
  through `TraceConfig::with_jmap_base`. It checks the request path, forwarded
  headers and call count alongside the complete response and persisted rows.
