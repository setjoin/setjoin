## Slice `trace`

- Admin list and timeline need `requireMailPerm`, the CSV `requireMailExport`; none is org-wide
  only. Everything is a read on the worker credential (`message_trace` and `outbound_queue` are
  global and `delivery_attempts` has forced RLS). Reject invalid UTF-8 before
  querying. Complete the selected rows and CSV projection before returning a
  successful response. A query or row decoding failure yields a generic
  database error without partial content.
  List filters: `ILIKE %v%` for from/to/subject, `=` for event/status (`details->>'status'`),
  `dateFrom/dateTo` only when `time.Parse(RFC3339)` accepts them (`go_rfc3339`); `limit` 1..200 else 50.
  `details` is compact JSON preserving strings. Omit it for SQL NULL and retain JSON null.
  `remoteHost` is omitted only for NULL. The CSV is Go's writer (header unescaped, cells formula
  escaped, `details` as PostgreSQL's jsonb text, seconds-precision UTC), 10,000 rows, no `no-store`.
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
  the five RE2 patterns and Go's JSON, checked by `tests/received_vectors.json` (265 inputs recorded
  from Go 1.26.6). Identity names (`hostname`, `internal.domains`) are resolved from the
  gateway's startup `Settings` snapshot (`configuration::Settings`), including when `SETJOIN_CONFIG`
  is set; standalone callers fall back to `HOSTNAME`/`INTERNAL_DOMAINS`. A timestamp outside years 0..9999 is a
  marshal error: 200 with an empty body.
- Oracle: `tests/mailsec_oracle/trace.rs` stashes the two global tables; in replay mode the inbound
  cases start the download stand-in on an ephemeral loopback port (`127.0.0.1:0`) and wire it into
  `TraceConfig::with_jmap_base`, exercising `#248` without requiring port 80.
