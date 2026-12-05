# Outbound queue (#350)

The protocol crate owns the `outbound-mail` task: every ten seconds select the
oldest ten due pending/deferred rows, with twenty concurrent deliveries across
batches. This is a cross-tenant transport on `WorkerDatabase`, with subjects and
raw references derived only from trusted queue rows. No request credential,
request-selected mailbox, `SET ROLE`, SQL transaction emulation or second writer.
Go's worker has no singleton lock or atomic claim; preserve its selection and
separate autocommit statements. The gateway requires both
`RUST_WORKERS_ON=outbound-mail` and `GO_WORKERS_OFF=outbound-mail` before starting.

Each recipient resolves MX records and tries them in order. Successful sessions
remain open, keyed by MX host, and start reuse with RSET. A failed reuse falls
through to a fresh connection. Idle expiry is sixty seconds, maximum five idle
sessions per host. Command phases share a five-minute deadline, DATA has ten
minutes, connect has thirty seconds; shutdown cancels owned I/O and closes pools.

Raw references containing CR/LF are inline messages; other references are object
keys. Mark sending and read the current raw reference in one UPDATE RETURNING.
Use SMTP2's `mail_auth::sign_outbound` (fixed: active-schema key, complete
`DKIM-Signature:` field, see SECURITY.md) and `outbound_data_frame`. Submission already performs S/MIME work; queue
transport relays its bytes. Submission also owns `mail.sent` publication; the
frozen outbound worker emits no webhook, audit, mailbox state bump or tag notify.
No duplicate sent event belongs here. Inbound events keep using the gateway's
shared Dispatcher adapter.

A nullable message surrogate/received_at/mailbox link suppresses only the
best-effort per-recipient delivery-attempt log. Accepted/deferred/rejected/error
outcomes follow SMTP-code mapping, except only a successful `DATA` completion
counts as `"accepted"` (`RCPT TO` `250`/`251` both proceed to `DATA`, `#278`).
Full acceptance commits `outbound_queue.status = 'delivered'` and the
`message_trace` `delivered` row in one atomic CTE statement (retried once on
transient DB failure, falling back to `failed` on persistent error so no orphan
trace commits and no row stays stuck in `sending`). Partial acceptance records
the delivered trace for accepted recipients, narrows `outbound_queue.rcpt_addrs`
to only the remaining failed recipients, and defers/bounces the queue row so
subsequent ticks retry only failed recipients without duplicating delivered ones
(`#278`). All failures defer until attempt 20, then bounce; backoff is 1 minute,
15 from attempt 2, 240 from attempt 5, 1440 from attempt 10. Only the bounce
writes a bounced trace.

DANE/MTA-STS policy (#351) participates before pooled reuse and envelope I/O;
final inbound/submission listener activation remains staged for #351, and
there is no TCP proxy or back-to-Go execution path. Link-protect preparation must
run before DKIM and retain the original message on rewrite error, as Go does.

Outbound `STARTTLS` (#751) uses `setjoin_tls::hybrid_client_provider()` (`X25519MLKEM768`
with `pqc_handshake = 10s`, clamped to `timeouts.command`). Only pre-certificate transport
IO errors, handshake timeouts, or allowlisted pre-cert TLS alerts trigger a single
fresh-TCP retry using `setjoin_tls::classical_client_provider()`, with TLS unconditionally
mandatory on the retry connection regardless of `require_tls` and the exact same DANE/PKIX
verifier; `PqcNegativeCache` (4096 entries, 24h TTL) caches a host only after that
classical retry (including post-TLS `EHLO`) succeeds.

## Oracle

`outbound_oracle_record_test.go` (`gofree_record`) calls frozen `processBatch`,
waits for its real delivery goroutines, and records TCP fake-MTA commands/DATA
and database effects. It refuses an existing golden. `SMTP_OUTBOUND_CORPUS`
selects a fresh `<name>-requests.json` / `<name>-go.json` pair in `SMTP_ORACLE_DIR`.
`outbound-observe.sql` excludes generated IDs/timestamps, retains backoff minutes,
recipient rows, queue outcomes, traces and unchanged mailbox/audit state. Each
recording cleans only SMTP fixture identities and message IDs. Existing SMTP1/2
recordings remain immutable. Replay uses no Go runtime.

Run the `setjoin-smtp --test outbound` target serially with REQUIRE_DB=1 and the
assigned disposable DSNs. The complete protocol suite also runs the existing
`test-smtp` container clients. Record and replay only on the ticket's own database.

Fatal database-session faults: `Statements` drops a failed session without
retrying arbitrary statements and opens a new worker session for subsequent
writes. A failed sending transition defers on a new connection and failed
attempt logging does not prevent delivery, while full-delivery status+trace
updates commit atomically via a single CTE statement and defer on persistent DB
failure (`#278`). `outbound-db-fault` exercises all four cuts via temporary
triggers and asserts the fixed atomic behavior before normalizing to the
immutable frozen-Go recording.

The gateway `smtp_outbound::BlobSource` uses the native S3 client. It preserves
MinIO's missing-object XML message and requires a valid Last-Modified header on
successful object responses. `outbound-blobs` keeps the original malformed-200
and 404 recordings; `outbound-blobs-valid` proves opaque S/MIME bytes are relayed.
The fixture's explicit us-east-1 region bypasses bucket discovery; production
keeps the existing lazy discovery unless an explicit region is supplied.

Production wiring is `smtp_outbound::from_environment`: named handover, worker
DSN (request fallback), S3 and system DNS. It waits ten seconds before the first
pass and cancels/joins owned tasks on gateway shutdown. Native DANE/MTA-STS and
TLS-RPT services replace the retired unported-shape guard. Startup requires a
valid authoritative feature snapshot and preloads the persistent MTA-STS cache.
Each tick reloads the four transport features before any pooled delivery.
The listener itself remains staged for #351; no Go or TCP fallback is added.

`ForwardTransform` runs only for the trusted queue's forward_unwrap_links flag,
after blob loading and before signing. The gateway supplies its existing
current/retiring `TokenKeys` verifier, the shared strict MIME walk, scraper's
HTML5 parser, and context-specific escaping. Calendar/binary leaves and literal
HTML contexts keep redirects as Go does; decode/frame errors retain the original.
`outbound-preparation` checks real TCP DATA receipts for plain/HTML/CSS/srcset,
base64/QP, nested MIME, expiry/foreign/control refusals and retiring keys.

The backlog count includes future-due pending/deferred rows. Above 1000 it logs
`outbound queue backlog` with depth and emits `pg_notify('admin:alert', ...)`
using `$1::bigint` (fixing Go's `42P18` polymorphic parameter error, `#278`).
`outbound-backlog` verifies both the alert payload and the backlog warning.

`outbound-preparation-edge` retains invalid UTF-8 outside rewritten plain links,
unknown MIME contexts and malformed encodings. The replay reads DATA as bytes.
The worker observer rejects planted missing attempts, wrong recipient attribution,
double attempt increments and missing traces, with a green baseline for each.
Audit/notify/state mutants are inapplicable: this Go worker emits none of those
mailbox effects. Only committed-effect assertion failures qualify a mutant.
`outbound-recording.json` pins immutable corpora, frozen runtime and current test
fixtures/recorder hashes; historical input hashes retain their original commits.

## Transport security (#351)

`transport::TransportSecurity` consumes resolver answers with their AD/RCODE
metadata. `transport-dane-failure` records the real Go queue tick: lookup failure
defers before any socket opens, including before pooled reuse. The recorder's
optional `transport`, `tlsa` and `dns` inputs select static feature flags and raw
resolver answers; all delivery decisions still run frozen Go. `transport-dane` adds 30 recorded certificate/STARTTLS/pool cases: all usage
modes, certificate/SPKI selectors, exact/SHA-256/SHA-512 associations, rollover,
unsupported/empty associations, AD precedence, two-lookup answer changes and
admin-skip precedence. Security fix 2026-11-05 (#500, [SECURITY.md](../../SECURITY.md)):
`dane.rs` decides inside the handshake (DANE-EE skips PKIX; CA usages need the matching
CA in the verified chain) and a session is DANE-validated only after a record matched;
superseded recorded cases (`usage-0`, `second-lookup-failure`) are in
`oracle/divergences.json`, new ones in `oracle/secfix-transport.json`.
The outgoing transport is wired natively; listener activation remains staged.
Existing observations remain immutable. Owned interop resources use `gofree-smtp4-*`.

`SystemTlsa` uses hickory-net's UDP client to preserve AD/RCODE and every TLSA
record, including unsupported values and empty associations. Go uses the first
`/etc/resolv.conf` nameserver (fallback 1.1.1.1:53), one five-second UDP exchange,
RD and EDNS DO with a 1232-byte payload; no new DNSSEC validation or TCP retry is
invented. `transport_dns` verifies the actual UDP request and returned answers.
Hickory owns random IDs/ports and response-source/question validation.

`transport-mta-cache` records twelve queue ticks with persisted policies (`#282`):
cache load tolerates malformed rows, re-validates cached `Version == "STSv1"`,
mode (`enforce|testing|none`), and non-empty MX entries, and matches leftmost
single-label wildcards (`*.example.com`, RFC 8461 §4.1). `MtaSts::lookup`
re-checks `_mta-sts.<domain>` TXT `id` and re-fetches when DNS advertises a new
policy version even before `max_age` expires. Enforce policy participates before
connecting/reusing and combines with the admin policy. This cache uses the worker
credential against global transport metadata, with no invented mailbox/auth
context. `transport-mta-cache-edge` covers JSON aliases, null slices and typed
decoding errors.

MTA-STS HTTPS inputs: `transport-mta-fetch` and `transport-mta-errors` record 22
queue ticks, comparing policy GET targets, SMTP wire, policy persistence and
all original queue/effect observers. Only valid non-`none` policies are cached
(`#282`: TXT records must start with exact `v=STSv1` and a non-empty `id=`;
unknown modes and empty `mx:` entries are rejected; the 64 KiB body limit is
preserved). Failed persistence still leaves the in-process entry.
`PolicyFetch` is an HTTP I/O seam, not a policy verdict. The gateway supplies
the shared SSRF-guarded client; direct fixtures return the recorded raw body.

Record HTTP cases in the CI image with `SMTP_OUTBOUND_CORPUS=<fresh-name>` and
`python3 server/crates/protocols/smtp/oracle/record-transport.py` (from any
cwd). It uses Go's overlay mechanism to substitute only the HTTP client factory
with a build-tagged recording hook, retaining the frozen runtime source hashes.
The TLS fake changes only dial/trust configuration; Go still constructs the URL,
fetches, checks status, limits the body, parses, caches and persists. Existing
goldens refuse overwrite. Custom teardown statements must be idempotent: the
recorder invokes both explicit per-case teardown and a final cleanup trap.

`transport-mta-gzip` records Go's transparent HTTP gzip decoding before policy
parsing. The gateway `HttpPolicyFetch` uses the shared public-address-only HTTPS
client, disables proxy/redirects, sets a ten-second deadline and bounds decoded
output to 65536 bytes, including compression bombs. Its real TLS peer test
compares plaintext/gzip bodies, truncation, malformed gzip, HTTP failures and
production private-target/scheme rejection.

`transport-report` and `transport-report-matrix` record fourteen TLS-RPT cases: URI
discovery, repeated aggregation, every delivered MX attempt, failures, disabled
reporting and skipped MTA-STS MXes (`#282`). `_smtp._tls` TXT discovery requires
exact `v=TLSRPTv1` (rejecting malformed suffixes like `v=TLSRPTv1junk`),
`classify_tls_error` maps RFC 8460 §4.3 categories (`tlsa-invalid`,
`dnssec-invalid`, `dane-required`, `starttls-not-supported`,
`certificate-host-mismatch`, `certificate-expired`, `certificate-not-trusted`,
`validation-failure`), and post-TLS SMTP 4xx/5xx rejections are not misclassified
as TLS failures. Writes remain independent best-effort worker statements (logging
DB errors including missing `tls_rpt_sessions` instead of swallowing them);
existing rows retain their first failure/URI on conflict. Active schema still
lacks `tls_rpt_sessions`; tests create/drop the compatibility table on disposable
DBs. Report submission/scheduling belongs to #323 (`setjoin-gateway::tls_rpt`).

`with_live_features` reloads the four flags from the authoritative registry state
and rows. Invalid/missing registry state rejects production worker startup. A
later reload error retains Go's conservative polarity: DNSSEC/DANE ON, MTA-STS
and TLS-RPT OFF. `transport-live` uses Go's real `toggle.New/Reload`, two ticks
and a new queue item to prove a feature enable cannot reuse an idle plaintext
connection. `between_ticks_sql` runs only after its matching tick. Static
`transport` flags are replaced by DB flags when `transport_from_db` is true.

## Listener activation status

The whole SMTP socket swap is incomplete. #420 owns the unavailable shared
protocol threat interceptor. SMTP submission and the enabled inbound security
pipeline still need their Rust adapters and socket/effect qualification. This
slice does not turn Go's listener off or claim the missing default-ON swap.
The already-qualified inbound/auth and outgoing transport tests remain runnable
without Go; no new proxy, fallback or return-to-Go flag is introduced.
