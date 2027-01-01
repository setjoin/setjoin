# Outbound mail

The `outbound-mail` worker uses the cross-tenant worker credential. The host selects it
with `RUST_WORKERS_ON=outbound-mail`. Trusted queue rows supply mailbox links,
recipients and raw references. The request pool has no write authority here.
The worker waits ten seconds before its first tick, selects the oldest ten
due pending or deferred entries and permits twenty concurrent deliveries across
batches. Selection does not take a global singleton lock or atomically claim a
batch. Shutdown signals each delivery to stop I/O, finishes bounded database
transitions and releases its own claims before closing idle sessions.

## Claims and recovery

The [claim reducer](../../../../../../sql/reducers/smtp_outbound_claim.sql)
locks a due queue row by ID, mailbox (including NULL), attempt and selected
`xmin`. It commits `sending` with an independent UUID, claim time, five-minute
lease and one acceptance bit per recipient in `smtp_outbound_claims`. The
separate logged table preserves the positional `outbound_queue_hot` drain.
Only the winner receives the token and raw reference. A [heartbeat](lease.rs)
renews once a minute during I/O. Every change locks queue then claim and
checks the mailbox, attempt, token and current lease.
Claim, checkpoint, settlement and recovery request `synchronous_commit=on`
through transaction end, even when the worker session defaults to asynchronous
commit. A checkpoint must reach durable storage before the next wire step.

After DATA 354 or immediately before BDAT LAST, commit the recipient ordinal
as [in flight](../../../../../../sql/reducers/smtp_outbound_progress.sql).
A complete final 250 checkpoints that slot and first accepted MX. A complete
4xx or 5xx clears the marker for another attempt. Shutdown can also clear it
before the first transfer write begins. All other final responses,
interrupted body writes and missed acknowledgements stop the entire envelope.
Never fall back to a pooled, fresh or alternate MX with an unresolved body.

[Startup and every tick](../../../../../../sql/reducers/smtp_outbound_recover.sql)
lock up to 32 expired or legacy senders with `SKIP LOCKED`. Queue age never
expires a claim. A shutdown release targets one matching live claim. Release
before transfer returns the row to pending without consuming an attempt.
Confirmed positions settle locally. An open transfer or missing legacy evidence
puts the remaining envelope in terminal `uncertain`, visible in the jobs
attention view. Reconcile manually before any new submission. This state
never generates a failure DSN, a delivery claim for the unknown position,
or an automatic retry.

Recovery also holds historical pending and deferred rows marked
`reset by startup_recovery after crash` or `failed to mark delivered`
(including a colon and diagnostic). Preserve the original evidence and
recognize zero-attempt uncertain handoffs during scheduled replay.
Neither runtime role can delete sending or uncertain rows. The
[administrative queue](../../../../domains/mail-security/DOX.md#slice-queue)
rejects attempts to bounce or retry them. Ordinary pending submissions and
undo of a future deferred message still use their existing paths.

## Delivery

Decode every selected row before starting delivery. A failed projection stops
the batch. Perform network I/O outside database
transactions. A reference containing CR or LF is an inline message. Otherwise
fetch the named object from the host's native S3 store. Never transmit a storage
key in DATA or BDAT.
An empty reference, a missing object or a malformed successful S3 response
defers delivery. The host preserves the missing-key diagnostic and requires a
valid Last-Modified header.

Forward preparation applies only to trusted queue rows with forward_unwrap_links.
After fetching and before signing, the host checks current and retiring link keys,
walks MIME and restores destinations only in eligible text, markup and CSS
contexts. Calendar, binary and literal HTML contexts keep the original links.
A failed transform leaves the original bytes intact. The signer uses the active
domain key, skips rule forwards and signs only messages whose From domain matches
the sending domain. See [SMTP security](../../SECURITY.md).

Resolve MX records in preference order for each recipient. Successful sessions
can be reused for the same MX after RSET. A failure before transfer or an
explicit refusal permits a fresh connection.
Idle lifetime is 60 seconds, with at most five idle sessions per host. The
connect deadline is 30 seconds. Commands share a five-minute deadline and DATA or BDAT
gets ten minutes. Transport failures retain the failed stage, including when the
peer times out without returning an SMTP status.

After STARTTLS, replace capabilities with the new EHLO result. Before MAIL,
require SMTPUTF8 for non-ASCII paths or headers and 8BITMIME for nonbinary
eight-bit content. Binary MIME declarations, including nested parts, NUL,
bare CR or lines over 998 octets require CHUNKING and BINARYMIME.
After RCPT TO 250 or 251, send binary mail declared with BODY=BINARYMIME
as one `BDAT <octets> LAST` with unchanged bytes. For DATA, wait for 354,
normalize to CRLF, escape leading dots and terminate with a separate dot
line without adding a blank line. Only a complete final 250 accepts either
transfer. Replies allow up to 100 lines of 512 octets each including CRLF,
all with the same status code.

## Commit and retry

- When a message, received time and mailbox are linked, append the per-recipient
  attempt with MX, TLS, SMTP code, diagnostic and outcome. Failure to append an
  attempt leaves delivery independent.
- [smtp_outbound_settle](../../../../../../sql/reducers/smtp_outbound_settle.sql)
  checks the current claim. The worker reports one acceptance decision for
  each original recipient position. On full or partial acceptance the queue
  transition, delivered trace and one `smtp/outbound` receipt commit together.
  The trace names the first accepted recipient and both counts. The opaque
  operation identifies the queue row, attempt and claim. Claims, stale writes,
  admin retries and wholly failed attempts produce no receipt.
- On partial acceptance keep only failed positions, preserving their order
  and any duplicates. Retry them until the twentieth attempt, which bounces
  the remaining recipients and writes their bounce trace. Delays in minutes
  are 1, 15 from attempt 2, 240 from attempt 5 and 1440 from attempt 10.
- After a lost COMMIT, acquire the queue row lock on a fresh worker connection
  and read the attempt receipt in a new snapshot. A matching receipt and
  changed claim confirm settlement. An absent receipt with the original
  sending claim proves rollback. On inconclusive evidence log the operation
  ID and stop. A receipt alone never authorizes another SMTP exchange.
- Retry local settlement once on proven rollback. Partial acceptance gets
  one additional local attempt. If all fail, keep the durable acceptance
  checkpoints for the recovery worker. Never defer confirmed recipients.
- Above 1000 pending or deferred rows, including future-due entries, log the
  depth and notify `admin:alert` with type queue_backlog and the numeric depth.
- Submission owns publication of `mail.sent`. Transport adds no duplicate
  webhook, mailbox audit, mailbox state bump or tag notification.

## Transport policy

The host requires a valid authoritative feature snapshot and preloads persistent
MTA-STS policies. Each tick refreshes DNSSEC, DANE, MTA-STS and TLS-RPT. On
refresh failure DNSSEC and DANE stay on, MTA-STS and TLS-RPT stay off. A live
change applies before reusing an idle connection.

- DANE uses one TLSA answer per recipient and MX for both pool selection and
  certificate verification. Hickory sends one UDP query with RD, EDNS DO and
  1232-byte payload to the first configured resolver. The exchange has a
  five-second bound. Preserve AD, RCODE and every record, including unsupported
  or empty associations. An unavailable resolver defers before SMTP. An
  authenticated nonempty set requires STARTTLS. With no usable record use PKIX.
  DANE-EE checks the leaf directly. DANE-TA requires a matching linked non-leaf
  anchor. PKIX-TA requires both PKIX and linkage to the matched CA. PKIX-EE
  requires PKIX and a matching leaf. Reuse for DANE requires a verified prior
  association and a matching chain under the current policy.
- MTA-STS uses the worker credential and global domain metadata. A persisted
  policy uses exact JSON keys Version, Mode, MX, MaxAge and optional CachedAt.
  Extra properties cannot override them. Check types, version STSv1, recognized
  mode and nonempty MX entries before using a cached policy. A wildcard matches
  a single leftmost label. Enforce applies before connecting or reusing.
- Discovery requires the exact STSv1 version tag and a nonempty id. A changed id
  triggers a new fetch. On failure retain a still-valid enforced policy. The
  host's HTTPS client disallows proxies and redirects, limits fetches to ten
  seconds and bounds decoded output to 65536 bytes, including gzip. Parse
  UTF-8 text. An explicit max_age requires a complete unsigned decimal value
  within the stored range. An omitted value defaults to one day. A successful
  none policy clears the cache. A failed persistence write leaves a valid
  in-process policy available.
- TLS-RPT uses the ASCII-lowercase domain for TXT discovery and recording.
  Require the exact TLSRPTv1 tag and use the first nonempty rua. Record eligible
  MX attempts, including plaintext success and fallback attempts. A skipped MX
  creates no session. An SMTP refusal after successful TLS counts as transport
  success.
- Record one policy per attempt in `tls_rpt_sessions`. An authenticated nonempty
  TLSA answer takes precedence for reporting. Keep every record in answer
  order, including unsupported records and empty associations. Otherwise use
  the effective testing or enforced MTA-STS policy, including the version,
  mode, ordered MX patterns and effective max_age. A lookup error supplies
  no TLSA evidence and retains its delivery failure. With neither policy,
  store `no-policy-found`.
- Before recording a session, [check the policy fields](../tls_rpt_parse_guard.rs).
  The report allows up to 128 lines of 2048 bytes each and 128 MX patterns.
  Strip a single DNS root dot from a reported MX host or pattern. Skip
  the observation if either ends in multiple dots.
  If the policy fails validation, log a fixed warning and skip only this
  session. Keep the delivery decision and other sessions unchanged.
- V036 groups sessions by domain, attempted MX, IP, result, UTC date,
  policy type and exact JSON evidence. `policy_string` contains the policy
  lines. `mx_host` contains only MTA-STS patterns. Strip terminal DNS dots
  from the recorded MX and patterns. Explicit absence has two empty arrays.
  The empty object identifies historical rows. Keep the first reason and
  first nonempty URI per group. A fingerprint match with unequal evidence
  leaves the aggregate unchanged. Report writes are best effort. The host
  report worker owns submission and scheduling.
- Hybrid STARTTLS uses X25519MLKEM768 with a ten-second handshake bound clamped
  to the command deadline. Only eligible pre-certificate transport failures,
  timeouts or allowlisted alerts permit one fresh classical retry. TLS remains
  mandatory for this retry and the same certificate policy applies. Cache a
  negative hybrid result only after a successful classical handshake and EHLO.
  The cache holds up to 4096 hosts for 24 hours.

## Verification

Run `setjoin-smtp --test suite_misc` for outbound, outbound_lifecycle,
outbound_pqc, transport, transport_dns and mail_auth. Run the
`setjoind --test suite_misc` smtp_outbound and smtp_transport modules for
the host process, S3, forward preparation and bounded policy HTTP adapter.
Use the assigned disposable PostgreSQL database, separate role DSNs and the
standard lane harness.

The fixtures under [oracle](../../oracle/) contain sender and peer inputs,
synthetic certificate chains and SQL. The shared [peer](../../tests/support/outbound.rs)
captures actual SMTP command lines and DATA bytes, object requests and PostgreSQL
alerts. The [delivery assertions](../../tests/support/outbound/contract.rs)
derive expected outcomes from seeded messages and explicit MX responses.
Tests check exact recipients, ACK and retry states, trace atomicity, schedule,
mailbox isolation, report classifications, pooled reuse and DNS request counts.
Scoped database faults exercise both COMMIT cuts, unavailable receipt lookup,
deferred constraints and unavailable report writes.
[Settlement](../../../../../../sql/tests/smtp_outbound_settle.pg) and
[recovery](../../../../../../sql/tests/smtp_outbound_recover.pg) pgTAP checks cover
worker authority, expired leases, stale attempts, narrowing and atomic rollback.
The lifecycle tests cover shutdown before and during transfer, claim renewal,
competing workers, locked rows and lost DATA and BDAT replies. These checks do not
change activation.
