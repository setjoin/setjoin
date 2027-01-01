# SMTP listener and submission

`setjoin-smtp` owns inbound and submission sessions, mail authentication and
outbound transport. The gateway maps `smtp` to port 25, `smtps` to implicit TLS
and `submission` to port 587. Fresh installs and upgrades transfer SMTP sockets
by default. The gateway reads `feature.smtp_inbound` and `feature.smtp_submission`
at startup. Disabled sockets accept and close. An SMTP configuration error
is logged independently of HTTPS. `smtp.env` is empty unless `SMTP_FRONT_ENABLED`.

- [Inbound delivery](src/inbound/DOX.md) owns scoring, quarantine, recipient
  trust, [attachment detection](src/inbound/DOX.md#attachment-detection),
  link protection and calendar processing.
- [Outbound transport](src/outbound/DOX.md) owns queue processing, delivery,
  DANE, MTA-STS, [TLS report evidence](src/outbound/DOX.md#transport-policy)
  and [settlement receipts](src/outbound/DOX.md#commit-and-retry).
- [Security decisions](SECURITY.md) lists the tested protocol boundaries.
- [Shared MIME parsing](../../mime/DOX.md) defines field and body decoding.

## Exchange proxy lookup (#1554)

Build the [lookup](src/proxy_address_lookup.rs) with
`setjoin_smtp::smtp_proxy_lookup!(tenant_id, &rows)` and one authorized
[directory-sync](../../domains/directory-sync/DOX.md#exchange-proxy-addresses)
`Recipient` snapshot. Limits include opaque proxies and allow 50,000 rows,
128 entries per owner and 200,000 total. Mixed tenants, duplicate owners and
conflicting claims fail construction. SMTP aliases, current DNs, X500 history
and IMCEAEX resolve to the owner's declared primary. Only `Ok(None)` is a miss.

**Check accepted domains before raw `resolve` calls.** DN matching ignores
the IMCEAEX domain. For bare RCPT use [ProxyRcptRouter](src/proxy_rcpt.rs).
It checks the original domain before lookup and the primary before local
delivery. Supply the live tenant, listener ID and generation. Advance the
generation on directory or policy changes. Relay requires separate authority
and verified transport for the original recipient.

`Server::with_proxy_routing` opts a single-tenant listener into local delivery
only. Tenant and recipient IDs must match the database domain and user.
RCPT rewrites to a unique active primary without alias or catch-all fallback.
DATA rechecks ownership, reducer subjects and the live binding before commit.
The default listener retains its database lookup.

## Sessions

Use `smtp-proto` for standard requests. The command reader requires CRLF and
valid UTF-8 without NUL or embedded CR, bounds the command to 4096 bytes and
drains excess through the newline. A closed socket cannot complete a partial
command. Split verbs at an SMTP space. `RSET` retains the greeting. A new
`MAIL FROM` clears recipients. The null return path `<>` is valid.

Both listeners advertise SMTPUTF8, DSN, CHUNKING and BINARYMIME on EHLO.
The [envelope parser](src/envelope.rs) requires SMTPUTF8 for non-ASCII
paths. It retains RET and ENVID on MAIL and NOTIFY and ORCPT for each
accepted RCPT in order. Preserve xtext escapes and case. Reject malformed
or duplicate parameters with 501, including ENVID over 100 octets and
ORCPT over 500. DSN options live only for the transaction. The reducers
and asynchronous notification behavior are unchanged.

The default limit is 100 concurrent inbound connections. An explicit zero
rejects all. The 20/minute peer budget includes connections refused by the
global cap. An expired window starts at one. Budget database errors fail open.
The worker records the generated session ID, phase, TLS, envelope and bytes
received in `smtp_sessions`. Closing or cancelling clears owned rows.
Shutdown joins sessions and sweeps only the listener's own IDs.

`with_starttls` and `with_starttls_files` enable opportunistic STARTTLS.
Upgrading clears the greeting under RFC 3207. Implicit TLS satisfies the TLS
requirement immediately and encrypted connections cannot upgrade again.
`setjoin_tls::ReloadingPem` reloads files without blocking and retains the last
working key pair on failure. `with_flags` reads greylisting, mail authentication
and delivery feature settings per session.

## Recipient admission and DATA

The inbound MTA has no authenticated mailbox. Use `WorkerPool` for recipient
resolution and `mailbox_lifecycle_delivery_mode` for locally addressed mail.
Reject remote relay. Apply greylisting through `greylist_check` when enabled.
Recipient lookup outages return 451. Limit one envelope to 1000 recipients.
DATA requires an accepted recipient or receives 554.

Remove SMTP dot stuffing and preserve message octets, including the CRLF at
the end of each line (RFC 5321 section 4.5.2). Only a dot on its own CRLF-framed
line terminates DATA. Bare LF cannot frame that terminator. A premature EOF
returns 451. Reject lines over 998 content bytes with 550 and a message over
150 MiB with 552. Memory is bounded to the message limit plus a sentinel.
Four permits cover messages at or above 1 MiB through delivery.

[BDAT framing](src/framing.rs) reads exactly the declared octets with no
dot processing or 354 exchange. Each non-final chunk must be nonempty.
Only LAST enters the same delivery or submission path as DATA. Enforce
the cumulative 150 MiB limit and any smaller declared SIZE before reading
a chunk. A rejected BDAT command or incomplete read closes the connection
to keep payload out of command parsing. DATA during chunking or with
BODY=BINARYMIME returns 503. Binary payloads are exempt from line limits
after the header separator. RSET releases buffered chunks and permits.
After a complete DATA or BDAT LAST, a 550 line rejection discards the
envelope and retains the greeting so a new MAIL can start immediately.

Reject invalid UTF-8 or NUL in the headers or decoded metadata with
`554 5.6.0` before storage. The same reply applies when an indexed field
consists of one recognized encoded word with a malformed payload.
Opaque body bytes remain intact. Body text that cannot be decoded supplies
no index value. The raw reference hash and byte count derive from the actual
stored message, including any authorized rewrites.

For Subject, [MIME decoding](../../mime/DOX.md#message-fields) joins adjacent
RFC 2047 words across spaces, tabs and folds only when the entire run passes
validation and size limits. Keep the entire unfolded value literal for mixed
text, unsupported charsets, malformed words within a run or a run exceeding
those limits. Inbound subject scoring and indexing use that result.
Submission passes the same value to Sent, outbound transport rules and DLP.
Decoding alone leaves the wire Subject intact.

## Exchange accepted domains (EX13-17 Stage B, #1565)

[AcceptedDomainsRouter](src/accepted_domains_router.rs) checks one recipient
against a complete [accepted-domain policy](src/accepted_domains.rs) snapshot.
Pass the authenticated tenant and its directory result. Defer directory errors.
Exact names beat wildcard suffixes. A wildcard requires at least one extra
label. A disabled or ambiguous winning rule prevents fallback. Authoritative
domains reject unknown recipients. Internal relay delivers locally on a hit
and uses the bound smart host on a miss. External relay always uses the bound
outbound connector and requires its target and socket IP in the resolved MX set.

Before each relay send, including session reuse, supply the trusted inbound
peer, complete unfolded headers before stripping, relay history, local addresses
and actual TLS session. The router reserves a hop, rejects Received cycles and
self-referential MX answers including backups, and verifies the connector's
TLS floor, CA chain verdict, revocation status, SAN and leaf pin. Rejection
allows no plaintext retry. The module performs no I/O. Callers retain sender
authorization and header stripping. Listener relay policy is unchanged.

### Coexistence fence (#1565)

The [guard](src/accepted_domains_coexistence_guard.rs) checks a live company
and mailbox grant per RCPT, pins relay to its connector and checks X-Loop
and Delivered-To against the recipient and local primary.

## Commit and side effects

Write raw objects before the reducer transaction. Resolve user and mailbox
ownership from the envelope, including direct addresses, aliases and catch-all
recipients. Sort recipients by mailbox ID and apply the seven delivery feature
settings transaction-locally. Commit all recipients in one transaction. A
failure rolls back every copy, counter, journal row, audit row and notification.
With audit enabled, `smtp_inbound_deliver_v2` writes `message_delivered`
for a surviving direct delivery.
`reducer_reply` translates typed SQLSTATE and validated HINT fields to fixed
public replies. Never infer a business error from diagnostic prose.

[Inbound routing](src/delivery.rs) compares the envelope plan across three
READ COMMITTED snapshots taken before locking, after locking and after the
reducers. Each check starts with `DIRECT_ROUTES`, one row per RCPT including
duplicates. If any row is missing, discard the partial result and run
`EXPANDED_ROUTES` on the entire envelope in a fresh snapshot. This includes
mixed envelopes with groups or with vacation enabled for both the worker
and a mailbox. Both queries verify alias, primary and catch-all precedence,
lifecycle and ownership. A changed target, group member or vacation route
allows one retry after confirmed rollback. Keep the initial 30-second
statement and idle timeouts, three-second lock timeout and one-second
statement timeout set by the [rule engine](../../../../sql/reducers/rule_engine_or.sql).

If `DIRECT_ROUTES` returns fewer rows than recipients, the worker calls
[`WorkerTx::disable_smtp_route_jit`](../../pg/DOX.md#existing-executor-and-worker-contract)
before `EXPANDED_ROUTES`. This keeps PostgreSQL from spending the statement
budget compiling the recursive query. Earlier queries and direct-only
envelopes retain the original JIT setting. JIT stays off for the rest of
the inbound write transaction, including later route checks and recipient
reducers. Commit or rollback restores the previous setting. A failure to
disable JIT aborts delivery.

Each accepted DATA or BDAT LAST transaction records one opaque operation in
`rust_operation_receipts`. The worker validates one complete result from
each recipient reducer, then records `smtp/inbound` once for the envelope.
A group expansion, quarantine or accepted moderation hold counts once.
Rejection, deferral, malformed results and a missing receipt insert roll
back the whole transaction. A later approval release is a separate effect.

Withhold success on either side of a lost COMMIT. Return 451 for inbound
delivery and 554 for submission. Log the uncertain operation ID for server
reconciliation. SMTP has no HTTP operation header or retry key. Separate
DATA transactions with the same Message-ID can both commit.
[Wire faults](tests/faults.rs) exercise both sides of this boundary through
PostgreSQL connections. `RawBlobs` and `DeliveryEvents` are injected by the gateway.
The committed reducer supplies the event subject. Durable enrollment sends
through the publication worker. Dispatch immediately only when publication
was not enrolled. Host tests exercise organization and recipient-self delivery,
foreign owners, inactive subscriptions and unrelated events.

## Mail authentication

`MailAuth` enables SPF, DKIM, DMARC and ARC independently. `SystemDns` uses
hickory with a five-second lookup deadline. Resolver tests cover TXT record
boundaries, negative answers, failures and MX preference. The mail-auth 0.9
dependency uses ring under the repository's license and crypto constraints.

Run SPF on each accepted MAIL before sending 250 and carry the verdict to
every recipient. Verify DKIM signatures and expiry through mail-auth. Treat a
signing domain, body length and canonicalization as authenticated only with
`result == "pass"`. The suite keeps expired and invalid inputs as negative
cases. It signs independent full-body positives with OpenSSL using the public
test-only key at `oracle/auth-fixture/rsa.pem`. ARC verifies the chain before
sealing under the receiving domain's key.

DMARC applies organizational lookup, alignment, subdomain policy and sampling.
A reject takes priority in the DATA reply. Quarantine raises spam score to at
least ten. Per-recipient aggregate reports are a separate best-effort worker
upsert before delivery. They survive rejection or a subsequent storage failure.

## Submission and the listener swap (#501)

The gateway hands the `submission` socket to the MSA at startup.
Advertise AUTH only under TLS. Support PLAIN with an initial response or an
empty 334 challenge, and LOGIN with continuations. Require canonical Base64
and valid text. Validate the three RFC 4616 fields. The shared threat gate
uses protocol `smtp` on submission. Check both rate counters, app passwords,
password policy, entitlement, device lockdown, session revocations and
mailbox lifecycle. Refuse guest app passwords and TOTP account passwords.
`verify_with_dummy` and `PasswordCache` apply the submission policy and incur a
dummy verification for unknown, disabled, hash-less or TOTP-ineligible accounts.
Reauthentication releases the previous connection slot before acquiring one.

After TLS, advertise XOAUTH2 and OAUTHBEARER only when
`Submission::with_oauth_verifier` supplies an [OAuthVerifier](src/oauth.rs).
Both accept an initial response or a 334 continuation. OAUTHBEARER field
values must be printable ASCII and any supplied port must be decimal digits
in the range 1 through 65535. Limit identities to 512 bytes. Before a 535
bearer refusal, send a 334 Base64 JSON challenge and consume one bounded
response (`AQ==` for OAUTHBEARER or an empty line for XOAUTH2).
The verifier must bind a valid SMTP
access token to an active local account. Missing verifier or threat gate,
invalid token, mismatched authorization identity and failed policy checks
deny access. A new AUTH clears the prior login and transaction. Never send
tokens to password verification, counters, webhooks or logs.

Use `check_protocol_post_auth` and `TxFactory` from `DB_DSN` to mint sealed
`UserPrincipal` and `MailboxPrincipal`. Prove `SubmitCapability` at AUTH and
MAIL FROM. Look up the authenticated sender on `UserTx<ReadOnly>` as
`setjoin_app`. DATA requires one From, rejects duplicate originator fields and mints the actual
mailbox capability again. Under V025 only explicit send grants participate in
delegated address lookup, with `send_as` preferred over `send_on_behalf`.
A shared envelope must match From and the original send-as grant.
The fresh target capability must return `true` from `can_send_as()`.
A personal envelope plus shared From requires `send_on_behalf`.
The MSA removes blind fields and rebuilds delegated From and Sender before hashing.
The worker calls `smtp_submit_resolved` for these combinations and
`smtp_submission_send` for owner mail. The delegated reducer partitions RCPT TO against To and Cc. Decode the single result before COMMIT. Record one
`smtp/submission` receipt with the send or accepted approval hold, including
when the envelope has multiple recipients. A hold has no Sent copy, queue
entry or `mail.sent` event until approval. An unclassified reducer failure
maps to `554 5.3.0 Failed to send message`.

### V036 submission reservation and EWS evidence

[Submission](src/submission.rs) prepares the wire message, envelope and DLP
metadata once. Each attempt uses a fresh bounded READ COMMITTED worker
transaction with checked feature settings. The [reservation](src/submission_fence.rs)
calls `smtp_submission_plan` and `smtp_submission_reserve` with the authenticated
actor, submitting mailbox, authorized selector, mode and ordered RCPT array.
Reservation also receives the exact raw reference. SQL locks the blob and
EWS advisory keys in signed hash order, then users, the full mailbox set
and routing rows. First admission waits up to three seconds per lock or
the worker's shorter limit. Reentry and approval replay take nonblocking
locks. Both wrappers reuse the reservation. Direct SQL callers and approval
replay defer protected writes. Acceptance upgrades asynchronous local
commit to synchronous commit for this transaction.

Reject an empty envelope or more than 1,000 RCPT entries. Keep missing
To, Cc and Bcc lists as empty arrays in stored and approved submissions.
Header-only Bcc recipients receive nothing. Configured alias auto-BCC and
transport BCC or redirects participate in reservation. Queue-only forwarding
uses the same address validator. Limit the plan to 4,096 routes, counting
overlapping group paths and possible vacation replies. Keep original RCPT
ordinals for publication. Match [external local parts](../../../../sql/tests/smtp_recipient_case.pg)
exactly and fold the domain. A [delegated alias copy](../../../../sql/tests/smtp_sender_copy.pg)
participates in reservation, policy and approved delivery without adding
a public recipient ordinal. A matching explicit recipient retains its
original visibility. Group fan-out skips
only a member's `BZ001` or `BZ007`.

The V036 SQL and Rust interfaces must agree on these details.

- Both functions return the same deterministic JSONB object. Its `targets`
  array contains one object per mailbox with positive `mailbox_id`,
  `tenant_id` and a required, nullable `user_id`. Rust compares the entire
  plan again after sending, including authority and routing inputs.
  It checks live bindings and calls `smtp_submission_assert_target(tenant, mailbox)`
  before entering the shared [EWS verifier](src/delivery.rs). SQL must also
  assert each destination before locking it during recursive delivery.
- The verifier restores every latest signed head under lock. A sequence-zero
  anchor must have a digest. Sequence 4,294,967,295 has no room for a Create.
  [WorkerTx](../../pg/DOX.md#existing-executor-and-worker-contract) passes a
  map from run ID to lowercase version digest in transaction-local
  `app.smtp_submission_verified`. Dispatch checks the complete map against
  the locked heads and consumes it once. An unfenced send needs no map.
- Reservation initializes transaction-local `app.smtp_submission_creates`
  to `[]`. SQL records each surviving Create at its origin as an object with
  exactly `mailbox_id`, `message_id` and RFC 3339 `received_at` at PostgreSQL
  precision. Include both Sent destinations when applicable, local deliveries
  and nested vacation copies. Exclude discarded copies. This list supplies
  evidence only. SQL retains authority over permissions and held locks.
- Rust reconciles the list against transaction-local message rows before
  appending protected Creates in mailbox, message and partition timestamp
  order. Each append uses the inbound locator, after-image and head CAS.
  A hold requires the null-ID result, a matching pending approval and no
  survivors. A discarded owner Sent copy requires a matching destroyed delta.
  Qualify durable acceptance with both `fsync` and `synchronous_commit`
  enabled on the V036 database.

Supply independent role-bound keys via `Server::with_ews_approver_keys`
and `Submission::with_ews_approver_keys`. The [gateway](../../../bins/setjoind/src/smtp_runtime.rs)
shares the host resolver across SMTP, SMTPS and submission. Recheck the
locked tenant, mailbox, run and holder on every lookup.
Without a trusted resolver, protected targets defer. A frozen or unverifiable
run, unsupported write, expired window, exhausted journal, missing capture or
lock timeout returns `451 4.3.0`. Retry a deadlock or changed reservation once
only after confirmed rollback. Receipt creation and COMMIT are outside the
retry loop. Only after confirmed commit does the MSA check blob existence,
re-PUT if needed, and dispatch eligible fallback events.

## Verification

Run `cargo test --locked -p setjoin-smtp --lib` for envelope, SASL, framing
and proxy lookup tests. The [proxy macro tests](../../../bins/setjoind/tests/proxy_address_macros.rs)
in `setjoind` `suite_misc` cover directory errors and lookups after the source
rows have been dropped. The listener suite verifies inbound and authenticated BDAT,
raw blob fidelity, reset, cumulative overflow and failed reauthentication.
Run `cargo nextest run --locked --profile lane -p setjoin-smtp` with the
assigned disposable PostgreSQL roles and pinned `setjoin-interop-smtp:local`
image. [Inputs](oracle/) hold peer scripts, SQL and synthetic credentials.
[Session tests](tests/session.rs) check commands, actual stored bytes, rows,
audit and notifications. [Inbound DATA](tests/support/inbound/mail.rs) checks
that session byte counts accumulate across envelopes, including CRLF and
original dots but excluding transparency dots and the terminator.

Run `routing_rechecks_each_address_and_expands_the_whole_envelope` with
`REQUIRE_DB=1` for stale aliases, duplicate recipients, nested groups and
vacation suppression. Check that direct routes preserve the initial JIT
setting. A missing root and a successful vacation expansion must each
disable JIT in separate worker transactions.

In `suite_misc`, [reducer faults](tests/support/inbound/rejections.rs)
check SQLSTATE mapping, mailbox order, malformed results and missing receipts.
Verify the exact reply within the [eight-second peer timeout](tests/support/smtp_peer.rs)
and no committed mailbox changes, publications, notification intents or
receipts. Restore the live reducer even after an assertion fails.

[Submission tests](tests/support/submission_contract.rs) cover counters,
policy, queues, mailbox effects, repeated Message-IDs, receipt failures and
both COMMIT cuts. [Fixture cleanup](oracle/submission-cleanup.sql) uses replica
mode only for append-only audit rows. Simulate expiry only for the seeded
accounts' original 30-day default delete tags. Holds and changed future
deadlines must still block deletion and roll back the simulated expiry.
Commit message deletion before removing aliases, mailboxes, users and the
domain together. Check that both sender and recipient lose their retention
tags and membership UIDs through normal foreign key cascades.

Run the [cleanup probes](tests/support/submission_cleanup.rs) from `server/`
with `REQUIRE_DB=1`, `TZ=UTC` and `PGTZ=UTC`. Use a fixture owner with database
creation privileges and an idle, schema-loaded PG17 `LANE_TEMPLATE_DB` separate
from the assigned test database. Each probe creates and drops its own lane
clone, including on assertion failure. Never clear a hold for teardown.

```sh
cargo test --locked -p setjoin-smtp --test suite_misc -- --test-threads=1 submission::contract::cleanup::
```

- Run cleanup twice after a domain-only seed and twice after a full seed.
  Check the unrelated Inbox membership, UID and deadline after every call.
- Expect `BZ015` separately for a held item alone, a 31-day deadline, a held
  item with default retention, mailbox litigation hold and an indefinite hold.
  A clone-local sequence records one attempted expiry of the ordinary companion
  across rollback. A fresh connection must see the original memberships,
  deadlines and policies.
- A domain foreign key refusal (`23503`) must preserve the alias, three
  mailboxes, five users and domain after the message purge has committed.

`international_subjects_and_recipients_round_trip_through_sent`
checks folded encoded words and native SMTPUTF8 on one connection, including
Sent subjects, recipient names and addresses, local delivery, queued recipients
and stored bytes. The [interop test](tests/interop.rs) launches disposable
CPython and Postfix clients. Verify plaintext and CA-checked TLS, capabilities, relay refusal,
dot transparency, authentication results and raw object references for four
deliveries. Tests remove their own clients and retain the shared image.
Run [SMTP reservation pgTAP](../../../../sql/tests/smtp_submission_reservation.pg)
for role isolation, fan-out, Sent policies, approval replay and rollback.
The [worker pool tests](../../pg/tests/db_scope.rs) check transaction-local
verification on a single reused backend.

## S/MIME outbound and decrypt-on-read primitives (`src/smime.rs`, #328/#356)

`setjoin_smtp::smime` reuses the crate's pinned `openssl` dependency (`#![forbid(unsafe_code)]`)
for gateway JMAP Wave 2b:
- Outbound `resolve_and_sign` / `sign_message` (`CMSOptions::DETACHED | CMSOptions::BINARY`
  `multipart/signed`) and `encrypt_message` (AES-256-GCM default / AES-256-CBC via
  `SMIME_ENCRYPT_ALGORITHM`), plus `is_encryption_capable` (RSA + KeyUsage `keyEncipherment`
  or absent) and `cert_matches_email`.
- Inbound `decode_enveloped_der` + `decrypt_multi` collapsing unmatched recipients, wrong keys,
  invalid PKCS#1 v1.5 padding, and AEAD/CBC failures into `DecryptError::WrongKey` alongside
  OpenSSL 3.x implicit rejection (no Bleichenbacher padding oracle), distinct from structural
  `DecryptError::MalformedCms`.

## Trust bundle (#333)

`src/inbound/cacert.pem` is the S/MIME trust bundle: curl's extract of Mozilla NSS data
(source: https://curl.se/docs/caextract.html). Current data: "as of Thu Nov 5 04:12:01 2026 GMT",
118 roots, sha256 `427c064216761a1e72a8b30f0d954d08cb6e4435a82091fb865afd20c8497285`.
Refresh the SMTP bundle with `curl -fsS https://curl.se/ca/cacert.pem -o server/crates/protocols/smtp/src/inbound/cacert.pem`.
Refresh at least every release. The `smime::tests` in `src/inbound/smime.rs` enforce the parse (root count
equals PEM blocks and exceeds 100), a 30-day notAfter window per root, and a 183-day age limit from the header date.
