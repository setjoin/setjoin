# Inbound processing (#526)

The [SMTP listener](../../DOX.md) reads live feature settings per session.
Inbound mail is cross-tenant worker traffic. Derive the user and mailbox only
from the resolved recipient. Direct addresses, aliases and catch-all addresses
receive the same ownership checks.

The inputs in [oracle](../../oracle/) specify SMTP commands, message bytes,
feature settings and peer behavior. [Session tests](../../tests/session.rs)
drive a real listener and inspect PostgreSQL, object storage, notifications
and peer requests. [Assertions](../../tests/support/inbound/) derive expected
rows from seeded mailboxes and explicit outcomes for each message.

## Scoring and warnings

Read RBL answers through the injected hickory-backed resolver. Preserve provider
and symbol order. RBL alone adds no score without `feature.spam_scoring`.
Check `ALL_CAPS` on the original subject. Evaluate sender mismatch, forged
recipients, mixed scripts and hidden HTML before the recipient's sender
preferences. Retain prior symbols when the safe list reduces the score to at
most one or the blocked list raises it to at least ten.

[FTRL](../../../../spam/DOX.md) shares the trainer's model. Each connection owns
its batch and releases it on cancellation. Tests use explicit input tokens and
an independent sparse model to check junk placement, hits and model counts both
during use and after release.

Anti-phish checks include the external-sender warning, internal display-name
matches, protected domains, confusables, bounded edit distance, pg_trgm
similarity and a contact graph scoped to the resolved mailbox. The enabled
name cache defaults to five minutes. Lookup errors fail open. Strict policy
can escalate warnings to rejection. A rejection returns 550 and prevents
every recipient write. Warning injection supports CRLF and LF and updates the
stored message. Indexed text retains the pre-warning body.

## Attachment detection

[Delivery](../delivery.rs) sets `p_has_attachments` from the raw message after
authorized rewrites. This changes which newly received messages match rules
on `has_attachments` and JMAP filters on `hasAttachment`. Existing messages
keep their stored flag.

The [classifier](../message.rs) reads unfolded MIME headers on single-part
messages and multipart leaves. It matches the whole `attachment` disposition
token without regard to ASCII case, even if the filename is missing or uses
an unsupported charset. A usable `Content-Disposition` filename or `Content-Type`
name also counts, including on inline parts. A Content-ID alone and quoted
headers in body text do not count. The classifier never decodes payloads.

Only a complete MIME walk can establish that a multipart message has an
attachment. Container names and dispositions never count. A missing header
separator, invalid multipart parameters, or a failed walk yields false,
even if an earlier leaf matched.

## Scanning and quarantine

ClamAV serializes exchanges over cached TCP or Unix sockets. Dial, exchange
and reuse windows are 30 seconds. Use `nPING` and `nINSTREAM` with 4096-byte
chunks and big-endian lengths. Retry a remotely closed cached socket once on
a fresh connection. Health failure leaves scanning enabled. A scan failure
condemns as `ClamAV:unavailable`. An independent daemon checks the commands
and uploaded message bytes.

CAPE uses reqwest with native roots, the configured token and a multipart file
named `attachment.bin`. One deadline covers submission and three-second polls.
Health checks cannot disable it. Only a clean ClamAV verdict, risky raw
Content-Type and enabled recipient-domain sandbox admit analysis. Reject a
non-success HTTP status even with parseable JSON. Analyzer failures follow
the configured fail-open or fail-closed setting. Suspicious and malicious
verdicts condemn. Domain action `reject` returns 550 5.7.1. HTTP peers check
method, path, credentials, filename and file bytes.

For condemned mail or enabled group moderation, the listener calls the
worker-only `rust_smtp_inbound_security_v2`. When delivery proceeds, it calls
`smtp_inbound_deliver_v2` in the same transaction. Condemnation suppresses
vacation replies and quarantines only surviving copies identified by mailbox,
message ID and `received_at`. A quarantine fault rolls back the envelope.
The wrapper's ACL survives role reprovisioning. [SQL contract](../../../../../../sql/DOX.md#rust-smtp-inbound-security-transaction-526).

Group moderation consults the live recipient group's settings before expansion.
Closed groups reject external senders, moderated groups hold the verbatim reducer
payload for approval, and condemned holds defer. Group deliveries return no single
message ID. The socket corpus observes holds, approval status, member copies,
notifications and raw blobs. One [inbound acceptance receipt](../../DOX.md#commit-and-side-effects)
covers all recipients, including an accepted hold. Rejection and deferral have
no receipt. [SQL faults](../../../../../../sql/tests/rust_smtp_inbound_security.pg)
check that failed member quarantine rolls back all copies and both tenant
states. Held and expanded results skip iMIP and the received callback.

## S/MIME

Verify the original detached multipart/signed content with OpenSSL before
body mutations. Require one Content-Type, a blank preamble, the signed pair,
a closing boundary and no extra content. Ambiguous structures receive no badge
and remain subject to ordinary warnings and rewriting. Check CMS as a single
ASN.1 element. Indefinite BER is supported. Truncation and trailing signature
octets are invalid. Accept the `x-pkcs7` aliases when setting `crypto_type`.

The trust pool includes the bundled Mozilla roots and fingerprint-authorized
deployment and recipient-domain anchors. Check EKU, validity, From binding
and the administrative blocklist. Metadata distinguishes valid, untrusted
and invalid results. Extraction failure leaves NULL metadata. Only valid
mail skips body mutations. Rejection policy still applies. Harvest certificates
best effort outside the delivery transaction for the resolved receiving owner
and validated From. Badge metadata retains the first SAN. Tests check all
badge fields, repeated upserts, exact certificates, cache invalidation and
continued delivery on harvest failure.

## Link protection

Use the derived `SMTP_LINK_PROTECT_KEY` with the current version. The gateway
never needs the master secret for this stage. Validate absolute HTTP(S)
destinations and protocol-relative HTML URLs with `url`. Leave internal
hosts, subdomains and invalid or ambiguous destinations unwrapped. Reject
malformed percent escapes, backslashes, whitespace and missing authorities
before parsing. Preserve the exact accepted destination in the claims.

Use `setjoin_mime::rewrite_text_parts` to decode text/plain and text/html,
then re-encode only changed leaves. Preserve calendar parts, binary data and
unchanged framing. Invalid MIME, transfer encoding or target text condemns as
`MIME:unparseable`, below a ClamAV or sandbox verdict in audit priority.
Use the HTML5 parser and serializer for URL attributes, srcset and CSS.
Keep visible text unchanged. Standard JSON carries `u` (URL), `m` (message),
`b` (resolved mailbox) and `e` (Unix expiry 30 days after minting). Sign the
URL-safe Base64 payload with HMAC-SHA256. Production uses the system clock.
Tests independently verify the signature and claims with a controlled clock.

Rebuild the body view only on a positive rewrite. Cached headers remain
pristine. Scoring and storage see the resulting message. The independent
`session::enabled_link_protection_rewrites_and_delivers` check is also used by
the end-to-end lane.

## iMIP

Run best effort after a committed non-NULL message ID, including condemned
mail. Held and group NULL results skip it. Verify signatures over original
bytes. Decode the calendar transfer encoding and charset before parsing.
Find boundaries with ASCII-only case conversion to keep original byte offsets
valid for Unicode. Require valid CMS for signed calendars even when badge
verification is disabled. Use the first resolvable recipient-domain trust
pool and only the verified content. Revoked or blocklisted signers cannot
authorize a calendar mutation.

Authenticate occurrence REQUEST, revision-bearing REQUEST, delegated
REQUEST and every CANCEL against the organizer or the explicit SENT-BY
address. Require matching envelope SPF, aligned full-body DKIM or a
verified S/MIME signer trusted for the receiving domain. Inspect every
signer `rfc822Name`. Positive DKIM `l=` is insufficient. If SENT-BY is
present, only that address can authorize the message. The worker checks
and locks the live grant in the same transaction as the recipient change.
A calendar write or admin grant covers only one occurrence of a unique
public organizer series. For a whole-series REQUEST or CANCEL, the sender
must be the organizer or hold `manage_calendar` or `full_access` on the
organizer's mailbox. Lock mailboxes before calendars and events.

The recipient gate still requires an attendee who owns the delivered
envelope mailbox. Charge the per-user budget before primary selection and
deduplication. Transport identity travels in the server-owned context.
`rust_smtp_imip_request_apply` rechecks the recipient, owner, domain, zone
and sequence. A first authenticated instance without a local series creates
one standalone invitation. A conflicting organizer cannot reuse a known UID.
An initial ordinary REQUEST at sequence zero retains the recipient gate.
REPLY targets an existing attendee on the exact recipient copy. Occurrence
CANCEL records the revision for that instant. Series CANCEL checks the
incoming sequence independently for each matching domain and calendar.

The 46 calendar scripts and additional boundary cases cover role checks,
recurrence, the active and expired rate buckets, S/MIME and DKIM. Observe
real LISTEN notifications and resolve generated IDs by UID, mailbox and
occurrence. The oracle expects the worker's `calendar_occurrence_cancelled`
audit immediately after `message_delivered` for an occurrence cancellation. Compare every journal entry with multiplicity because independent
datatype counters may tie.
