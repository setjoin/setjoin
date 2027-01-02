# CardDAV HTTP contract (#427)

The [calendar domain](DOX.md) owns `src/http/carddav/mod.rs`, the shared DAV
wire encoder and `src/carddav.rs` for data access. The `/carddav/` route
uses the verified user and contacts entitlement. Denial emits a best-effort
audit. Basic and Negotiate authentication use the shared DAV admission path.
The executable installs the route from `feature.carddav`. A disabled bridge
uses the root mux. The GAL flag is checked on each request.

## Personal address books

The owning mailbox scopes reads. GET and PROPFIND use the shared vCard
serializer. Property status blocks distinguish present, omitted and missing
properties. REPORT requires the supported root and namespace. Query filters
owned contacts. Multiget checks book and UID together for mounted and bare
hrefs. Sync calls `caldav_changes` under the collection owner's mailbox GUC.
A failed lookup, row decode, vCard projection or incomplete sync result
returns an empty 500 response with the request ID. A missing or foreign
contact still returns 404 on GET and is absent from multiget. PROPFIND
and REPORT never return partial resources or tokens on read failure.

PUT requires one complete UTF-8 vCard per address object (RFC 6352 §5.1).
After unfolding, the first and last nonempty lines must be `BEGIN:VCARD`
and `END:VCARD`. Either or both markers may carry independent v3 groups
such as `a.BEGIN:VCARD` and `b.END:VCARD` (RFC 2426 §4).
A marker folded into a NOTE stays text. Missing, nested or extra cards,
stray fields outside the card and a missing UID return 400. A valid card
whose UID differs from the path returns 409. Both failures precede the write.

PUT and DELETE use one canonical `jmap_contact_set_*` call.
The publication statement resolves the current owned book and
mailbox. The reducer scopes the contact inside the write. A disappearing
contact yields per-item `notFound`. The user transaction has no mailbox GUC,
so `journal_op` skips mailbox journal rows. Book state advances and contact
and sync notifications identify the change.

Success requires per-item acknowledgment. Malformed or absent accounting
and reducer exceptions return 500. A contact with unreadable stored JSON
cannot be used for PUT or DELETE. A failed pre-read returns 500 before
a reducer runs. The write transaction locks the owned contact before
choosing create, update or delete. It evaluates If-Match and If-None-Match
against that version and returns 412 for a failed precondition. An absent
contact without a precondition permits creation and returns 404 for DELETE.
PUT reads the saved contact version before COMMIT. An unavailable version
rolls back the mutation. PUT accepts ROLE, PHOTO and CATEGORIES independently
of CSV/vCard imports. It preserves all seven ADR components including
`pobox` and `extaddr`, with empty positions intact. An ADR with
more than seven components fails with 400 before the write. Repeated CATEGORIES lines
append their entries in order, including duplicates and empty entries.
GET emits one list. The [shared vCard codec](DOX.md#contacts-slice-contacts-297)
also handles escaped punctuation and whitespace across folded lines.

### Personal addressbook-query

The [query parser](src/http/carddav/query.rs) validates a single REPORT
document and checks the CardDAV namespace at each filter level. Only the
home collection searches across the actor's books. A named collection
must resolve to a positive owned book ID. The [SQL contract](src/sql.rs)
binds the verified user, book and filter arguments and evaluates matches
before ordering by display name and ID. A positive CardDAV limit can
lower the server cap of 1,000 contacts.

An omitted or empty filter selects every contact in scope. Combine up
to 32 property tests using `anyof` (default) or `allof`. Each test selects
FN, UID, EMAIL, TEL, URL, ORG, TITLE, ROLE, NOTE or CATEGORIES. A bare
property tests presence. Use `is-not-defined` for absence or a single
`text-match` for `contains` (default), `equals`, `starts-with` or
`ends-with`. Matching uses property values, with the same legacy `value`
fallback as GET. Percent, underscore and backslash are literal characters.
A negated match requires a present property with no matching value.
`i;unicode-casemap` uses PostgreSQL normalization and lowercasing,
`i;ascii-casemap` folds only ASCII and `i;octet` compares exact text.

Malformed filters and wrong namespaces return 400. Unimplemented
properties, match modes, compound conditions within one property and
excessive property counts return 403 with `supported-filter`. Unknown
collations return 403 with `supported-collation`. The directory keeps
its separate query and visibility rules.

## Global Address List

The GAL is a read-only organization-wide directory (ARCH-004).
`directory_visible_users` resolves through the verified primary mailbox.
Visible members include colleagues in other domains. Guests and disabled or
hidden users are excluded. A manager's name is included only if the caller
can also see that manager. Cards use vCard 3.0, UTF-8 line folding, a
revision-based ETag, primary and secondary addresses and profile data.
Directory PUT and DELETE return the DAV read-only XML error.

GET, member PROPFIND, query and multiget record disclosed members through
`gal_visibility_record` on a best-effort basis after all worker reads
finish successfully. A failed query or missing member revision returns 500
before recording any disclosure. GAL sync uses `gal_changes`
in one transaction and returns an opaque micros/count token.
An incomplete delta rolls back the visibility journal.
Tombstones apply to previously visible members. A mismatched count or future
token requires resync. CardDAV has no background worker.

## Recovery and verification

An uncertain COMMIT returns 503 with the request ID and no operation ID.
Check the contact, owned book or GAL journal directly in commit-cut tests.
Each per-item result still needs its own acknowledgment.

The [gateway test](../../../bins/setjoind/tests/carddav.rs) compares GET and
multiget by href for contacts with the same display name. Repeated PUTs of
both cards together must leave each card and ETag unchanged, including
when only the interior markers have groups.

The [live CardDAV tests](../../../tests/conformance/carddav/README.md)
exercise actual HTTP, both accounts, database fault controls, transport cuts,
and vdirsyncer discovery and CRUD through the gateway and executable.
They check full response headers and framing, XML properties, vCard bytes,
generated IDs and ETags against the owned rows, both books, counters,
journals, audit and notifications. Avatar fixtures call `blob_upload_account`
for the writer or directory member and verify that the blob, charge and usage
remain unchanged. No COMMIT-cut test resends its write.
