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
PUT reads
the saved contact version before COMMIT. An unavailable version rolls
back the mutation. The parser
supports ROLE, PHOTO and CATEGORIES independently of CSV/vCard imports.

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

The [live CardDAV tests](../../../tests/conformance/carddav/README.md)
exercise actual HTTP, both accounts, database fault controls, transport cuts,
and vdirsyncer discovery and CRUD through the gateway and executable.
They check full response headers and framing, XML properties, vCard bytes,
generated IDs and ETags against the owned rows, both books, counters,
journals, audit and notifications. Avatar fixtures call `blob_upload_account`
for the writer or directory member and verify that the blob, charge and usage
remain unchanged. No COMMIT-cut test resends its write.
