# Office (F15, #270)

The domain crate depends only on foundation crates. WOPI uses the SHA-256 of
an opaque launch token, not a browser JWT. `office_wopi_file_query` resolves
actor, file and live authority together; URL IDs never supply ownership.
The HTTP edge is `crates/http-adapters/src/office.rs`. Office is mounted at `/api`.
The gateway and curated apps use the same
[Office response projection](../platform/DOX.md) in
`setjoin_platform::http::office_response`. It preserves Office SQLSTATE
slugs and plain JSON escaping. Unconfirmed commits return a 503 Problem
with `commit outcome unknown` and no operation ID.

Run `cargo test -p setjoind --test suite_drive -- office_` against a
disposable database. [office_admin](../../../bins/setjoind/tests/office_admin.rs)
checks configuration, permissions, audits and provider qualification.
[office_recorded](../../../bins/setjoind/tests/office_recorded.rs) exercises
live WOPI sessions with HTTPS discovery, storage and Drive revisions.

## Qualified adapters

`OfficeRoute` covers CheckFileInfo, chunk-stream GetFile, WOPI locks and PutFile.
The immutable `Launch` is minted only by `office_wopi_file_query`; a primary
mailbox lookup for its reducer-derived actor supplies transaction scope. WOPI tokens
are launch credentials; browser JWT identity is never substituted for them.
`OfficeAdminRoute` uses shared ES256/CSRF/session admission and live Office
permissions. Denials write a separate best-effort `console.denied` audit.
Office provider configuration is organization-wide.

All durable mutations call the existing Office/Drive reducers through scoped
transactions. A chunk's transaction authorizes and takes the advisory lock,
promotes its verified temporary object, calls the existing registration reducer,
and commits. Final save is a separate `office_save_accept` transaction (updated
in `V013`): live node/provider/write authority (`BZ323`) is checked before
session/lease/fence checks (`BZ324`), expired or stale WOPI locks fail closed
(`BZ325`), `draining` stays `draining`, and stale conflict branches keep the
shared cohort session on main.
A lost commit returns 503 without an operation ID. Canonical bytes remain for
recovery. Only temporary upload objects are removed. Saves use 4 MiB
chunks, 200 MiB bound, lock hash and operation-key derivation.

[Provider tests](../../../bins/setjoind/tests/common/office_provider.rs)
use a temporary TLS peer and the [test-only certificate material](../../../tests/conformance/office/provider/).
Check qualification HTTPS, XML proof-key admission, DNS pinning and the
explicit hostname and private-CIDR policy. Validate generated identifiers,
timestamps and provider notifications against the affected rows.

Run `suite_misc` group [f15_dispatch](../../../bins/setjoind/tests/f15_dispatch.rs)
to check every registration, invalid startup settings and direct dispatch
even with remote Auth configured.
The shared foundation's authenticated-user scope sets Drive's FORCE-RLS GUC
only from the reducer-derived launch actor during chunk registration. After
integration with F10, both scoped reads and writes install this named GUC;
Office needs no family-specific scope opt-in.

Provider discovery uses a 12-hour process-local key cache, 20-minute
Windows-epoch timestamp window and three permitted key/header combinations.
Its TLS request preserves the discovery headers and simple Unicode
uppercase proof payload. Qualification retains the separate explicit paired
hostname/private-CIDR exception; runtime proof discovery has no such exception.

For mutations, check complete business rows, audit chains, notifications,
S3 and provider effects after each call. On uncertain commit, verify
that the response preserves the request ID and omits the operation ID.

Opaque WOPI lock values and audit reasons preserve valid UTF-8 header bytes,
including current-lock conflict replies. Session tests cover lock,
unlock/relock, refresh and unlock, with business rows observed after each step.

WOPI routing splits escaped URI segments before decoding the file ID.
An encoded slash stays inside that ID and fails numeric parsing. Check for
400 with no storage read or dispatch to the contents route.
