# Shared contracts and formats

The existing command/authority contracts remain documented in `src/lib.rs`.

## CSV records

The [HTTP user import](../admin-adapters/DOX.md#slice-user-lifecycle-282)
and [mailctl bulk creation](../../bins/mailctl/DOX.md#user-commands) share
`csv::Reader`. It reads comma-separated UTF-8 fields, normalizes CRLF, skips
blank lines, and accepts quoted line breaks and doubled quotes. The header
sets the record width. Invalid quoting, a differing field count or malformed
UTF-8 returns `Record::Error` without partial fields. Reading resumes at the
next record. Header validation and individual cell semantics belong to each
caller.

The independent `csv::record` writer uses comma and LF delimiters. Call
`escape_formula` on data cells only. Fixed verification and header metadata
stays literal. The Chat audit export tests the resulting bytes, including
a formula-bearing note containing a comma.

## Shared text and command helpers

`han` is the Go 1.26.6 / Unicode 15 Han property table recorded for F12's
public search oracle. F04 eDiscovery and F12 member search share this pure data
helper; its ranges moved verbatim from gateway `chat_b/han.rs`. No family edge.

`go_quote::quote` preserves frozen Go `strconv.Quote` diagnostics, including
per-byte invalid UTF-8 escapes, ASCII short/hex escapes and Unicode 15.0
printability. Its range data is recorded from the pinned Go 1.26.6 toolchain;
it never follows the Rust host's Unicode version. F04 export HTTP records cover
controls, nonprintable BMP/supplementary runes and malformed UTF-8 query bytes.

`ResourceScope::User(actor)` (#188) represents mailbox-less authenticated user
transactions. Actor and scope are checked by the existing command lifecycle;
mail commands continue requiring `ResourceScope::Mailbox(real_mailbox)`.

## UUID identifiers (#760)

`ids::parse_uuid` delegates to `uuid::Uuid::parse_str` and returns lowercase
hyphenated text. The library accepts simple, hyphenated, braced and UUID URN
forms. Arbitrary wrappers fail. Use `parse_nonzero_uuid` when nil is invalid.
Parsing grants no authority.

`command::request_digest_v1` hashes the established compact JSON encoding
for persisted idempotency records. Its output is only a digest. HTTP replies
use the [wire encoder](../http-wire/DOX.md).

## Strict RFC 3339 validation

`rfc3339::parse_strict` validates strict ASCII RFC 3339 date-times without accepting Temporal annotations, short/sub-minute offsets, or space separators.

## Shared timestamp formats

`go_time::parse_rfc3339` preserves the original offset and parsing diagnostics used by gateway clients. `format_rfc3339_nano` formats the stored offset and trims trailing fractional zeros. Booking and JMAP use `parse_rfc3339_jiff` for strict RFC 3339 fields and a representable Jiff offset.

## JSON documents (#760)

Enable the `json` feature for transport-independent JSON validation.
`json::parse_json` checks the whole document before DTO decoding, including
ignored fields, duplicate decoded property names at any depth and UTF-8.
Use `json::Object<T>` when positional arrays would be ambiguous.
A transport that distinguishes trailing bytes may deserialize `json::Document`
and call the decoder's `end()` before reading the DTO. Each transport owns
its byte limit and error mapping.
