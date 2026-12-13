# Shared MIME byte parser

`setjoin-mime` handles message bytes without database, network or crypto I/O.
Mailbox imports re-export it as `setjoin_mailboxes::mimeutil`. Other consumers
depend on the crate directly. SMTP uses the same decoder for indexed fields,
calendar text, detached signatures and link rewriting.

## Message fields

`header_value` reads the first matching ASCII field name, unfolds continuations
and leaves the value encoded. Read transfer and media declarations this way.
`extract_header` decodes a single RFC 2047 word in UTF-8, US-ASCII or ISO-8859-1
when possible. Imports preserve the literal value if decoding fails. Live SMTP
uses `checked_header` to refuse malformed data in a recognized encoded word.
Unsupported charsets and mixed text stay literal. Message bodies cannot supply
header fields.

`parse_from` returns display name then address. `ImportFields` stores the
address in `from_addr` and the name in `from_name` (#221). Invalid authors
supply neither. Recipient lists support quoted names and groups.
`parse_address_list` emits a JSON array with `email` and optional `name`.
Invalid lists or non-UTF-8 identities produce an empty array. Never split an
unparseable list at commas to infer recipients. `extract_addr` is a separate
helper for SMTP envelope paths. `parse_http_time` accepts the three HTTP date
forms supported by `httpdate` and returns an optional Unix instant.

## Body decoding and rewriting

Parse the media type and parameters before walking multipart boundaries.
Duplicate parameters are invalid. Decode the transfer encoding before the
charset. `TransferEncoding` treats missing, `7bit`, `8bit` and `binary` as
identity. `decode_transfer_encoding` and `decode_quoted_printable` return a
`Result`. Base64 must have canonical padding and trailing bits. Encoded lines
are bounded to 76 bytes with CRLF or LF separators. Quoted-printable supports
soft breaks, hex escapes and raw high bytes while rejecting truncated escapes
and bare CR. Unsupported encodings, invalid encoded data and incomplete
multipart framing cannot supply decoded text. The convenience body extractors
return empty bytes when text is unavailable. Callers retain the original
message for storage and signature verification.

`rewrite_parts` and `rewrite_text_parts` return no partial message on error.
The text visitor receives decoded bytes of plain text and HTML leaves.
Only changed leaves are re-encoded with their original transfer encoding.
Preserve untouched leaves, headers, preamble, epilogue, nested boundaries and
framing newlines. `quoted_printable` encodes outgoing guest and calendar text.

## Verification

Run `cargo nextest run --locked -p setjoin-mime` and
`cargo nextest run --locked -p setjoin-mailboxes --test suite_misc -E 'test(mimeutil_vectors::)'`.
[Mailbox inputs](../domains/mailboxes/tests/vectors/) cover 139 messages, 92
address lists and 43 media types. The tests check fields against explicit
message semantics. The [SMTP suite](../protocols/smtp/DOX.md) verifies the
wire bytes, storage, indexed text, signatures and forwarding round trips.
