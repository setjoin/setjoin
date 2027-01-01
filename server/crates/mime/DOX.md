# Shared MIME byte parser

`setjoin-mime` handles message bytes and pure Office and PDF preflights
without database, network, storage or credential access. Mailbox imports
re-export it as `setjoin_mailboxes::mimeutil`. Other consumers depend on the
crate directly. SMTP uses the same decoder for indexed fields, calendar text,
detached signatures and link rewriting.

## Message fields

`header_split` provides the bounded header length and separator length for body
extraction and [inbound attachment detection](../protocols/smtp/src/inbound/DOX.md#attachment-detection).
An absent or out-of-budget separator yields no split.

`header_value` reads the first matching ASCII field name, unfolds continuations
and leaves the value encoded. Read transfer and media declarations this way.
`extract_header` decodes a single RFC 2047 word in UTF-8, US-ASCII or ISO-8859-1
when possible. Imports preserve the unfolded literal for multiple words or
failed decoding. Message bodies cannot supply header fields.

Live SMTP uses `checked_header`. A malformed payload in a single recognized
word is an error. Only Subject also joins complete runs of supported B or Q
words. Ignore separating spaces, tabs and folds, preserving spaces encoded
inside words. The [run limits](src/rfc2047_encoded_word_cap_guard.rs) are
256 words, 75 wire bytes per word including delimiters, and 16 KiB each
for the unfolded value and decoded UTF-8. Mixed text, unsupported charsets,
malformed words within a run or a failed limit check leave the entire
unfolded value literal. Never decode only part of a run.

`parse_from` returns display name then address. `ImportFields` stores the
address in `from_addr` and the name in `from_name` (#221). Invalid authors
supply neither. Recipient lists support quoted names and groups.
`parse_address_list` emits a JSON array with `email` and optional `name`.
Invalid lists or non-UTF-8 identities produce an empty array. Never split an
unparseable list at commas to infer recipients. `extract_addr` is a separate
helper for SMTP envelope paths. `parse_http_time` accepts the three HTTP date
forms supported by `httpdate` and returns an optional Unix instant.

## Stage B journal admission (#1554, #1567)

Use [`rfc5322_journal_guard!`](src/rfc5322_journal_guard.rs) with live user
and admin principals, a host grant and an independent transport snapshot.
The grant must select the same positive tenant, owner, message and message
generation. Bind the direct operator and session generation separately.
Require a single tenant-scoped security role with `compliance.write`. Supply
no grant for inactive or quarantined selections or incomplete evidence.
Keep the live selection through the operation. The host owns revocation,
durable replay handling and delivery. This crate performs no I/O.

`Guard::build` and `Guard::verify` each consume the guard. Require the original
SHA-256 from the queue, a valid From and one top-level Message-ID matching
the transport spelling. Reject an already journaled selection or an outer
`X-MS-Journal-Report` field in the original. Neither can exempt a message
from required journaling. Preserve the transport sender, ordered deliveries
including repeated Bcc, expansions, delegate and timestamp independently of
the visible headers. Verify canonical framing and the entire envelope before
releasing any bytes. The [low-level codec](src/journal_envelope.rs) alone
treats originals as opaque and provides no authorization.

The [iterative walker](src/mime_nested_rfc822_depth_guard.rs) checks CRLF
framing, folds and singleton uniqueness per entity. Multipart children,
digest wrappers and encapsulated messages share depth and part limits.
The original starts at depth zero. The policy caps wire and decoded bytes,
depth, entities and fields per entity. Additional ceilings are 64 KiB for
the outer headers including the separator, 8,192 logical fields and 1 MiB
of header bytes across the tree excluding blank separators. Declare binary
bodies with `Content-Transfer-Encoding: binary`. Keep every accepted octet,
including trailing newlines. Send reports only to the authorized archive.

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

## Office package preflight (#992)

`src/office.rs` is a candidate pure, bounded preflight for opening or editing
Office family files (`assess_office_open`). It inspects the supplied bytes; it
does not read storage, authorize a write or mutate the original. The caller
supplies the `OriginalLocator` (positive space/node/version plus the recorded
SHA-256 of that exact version), display name, optional declared MIME/size and
current permission facts (`read`, `download`, `edit`).
`PermissionFacts::default()` is all `Unknown` and fails closed. The report
echoes the original, validates its digest and size, and classifies `editable`,
`read_only`, `external_required` or `blocked` with stable reasons, fallback
paths and a new-version-only writeback policy (`overwriteOriginal` is always
false). Missing/invalid locator coordinates and an inexactly formatted digest
(case-insensitive hex only; surrounding whitespace is not trimmed) block before
content is trusted, and digest format is checked before the input-size
short-circuit. Declared MIME must match a recognized type exactly after
removing parameters and normalizing case. Check both family and container
shape. Legacy Word/Sheet MIME aliases stay accepted for RTF/CSV content.
Only `.docx`, `.xlsx` and `.pptx` can be `editable`;
template/slideshow extensions (`.dotx`, `.xltx`, `.potx`, `.ppsx`) remain
`external_required`.

The candidate verifies real ZIP entries (CRC, declared size and actual
decompressed bytes), package/content-type and relationship structure,
Strict/Transitional namespaces, and protection markers. Only the namespace
declaration bound to the main root name determines the family and version.
The main part must match a recognized main media type exactly after removing
parameters and normalizing case. The shared XML walker also checks custom
properties. It accepts one optional leading declaration with version 1.0 or 1.1,
checks optional encoding and standalone attributes, and rejects multiple roots
and trailing text.
Word field instructions and delimiters in the main part, conventional Word
XML parts and WordprocessingML XML content types require external handling.
The scanner matches the base media type even when parameters follow it and
the part is outside `word/`.
This includes ordinary fields such as page numbers. The scanner records the
part name once without evaluating field codes or exposing their arguments.
Embedded object and control markers also require external handling even
when the corresponding relationship is missing. The scanner treats part names,
content types and relationship types as untrusted input. The main part comes
from the root relationship, active relationships are classified regardless of
`TargetMode` (so internal OLE/ActiveX/template/custom-UI and `aFChunk`/`control`
links on non-standard or secondary Word parts are caught), and XML character
or predefined entity references in attribute values and custom-property
boolean text are resolved before classification (malformed references fail
closed as `InvalidXml`). Protection carriers follow ISO/IEC 29500-1: Word
`writeProtection` `recommended`/AG_Password hashes (plus defensive standalone
`readOnlyRecommended`), Excel `fileSharing` `reservationPassword`/`hashValue`,
`workbookProtection` lock/revision fields, and sheet protection (`sheet`,
`objects`, scenarios, chart-content and password/hash attributes) in
worksheets, chart sheets, dialog sheets and macro sheets located by
conventional folder or sheet content type. Word
settings and custom properties are likewise located by conventional path or
content type.

VBA/macrosheets/VBA data, ActiveX, OLE embeddings, external
links/templates/data relationships, altChunk, macro-enabled packages or
extensions, Office web extensions/task panes, custom UI parts, encryption,
unsupported OLE2/ODF/RTF/CSV content, extension/MIME/content mismatches,
corruption and over-limit inputs are never editable. Active content and
encrypted/unsupported content are `external_required`; protection is
conservatively `read_only`. When protection and a denied/unknown edit
permission both apply, both causes stay in `reasons`; when active content
dominates a read-only finding, the outcome is `external_required` while the
protection evidence is retained. Default limits follow the search extractor
envelope (20 MiB input, 256 ZIP entries, 32 MiB decompressed, 100:1 ratio) via
`OfficePreflightLimits`.

`tests/office_admission.rs` builds only synthetic OOXML fixtures (plus legacy,
ODF, RTF and CSV bytes) and covers valid/strict, spoofed extension/MIME,
non-standard active relationships and parts, custom UI/web extensions,
macro-enabled extension evidence, encryption (including a central-directory-only
flag), multiple protection carriers, corruption/truncation, ZIP bounds and
exact boundaries, identity mismatch and permission inputs. The
`office_preflight_never_panics...` property in `src/proptest_test.rs` tightens
writeback, locator, reason/fallback and outcome invariants.
[Offline inspection](../../bins/mailctl/DOX.md#office-copy-inspection-992),
[DOCX handoff](../domains/office/DOX.md#native-docx-version-handoff-1066)
and [desktop checks](../domains/office/DOX.md#desktop-handoff-1062) consume the report.
No production open, launch, local-open, preview or search caller is wired to
this candidate yet; those paths keep their existing allowlists until an
owner-reviewed integration covers live authority, protocol/API and UI changes.
The module does not claim an original Office application reopens these files.
Known detector limits remain: field semantics, arbitrary embedded
formats, legacy OLE2 or ODF protection details, digital signatures, full OOXML
schema validation, and content that hides activity outside the scanned markers.

## PdfSet admission (P01)

[`inspect_pdf_package`](src/pdf.rs) rejects empty or oversized inputs,
a missing `%PDF-` marker, versions outside 1.0–1.7 and 2.0, and a missing
`%%EOF` after the header. Defaults allow 64 MiB and require the complete
markers within the first and last 1,024 bytes respectively.

The byte scan decodes `#xx` escapes and matches whole PDF names. It treats
the forbidden `#00` as a terminator to catch names seen by C-string readers.
Encryption, JavaScript (`/JS` or `/JavaScript`), Launch, OpenAction, XFA,
embedded files (`/EmbeddedFiles`, `/EmbeddedFile`, `/EF`, `/FileAttachment`,
`/AF`), RichMedia and compressed object streams force `ReadOnly` in that
order, once per reason. The scan flags `/ObjStm` (including `/Obj#53tm`)
because it cannot inspect compressed objects.

Rejected inputs skip the scan. It does not parse PDF structure, so names in
comments or strings can also match. `SafeEditable` only qualifies the input for the
[Office sidecar](../domains/office/DOX.md#pdfset-sidecar-p01).

## Verification

Run `cargo nextest run --locked -p setjoin-mime` and
`cargo nextest run --locked -p setjoin-mailboxes --test suite_misc -E 'test(mimeutil_vectors::)'`.
The `smtp_subject_` cases in [the parser](src/lib.rs) check folded B and Q
words, literal fallback, single-word errors, imports and the word limit.
[Mailbox inputs](../domains/mailboxes/tests/vectors/) cover 139 messages, 92
address lists and 43 media types. The tests check fields against explicit
message semantics. The [SMTP suite](../protocols/smtp/DOX.md) verifies the
wire bytes, storage, indexed text, signatures and forwarding round trips.
