//! Text metadata for indexing. SMTP DATA and blob storage remain byte-oriented.
use setjoin_mime as mime;

pub(crate) struct Headers {
    pub message_id: String,
    pub from: String,
    pub from_name: String,
    pub to: String,
    pub cc: String,
    pub bcc: String,
    pub subject: String,
    pub in_reply_to: String,
    pub references: String,
    pub content_type: String,
    pub list_id: String,
    pub vote: String,
}

fn text(bytes: Vec<u8>) -> Option<String> {
    String::from_utf8(bytes).ok().filter(|s| !s.contains('\0'))
}

impl Headers {
    pub fn parse(message: &[u8]) -> Option<Self> {
        // Validate the header block separately from any binary payload.
        for line in message.split(|b| *b == b'\n') {
            if line.is_empty() || line == b"\r" {
                break;
            }
            if line.contains(&0) || std::str::from_utf8(line).is_err() {
                return None;
            }
        }
        // Encoded words may decode to invalid text even in an ASCII header.
        let field = |name| text(mime::checked_header(message, name).ok()?);
        let addresses = |name| Some(mime::parse_address_list(field(name)?.as_bytes()));
        let (name, address) = mime::parse_from(field("From")?.as_bytes());
        Some(Self {
            message_id: field("Message-Id")?,
            from: text(address)?,
            from_name: text(name)?,
            to: addresses("To")?,
            cc: addresses("Cc")?,
            bcc: addresses("Bcc")?,
            subject: field("Subject")?,
            in_reply_to: field("In-Reply-To")?,
            references: field("References")?,
            content_type: field("Content-Type")?,
            list_id: field("List-Id")?,
            vote: field("X-Mailserver-Vote-Response")?,
        })
    }
}

/// Opaque MIME parts can contain arbitrary octets. Never invent text for
/// them or alter the original message used for signatures and storage.
pub(crate) fn body(message: &[u8]) -> (String, String) {
    (
        text(mime::extract_body_text(message)).unwrap_or_default(),
        text(mime::extract_body_html(message)).unwrap_or_default(),
    )
}

/// Remove top-level `Bcc:` and `Resent-Bcc:` header fields (including folded
/// SP/HTAB continuation lines) while preserving exact line endings and leaving
/// the body (everything from the first blank line onward) untouched byte-for-byte.
pub fn strip_bcc_headers(raw: &[u8]) -> Vec<u8> {
    strip_submission_fields(raw, false)
}

pub(crate) fn submission_sender(raw: &[u8]) -> Option<Option<String>> {
    let mut from = false;
    let mut sender = false;
    for line in raw.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if line.contains(&b'\r') {
            return None;
        }
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            continue;
        }
        let field = &line[..line.iter().position(|b| *b == b':')?];
        if field.eq_ignore_ascii_case(b"from") {
            if from {
                return None;
            }
            from = true;
        } else if field.eq_ignore_ascii_case(b"sender") {
            if sender {
                return None;
            }
            sender = true;
        } else if field != field.trim_ascii_end() {
            return None;
        }
    }
    if !from {
        return None;
    }
    if !sender {
        return Some(None);
    }
    let value = mime::checked_header(raw, "Sender").ok()?;
    let addr = mime::parse_address(&value).ok()?;
    Some(Some(text(addr.address)?))
}

pub(crate) fn delegated_wire(raw: &[u8], from: &str, sender: Option<&str>) -> Vec<u8> {
    let mut out = format!("From: <{from}>\r\n").into_bytes();
    if let Some(sender) = sender {
        out.extend_from_slice(format!("Sender: <{sender}>\r\n").as_bytes());
    }
    out.extend_from_slice(&strip_submission_fields(raw, true));
    out
}

fn strip_submission_fields(raw: &[u8], delegated: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0;
    let mut skipping = false;
    while pos < raw.len() {
        let rest = &raw[pos..];
        let (line_end, content_end) = match rest.iter().position(|&b| b == b'\n') {
            Some(lf) => {
                let c_end = if lf > 0 && rest[lf - 1] == b'\r' {
                    lf - 1
                } else {
                    lf
                };
                (lf + 1, c_end)
            }
            None => (rest.len(), rest.len()),
        };
        let content = &rest[..content_end];
        if content.is_empty() {
            out.extend_from_slice(rest);
            break;
        }
        let first = content[0];
        if first == b' ' || first == b'\t' {
            if !skipping {
                out.extend_from_slice(&rest[..line_end]);
            }
        } else {
            skipping = match content.iter().position(|&b| b == b':') {
                Some(colon) => {
                    let name = content[..colon].trim_ascii_end();
                    name.eq_ignore_ascii_case(b"bcc")
                        || name.eq_ignore_ascii_case(b"resent-bcc")
                        || delegated
                            && [
                                "From",
                                "Sender",
                                "Resent-From",
                                "Resent-Sender",
                                "Return-Path",
                                "Disposition-Notification-To",
                            ]
                            .iter()
                            .any(|f| name.eq_ignore_ascii_case(f.as_bytes()))
                }
                None => false,
            };
            if !skipping {
                out.extend_from_slice(&rest[..line_end]);
            }
        }
        pos += line_end;
    }
    out
}

fn header_split(msg: &[u8]) -> Option<(usize, usize)> {
    let crlf = msg
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, 4));
    let lf = msg.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2));
    crlf.into_iter().chain(lf).min()
}

/// An explicit attachment without a usable name has an empty filename.
fn attachment_filename(cd: &[u8], ct: &[u8]) -> Option<String> {
    let (is_cd_attachment, cd_filename) = match mime::parse_content_disposition(cd) {
        Ok((cd_kind, cd_params)) => (
            cd_kind == b"attachment",
            cd_params
                .get(b"filename".as_slice())
                .and_then(|v| String::from_utf8(v.clone()).ok())
                .filter(|s| !s.is_empty() && !s.contains('\0')),
        ),
        Err(()) => (false, None),
    };

    let ct_name = mime::parse_media_type(ct)
        .ok()
        .and_then(|(_, params)| {
            params
                .get(b"name".as_slice())
                .and_then(|v| String::from_utf8(v.clone()).ok())
        })
        .filter(|s| !s.is_empty() && !s.contains('\0'));

    cd_filename
        .or(ct_name)
        .or_else(|| is_cd_attachment.then(String::new))
}

fn inbound_attachment(headers: &[u8], content_type: &[u8]) -> bool {
    let cd = mime::header_value(headers, "Content-Disposition");
    cd.split(|&b| b == b';')
        .next()
        .is_some_and(|kind| kind.trim_ascii().eq_ignore_ascii_case(b"attachment"))
        || attachment_filename(&cd, content_type).is_some()
}

/// Classify the stored message without decoding part bodies.
pub(crate) fn has_attachments(message: &[u8]) -> bool {
    let Some((end, separator)) = mime::header_split(message) else {
        return false;
    };
    let headers = &message[..end];
    let body = &message[end + separator..];
    let content_type = mime::header_value(headers, "Content-Type");
    if !content_type
        .get(..b"multipart/".len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"multipart/"))
    {
        return inbound_attachment(headers, &content_type);
    }

    let mut found = false;
    let walk = mime::walk_parts(&content_type, body, &mut |part, _| {
        if !found {
            found = inbound_attachment(part, &mime::header_value(part, "Content-Type"));
        }
    });
    walk.is_ok() && found
}

fn push_attachment_if_present(headers: &[u8], part_body: &[u8], out: &mut Vec<serde_json::Value>) {
    let cd = mime::header_value(headers, "Content-Disposition");
    let ct = mime::header_value(headers, "Content-Type");
    let Some(filename) = attachment_filename(&cd, &ct) else {
        return;
    };

    let encoding = mime::header_value(headers, "Content-Transfer-Encoding");
    let size_bytes = mime::decode_transfer_encoding(part_body, &encoding)
        .map_or(part_body.len(), |decoded| decoded.len()) as i64;
    out.push(serde_json::json!({
        "filename": filename,
        "size_bytes": size_bytes,
    }));
}

/// Extract attachment `{filename, size_bytes}` metadata for outbound DLP.
pub(crate) fn attachments(message: &[u8]) -> Vec<serde_json::Value> {
    let Some((hdr_end, sep_len)) = header_split(message) else {
        return Vec::new();
    };
    let top_headers = &message[..hdr_end];
    let top_body = &message[hdr_end + sep_len..];
    let top_ct = mime::header_value(top_headers, "Content-Type");
    let mut out = Vec::new();
    if mime::parse_media_type(&top_ct)
        .is_ok_and(|(media, _)| mime::to_lower(&media).starts_with(b"multipart/"))
    {
        if mime::walk_parts(&top_ct, top_body, &mut |headers, part_body| {
            push_attachment_if_present(headers, part_body, &mut out);
        })
        .is_err()
        {
            out.clear();
            push_attachment_if_present(top_headers, top_body, &mut out);
        }
    } else {
        push_attachment_if_present(top_headers, top_body, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{attachments, has_attachments, strip_bcc_headers};

    #[test]
    fn has_attachments_recognizes_folded_nested_disposition() {
        let message = concat!(
            "Content-Type: multipart/mixed; boundary=outer\r\n\r\n",
            "--outer\r\nContent-Type: multipart/related; boundary=inner\r\n\r\n",
            "--inner\r\nContent-Type: application/ms-tnef\r\n",
            "content-disposition:\r\n\tAtTaChMeNt\r\n\r\n",
            "opaque\r\n--inner--\r\n--outer--\r\n"
        );
        assert!(has_attachments(message.as_bytes()));
    }

    #[test]
    fn has_attachments_recognizes_named_parts_and_preserves_dlp_filename() {
        let named = concat!(
            "Content-Type: image/png; name=fallback.png\r\n",
            "Content-Disposition: inline; filename*=UTF-8''logo%202.png\r\n",
            "Content-ID: <logo>\r\nContent-Transfer-Encoding: base64\r\n\r\n",
            "YWJj"
        );
        assert!(has_attachments(named.as_bytes()));
        assert_eq!(
            attachments(named.as_bytes()),
            vec![serde_json::json!({"filename": "logo 2.png", "size_bytes": 3})]
        );
        let inline = b"Content-Disposition: inline; filename=logo.png\r\n\r\n\xff";
        let tnef = b"Content-Type: application/ms-tnef;\n name=winmail.dat\n\n\xff";
        assert!(has_attachments(inline));
        assert!(has_attachments(tnef));
    }

    #[test]
    fn has_attachments_checks_the_disposition_independently_of_filename_encoding() {
        let file = concat!(
            "Content-Type: application/octet-stream\r\n",
            "Content-Disposition: AtTaChMeNt \t;\r\n\tfilename*=ISO-8859-1''caf%E9.bin\r\n\r\n",
            "opaque"
        );
        assert!(has_attachments(file.as_bytes()));
        assert!(attachments(file.as_bytes()).is_empty());
        let nested =
            format!("Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n{file}\r\n--x--\r\n");
        assert!(has_attachments(nested.as_bytes()));

        let inline = b"Content-Disposition: inline; filename*=UTF-8''caf%C3%A9.bin\r\n\r\nopaque";
        assert!(has_attachments(inline));
        for kind in [
            "attachment-extra",
            "attachment junk",
            "x-attachment",
            "=?UTF-8?B?YXR0YWNobWVudA==?=",
            "inline",
        ] {
            let message = format!(
                "Content-Disposition: {kind}; filename*=ISO-8859-1''caf%E9.bin\r\n\r\nopaque"
            );
            assert!(!has_attachments(message.as_bytes()), "{kind}");
        }
    }

    #[test]
    fn has_attachments_ignores_unnamed_cid_preamble_and_quoted_headers() {
        let message = concat!(
            "Content-Type: multipart/related; boundary=x; name=container\r\n\r\n",
            "Content-Disposition: attachment\r\n",
            "--x\r\nContent-Type: image/png\r\n",
            "Content-Disposition: inline\r\nContent-ID: <logo>\r\n\r\n",
            "image\r\n--x\r\nContent-Type: text/plain\r\n\r\n",
            "Content-Disposition: attachment\r\n--x--\r\n"
        );
        assert!(!has_attachments(message.as_bytes()));
        let quoted = b"Content-Type: text/plain\r\n\r\nContent-Disposition: attachment\r\n";
        let unnamed = b"Content-Disposition: inline; filename=\"\"\r\n\r\ntext";
        assert!(!has_attachments(quoted));
        assert!(!has_attachments(unnamed));
        assert!(!has_attachments(b"Content-Disposition: attachment\r\n"));
        assert!(!has_attachments(
            b"\r\nContent-Disposition: attachment\r\n\r\n"
        ));
    }

    #[test]
    fn has_attachments_obeys_the_shared_header_budget() {
        use setjoin_mime::header_folding_abuse_guard::MAX_HEADER_BYTES;
        let mut wire = b"Content-Disposition: attachment\n".to_vec();
        let mut rows = 0;
        while wire.len() + 1000 < MAX_HEADER_BYTES {
            let prefix: &[u8] = if rows % 8 == 0 {
                b"X-Pad: "
            } else {
                b"       "
            };
            wire.extend_from_slice(prefix);
            rows += 1;
            wire.extend([b'x'; 990]);
            wire.push(b'\n');
        }
        wire.extend_from_slice(b"X-Last: ");
        wire.resize(MAX_HEADER_BYTES - 1, b'x');
        wire.extend_from_slice(b"\n\npayload");
        assert!(has_attachments(&wire));
        wire.insert(MAX_HEADER_BYTES - 1, b'x');
        assert!(!has_attachments(&wire));
    }

    #[test]
    fn has_attachments_keeps_a_match_before_a_plain_text_sibling() {
        let message = concat!(
            "Content-Type: multipart/mixed; boundary=x\r\n\r\n",
            "--x\r\nContent-Disposition: attachment\r\n\r\nfirst\r\n",
            "--x\r\nContent-Type: text/plain\r\n\r\nsecond\r\n--x--\r\n"
        );
        assert!(has_attachments(message.as_bytes()));
    }

    #[test]
    fn has_attachments_discards_matches_before_a_malformed_sibling() {
        let broken = concat!(
            "Content-Type: multipart/mixed; boundary=x\r\n\r\n",
            "--x\r\nContent-Disposition: attachment\r\n\r\nfirst\r\n",
            "--x\r\nContent-Type: multipart/mixed; boundary=y\r\n\r\n",
            "--y\r\nContent-Type: text/plain\r\n\r\nmissing inner close\r\n--x--\r\n"
        );
        assert!(!has_attachments(broken.as_bytes()));
        let named = format!("Content-Disposition: inline; filename=archive.mime\r\n{broken}");
        assert!(!has_attachments(named.as_bytes()));
    }

    #[test]
    fn has_attachments_ignores_a_multipart_disposition_even_with_invalid_parameters() {
        let message = concat!(
            "Content-Type: MuLtIpArT/mixed; boundary=x; broken\r\n",
            "Content-Disposition: attachment; filename=archive.mime\r\n\r\n",
            "--x\r\nContent-Type: text/plain\r\n\r\nplain\r\n--x--\r\n"
        );
        assert!(!has_attachments(message.as_bytes()));
    }

    #[test]
    fn strip_bcc_headers_covers_positions_folding_obs_and_endings() {
        // First header (CRLF).
        let msg = b"Bcc: secret@ex.test\r\nFrom: a@ex.test\r\n\r\nHello\r\n";
        assert_eq!(strip_bcc_headers(msg), b"From: a@ex.test\r\n\r\nHello\r\n");

        // Last header before \r\n\r\n (no extra blank line added).
        let msg = b"From: a@ex.test\r\nBcc: secret@ex.test\r\n\r\nHello\r\n";
        assert_eq!(strip_bcc_headers(msg), b"From: a@ex.test\r\n\r\nHello\r\n");

        // Lowercase, obs-syntax whitespace before colon, multiple Bcc, folded SP/HTAB, Resent-Bcc.
        let msg = concat!(
            "From: a@ex.test\r\n",
            "  continued-from\r\n",
            "bcc: one@ex.test\r\n",
            "Bcc : two@ex.test,\r\n",
            " three@ex.test,\r\n",
            "\tfour@ex.test\r\n",
            "Resent-Bcc:\tfive@ex.test\r\n",
            "To: bob@ex.test\r\n",
            "\r\n",
            "Bcc: keep me\r\n",
            "Resent-Bcc: keep me too\r\n",
        );
        let expected = concat!(
            "From: a@ex.test\r\n",
            "  continued-from\r\n",
            "To: bob@ex.test\r\n",
            "\r\n",
            "Bcc: keep me\r\n",
            "Resent-Bcc: keep me too\r\n",
        );
        assert_eq!(strip_bcc_headers(msg.as_bytes()), expected.as_bytes());

        // LF-only endings preserved verbatim.
        let lf = b"From: a@ex.test\nBcc: hidden@ex.test\nTo: bob@ex.test\n\nBcc: body\n";
        assert_eq!(
            strip_bcc_headers(lf),
            b"From: a@ex.test\nTo: bob@ex.test\n\nBcc: body\n"
        );

        // Header-only message (with and without trailing LF).
        assert_eq!(
            strip_bcc_headers(b"From: a@ex.test\r\nBcc: hidden@ex.test\r\n"),
            b"From: a@ex.test\r\n"
        );
        assert_eq!(
            strip_bcc_headers(b"From: a@ex.test\r\nBcc: hidden@ex.test"),
            b"From: a@ex.test\r\n"
        );

        // Non-colon header line is preserved untouched.
        let malformed = b"NotAHeader\r\nBcc: hidden@ex.test\r\n\r\nBody";
        assert_eq!(strip_bcc_headers(malformed), b"NotAHeader\r\n\r\nBody");

        // Byte-for-byte identity when no Bcc or Resent-Bcc header is present.
        let clean = b"From: a@ex.test\r\nSubject: Hi\r\n\r\nBcc: body only\r\n";
        assert_eq!(strip_bcc_headers(clean), clean.as_slice());

        // Empty input.
        assert_eq!(strip_bcc_headers(b""), b"");
    }

    #[test]
    fn attachments_extracts_disposition_only_filename_and_decoded_size() {
        let msg = concat!(
            "From: a@smtp5.test\r\n",
            "To: ext@example.org\r\n",
            "Subject: Attachment test\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"b1\"\r\n",
            "\r\n",
            "--b1\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n\r\n",
            "Body text.\r\n",
            "--b1\r\n",
            "Content-Type: application/octet-stream\r\n",
            "Content-Disposition: attachment; filename=\"dropper.exe\"\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "TVqQ\r\n",
            "--b1\r\n",
            "Content-Type: application/octet-stream\r\n",
            "Content-Disposition: attachment\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "YWJjZGVm\r\n",
            "--b1\r\n",
            "Content-Type: application/octet-stream\r\n",
            "Content-Disposition: inline; filename*=UTF-8''report%20v1.pdf\r\n\r\n",
            "12345\r\n",
            "--b1\r\n",
            "Content-Type: text/plain; name=\"fallback.txt\"\r\n",
            "Content-Disposition: ; broken\r\n\r\n",
            "ok\r\n",
            "--b1--\r\n"
        );
        let extracted = attachments(msg.as_bytes());
        assert_eq!(
            extracted,
            vec![
                serde_json::json!({"filename": "dropper.exe", "size_bytes": 3}),
                serde_json::json!({"filename": "", "size_bytes": 6}),
                serde_json::json!({"filename": "report v1.pdf", "size_bytes": 5}),
                serde_json::json!({"filename": "fallback.txt", "size_bytes": 2}),
            ]
        );
    }

    #[test]
    fn attachments_handles_malformed_disposition_without_fallback() {
        let msg = concat!(
            "From: a@smtp5.test\r\n",
            "Content-Type: text/plain\r\n",
            "Content-Disposition: ; invalid\r\n\r\n",
            "hello\r\n"
        );
        assert!(attachments(msg.as_bytes()).is_empty());
    }

    #[test]
    fn attachments_reads_structural_headers_literally_without_rfc2047_decoding() {
        // 1. Encoded top-level Content-Type must not be decoded into multipart/mixed.
        let top_ct_encoded = concat!(
            "From: a@smtp5.test\r\n",
            "Content-Type: =?UTF-8?B?bXVsdGlwYXJ0L21peGVkOyBib3VuZGFyeT0iYjMi?=\r\n\r\n",
            "--b3\r\n",
            "Content-Type: application/octet-stream; name=\"hidden.exe\"\r\n",
            "Content-Disposition: attachment; filename=\"hidden.exe\"\r\n\r\n",
            "TVqQ\r\n",
            "--b3--\r\n"
        );
        assert!(attachments(top_ct_encoded.as_bytes()).is_empty());

        // 2. Encoded Content-Disposition must not be decoded into "attachment".
        let cd_encoded = concat!(
            "From: a@smtp5.test\r\n",
            "Content-Type: application/octet-stream\r\n",
            "Content-Disposition: =?UTF-8?B?YXR0YWNobWVudA==?=\r\n\r\n",
            "TVqQ\r\n"
        );
        assert!(attachments(cd_encoded.as_bytes()).is_empty());

        // 3. Encoded part Content-Type must not be decoded to recover name="decoded.txt".
        let ct_encoded = concat!(
            "From: a@smtp5.test\r\n",
            "Content-Type: =?UTF-8?B?YXBwbGljYXRpb24vb2N0ZXQtc3RyZWFtOyBuYW1lPSJkZWNvZGVkLnR4dCI=?=\r\n\r\n",
            "TVqQ\r\n"
        );
        assert!(attachments(ct_encoded.as_bytes()).is_empty());

        // 4. Encoded Content-Transfer-Encoding on a recognized attachment must stay literal (4 raw bytes, not 3 base64-decoded).
        let cte_encoded = concat!(
            "From: a@smtp5.test\r\n",
            "Content-Type: application/octet-stream\r\n",
            "Content-Disposition: attachment; filename=\"raw.bin\"\r\n",
            "Content-Transfer-Encoding: =?UTF-8?B?YmFzZTY0?=\r\n\r\n",
            "TVqQ"
        );
        assert_eq!(
            attachments(cte_encoded.as_bytes()),
            vec![serde_json::json!({"filename": "raw.bin", "size_bytes": 4})]
        );
    }
}

#[cfg(test)]
mod delegated_submission {
    use super::{delegated_wire, submission_sender};
    #[test]
    fn replace_originator_and_preserve_binary_body() {
        let raw=b"From: Personal Name <shared@example.test>\r\nSender: <actor@example.test>\r\nBcc: one@example.test,\r\n two@example.test\r\n\r\n\xffbody";
        assert_eq!(
            submission_sender(raw),
            Some(Some("actor@example.test".into()))
        );
        assert_eq!(
            delegated_wire(raw, "shared@example.test", None),
            b"From: <shared@example.test>\r\n\r\n\xffbody"
        );
        assert_eq!(submission_sender(b"From: a@x\r\nFrom: b@x\r\n\r\n"), None);
        assert_eq!(
            submission_sender(b"From: a@x\r\nSender: b@x\r\nSender: b@x\r\n\r\n"),
            None
        );
    }
}
