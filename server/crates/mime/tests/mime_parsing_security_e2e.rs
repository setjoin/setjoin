#![forbid(unsafe_code)]

use setjoin_mime::{
    attachment_filename_guard::{attachment_filename, FilenameError},
    checked_header, extract_body_text, header_value, rewrite_text_parts, walk_parts, ImportFields,
    RewriteError, WordError,
};

fn nested_message(levels: usize) -> String {
    let mut part = String::from("Content-Type: text/plain\r\n\r\ninnermost");
    for level in (0..levels).rev() {
        part = format!(
            "Content-Type: multipart/mixed; boundary=b{level}\r\n\r\n--b{level}\r\n{part}\r\n--b{level}--\r\n"
        );
    }
    part
}

#[test]
fn multipart_depth_counts_the_root_and_stops_before_the_excess_leaf() {
    let limit = nested_message(20);
    assert_eq!(extract_body_text(limit.as_bytes()), b"innermost");
    let rewritten = rewrite_text_parts(limit.as_bytes(), &mut |_, body| {
        assert_eq!(body, b"innermost");
        Ok(Some(b"edited".to_vec()))
    });
    assert_eq!(
        rewritten,
        Ok(limit.replace("innermost", "edited").into_bytes())
    );

    for levels in [21, 100] {
        let message = nested_message(levels);
        assert!(extract_body_text(message.as_bytes()).is_empty());
        let result = rewrite_text_parts(message.as_bytes(), &mut |_, _| {
            panic!("visited a leaf at depth {levels}")
        });
        assert_eq!(result, Err(RewriteError::Multipart));
    }
}

#[test]
fn malformed_later_container_invalidates_an_earlier_text_part() {
    let message = b"Content-Type: multipart/mixed; boundary=outer\r\n\r\n\
        --outer\r\nContent-Type: text/plain\r\n\r\nearly\r\n\
        --outer\r\nContent-Type: multipart/alternative; boundary=inner\r\n\r\n\
        --inner\r\nContent-Type: text/html\r\n\r\nunfinished\r\n--outer--\r\n";
    let mut visited = Vec::new();
    let result = rewrite_text_parts(message, &mut |_, body| {
        visited.push(body.to_vec());
        Ok(Some(b"changed".to_vec()))
    });
    assert_eq!(visited, [b"early"]);
    assert_eq!(result, Err(RewriteError::Multipart));
    assert!(extract_body_text(message).is_empty());
}

#[test]
fn malformed_headers_are_rejected_before_rewriting() {
    for header in [
        " orphan",
        "Missing colon",
        "Bad Name: value",
        "X-Test: a\0b",
    ] {
        let message = format!("{header}\r\nContent-Type: text/plain\r\n\r\npayload");
        assert_eq!(
            rewrite_text_parts(message.as_bytes(), &mut |_, _| panic!("unexpected visitor")),
            Err(RewriteError::Headers),
            "{header:?}"
        );
    }
}

#[test]
fn invalid_encoded_subject_is_literal_on_import_and_rejected_by_smtp() {
    for word in [
        "=?UTF-8?Q?bad=G0?=",
        "=?UTF-8?B?YQ?=",
        "=?UTF-8?B?/w==?=",
        "=?US-ASCII?Q?=FF?=",
    ] {
        let message = format!("Subject: {word}\r\nSubject: fallback\r\n\r\nbody");
        assert_eq!(
            ImportFields::parse(message.as_bytes()).subject,
            word.as_bytes()
        );
        assert_eq!(
            checked_header(message.as_bytes(), "subject"),
            Err(WordError::Invalid)
        );
    }
}

#[test]
fn folded_fields_and_body_lines_cannot_supply_an_author() {
    let message = b"Subject: status\r\n\tFrom: fake@example.org\r\n\
        X-Label: =?x-unknown?Q?A_B?=\r\n\r\nFrom: other@example.org";
    assert_eq!(
        checked_header(message, "Subject").unwrap(),
        b"status From: fake@example.org"
    );
    assert_eq!(
        checked_header(message, "X-Label").unwrap(),
        b"=?x-unknown?Q?A_B?="
    );
    assert!(ImportFields::parse(message).from_addr.is_empty());
    assert!(header_value(message, "From").is_empty());
}

#[test]
fn split_utf8_filename_must_agree_with_the_legacy_name() {
    let disposition = b"attachment; filename*0*=utf-8''caf%C3; filename*1*=%A9.pdf";
    let media = b"application/pdf; name=\"=?ISO-8859-1?Q?caf=E9.pdf?=\"";
    assert_eq!(
        attachment_filename(Some(disposition), Some(media)).unwrap(),
        "caf\u{e9}.pdf"
    );
    assert_eq!(
        attachment_filename(Some(disposition), Some(b"application/pdf; name=other.pdf")),
        Err(FilenameError::ConflictingNames)
    );
}

#[test]
fn attachment_names_are_rejected_without_path_repair_or_second_decoding() {
    use FilenameError::{DisguisedExecutable, InvalidHeader, ReservedDevice, UnsafeName};
    for (param, error) in [
        ("filename=\"..\\report.pdf\"", InvalidHeader),
        ("filename*=utf-8''dir%2Freport.pdf", UnsafeName),
        ("filename*=utf-8''dir%252Freport.pdf", UnsafeName),
        ("filename*=utf-8''note%E2%80%AEfdp.txt", UnsafeName),
        ("filename*=utf-8''note%0D%0A.txt", InvalidHeader),
        ("filename=\"=?UTF-8?Q?con=2Etxt?=\"", ReservedDevice),
        (
            "filename*0*=utf-8''bill.pdf.; filename*1*=ExE",
            DisguisedExecutable,
        ),
    ] {
        let field = format!("attachment; {param}");
        assert_eq!(
            attachment_filename(Some(field.as_bytes()), None),
            Err(error),
            "{param}"
        );
    }
}

#[test]
fn transfer_decoding_precedes_charset_conversion_without_lossy_substitution() {
    for (charset, expected) in [
        ("IsO-8859-1", "caf\u{e9}".as_bytes()),
        ("us-ascii", b""),
        ("shift_jis", b""),
        ("x-unknown", b"caf\xe9"),
    ] {
        // A final 0xe9 is an incomplete Shift_JIS lead byte.
        let message = format!(
            "Content-Type: text/plain; charset=\"{charset}\"\r\n\
             Content-Transfer-Encoding: quoted-printable\r\n\r\ncaf=E9"
        );
        assert_eq!(extract_body_text(message.as_bytes()), expected, "{charset}");
    }
}

#[test]
fn only_complete_anchored_delimiters_split_quoted_boundaries() {
    let content_type = b"multipart/mixed; boundary=\"Case:42\"";
    let body = b"preamble\r\n--Case:42 \t\r\nContent-Type: text/plain\r\n\r\n\
        inline --Case:42\r\n--Case:420\r\n--case:42\r\n--Case:42--\t\r\nepilogue";
    let mut parts = Vec::new();
    walk_parts(content_type, body, &mut |_, part| parts.push(part.to_vec())).unwrap();
    assert_eq!(parts, [b"inline --Case:42\r\n--Case:420\r\n--case:42"]);
}

#[test]
fn ambiguous_boundary_or_decoy_close_cannot_yield_text() {
    for (params, opening, ending) in [
        ("boundary=b; BOUNDARY=c", "--b", "--b--\r\n"),
        ("boundary=b; BOUNDARY=c", "--c", "--c--\r\n"),
        ("boundary=\"\"", "--", "----\r\n"),
        ("boundary=b", "--b", "--b--junk\r\n--b--\r\n"),
        ("boundary=b", "--b", "--b--\n"),
    ] {
        let message = format!(
            "Content-Type: multipart/mixed; {params}\r\n\r\n\
             {opening}\r\nContent-Type: text/plain\r\n\r\npayload\r\n{ending}"
        );
        assert!(
            extract_body_text(message.as_bytes()).is_empty(),
            "{message:?}"
        );
    }
}

#[test]
fn closing_delimiter_before_first_open_cannot_be_preamble() {
    for eol in ["\n", "\r\n"] {
        let body = format!("--b--{eol}--b{eol}Content-Type: text/plain{eol}{eol}text{eol}--b--");
        let mut visits = 0;
        let result = walk_parts(
            b"multipart/mixed; boundary=b",
            body.as_bytes(),
            &mut |_, _| {
                visits += 1;
            },
        );
        assert!(result.is_err());
        assert_eq!(visits, 0);
    }
}

#[test]
fn folded_boundary_cannot_select_a_whitespace_normalized_delimiter() {
    for eol in ["\r\n", "\n"] {
        let outer = format!("Content-Type: multipart/mixed; boundary=o{eol}{eol}--o{eol}");
        let body = format!("--A b{eol}Content-Type: text/plain{eol}{eol}text{eol}--A b--");
        for fold in ["  ", "\t"] {
            let inner = format!(
                "Content-Type: multipart/mixed; boundary=\"A{eol}{fold}b\"{eol}{eol}{body}"
            );
            let nested = format!("{outer}{inner}{eol}--o--");
            for (message, error) in [
                (inner, RewriteError::Headers),
                (nested, RewriteError::Multipart),
            ] {
                assert!(extract_body_text(message.as_bytes()).is_empty());
                let mut visits = 0;
                let result = rewrite_text_parts(message.as_bytes(), &mut |_, _| {
                    visits += 1;
                    Ok(None)
                });
                assert_eq!(result, Err(error));
                assert_eq!(visits, 0);
            }
        }
        let valid =
            format!("Content-Type: multipart/mixed;{eol}\tboundary=\"A b\"{eol}{eol}{body}");
        assert_eq!(extract_body_text(valid.as_bytes()), b"text");
    }
}

#[test]
fn rewritten_leaf_cannot_introduce_a_local_or_ancestor_delimiter() {
    let message = nested_message(2);
    for replacement in [
        "--b1--",
        "first\r\n--b1 \t\r\nContent-Type: text/plain\r\n\r\nsecond",
        "first\r\n--b0--\t",
    ] {
        let mut visits = 0;
        let result = rewrite_text_parts(message.as_bytes(), &mut |_, _| {
            visits += 1;
            Ok(Some(replacement.as_bytes().to_vec()))
        });
        assert_eq!(result, Err(RewriteError::Multipart));
        assert_eq!(visits, 1);
    }
    let literal = "inline --b1--\r\n--b10\r\n--B0--";
    let result = rewrite_text_parts(message.as_bytes(), &mut |_, _| {
        Ok(Some(literal.as_bytes().to_vec()))
    });
    assert_eq!(
        result,
        Ok(message.replace("innermost", literal).into_bytes())
    );
}
