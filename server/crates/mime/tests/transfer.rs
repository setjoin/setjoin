//! Transfer encoding is an indexing boundary, never a change to the raw object.
use setjoin_mime::{extract_body_html, extract_body_text, ImportFields};

fn leaf(cte: &str, body: &[u8]) -> Vec<u8> {
    [
        format!(
            "Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: {cte}\r\n\r\n"
        )
        .as_bytes(),
        body,
    ]
    .concat()
}

#[test]
fn invalid_encoded_input_is_never_indexed_as_plaintext() {
    for (cte, payload) in [
        ("base64", b"eA".as_slice()),
        ("base64", b"eB=="),
        ("base64", b"eA===\r\n"),
        ("base64", b"eA==\nnot encoded"),
        ("base64", b"\xff"),
        ("quoted-printable", b"=Z1"),
        ("quoted-printable", b"A=1"),
        ("quoted-printable", b"ab=\rX"),
        ("quoted-printable", b"unfinished="),
        ("quoted-printable", b"\x00"),
        ("quoted-printable", b"ab\x7f"),
        ("base64 bad", b"eA=="),
        ("base64; parameter=1", b"eA=="),
        ("bogus", b"text"),
    ] {
        let raw = leaf(cte, payload);
        let input = raw.clone();
        let fields = ImportFields::parse(&raw);
        assert!(
            fields.body_text.is_empty() && fields.body_html.is_empty(),
            "{cte}: {payload:?}"
        );
        assert_eq!(raw, input);
    }
}

#[test]
fn encoded_physical_lines_are_bounded_and_decoded_before_charset() {
    for (cte, character, decoded) in [
        ("base64", b'A', vec![0; 57]),
        ("quoted-printable", b'x', vec![b'x'; 76]),
    ] {
        let mut line = vec![character; 76];
        let mut folded = line.clone();
        folded.extend_from_slice(b"\r\n");
        folded.extend_from_slice(&line);
        let separator = if cte == "base64" {
            b"".as_slice()
        } else {
            b"\r\n"
        };
        let expected = [decoded.as_slice(), separator, &decoded].concat();
        assert_eq!(extract_body_html(&leaf(cte, &folded)), expected);
        line.extend([character; 4]);
        assert!(
            extract_body_html(&leaf(cte, &line)).is_empty(),
            "overlong {cte}"
        );
    }
    let encoded=b"Content-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\ncaf\xe9=20=\r\n=63r=e8me\r\n";
    assert_eq!(extract_body_text(encoded), "café crème".as_bytes());
}

#[test]
fn malformed_multipart_leaf_has_no_search_text() {
    let raw=b"Content-Type: multipart/alternative; boundary=part\r\n\r\n--part\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\nnot base64\r\n--part\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n<p>valid=20part</p>\r\n--part--\r\n";
    assert!(extract_body_text(raw).is_empty());
    assert_eq!(extract_body_html(raw), b"<p>valid part</p>");
}

#[test]
fn transfer_errors_are_distinguishable_and_opaque_identity_is_byte_exact() {
    use setjoin_mime::{decode_transfer_encoding as decode, TransferError::*};
    for header in [b"binary".as_slice(), b"7bit", b"8bit", b""] {
        assert_eq!(decode(b"\x00\xff\r\n", header).unwrap(), b"\x00\xff\r\n");
    }
    assert_eq!(decode(b"eA==", b"unknown"), Err(Unsupported));
    assert_eq!(decode(b"eB==", b"base64"), Err(InvalidBase64));
    assert_eq!(
        decode(b"=2Z", b"quoted-printable"),
        Err(InvalidQuotedPrintable)
    );
    assert_eq!(decode(&[b'A'; 77], b"bAsE64"), Err(LineTooLong));
}

#[test]
fn rewrite_preserves_implicit_digest_messages_and_edits_only_text() {
    use setjoin_mime::rewrite_text_parts;

    let digest = concat!(
        "Content-Type: Multipart/Digest; boundary=d\r\n\r\n",
        "--d\r\n\r\nSubject: enclosed\r\n\r\noriginal\r\n\r\n",
        "--d\r\nContent-Type: text/plain\r\n\r\neditable\r\n",
        "--d\r\nContent-Type: multipart/mixed; boundary=m\r\n\r\n",
        "--m\r\n\r\neditable\r\n--m--\r\n--d--\r\n"
    );
    for wire in [
        digest.to_owned(),
        format!("Content-Type: multipart/mixed; boundary=o\r\n\r\n--o\r\n{digest}--o--\r\n"),
    ] {
        let result = rewrite_text_parts(wire.as_bytes(), &mut |_, bytes| {
            assert_eq!(bytes, b"editable");
            Ok(Some(b"changed".to_vec()))
        });
        assert_eq!(result, Ok(wire.replace("editable", "changed").into_bytes()));
    }
}

#[test]
fn rewrite_preserves_headers_boundaries_and_nontext_parts() {
    use setjoin_mime::{rewrite_text_parts, TextPart};
    let head="Content-Type: multipart/mixed; boundary=MixedCase\r\n\r\npreamble\r\n--MixedCase\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n";
    let tail="\r\n--MixedCase\r\nContent-Type: text/calendar\r\nContent-Transfer-Encoding: unknown\r\n\r\nopaque\r\n--MixedCase--\r\nepilogue";
    let mut replace = |kind, bytes: &[u8]| {
        assert_eq!(kind, TextPart::Plain);
        assert_eq!(bytes, b"input");
        Ok(Some(b"output".to_vec()))
    };
    assert_eq!(
        rewrite_text_parts(format!("{head}aW5wdXQ={tail}").as_bytes(), &mut replace).unwrap(),
        format!("{head}b3V0cHV0{tail}").as_bytes()
    );
    let invalid = tail.replace("text/calendar", "text/plain");
    assert!(
        rewrite_text_parts(format!("{head}aW5wdXQ={invalid}").as_bytes(), &mut replace).is_err()
    );
}
