use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use serde_json::Value;
use setjoin_http_wire::input::{compact_json, read_body, read_json_body};

#[test]
fn compact_json_checks_decoded_keys_and_unicode_even_with_large_numbers() {
    for bad in [
        r#"{"a":1,"a":2}"#,
        r#"[{"a":1e9999,"\u0061":2}]"#,
        r#"{"a":["\ud800"]}"#,
        r#"{"\udfff":1e9999}"#,
        r#"{"n":1e9999e2}"#,
        r#"[01]"#,
    ] {
        assert_eq!(compact_json(bad), None, "{bad}");
    }
    let nested = format!("{}1e9999{}", "[".repeat(256), "]".repeat(256));
    assert_eq!(compact_json(&nested), None);
    let raw = r#" [ {"a": -1.23E+9999}, {"a": "1e9999 \" \ud83d\ude00"} ] "#;
    assert_eq!(
        compact_json(raw).as_deref(),
        Some(r#"[{"a":-1.23E+9999},{"a":"1e9999 \" \ud83d\ude00"}]"#)
    );
}

#[test]
fn compacting_jsonb_preserves_string_contents_and_number_spelling() {
    use setjoin_http_wire::input::compact_jsonb;

    let raw = concat!(
        " \t{\r\n",
        r#"  "n": 9007199254740993.000, "a": [ "a b", "\" c", "\\", "\u0020" ] "#,
        "\n}\t"
    );
    let expected = r#"{"n":9007199254740993.000,"a":["a b","\" c","\\","\u0020"]}"#;
    assert_eq!(compact_jsonb(raw), expected);
    assert_eq!(compact_json(raw).as_deref(), Some(expected));
    assert_eq!(compact_json("{} {}"), None);
    assert_eq!(compact_json(r#"{"incomplete": "#), None);
}

#[tokio::test]
async fn decodes_utf8_and_valid_unicode_escapes_without_repairing_malformed_input() {
    let wire = br#"{"field":"\ud83d\ude00\\udfff"}"#;
    let req = || Request::new(Full::new(Bytes::from_static(wire)));
    let expected = serde_json::json!({"field": "😀\\udfff"});
    assert_eq!(
        read_json_body::<Value>(&mut req(), wire.len()).await,
        Ok(expected)
    );
    assert!(read_json_body::<Value>(&mut req(), wire.len() - 1)
        .await
        .is_err());
    let malformed = Full::new(Bytes::from_static(b"{")).boxed();
    assert!(read_json_body::<Value>(&mut Request::new(malformed), 1)
        .await
        .is_err());
    for bytes in [
        br#"{"field":"\ud800x"}"#.as_slice(),
        br#"{"field":"\udfff"}"#,
        b"\"a\xc3\xc3\"",
        b"\"\xf0\x9f\x92\"",
        br#"{"nested":[{"a":"one","\u0061":"two"}]}"#,
    ] {
        let req = || Request::new(Full::new(Bytes::copy_from_slice(bytes)));
        assert!(read_json_body::<Value>(&mut req(), bytes.len())
            .await
            .is_err());
        assert!(
            read_json_body::<Box<serde_json::value::RawValue>>(&mut req(), bytes.len())
                .await
                .is_err()
        );
    }
    assert_eq!(
        compact_json(r#" { "large": 1e9999, "text": "<>&" } "#).as_deref(),
        Some(r#"{"large":1e9999,"text":"<>&"}"#)
    );
    assert_eq!(compact_json("bad"), None);
}

#[tokio::test]
async fn enforces_the_limit_across_data_frames_and_reports_body_errors() {
    use http_body_util::StreamBody;
    use hyper::body::Frame;
    use std::io;

    let chunks = || {
        [
            Ok::<_, io::Error>(Frame::data(Bytes::from_static(b"[1,"))),
            Ok(Frame::trailers(hyper::HeaderMap::new())),
            Ok(Frame::data(Bytes::from_static(b"2]"))),
        ]
    };
    let request = || Request::new(StreamBody::new(futures_util::stream::iter(chunks())));
    assert_eq!(read_body(&mut request(), 5).await, Ok(b"[1,2]".to_vec()));
    assert_eq!(read_body(&mut request(), 4).await, Err(413));
    assert_eq!(
        read_json_body::<Vec<u8>>(&mut request(), 5).await,
        Ok(vec![1, 2])
    );
    assert_eq!(read_json_body::<Vec<u8>>(&mut request(), 4).await, Err(()));
    let mut empty = Request::new(Full::new(Bytes::new()));
    assert_eq!(read_body(&mut empty, 0).await, Ok(vec![]));
    let mut empty = Request::new(Full::new(Bytes::new()));
    assert_eq!(read_json_body::<Value>(&mut empty, 0).await, Err(()));
    let interrupted = || {
        let broken = [
            Ok(Frame::data(Bytes::from_static(b"42"))),
            Err(io::Error::other("test transport failure")),
        ];
        Request::new(StreamBody::new(futures_util::stream::iter(broken)))
    };
    assert_eq!(read_body(&mut interrupted(), 2).await, Err(400));
    assert_eq!(read_body(&mut interrupted(), 1).await, Err(413));
    assert_eq!(read_json_body::<u8>(&mut interrupted(), 2).await, Err(()));
}

#[tokio::test]
async fn requests_reject_trailing_data_and_wrong_types() {
    for raw in [b" {\"x\":1} !bad".as_slice(), b"{}{}", b"null true"] {
        let mut request = Request::new(Full::new(Bytes::copy_from_slice(raw)));
        assert_eq!(
            read_json_body::<Value>(&mut request, raw.len()).await,
            Err(())
        );
    }
    for raw in [b"".as_slice(), b"{}", b"42", b"[]"] {
        let mut request = Request::new(Full::new(Bytes::copy_from_slice(raw)));
        assert_eq!(
            read_json_body::<String>(&mut request, raw.len()).await,
            Err(())
        );
    }
}

#[test]
fn ordered_fields_require_exact_names_non_null_scalars_and_unique_members() {
    use setjoin_http_wire::input::{number_field, text_field, Fields};
    let fields: Fields = serde_json::from_str(
        r#"{"key":"one","Key":"two","KEY":"three","uſage":4,"usage":1,"empty":null}"#,
    )
    .unwrap();
    assert_eq!(text_field(&fields, "key").unwrap(), "one");
    assert_eq!(number_field(&fields, "usage").unwrap(), 1);
    assert!(number_field(&fields, "key").is_err());
    assert!(text_field(&fields, "empty").is_err());
    assert!(serde_json::from_str::<Fields>("null").is_err());
    assert!(serde_json::from_str::<Fields>(r#"{"key":1,"key":2}"#).is_err());
}

#[tokio::test]
async fn capped_readers_distinguish_a_valid_prefix_from_an_oversized_document() {
    use setjoin_http_wire::input::{header_text, read_capped};
    let make = || {
        Request::builder()
            .header("X-Operation", "  42  ")
            .body(Full::new(Bytes::from_static(b"{}extra")))
            .unwrap()
    };
    let mut request = make();
    assert_eq!(header_text(&request, "x-operation"), "  42  ");
    assert!(header_text(&request, "missing").is_empty());
    assert_eq!(
        read_capped(&mut request, 2).await.unwrap(),
        (b"{}".to_vec(), true)
    );
    assert_eq!(
        read_capped(&mut make(), 7).await.unwrap(),
        (b"{}extra".to_vec(), false)
    );
    assert!(read_json_body::<Value>(&mut make(), 2).await.is_err());
}

#[cfg(feature = "multipart")]
#[tokio::test]
async fn multipart_checks_boundary_and_transport_limit_before_returning_fields() {
    use setjoin_http_wire::input::read_multipart;
    let data = b"--a\r\nContent-Disposition: form-data; name=\"label\"\r\n\r\nhello\r\n--a--\r\n";
    let make = || {
        Request::builder()
            .header("content-type", "multipart/form-data; boundary=a")
            .body(Full::new(Bytes::from_static(data)))
            .unwrap()
    };
    assert!(read_multipart(&mut make(), data.len() - 1).await.is_err());
    let mut missing_boundary = Request::new(Full::new(Bytes::from_static(data)));
    assert!(read_multipart(&mut missing_boundary, data.len())
        .await
        .is_err());
    let mut form = read_multipart(&mut make(), data.len()).await.unwrap();
    let field = form.next_field().await.unwrap().unwrap();
    assert_eq!(field.name(), Some("label"));
    assert_eq!(field.bytes().await.unwrap(), "hello");
}

#[cfg(feature = "multipart")]
#[tokio::test]
async fn multipart_requires_one_content_type_and_a_valid_mime_boundary() {
    use setjoin_http_wire::input::read_multipart;

    let request = |boundary: &str| {
        let data = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--{boundary}--\r\n"
        );
        Request::builder()
            .header(
                "content-type",
                format!("multipart/form-data; boundary=\"{boundary}\""),
            )
            .body(Full::new(Bytes::from(data)))
            .unwrap()
    };
    let mut duplicate = request("a");
    duplicate.headers_mut().append(
        "content-type",
        "multipart/form-data; boundary=b".parse().unwrap(),
    );
    assert!(read_multipart(&mut duplicate, 512).await.is_err());

    let limit = format!("a {}", "b".repeat(68));
    for invalid in ["", "a ", "a@b", &format!("{limit}b")] {
        assert!(read_multipart(&mut request(invalid), 512).await.is_err());
    }
    let mut form = read_multipart(&mut request(&limit), 512).await.unwrap();
    let field = form.next_field().await.unwrap().unwrap();
    assert_eq!(field.bytes().await.unwrap(), "x");
}

#[cfg(feature = "multipart")]
#[tokio::test]
async fn multipart_requires_a_complete_transport_even_after_the_last_boundary() {
    use http_body_util::StreamBody;
    use hyper::body::Frame;
    use setjoin_http_wire::input::read_multipart;
    use std::io;

    let data = b"--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a\"\r\n\r\nabc\r\n--x--\r\n";
    let request = |last: Result<Frame<Bytes>, io::Error>| {
        let frames = [Ok(Frame::data(Bytes::from_static(data))), last];
        Request::builder()
            .header("content-type", "multipart/form-data; boundary=x")
            .body(StreamBody::new(futures_util::stream::iter(frames)))
            .unwrap()
    };
    let mut broken = request(Err(io::Error::other("transport failed")));
    assert!(read_multipart(&mut broken, data.len()).await.is_err());
    let mut extra = request(Ok(Frame::data(Bytes::from_static(b" "))));
    assert!(read_multipart(&mut extra, data.len()).await.is_err());
    let mut trailers = request(Ok(Frame::trailers(hyper::HeaderMap::new())));
    let mut form = read_multipart(&mut trailers, data.len()).await.unwrap();
    let file = form.next_field().await.unwrap().unwrap();
    assert_eq!(file.file_name(), Some("a"));
    assert_eq!(file.bytes().await.unwrap(), "abc");
    assert!(form.next_field().await.unwrap().is_none());
}

#[tokio::test]
async fn named_fields_reject_positional_arrays_even_when_the_value_types_match() {
    use setjoin_http_wire::input::{read_json_object, Object};

    #[derive(serde::Deserialize)]
    struct Command {
        enabled: bool,
    }

    for invalid in ["[true]", "null", "{}", r#"{"enabled":null}"#] {
        let mut req = Request::new(Full::new(Bytes::from_static(invalid.as_bytes())));
        assert!(read_json_object::<Command>(&mut req, 64).await.is_err());
    }
    let mut req = Request::new(Full::new(Bytes::from_static(br#"{"enabled":true}"#)));
    let command: Command = read_json_object(&mut req, 64).await.expect("named fields");
    assert!(command.enabled);

    let mut req = Request::new(Full::new(Bytes::from_static(
        br#"[{"enabled":true},[false]]"#,
    )));
    assert!(read_json_body::<Vec<Object<Command>>>(&mut req, 64)
        .await
        .is_err());
}
