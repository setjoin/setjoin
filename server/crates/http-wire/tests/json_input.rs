use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use serde_json::Value;
use setjoin_http_wire::input::{compact_json, read_json_body};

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
    assert_eq!(
        read_json_body::<Vec<u8>>(&mut request(), 5).await,
        Ok(vec![1, 2])
    );
    assert_eq!(read_json_body::<Vec<u8>>(&mut request(), 4).await, Err(()));
    let mut empty = Request::new(Full::new(Bytes::new()));
    assert_eq!(read_json_body::<Value>(&mut empty, 0).await, Err(()));
    let broken = [
        Ok(Frame::data(Bytes::from_static(b"42"))),
        Err(io::Error::other("test transport failure")),
    ];
    let mut interrupted = Request::new(StreamBody::new(futures_util::stream::iter(broken)));
    assert_eq!(read_json_body::<u8>(&mut interrupted, 2).await, Err(()));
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
