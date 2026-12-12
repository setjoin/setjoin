use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use serde_json::Value;
use setjoin_http_wire::input::{fold, go_compact, go_json_text, read_json_body};

#[tokio::test]
async fn reads_a_bounded_json_request_and_preserves_go_string_decoding() {
    let wire = br#"{"field":"\ud800\ud83d\ude00\\udfff"}"#;
    let req = || Request::new(Full::new(Bytes::from_static(wire)));
    let expected = serde_json::json!({"field": "\u{fffd}😀\\udfff"});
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
    assert_eq!(go_json_text(b"\x22a\xc3\xc3\x22"), "\"a\u{fffd}\u{fffd}\"");
    assert_eq!(fold("MaſKÉ"), "maskÉ");
    assert_eq!(
        go_compact(r#" { "large": 1e9999, "text": "<>&" } "#).as_deref(),
        Some(r#"{"large":1e9999,"text":"\u003c\u003e\u0026"}"#)
    );
    assert_eq!(go_compact("bad"), None);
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
async fn first_value_ignores_trailing_syntax_after_reading_the_whole_bounded_body() {
    use http_body_util::StreamBody;
    use hyper::body::Frame;
    use setjoin_http_wire::input::read_first_json;
    use std::io;

    let raw = b" {\"x\":1} !bad";
    let request = || Request::new(Full::new(Bytes::from_static(raw)));
    assert_eq!(
        read_first_json::<Value>(&mut request(), raw.len()).await,
        Ok(serde_json::json!({"x":1}))
    );
    assert_eq!(
        read_json_body::<Value>(&mut request(), raw.len()).await,
        Err(())
    );
    assert_eq!(
        read_first_json::<Value>(&mut request(), raw.len() - 1).await,
        Err(())
    );
    for raw in [b"".as_slice(), b"{}", b"42", b"[]"] {
        let mut request = Request::new(Full::new(Bytes::copy_from_slice(raw)));
        assert_eq!(
            read_first_json::<String>(&mut request, raw.len()).await,
            Err(())
        );
    }
    let interrupted = [
        Ok(Frame::data(Bytes::from_static(b"{}"))),
        Err(io::Error::other("test transport failure")),
    ];
    let mut request = Request::new(StreamBody::new(futures_util::stream::iter(interrupted)));
    assert_eq!(read_first_json::<Value>(&mut request, 2).await, Err(()));
}

#[test]
fn ordered_fields_accept_null_and_repeated_go_folded_names() {
    use setjoin_http_wire::input::{number_field, text_field, Fields};
    let fields: Fields =
        serde_json::from_str(r#"{"Key":"one","key":null,"KEY":"two","uſage":4,"USAGE":null}"#)
            .unwrap();
    assert_eq!(text_field(&fields, "KEY").unwrap(), "two");
    assert_eq!(number_field(&fields, "USAGE").unwrap(), 4);
    assert!(number_field(&fields, "KEY").is_err());
    let empty: Fields = serde_json::from_str("null").unwrap();
    assert_eq!(text_field(&empty, "KEY").unwrap(), "");
    assert_eq!(number_field(&empty, "USAGE").unwrap(), 0);
}

#[tokio::test]
async fn capped_readers_distinguish_a_valid_prefix_from_an_oversized_document() {
    use setjoin_http_wire::input::{header_text, read_capped, read_prefix_json};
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
    assert_eq!(
        read_prefix_json::<Value>(&mut make(), 2).await.unwrap(),
        serde_json::json!({})
    );
    assert!(read_prefix_json::<Value>(&mut make(), 1).await.is_err());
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
