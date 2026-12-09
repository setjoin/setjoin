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
