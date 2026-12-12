use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode};
use setjoin_http_wire::range::{parse_ranges, preconditions};

#[test]
fn parse_ranges_distinguishes_overlap_and_syntax() {
    assert_eq!(parse_ranges("bytes=0-3,8-", 10), Ok(vec![(0, 4), (8, 2)]));
    assert_eq!(parse_ranges("bytes=15-20", 10), Err(true));
    assert_eq!(parse_ranges("items=0-1", 10), Err(false));
}

#[test]
fn validators_precede_ranges_and_require_a_strong_if_range_match() {
    let mut request = Request::builder()
        .header("range", "bytes=3-")
        .header("if-match", "\"old\"")
        .header("if-none-match", "\"new\"")
        .body(Full::new(Bytes::new()).boxed())
        .unwrap();
    let response = || {
        Response::builder()
            .header("etag", "\"new\"")
            .header("content-length", "10")
            .body(Full::new(Bytes::from_static(b"0123456789")).boxed())
            .unwrap()
    };
    let mut out = response();
    assert!(preconditions(&request, &mut out).is_none());
    assert_eq!(out.status(), StatusCode::PRECONDITION_FAILED);
    assert!(!out.headers().contains_key("content-length"));

    request.headers_mut().remove("if-match");
    let mut out = response();
    assert!(preconditions(&request, &mut out).is_none());
    assert_eq!(out.status(), StatusCode::NOT_MODIFIED);
    assert!(!out.headers().contains_key("content-length"));

    request.headers_mut().remove("if-none-match");
    request
        .headers_mut()
        .insert("if-range", "W/\"new\"".parse().unwrap());
    assert_eq!(
        preconditions(&request, &mut response()).as_deref(),
        Some("")
    );
    request
        .headers_mut()
        .insert("if-range", "\"new\"".parse().unwrap());
    assert_eq!(
        preconditions(&request, &mut response()).as_deref(),
        Some("bytes=3-")
    );
}
