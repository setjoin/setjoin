use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode};
use setjoin_http_wire::range::{parse_ranges, preconditions};

#[test]
fn parse_ranges_distinguishes_overlap_and_syntax() {
    assert_eq!(parse_ranges("bytes=0-3,8-", 10), Ok(vec![(0, 4), (8, 2)]));
    assert_eq!(parse_ranges("bytes=15-20", 10), Err(true));
    assert_eq!(parse_ranges("items=0-1", 10), Err(false));
    assert_eq!(parse_ranges("bytes=15-14", 10), Err(false));
    assert_eq!(parse_ranges("bytes=0-x", 0), Err(false));
    assert_eq!(
        parse_ranges("bytes=0-1,10-9223372036854775808", 10),
        Err(false)
    );
}

#[test]
fn byte_ranges_preserve_the_download_and_static_file_grammar() {
    // Frozen Go net/http ServeContent behavior. Pairs are (offset, length).
    // A disjoint set alone warrants Content-Range on a 416 response.
    for (header, size, expected) in [
        ("", 10, Ok(vec![])),
        (" \t", 10, Err(false)),
        (" bytes=0-1", 10, Err(false)),
        ("bytes=", 10, Ok(vec![])),
        ("bytes= ,\t, ", 10, Ok(vec![])),
        ("bytes=0-0", 10, Ok(vec![(0, 1)])),
        ("bytes= 2 \t- 5 ", 10, Ok(vec![(2, 4)])),
        ("bytes= \t- 3", 10, Ok(vec![(7, 3)])),
        ("bytes=7 - ", 10, Ok(vec![(7, 3)])),
        ("bytes=-12", 10, Ok(vec![(0, 10)])),
        ("bytes=-0", 10, Ok(vec![(10, 0)])),
        ("bytes=+2-+12", 10, Ok(vec![(2, 8)])),
        ("bytes=-+2", 10, Ok(vec![(8, 2)])),
        ("bytes=--1", 10, Err(false)),
        ("bytes=2--3", 10, Err(false)),
        ("bytes=5-4", 10, Err(false)),
        ("bytes=-", 10, Err(false)),
        ("bytes=1", 10, Err(false)),
        ("bytes=9223372036854775807-", 10, Err(true)),
        ("bytes=9223372036854775808-", 10, Err(false)),
        ("bytes=0-9223372036854775808", 10, Err(false)),
        ("bytes=-9223372036854775808", 10, Err(false)),
        ("bytes=0-", 0, Err(true)),
        ("bytes=-1", 0, Ok(vec![(0, 0)])),
        ("bytes=10-,11-12", 10, Err(true)),
        ("bytes=10-,0-2,,7-", 10, Ok(vec![(0, 3), (7, 3)])),
        ("bytes=1-3,2-4", 10, Ok(vec![(1, 3), (2, 3)])),
        ("bytes=1-3,2-x", 10, Err(false)),
    ] {
        assert_eq!(parse_ranges(header, size), expected, "{header:?} on {size}");
    }
}

#[test]
fn conditional_tags_require_complete_lists_across_header_lines() {
    let check = |name: &str, fields: &[&str]| {
        let mut request = Request::builder();
        for value in fields {
            request = request.header(name, *value);
        }
        let request = request.body(Full::new(Bytes::new()).boxed()).unwrap();
        let mut response = Response::builder()
            .header("etag", "\"a,b\"")
            .body(Full::new(Bytes::new()).boxed())
            .unwrap();
        let _ = preconditions(&request, &mut response);
        response.status()
    };
    assert_eq!(check("if-match", &[" * "]), StatusCode::OK);
    assert_eq!(check("if-match", &["\"old\"", "\"a,b\""]), StatusCode::OK);
    assert_eq!(
        check("if-none-match", &["\"old\"", "W/\"a,b\""]),
        StatusCode::NOT_MODIFIED
    );
    for invalid in [
        "",
        "*suffix",
        "*, \"a,b\"",
        "\"a,b\"extra",
        "\"old\"\"a,b\"",
        "\"a,b\", bad",
    ] {
        assert_eq!(
            check("if-match", &[invalid]),
            StatusCode::PRECONDITION_FAILED,
            "{invalid}"
        );
        assert_eq!(check("if-none-match", &[invalid]), StatusCode::OK);
    }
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
    request
        .headers_mut()
        .append("if-range", "\"old\"".parse().unwrap());
    assert_eq!(
        preconditions(&request, &mut response()).as_deref(),
        Some("")
    );
    for invalid in ["", "\"new\"suffix", "\"new\", \"old\""] {
        request
            .headers_mut()
            .insert("if-range", invalid.parse().unwrap());
        assert_eq!(
            preconditions(&request, &mut response()).as_deref(),
            Some(""),
            "{invalid:?}"
        );
    }
}
