//! Calendar and Contacts require a fresh operation ID before starting a command.
use hyper::body::Body as _;
use hyper::HeaderMap;
use setjoin_calendar::http::{request_operation, RequestContext};
use std::{future::poll_fn, net::Ipv4Addr, pin::Pin};

#[tokio::test]
async fn a_failed_operation_id_is_an_unavailable_problem_with_request_correlation() {
    let mut headers = HeaderMap::new();
    headers.insert("x-request-id", "calendar-request".parse().unwrap());
    let context = RequestContext {
        scheme: "https",
        client_ip: Ipv4Addr::LOCALHOST.into(),
    };
    let mut response = request_operation(&headers, None, &context).unwrap_err();
    assert_eq!(response.status(), 503);
    assert_eq!(
        response.headers()["content-type"],
        "application/problem+json"
    );
    assert_eq!(response.headers()["x-request-id"], "calendar-request");
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert!(!response.headers().contains_key("x-operation-id"));
    let mut bytes = Vec::new();
    while let Some(frame) = poll_fn(|cx| Pin::new(response.body_mut()).poll_frame(cx)).await {
        bytes.extend_from_slice(&frame.unwrap().into_data().unwrap());
    }
    let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(problem["status"], 503);
    assert_eq!(problem["detail"], "service unavailable");
}

#[test]
fn a_fresh_operation_keeps_the_actual_id_and_uses_the_request_id_policy() {
    let context = RequestContext {
        scheme: "https",
        client_ip: Ipv4Addr::LOCALHOST.into(),
    };
    let original = [0x21; 16];
    let (operation, request_id) =
        request_operation(&HeaderMap::new(), Some(original), &context).unwrap();
    assert_eq!(operation, original);
    assert_eq!(request_id, "21212121-2121-4121-a121-212121212121");
}
