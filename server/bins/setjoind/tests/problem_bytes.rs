//! Problem Details wire checks shared by the live HTTP suites.
use crate::common::problem_bytes::check;
use serde_json::json;

#[test]
fn problem_fields_can_appear_in_any_order() {
    check(413, br#"{"status":413,"detail":"large input","instance":"/x","type":"about:blank","title":"Payload Too Large"}
"#).unwrap();
    check(409, br#"{"code":"BZ192","detail":"conflict","holderId":3,"instance":"/x","remediation":"r","retryable":false,"status":409,"title":"Conflict","type":"https://setjoin.com/problems/reducer/bz192"}
"#).unwrap();
}

#[test]
fn duplicate_unknown_and_trailing_data_fail() {
    for body in [
        r#"{"type":"about:blank","title":"Bad Request","status":400,"status":400,"detail":"d","instance":""}"#,
        r#"{"type":"about:blank","title":"Bad Request","status":400,"detail":"d","instance":"","unknown":null}"#,
        r#"{"type":"about:blank","title":"Bad Request","status":400,"detail":"d","instance":""} {}"#,
    ] {
        assert!(check(400, format!("{body}\n").as_bytes()).is_err());
    }
}

#[test]
fn wrong_status_title_or_extension_fails() {
    let template = json!({"status":413,"type":"about:blank","title":"Payload Too Large","instance":"/x","detail":"d"});
    for (key, value) in [
        ("status", json!(400)),
        ("title", json!("Request Entity Too Large")),
        ("retryable", json!("false")),
        ("code", json!(null)),
        ("holderId", json!("22")),
        ("invalid-params", json!([{"message":"bad"}])),
    ] {
        let mut body = template.clone();
        body[key] = value;
        assert!(check(413, format!("{body}\n").as_bytes()).is_err(), "{key}");
    }
    assert!(check(413, template.to_string().as_bytes()).is_err());
}

#[test]
fn requires_explicit_instance_and_detail() {
    for body in [
        r#"{"type":"about:blank","title":"Bad Request","status":400,"detail":"d"}"#,
        r#"{"type":"about:blank","title":"Bad Request","status":400,"instance":"/x"}"#,
    ] {
        assert!(check(400, format!("{body}\n").as_bytes()).is_err());
    }
}

#[test]
fn jmap_uses_its_protocol_projection() {
    let body = br#"{"type":"urn:ietf:params:jmap:error:notJSON","status":400}"#;
    check(400, body).unwrap();
    assert!(check(413, body).is_err());
    assert!(check(
        400,
        br#"{"type":"urn:ietf:params:jmap:error:","status":400}"#
    )
    .is_err());
    assert!(check(
        400,
        br#"{"type":"urn:ietf:params:jmap:error:notJSON","status":400,"detail":123}"#
    )
    .is_err());
}

#[test]
fn jmap_limit_names_the_applied_request_limit() {
    for name in [
        "maxCallsInRequest",
        "maxSizeRequest",
        "maxSizeMethodArguments",
    ] {
        let value = json!({"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":name});
        check(400, value.to_string().as_bytes()).unwrap();
    }
    for invalid in [
        json!({"type":"urn:ietf:params:jmap:error:limit","status":400}),
        json!({"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":false}),
        json!({"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"unadvertised"}),
        json!({"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"maxSizeRequest","other":null}),
        json!({"type":"urn:ietf:params:jmap:error:notRequest","status":400,"limit":"maxCallsInRequest"}),
    ] {
        assert!(check(400, invalid.to_string().as_bytes()).is_err());
    }
}

#[test]
fn runtime_remediation_and_binding_are_typed() {
    let mut body = json!({"type":"about:blank","title":"access_blocked","instance":"","detail":"d","remediation":"accept","status":403,"remediation_tou_id":1});
    check(403, format!("{body}\n").as_bytes()).unwrap();
    body["remediation_tou_id"] = json!(0);
    assert!(check(403, format!("{body}\n").as_bytes()).is_err());
    let mut body = json!({"type":"about:blank","title":"token_binding_failed","instance":"","detail":"d","status":401,"code":"dpop_admission"});
    check(401, format!("{body}\n").as_bytes()).unwrap();
    body["code"] = json!("other");
    assert!(check(401, format!("{body}\n").as_bytes()).is_err());
}
