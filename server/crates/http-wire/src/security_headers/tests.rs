use super::*;

const CURRENT: Scope = Scope {
    tenant_id: 11,
    owner_id: 22,
    generation: 33,
};
const POLICY: Policy<'static> = Policy {
    scope: CURRENT,
    origin: "https://mail.example",
};

fn cookie() -> HostCookie<'static> {
    HostCookie {
        scope: CURRENT,
        name: "__Host-sample",
        value: "example.A_b-0~",
        domain: None,
    }
}

fn request() -> Request<()> {
    Request::builder()
        .header(HOST, "mail.example")
        .header(ORIGIN, POLICY.origin)
        .body(())
        .unwrap()
}

fn guard(req: &Request<()>) -> Result<HeaderMap, Error> {
    guarded_headers(POLICY, CURRENT, "https", req, None)
}

#[test]
fn returns_the_listener_policy_with_one_sensitive_host_cookie() {
    let req = request();
    let mut fields = guarded_headers(POLICY, CURRENT, "https", &req, Some(cookie())).unwrap();
    assert_eq!(fields.get_all(SET_COOKIE).iter().count(), 1);
    assert!(fields[SET_COOKIE].is_sensitive());
    assert_eq!(
        fields[SET_COOKIE],
        "__Host-sample=example.A_b-0~; Path=/; Secure; HttpOnly; SameSite=Strict"
    );
    assert_eq!(fields["x-content-type-options"], "nosniff");
    assert_eq!(fields["x-frame-options"], "DENY");
    let csp = fields["content-security-policy"].to_str().unwrap();
    assert!(csp.split(';').any(|d| d.trim() == "frame-ancestors 'none'"));
    fields.remove(SET_COOKIE);
    assert_eq!(fields, guard(&req).unwrap());
}

#[test]
fn reject_weakened_or_duplicate_listener_headers() {
    const CSP: &str = "content-security-policy";
    const NOSNIFF: &str = "x-content-type-options";
    let fields = guard(&request()).unwrap();
    for key in [CSP, NOSNIFF] {
        let mut changed = fields.clone();
        changed.remove(key);
        assert!(!strict_headers(&changed));
        changed.insert(key, fields[key].clone());
        changed.append(key, fields[key].clone());
        assert!(!strict_headers(&changed));
    }
    for csp in [
        "frame-src 'none'",
        "frame-ancestors *",
        "frame-ancestors 'self'",
        "frame-ancestors 'none' https://other.example",
        "FRAME-ANCESTORS *; frame-ancestors 'none'",
        "frame-ancestors 'none'; frame-ancestors *",
        "default-src 'self', frame-ancestors *; frame-ancestors 'none'",
    ] {
        let mut changed = fields.clone();
        changed.insert(CSP, HeaderValue::from_static(csp));
        assert!(!strict_headers(&changed));
    }
    let mut changed = fields;
    changed.insert(NOSNIFF, HeaderValue::from_static("nosniff, other"));
    assert!(!strict_headers(&changed));
}

#[test]
fn debug_omits_identity_origin_and_cookie_material() {
    let fields = guarded_headers(POLICY, CURRENT, "https", &request(), Some(cookie())).unwrap();
    let debug = format!("{CURRENT:?} {POLICY:?} {:?}", cookie());
    for private in [
        "11",
        "22",
        "33",
        POLICY.origin,
        cookie().name,
        cookie().value,
    ] {
        assert!(!debug.contains(private));
    }
    assert!(!format!("{fields:?}").contains(cookie().value));
}

#[test]
fn scopes_must_be_positive_even_if_all_sources_agree() {
    for bad in [i64::MIN, -1, 0] {
        for scope in [
            Scope {
                tenant_id: bad,
                ..CURRENT
            },
            Scope {
                owner_id: bad,
                ..CURRENT
            },
            Scope {
                generation: bad,
                ..CURRENT
            },
        ] {
            let policy = Policy { scope, ..POLICY };
            let scoped = HostCookie { scope, ..cookie() };
            assert_eq!(
                guarded_headers(policy, scope, "https", &request(), Some(scoped)).err(),
                Some(Error::AccessDenied)
            );
        }
    }
}

#[test]
fn live_scope_binds_both_policy_and_issuer() {
    for scope in [
        Scope {
            tenant_id: 12,
            ..CURRENT
        },
        Scope {
            owner_id: 23,
            ..CURRENT
        },
        Scope {
            generation: 32,
            ..CURRENT
        },
        Scope {
            generation: 34,
            ..CURRENT
        },
    ] {
        let req = request();
        let policy = Policy { scope, ..POLICY };
        let scoped = HostCookie { scope, ..cookie() };
        assert_eq!(
            guarded_headers(policy, CURRENT, "https", &req, None).err(),
            Some(Error::AccessDenied)
        );
        assert_eq!(
            guarded_headers(POLICY, CURRENT, "https", &req, Some(scoped)).err(),
            Some(Error::AccessDenied)
        );
    }
}

#[test]
fn referer_can_stand_alone_or_confirm_the_origin() {
    let mut req = request();
    req.headers_mut()
        .insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    req.headers_mut()
        .insert(ORIGIN, HeaderValue::from_static("HTTPS://MAIL.example:443"));
    req.headers_mut().insert(
        REFERER,
        HeaderValue::from_static("https://mail.example/a%20b?q=x+y"),
    );
    assert!(guard(&req).is_ok());
    req.headers_mut().remove(ORIGIN);
    assert!(guard(&req).is_ok());
    req.headers_mut().remove(REFERER);
    assert_eq!(guard(&req).err(), Some(Error::InvalidOrigin));
}

#[test]
fn no_fallback_from_a_bad_field_or_ambiguous_evidence() {
    for bad in [
        "",
        "null",
        "*",
        "//mail.example",
        "http://mail.example",
        "https://mail.example:8443",
        "https://mail.example.evil.example",
        "https://other.mail.example",
        "https://mail.example@other.example",
        "https://other.example@mail.example",
        "https://mail.example.",
        "https://mail%2eexample",
        " https://mail.example",
        "https://mail.example\t",
        "https://mail.example https://mail.example",
        "https://mail.example,https://mail.example",
        "https://mail.example#fragment",
    ] {
        for name in [ORIGIN, REFERER] {
            let mut req = request();
            req.headers_mut()
                .insert(REFERER, HeaderValue::from_static(POLICY.origin));
            req.headers_mut()
                .insert(name, HeaderValue::from_bytes(bad.as_bytes()).unwrap());
            assert_eq!(guard(&req).err(), Some(Error::InvalidOrigin));
        }
    }
    for name in ["host", "origin", "referer", "sec-fetch-site"] {
        let mut req = request();
        req.headers_mut()
            .insert(REFERER, HeaderValue::from_static(POLICY.origin));
        req.headers_mut()
            .insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        let duplicate = req.headers()[name].clone();
        req.headers_mut().append(name, duplicate);
        assert_eq!(guard(&req).err(), Some(Error::InvalidOrigin));
        req.headers_mut()
            .insert(name, HeaderValue::from_bytes(b"\xff").unwrap());
        assert_eq!(guard(&req).err(), Some(Error::InvalidOrigin));
    }
}

#[test]
fn only_referer_may_have_a_valid_path_or_query() {
    let mut req = request();
    for suffix in ["/", "/index", "?q=a", "/path?x=y"] {
        let value = HeaderValue::from_str(&format!("{}{suffix}", POLICY.origin)).unwrap();
        req.headers_mut().insert(ORIGIN, value);
        assert_eq!(guard(&req).err(), Some(Error::InvalidOrigin));
    }
    req.headers_mut().remove(ORIGIN);
    for suffix in [
        "/x#fragment",
        "/a b",
        "/a\\b",
        "/x,https://other.example",
        "/%",
        "/%ff",
        "/%0d%0a",
        "/%5C",
        "/?q=%00",
    ] {
        let value = HeaderValue::from_str(&format!("{}{suffix}", POLICY.origin)).unwrap();
        req.headers_mut().insert(REFERER, value);
        assert_eq!(guard(&req).err(), Some(Error::InvalidOrigin));
    }
}

#[test]
fn never_trust_forwarding_fields_or_conflicting_targets() {
    let mut req = request();
    for scheme in ["", "http", "https,http", "https\r\n"] {
        assert_eq!(
            guarded_headers(POLICY, CURRENT, scheme, &req, None).err(),
            Some(Error::InvalidOrigin)
        );
    }
    req.headers_mut()
        .insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
    assert_eq!(guard(&req).err(), Some(Error::InvalidOrigin));
    req.headers_mut().remove("sec-fetch-site");
    req.headers_mut()
        .insert("x-forwarded-host", HeaderValue::from_static("mail.example"));
    req.headers_mut().remove(HOST);
    assert_eq!(guard(&req).err(), Some(Error::InvalidOrigin));
    *req.uri_mut() = "https://mail.example:443/path".parse().unwrap();
    assert!(guard(&req).is_ok());
    req.headers_mut()
        .insert(HOST, HeaderValue::from_static("other.example"));
    assert_eq!(guard(&req).err(), Some(Error::InvalidOrigin));
    req.headers_mut()
        .insert(HOST, HeaderValue::from_static("mail.example"));
    for target in ["https://other.example/", "http://mail.example/"] {
        *req.uri_mut() = target.parse().unwrap();
        assert_eq!(guard(&req).err(), Some(Error::InvalidOrigin));
    }
}

#[test]
fn reject_invalid_configuration_before_comparing_request_fields() {
    for origin in [
        "",
        "http://mail.example",
        "https://",
        "https://*.example",
        "https://mail..example",
        "https://-mail.example",
        "https://mail.example/",
        "https://mail.example:",
        "https://mail.example:0",
        "https://mail.example:+443",
        "https://mail.example:0443",
        "https://mail.example:65536",
        "https://mail.example:443:443",
        "https://mail.example\r\nX-Extra: x",
    ] {
        let policy = Policy { origin, ..POLICY };
        assert_eq!(
            guarded_headers(policy, CURRENT, "https", &request(), None).err(),
            Some(Error::InvalidPolicy)
        );
    }
}

#[test]
fn dns_port_and_referer_limits_are_inclusive() {
    let label = "a".repeat(63);
    let host = format!("{label}.{label}.{label}.{}", "b".repeat(61));
    assert_eq!(host.len(), 253);
    for port in [1, 65535] {
        let target = format!("{host}:{port}");
        let origin = format!("https://{target}");
        let policy = Policy {
            origin: &origin,
            ..POLICY
        };
        let mut req = Request::builder()
            .header(HOST, target.as_str())
            .body(())
            .unwrap();
        let mut source = format!(
            "{origin}/{}",
            "x".repeat(MAX_REFERER_BYTES - origin.len() - 1)
        );
        req.headers_mut()
            .insert(REFERER, HeaderValue::from_str(&source).unwrap());
        assert!(guarded_headers(policy, CURRENT, "https", &req, None).is_ok());
        source.push('x');
        req.headers_mut()
            .insert(REFERER, HeaderValue::from_str(&source).unwrap());
        assert_eq!(
            guarded_headers(policy, CURRENT, "https", &req, None).err(),
            Some(Error::InvalidOrigin)
        );
    }
    assert!(origin(&format!("https://{host}b")).is_none());
    assert!(origin(&format!("https://{label}a.example")).is_none());
}

fn rejects_cookie(input: HostCookie<'_>) {
    assert_eq!(
        guarded_headers(POLICY, CURRENT, "https", &request(), Some(input)).err(),
        Some(Error::InvalidCookie)
    );
}

#[test]
fn reject_all_domains_and_attribute_injection() {
    for domain in [
        "",
        "*",
        "*.example",
        ".example",
        "mail.example",
        "example\r\n",
    ] {
        rejects_cookie(HostCookie {
            domain: Some(domain),
            ..cookie()
        });
    }
    for name in [
        "",
        "sample",
        "__host-sample",
        "__Host-",
        "__Host-a=b",
        "__Host-a; Secure",
    ] {
        rejects_cookie(HostCookie { name, ..cookie() });
    }
    for value in [
        "",
        "a;b",
        "a; Domain=*.example",
        "a\r\nX-Extra: x",
        "a,b",
        "a b",
        "\"a\"",
        "é",
    ] {
        rejects_cookie(HostCookie { value, ..cookie() });
    }
}

#[test]
fn every_ascii_control_is_denied_in_dynamic_fields() {
    for byte in (0..=31u8).chain([127]) {
        let control = char::from(byte);
        let name = format!("__Host-a{control}b");
        let value = format!("a{control}b");
        rejects_cookie(HostCookie {
            name: &name,
            ..cookie()
        });
        rejects_cookie(HostCookie {
            value: &value,
            ..cookie()
        });
        assert!(origin(&format!("{}{control}", POLICY.origin)).is_none());
        assert!(referer_origin(&format!("{}/a{control}b", POLICY.origin)).is_none());
    }
}

#[test]
fn cookie_limit_counts_name_separator_and_attributes() {
    let mut value = "x".repeat(MAX_COOKIE_BYTES - cookie().name.len() - 1 - ATTRIBUTES.len());
    let input = HostCookie {
        value: &value,
        ..cookie()
    };
    let fields = guarded_headers(POLICY, CURRENT, "https", &request(), Some(input)).unwrap();
    assert_eq!(fields[SET_COOKIE].as_bytes().len(), MAX_COOKIE_BYTES);
    value.push('x');
    rejects_cookie(HostCookie {
        value: &value,
        ..cookie()
    });
}
