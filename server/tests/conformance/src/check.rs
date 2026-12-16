//! Assertions on live responses and committed rows. Return errors so callers can
//! release fixtures before reporting a failed assertion.
use http::HeaderMap;
use serde_json::{json, Value};

/// Compare the complete JSON value. Report a path instead of printing potentially
/// sensitive message contents, access tokens or audit records.
pub fn same(label: &str, wanted: &Value, got: &Value) -> Result<(), String> {
    if wanted == got {
        return Ok(());
    }
    match (wanted, got) {
        (Value::Object(w), Value::Object(g)) => {
            for (key, value) in w {
                let field = g.get(key).ok_or_else(|| format!("{label} missing {key}"))?;
                same(&format!("{label}.{key}"), value, field)?;
            }
            Err(format!("{label} has unexpected fields"))
        }
        (Value::Array(w), Value::Array(g)) => {
            for (i, (a, b)) in w.iter().zip(g).enumerate() {
                same(&format!("{label}[{i}]"), a, b)?;
            }
            Err(format!(
                "{label} expected {} items, got {}",
                w.len(),
                g.len()
            ))
        }
        _ => Err(format!("{label} differs")),
    }
}

/// Select just one row from the pre-request state. Construct the expected state
/// from that independent copy and verify the complete post-request result.
pub fn row_mut<'a>(rows: &'a mut Value, key: &str, id: &Value) -> Result<&'a mut Value, String> {
    let mut matches = rows
        .as_array_mut()
        .ok_or("expected rows")?
        .iter_mut()
        .filter(|r| r.get(key) == Some(id));
    let row = matches
        .next()
        .ok_or_else(|| format!("missing row by {key}"))?;
    if matches.next().is_some() {
        return Err(format!("multiple rows by {key}"));
    }
    Ok(row)
}

/// Require one exact value, or complete absence. Repeated fields are never
/// collapsed to a map's first or last value.
pub fn header(headers: &HeaderMap, name: &str, expected: Option<&str>) -> Result<(), String> {
    let mut values = headers.get_all(name).iter();
    if values.next().map(|v| v.as_bytes()) != expected.map(str::as_bytes) || values.next().is_some()
    {
        return Err(format!("unexpected or repeated {name}"));
    }
    Ok(())
}

/// For complete responses with a known body length. Streaming and HEAD have
/// their own framing rules and use the individual header assertions.
pub fn reply(
    status: u16,
    headers: &HeaderMap,
    bytes: &[u8],
    expected: u16,
    media: Option<&str>,
) -> Result<(), String> {
    if status != expected {
        return Err(format!("expected HTTP {expected}, got {status}"));
    }
    header(headers, "content-type", media)?;
    header(headers, "transfer-encoding", None)?;
    if matches!(expected, 204 | 304) {
        if !bytes.is_empty() {
            return Err(format!("unexpected body for HTTP {expected}"));
        }
        header(headers, "content-length", None)?;
    } else {
        header(headers, "content-length", Some(&bytes.len().to_string()))?;
    }
    Ok(())
}

/// The private, same-origin API response profile. Account for every field,
/// including any route-specific fields supplied by the caller.
pub fn api_headers(
    headers: &HeaderMap,
    request_id: &str,
    extra: &[(&str, &str)],
) -> Result<(), String> {
    api_headers_with_cache(headers, request_id, "no-store", extra)
}

/// Event streams use no-cache while keeping the full API header contract.
/// Require exactly one cache instruction and the caller's request ID.
pub fn api_headers_with_cache(
    headers: &HeaderMap,
    request_id: &str,
    cache: &str,
    extra: &[(&str, &str)],
) -> Result<(), String> {
    const POLICY:&str="default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; \
        style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; font-src 'self'; \
        connect-src 'self' wss: https: http:; media-src 'self' blob: http://127.0.0.1:*; object-src 'self' blob:; \
        base-uri 'self'; form-action 'self'; frame-src 'self'; frame-ancestors 'none';";
    let fixed=[
        ("x-request-id", request_id),
        ("x-content-type-options","nosniff"),
        ("x-frame-options","DENY"),
        ("referrer-policy","strict-origin-when-cross-origin"),
        ("cross-origin-opener-policy","same-origin"),
        ("permissions-policy","camera=(self), microphone=(self), autoplay=(self), geolocation=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=()"),
        ("content-security-policy",POLICY),
        ("cache-control",cache)
    ];
    for &(key, value) in fixed.iter().chain(extra) {
        header(headers, key, Some(value))?;
    }
    let date = headers
        .get("date")
        .and_then(|v| v.to_str().ok())
        .ok_or("missing date")?;
    httpdate::parse_http_date(date).map_err(|_| "invalid date")?;
    header(headers, "date", Some(date))?;
    for key in headers.keys().map(|k| k.as_str()) {
        if !matches!(key, "content-length" | "content-type" | "date")
            && !fixed.iter().chain(extra).any(|(k, _)| *k == key)
        {
            return Err(format!("unexpected API header {key}"));
        }
    }
    Ok(())
}

pub fn problem(status: u16, path: &str, detail: &str) -> Value {
    let title = http::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .expect("known problem status");
    json!({"type":"about:blank","title":title,"status":status,"detail":detail,"instance":path})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_order_is_free_but_missing_null_and_list_order_are_distinct() {
        let wanted = json!({"a": null, "b":[1,2]});
        same("response", &wanted, &json!({"b":[1,2],"a":null})).unwrap();
        for bad in [
            json!({"b":[1,2]}),
            json!({"a":null,"b":[2,1]}),
            json!({"a":null,"b":[1,2],"c":null}),
            json!({"a":"","b":[1,2]}),
            json!({"a":null,"b":[1,2,2]}),
        ] {
            assert!(same("response", &wanted, &bad).is_err());
        }
    }

    #[test]
    fn scoped_state_includes_other_rows_and_unmodified_columns() {
        let before = json!([{"id":11,"n":7,"v":1},{"id":22,"n":7,"v":1}]);
        let mut wanted = before.clone();
        row_mut(&mut wanted, "id", &json!(11)).unwrap()["n"] = json!(8);
        for bad in [
            before,
            json!([{"id":11,"n":8,"v":1}]),
            json!([{"id":11,"n":8,"v":2},{"id":22,"n":7,"v":1}]),
            json!([{"id":11,"n":8,"v":1},{"id":22,"n":8,"v":1}]),
        ] {
            assert!(same("rows", &wanted, &bad).is_err());
        }
        assert!(row_mut(&mut wanted, "id", &json!(33)).is_err());
        assert!(row_mut(&mut json!([{"id":1},{"id":1}]), "id", &json!(1)).is_err());
        assert!(row_mut(&mut json!([{}]), "id", &Value::Null).is_err());
    }

    #[test]
    fn audit_and_event_count_actor_order_and_content_are_part_of_the_contract() {
        let wanted = json!([{"action":"disable","actor":11},{"action":"notify","actor":11}]);
        for bad in [
            json!([]),
            json!([{"action":"disable","actor":22},{"action":"notify","actor":11}]),
            json!([{"action":"notify","actor":11},{"action":"disable","actor":11}]),
        ] {
            assert!(same("audit", &wanted, &bad).is_err());
        }
    }

    #[test]
    fn status_media_framing_and_body_are_independent() {
        let bytes = b"{\"ok\":true}\n";
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/json".parse().unwrap());
        headers.insert("content-length", bytes.len().into());
        let check = |status, headers: &HeaderMap, bytes: &[u8]| {
            reply(status, headers, bytes, 200, Some("application/json"))
        };
        check(200, &headers, bytes).unwrap();
        assert!(check(201, &headers, bytes).is_err());
        assert!(check(200, &headers, &bytes[1..]).is_err());
        headers.append("content-type", "application/json".parse().unwrap());
        assert!(check(200, &headers, bytes).is_err());
        headers.insert("content-type", "application/problem+json".parse().unwrap());
        assert!(check(200, &headers, bytes).is_err());
        assert!(reply(204, &HeaderMap::new(), bytes, 204, None).is_err());
        assert!(reply(200, &HeaderMap::new(), bytes, 200, Some("application/json")).is_err());
    }
}
