//! Observe the complete HTTP exchange before inspecting the domain payload.
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::Response;
use serde_json::{json, Value};
use setjoin_conformance::check;

type Error = Box<dyn std::error::Error + Send + Sync>;

/// Consume the full body and keep repeated Set-Cookie headers in order. Count
/// actual bytes, including any trailing newline, before decoding the content.
pub async fn receive(
    resp: Response<Incoming>,
    method: &str,
) -> Result<(u16, Value, String), Error> {
    let (head, incoming) = resp.into_parts();
    let status = head.status.as_u16();
    let bytes = incoming.collect().await?.to_bytes();
    let headers = &head.headers;
    check::header(headers, "x-operation-id", None)?;
    let date = headers.get("date").ok_or("no HTTP date")?.to_str()?;
    check::header(headers, "date", Some(date))?;
    jiff::fmt::rfc2822::parse(date)?;
    let mut values = serde_json::Map::new();
    // The public gateway can answer CSRF failures before the request reaches
    // auth. Validate its complete security policy and the echoed request ID.
    let outer = headers
        .get("x-request-id")
        .is_some_and(|v| v == "auth-contract");
    if outer {
        check::api_headers(headers, "auth-contract", &[])?;
        values.insert("x-request-id".to_owned(), json!("auth-contract"));
    }
    if method == "HEAD" || matches!(status, 204 | 304) {
        if !bytes.is_empty() {
            return Err("unexpected HTTP body".into());
        }
        check::header(headers, "transfer-encoding", None)?;
        if method == "HEAD" {
            if let Some(length) = headers.get("content-length") {
                let length = length.to_str()?;
                length.parse::<usize>()?;
                check::header(headers, "content-length", Some(length))?;
                values.insert("content-length".to_owned(), json!(length));
            }
        } else {
            check::header(headers, "content-length", None)?;
        }
    } else if headers.contains_key("transfer-encoding") {
        check::header(headers, "transfer-encoding", Some("chunked"))?;
        check::header(headers, "content-length", None)?;
    } else {
        check::header(headers, "content-length", Some(&bytes.len().to_string()))?;
    }
    for name in headers.keys().map(|name| name.as_str()) {
        if outer && name != "content-type" && name != "cache-control" {
            continue;
        }
        let value = match name {
            "date" | "content-length" | "transfer-encoding" => continue,
            "set-cookie" => json!(headers
                .get_all(name)
                .iter()
                .map(|v| v.to_str())
                .collect::<Result<Vec<_>, _>>()?),
            _ => {
                let s = headers[name].to_str()?;
                check::header(headers, name, Some(s))?;
                json!(s)
            }
        };
        values.insert(name.to_owned(), value);
    }
    Ok((
        status,
        Value::Object(values),
        String::from_utf8(bytes.to_vec())?,
    ))
}

pub fn csrf(public: bool) -> (Value, Value) {
    let mut headers = json!({"content-type":"application/problem+json"});
    if public {
        headers["cache-control"] = json!("no-store");
        headers["x-request-id"] = json!("auth-contract");
    }
    let mut problem = check::problem(403, "", "CSRF validation failed");
    problem["title"] = json!("csrf_failed");
    (headers, problem)
}

pub fn digest(token: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(token.as_bytes()))
}

/// Bound persisted times to the actual request window. PostgreSQL emits
/// explicit offsets for timestamptz in its JSON projection.
pub fn timestamp(field: &Value, started: i64) -> Result<jiff::Timestamp, Error> {
    let value = field
        .as_str()
        .ok_or("expected timestamp")?
        .parse::<jiff::Timestamp>()?;
    if !(started..=jiff::Timestamp::now().as_second()).contains(&value.as_second()) {
        return Err("timestamp outside request interval".into());
    }
    Ok(value)
}

pub fn fresh_id(row: &Value, previous: Option<&Value>) -> Result<i64, Error> {
    let prior = previous.and_then(|p| p["id"].as_i64()).unwrap_or(0);
    row["id"]
        .as_i64()
        .filter(|&n| n > prior)
        .ok_or_else(|| "missing or out-of-order row".into())
}
