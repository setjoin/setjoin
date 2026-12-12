//! Expected HTTP responses for public documents, redirects and negotiated files.
use crate::common::{self, BoxError};
use hyper::HeaderMap;
use serde_json::Value;
use setjoin_conformance::check;

enum Payload {
    Binary(Vec<u8>),
    Json(Value),
    Head(Option<usize>),
}
pub struct Expected {
    status: u16,
    media: Option<String>,
    payload: Payload,
    cache: &'static str,
    extra: Vec<(&'static str, String)>,
}

impl Expected {
    pub fn bytes(status: u16, media: Option<&str>, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            media: media.map(str::to_owned),
            payload: Payload::Binary(bytes.into()),
            cache: "no-store",
            extra: Vec::new(),
        }
    }
    pub fn empty(status: u16) -> Self {
        Self::bytes(status, None, vec![])
    }
    pub fn json(status: u16, expected: Value) -> Self {
        let media = if status >= 400 {
            "application/problem+json"
        } else {
            "application/json"
        };
        Self::json_media(status, media, expected)
    }
    pub fn json_media(status: u16, media: &str, expected: Value) -> Self {
        Self {
            media: Some(media.into()),
            payload: Payload::Json(expected),
            ..Self::empty(status)
        }
    }
    /// Public health verdicts use application/json even for an aggregate 503.
    pub fn health(status: u16, verdict: &str) -> Self {
        Self {
            status,
            ..Self::json(200, serde_json::json!({"status":verdict}))
        }
    }
    pub fn problem(status: u16, detail: &str) -> Self {
        Self::json(status, check::problem(status, "", detail))
    }
    pub fn into_head(self) -> Self {
        let len = match &self.payload {
            Payload::Binary(bytes) => bytes.len(),
            Payload::Json(v) => serde_json::to_vec(v).expect("JSON").len() + 1,
            Payload::Head(_) => panic!("HEAD expectation already set"),
        };
        self.head((len > 0).then_some(len))
    }
    pub fn head(self, len: Option<usize>) -> Self {
        Self {
            payload: Payload::Head(len),
            ..self
        }
    }
    pub fn cache(self, cache: &'static str) -> Self {
        Self { cache, ..self }
    }
    pub fn with(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.extra.push((name, value.into()));
        self
    }
    pub fn verify(
        &self,
        id: &str,
        status: u16,
        h: &HeaderMap,
        body: &[u8],
    ) -> Result<(), BoxError> {
        if status != self.status {
            return Err(format!("expected HTTP {}, got {status}", self.status).into());
        }
        check::header(h, "content-type", self.media.as_deref())?;
        let extra: Vec<_> = self.extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let chunked = extra.iter().any(|(k, _)| *k == "transfer-encoding");
        let length = match &self.payload {
            Payload::Head(n) => {
                if !body.is_empty() {
                    return Err("HEAD returned bytes".into());
                }
                *n
            }
            Payload::Binary(bytes) => {
                if body != bytes.as_slice() {
                    return Err(format!(
                        "unexpected representation (expected {} bytes, got {})",
                        bytes.len(),
                        body.len()
                    )
                    .into());
                }
                (!matches!(self.status, 204 | 304) && !chunked).then_some(bytes.len())
            }
            Payload::Json(doc) => {
                let value = setjoin_http_wire::input::parse_json(body)?;
                check::same("JSON response", doc, &value)?;
                if self.media.as_deref() == Some("application/problem+json") {
                    common::problem_bytes::check(status, body)?;
                }
                (!chunked).then_some(body.len())
            }
        };
        check::header(
            h,
            "content-length",
            length.map(|n| n.to_string()).as_deref(),
        )?;
        check::api_headers_with_cache(h, id, self.cache, &extra)?;
        Ok(())
    }
}
