//! The content byte plane. Authorization completes before a lazy storage stream.
#![forbid(unsafe_code)]
use super::*;
use crate::blob_store::S3Store;
use setjoin_authz::principals::{TxFactory, UserPrincipal};
pub(super) fn matches(r: &Request<Body>) -> bool {
    matches!(r.method().as_str(), "GET" | "HEAD")
        && [
            "/api/drive/versions/{id}/content",
            "/api/drive/export/{token}",
        ]
        .iter()
        .any(|p| crate::routes::path_score(p, r.uri().path()).is_some())
}
#[allow(clippy::too_many_arguments)]
pub(super) async fn serve(
    r: Request<Body>,
    path: &str,
    factory: TxFactory,
    user: UserPrincipal,
    store: Option<Arc<S3Store>>,
    operation: [u8; 16],
    c: RequestContext,
    id: String,
) -> Response<Body> {
    let consuming =
        crate::routes::path_score("/api/drive/export/{token}", r.uri().path()).is_some();
    let Some(store) = store else {
        return problem(503, "storage unavailable", None, &c, id);
    };
    let version = if consuming {
        use sha2::Digest;
        let token =
            setjoin_http_wire::query::path_text(r.uri().path().rsplit('/').next().unwrap_or(""));
        let hash = format!("{:x}", sha2::Sha256::digest(token.as_bytes()));
        let outcome = setjoin_drive::part_b::simple_write(
            &factory,
            &user,
            "consume_export",
            0,
            &json!({"tokenHash":hash}),
            operation,
        )
        .await;
        match outcome {
            setjoin_pg::CommandOutcome::Committed(v) => v["versionId"].as_i64().unwrap_or(0),
            setjoin_pg::CommandOutcome::Unknown { .. } => return unknown(&c, id),
            outcome => return super::b::command_response(outcome, 200, path, &c, id),
        }
    } else {
        let raw =
            setjoin_http_wire::query::path_text(r.uri().path().split('/').nth(4).unwrap_or(""));
        match raw.parse::<i64>() {
            Ok(v) => v,
            Err(_) => return problem(400, "invalid version id", Some(path), &c, id),
        }
    };
    let metadata = if consuming {
        setjoin_drive::part_b::content_metadata(&factory, &user, version).await
    } else {
        setjoin_drive::part_b::content(&factory, &user, version).await
    };
    let vm = match metadata {
        Ok(Some(v)) => v,
        Ok(None) | Err(_) if consuming => return problem(404, "content not found", None, &c, id),
        Ok(None) => return super::b::drive_problem(Some("BZ139"), None, path, &c, id),
        Err(e) => return super::b::reducer_problem(&e, path, &c, id),
    };
    if !consuming && vm["classification"] != "regular" {
        let mut response = problem(
            403,
            "secure/gxp original content requires a governed export grant",
            Some(path),
            &c,
            id,
        );
        let body = crate::problem::Problem::new(
            403,
            "secure/gxp original content requires a governed export grant",
        )
        .kind("https://setjoin.com/problems/drive/export-required")
        .instance(path)
        .body();
        crate::problem::set_body(&mut response, body);
        return response;
    }
    if !consuming && vm["auditReads"] == true {
        let outcome = setjoin_drive::part_b::audit_view(
            &factory,
            &user,
            vm["spaceId"].as_i64().unwrap_or(0),
            version,
            operation,
        )
        .await;
        if !matches!(outcome, setjoin_pg::CommandOutcome::Committed(_)) {
            return super::b::command_response(outcome, 200, path, &c, id);
        }
    }
    let size = vm["size"].as_i64().unwrap_or(0);
    let mut response = crate::jmap::reply::response(String::new(), c.identity.proto, id.clone());
    response.headers_mut().insert(
        "content-type",
        vm["contentType"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("application/octet-stream")
            .replace(['\r', '\n'], " ")
            .parse()
            .unwrap_or_else(|_| {
                hyper::header::HeaderValue::from_static("application/octet-stream")
            }),
    );
    if consuming {
        let name = setjoin_drive::part_b::export_name(&factory, &user, version).await;
        if let Ok(v) = format!(
            "attachment; filename={}",
            serde_json::to_string(&name).unwrap_or_else(|_| "\"\"".to_owned())
        )
        .parse()
        {
            response.headers_mut().insert("content-disposition", v);
        }
    } else {
        response.headers_mut().insert(
            "content-disposition",
            hyper::header::HeaderValue::from_static("inline"),
        );
        response.headers_mut().insert(
            "accept-ranges",
            hyper::header::HeaderValue::from_static("bytes"),
        );
        response.headers_mut().insert(
            "content-security-policy",
            hyper::header::HeaderValue::from_static("default-src 'none'; sandbox"),
        );
    }
    let (start, end, ranged) = if !consuming && r.headers().contains_key("range") {
        match single_range(r.headers(), size) {
            Some((start, end)) => {
                *response.status_mut() = hyper::StatusCode::PARTIAL_CONTENT;
                if let Ok(v) = format!("bytes {start}-{end}/{size}").parse() {
                    response.headers_mut().insert("content-range", v);
                }
                (start, end, true)
            }
            None => {
                let mut error = problem(416, "invalid or multipart Range", None, &c, id);
                for key in [
                    "content-disposition",
                    "accept-ranges",
                    "content-security-policy",
                ] {
                    if let Some(value) = response.headers().get(key).cloned() {
                        error.headers_mut().insert(key, value);
                    }
                }
                let value = crate::problem::Problem::new(416, "invalid or multipart Range").body();
                crate::problem::set_body(&mut error, value);
                return error;
            }
        }
    } else {
        (0, size - 1, false)
    };
    let length = if ranged { end - start + 1 } else { size };
    if let Ok(v) = length.to_string().parse() {
        response.headers_mut().insert("content-length", v);
    }
    let mut body = stream(store, &vm["manifest"], start, end, ranged);
    if r.method() == hyper::Method::HEAD {
        while let Some(frame) = body.frame().await {
            if frame.is_err() {
                break;
            }
        }
    } else {
        *response.body_mut() = body;
    }
    response
}
pub(super) fn single_range(
    headers: &hyper::HeaderMap,
    size: impl TryInto<i64>,
) -> Option<(i64, i64)> {
    let size = size.try_into().ok()?;
    let mut values = headers.get_all("range").iter();
    let raw = values.next()?.to_str().ok()?.strip_prefix("bytes=")?;
    if values.next().is_some() {
        return None;
    }
    let (a, b) = raw.split_once('-')?;
    if !a.bytes().chain(b.bytes()).all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let start = a.parse::<i64>().ok()?;
    if start >= size {
        return None;
    }
    let end = if b.is_empty() {
        size - 1
    } else {
        b.parse::<i64>().ok()?
    };
    if end < start {
        return None;
    }
    Some((start, end.min(size - 1)))
}
type Frames = std::pin::Pin<
    Box<
        dyn futures_util::Stream<Item = Result<hyper::body::Frame<bytes::Bytes>, crate::BoxError>>
            + Send,
    >,
>;
struct ContentBody(std::sync::Mutex<Frames>);
impl hyper::body::Body for ContentBody {
    type Data = bytes::Bytes;
    type Error = crate::BoxError;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        self.get_mut()
            .0
            .get_mut()
            .expect("exclusive body polling")
            .as_mut()
            .poll_next(cx)
    }
}
pub(super) fn stream(
    store: Arc<S3Store>,
    manifest: &Value,
    start: i64,
    end: i64,
    ranged: bool,
) -> Body {
    let first = start / (4 << 20);
    let last = end / (4 << 20);
    let chunks: Vec<(String, u64, Option<(u64, u64)>)> = manifest
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .filter_map(|(i, c)| {
            let i = i as i64;
            if i < first || i > last {
                return None;
            }
            let size = c["size"].as_i64().unwrap_or(0);
            let range = if ranged {
                Some((
                    if i == first {
                        (start % (4 << 20)) as u64
                    } else {
                        0
                    },
                    if i == last {
                        (end - i * (4 << 20)) as u64
                    } else {
                        size.saturating_sub(1) as u64
                    },
                ))
            } else {
                None
            };
            let size = range.map_or(size as u64, |(a, b)| b - a + 1);
            Some((c["key"].as_str().unwrap_or("").into(), size, range))
        })
        .collect();
    let frames = futures_util::stream::unfold(
        (store, chunks, 0usize, None::<Body>, false),
        |mut state| async move {
            loop {
                if state.4 {
                    return None;
                }
                if let Some(body) = state.3.as_mut() {
                    match body.frame().await {
                        Some(Ok(frame)) => return Some((Ok(frame), state)),
                        Some(Err(e)) => {
                            state.4 = true;
                            return Some((Err(e), state));
                        }
                        None => state.3 = None,
                    }
                } else {
                    let Some((key, size, range)) = state.1.get(state.2) else {
                        return None;
                    };
                    state.2 += 1;
                    match state.0.stream_blob(key, *size, *range).await {
                        Ok(body) => state.3 = Some(body),
                        Err(_) => {
                            state.4 = true;
                            return Some((Err("Drive content storage read failed".into()), state));
                        }
                    }
                }
            }
        },
    );
    crate::proxy::committed_body(ContentBody(std::sync::Mutex::new(Box::pin(frames))).boxed())
}

pub(super) fn frames<S>(frames: S) -> Body
where
    S: futures_util::Stream<Item = Result<hyper::body::Frame<bytes::Bytes>, crate::BoxError>>
        + Send
        + 'static,
{
    crate::proxy::committed_body(ContentBody(std::sync::Mutex::new(Box::pin(frames))).boxed())
}

#[cfg(test)]
mod tests {
    use super::single_range;
    use hyper::{header::HeaderValue, HeaderMap};

    #[test]
    fn content_and_preview_require_one_unsigned_byte_range() {
        let mut headers = HeaderMap::new();
        for raw in [
            "",
            "bytes=+1-2",
            "bytes=0-+2",
            "bytes=0--0",
            "bytes=0-1,2-3",
            "bytes=3-2",
            "bytes=4-",
        ] {
            headers.insert("range", HeaderValue::from_static(raw));
            assert_eq!(single_range(&headers, 4_i64), None, "{raw}");
        }
        headers.insert("range", HeaderValue::from_static("bytes=1-"));
        assert_eq!(single_range(&headers, 4_u64), Some((1, 3)));
        headers.append("range", HeaderValue::from_static("bytes=2-3"));
        assert_eq!(single_range(&headers, 4_u64), None);
        headers.insert("range", HeaderValue::from_static("bytes=0-9"));
        assert_eq!(single_range(&headers, 4_i64), Some((0, 3)));
    }
}
