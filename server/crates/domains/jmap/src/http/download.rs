use super::{discovery::problem, reply, JmapCommands};
use crate::ports::JmapScope;
use crate::{Body, RequestContext};
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use setjoin_http_wire::range::parse_ranges;

impl JmapCommands {
    pub(super) async fn download(
        &self,
        req: &Request<Body>,
        ctx: &RequestContext,
        auth: &JmapScope,
        authorized: &setjoin_authz::Authorized,
        id: &str,
    ) -> Response<Body> {
        let fail = || problem(404, "blobNotFound", "blob not found", ctx, id);
        let Some(services) = self.services.as_ref() else {
            return fail();
        };
        let tx = &self.tx_factory;
        let Ok(user) = tx
            .mint_user_from_authorized(authorized, &ctx.identity.client_ip.to_string())
            .await
        else {
            return fail();
        };
        let primary_mailbox = auth.mailbox_optional().map(|m| m.get());
        let Some(rest) = req.uri().path().get(15..) else {
            return fail();
        };
        let segments = rest.split('/').collect::<Vec<_>>();
        if segments.len() < 3 {
            return fail();
        }
        let account = setjoin_http_wire::query::path_text(segments[0]);
        let hash = setjoin_http_wire::query::path_text(segments[1]);
        // Owner-approved security fix 2026-11-05 (#478): ownership is decided before the blob
        // metadata is read, so a foreign hash and an unknown hash both answer 404 (frozen Go
        // answered 403 for a known foreign hash, an existence oracle).

        if !super::download_allowed(&services.worker, &user, &account, &hash)
            .await
            .unwrap_or(false)
        {
            return fail();
        }
        let Some((size, ct)) = crate::http_blob::metadata(tx, &user, &hash)
            .await
            .ok()
            .flatten()
        else {
            return fail();
        };
        let Some(store) = &services.store else {
            return fail();
        };
        if size < 0 || store.stat_size(&hash).await.ok().flatten() != Some(size as u64) {
            return fail();
        }
        let mut response = reply::response(String::new(), ctx.identity.proto, id.into());
        let attachment = url::form_urlencoded::parse(req.uri().query().unwrap_or("").as_bytes())
            .find(|(k, _)| k == "type")
            .is_some_and(|(_, v)| v == "application/octet-stream");
        let name = sanitize(setjoin_http_wire::query::unescape_percent(segments[2]));
        let mut disposition = if attachment {
            b"attachment; filename=\"".to_vec()
        } else {
            b"inline; filename=\"".to_vec()
        };
        disposition.extend_from_slice(&name);
        disposition.push(b'"');
        let h = response.headers_mut();
        h.insert(
            "content-type",
            ct.parse().unwrap_or_else(|_| {
                hyper::header::HeaderValue::from_static("application/octet-stream")
            }),
        );
        if let Ok(v) = size.to_string().parse() {
            h.insert("content-length", v);
        }
        if let Ok(value) = hyper::header::HeaderValue::from_bytes(&disposition) {
            h.insert("content-disposition", value);
        }
        if let Ok(v) = format!("\"{hash}\"").parse() {
            h.insert("etag", v);
        }
        h.insert(
            "accept-ranges",
            hyper::header::HeaderValue::from_static("bytes"),
        );
        h.insert(
            "content-security-policy",
            hyper::header::HeaderValue::from_static("default-src 'none'; sandbox"),
        );
        h.insert(
            "cache-control",
            hyper::header::HeaderValue::from_static(
                if account.parse::<i64>().ok() == primary_mailbox {
                    "private, max-age=31536000, immutable, no-transform"
                } else {
                    "private, no-store"
                },
            ),
        );
        let header = |name: &str| {
            req.headers()
                .get(name)
                .and_then(|h| h.to_str().ok())
                .unwrap_or("")
        };
        let etag = format!("\"{hash}\"");
        if !header("if-match").is_empty() && !etag_matches(header("if-match"), &etag, false) {
            *response.status_mut() = hyper::StatusCode::PRECONDITION_FAILED;
            response.headers_mut().insert(
                "cache-control",
                hyper::header::HeaderValue::from_static("no-store"),
            );
            response.headers_mut().remove("content-length");
            *response.body_mut() = full(String::new());
            return response;
        }
        if !header("if-none-match").is_empty() && etag_matches(header("if-none-match"), &etag, true)
        {
            *response.status_mut() = hyper::StatusCode::NOT_MODIFIED;
            for name in ["content-type", "content-length", "content-encoding"] {
                response.headers_mut().remove(name);
            }
            *response.body_mut() = full(String::new());
            return response;
        }
        let range = if !header("if-range").is_empty() && header("if-range") != etag {
            ""
        } else {
            header("range")
        };
        let total = size as u64;
        let mut ranges = match parse_ranges(range, total) {
            Ok(ranges) => ranges,
            Err(true) if total == 0 => Vec::new(),
            Err(overlap) => {
                if overlap {
                    if let Ok(v) = format!("bytes */{total}").parse() {
                        response.headers_mut().insert("content-range", v);
                    }
                }
                return range_error(
                    response,
                    if overlap {
                        "invalid range: failed to overlap\n"
                    } else {
                        "invalid range\n"
                    },
                );
            }
        };
        if ranges.iter().map(|(_, len)| *len as u128).sum::<u128>() > total as u128 {
            ranges.clear();
        }
        let head = req.method() == hyper::Method::HEAD;
        let mut pieces = Vec::new();
        let (length, status) = match ranges.len() {
            0 => {
                if !head {
                    match store.stream_blob(&hash, total, None).await {
                        Ok(body) => pieces.push(body),
                        Err(_) => return fail(),
                    }
                }
                (total, 200)
            }
            1 => {
                let (start, len) = ranges[0];
                if let Ok(v) =
                    format!("bytes {start}-{}/{total}", start as i128 + len as i128 - 1).parse()
                {
                    response.headers_mut().insert("content-range", v);
                }
                if !head && len > 0 {
                    match store
                        .stream_blob(&hash, len, Some((start, start + len - 1)))
                        .await
                    {
                        Ok(body) => pieces.push(body),
                        Err(_) => return fail(),
                    }
                }
                (len, 206)
            }
            _ => {
                let Ok(a) = super::random_bytes() else {
                    return fail();
                };
                let Ok(b) = super::random_bytes() else {
                    return fail();
                };
                let boundary = format!("{}{}", reply::hex(&a), &reply::hex(&b)[..28]);
                if let Ok(v) = format!("multipart/byteranges; boundary={boundary}").parse() {
                    response.headers_mut().insert("content-type", v);
                }
                let mut length = 0u64;
                for (index, (start, len)) in ranges.iter().copied().enumerate() {
                    let prelude = format!(
                        "{}--{boundary}\r\nContent-Range: bytes {start}-{}/{total}\r\nContent-Type: {ct}\r\n\r\n",
                        if index == 0 { "" } else { "\r\n" },
                        start as i128 + len as i128 - 1
                    );
                    length += prelude.len() as u64 + len;
                    if !head {
                        pieces.push(full(prelude));
                        if len > 0 {
                            match store
                                .stream_blob(&hash, len, Some((start, start + len - 1)))
                                .await
                            {
                                Ok(body) => pieces.push(body),
                                Err(_) => return fail(),
                            }
                        }
                    }
                }
                let end = format!("\r\n--{boundary}--\r\n");
                length += end.len() as u64;
                if !head {
                    pieces.push(full(end));
                }
                (length, 206)
            }
        };
        *response.status_mut() =
            hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
        if let Ok(v) = length.to_string().parse() {
            response.headers_mut().insert("content-length", v);
        }
        use futures_util::{StreamExt, TryStreamExt};
        let stream = futures_util::stream::iter(pieces.into_iter().map(BodyExt::into_data_stream))
            .flatten()
            .map_ok(hyper::body::Frame::data);
        *response.body_mut() = BodyExt::boxed(http_body_util::StreamBody::new(stream));
        response
    }
}
fn sanitize(mut name: Vec<u8>) -> Vec<u8> {
    name.retain(|c| *c >= 32 && *c != 127 && *c != b'"' && *c != b'\\');
    name.truncate(255);
    name
}

fn full(text: String) -> Body {
    Full::new(bytes::Bytes::from(text))
        .map_err(|n| match n {})
        .boxed()
}
fn range_error(mut r: Response<Body>, text: &str) -> Response<Body> {
    *r.status_mut() = hyper::StatusCode::RANGE_NOT_SATISFIABLE;
    for name in [
        "cache-control",
        "content-encoding",
        "etag",
        "last-modified",
        "content-length",
    ] {
        r.headers_mut().remove(name);
    }
    r.headers_mut().insert(
        "cache-control",
        hyper::header::HeaderValue::from_static("no-store"),
    );
    r.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    *r.body_mut() = full(text.into());
    r
}

fn etag_matches(mut raw: &str, expected: &str, weak: bool) -> bool {
    raw = raw.trim();
    if raw == "*" {
        return true;
    }
    loop {
        raw = raw.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
        let original = raw;
        let value = raw.strip_prefix("W/").unwrap_or(raw);
        if !value.starts_with('"') {
            return false;
        }
        let Some(end) = value[1..].find('"').map(|i| i + 1) else {
            return false;
        };
        if value.as_bytes()[1..end]
            .iter()
            .any(|b| *b < 0x21 || *b == 0x7f)
        {
            return false;
        }
        let tag = &value[..=end];
        if tag == expected && (weak || !original.starts_with("W/")) {
            return true;
        }
        raw = &value[end + 1..];
        if raw.trim().is_empty() {
            return false;
        }
    }
}
