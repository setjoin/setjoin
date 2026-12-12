//! Go's byte-range response projection, after the caller has checked authority.
//! Object parts open lazily; dropping the response cancels its current S3 read.
use crate::{
    http::{hex_lower, random_bytes_16},
    store::{BlobReadError, Body, BoxError, S3Store},
};
use bytes::Bytes;
use futures_util::{Stream, StreamExt, TryStreamExt};
use http_body_util::{BodyExt, Full};
use hyper::{body::Frame, Method, Request, Response, StatusCode};
use setjoin_http_wire::range::{parse_ranges, preconditions};
use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

pub(crate) async fn serve_ranges(
    req: &Request<Body>,
    mut response: Response<Body>,
    store: Arc<S3Store>,
    hash: &str,
    total: u64,
    buffered: Option<Bytes>,
) -> Result<Response<Body>, BlobReadError> {
    let Some(raw) = preconditions(req, &mut response) else {
        return Ok(response);
    };
    let mut ranges = match parse_ranges(&raw, total) {
        Ok(ranges) => ranges,
        Err(true) if total == 0 => vec![],
        Err(overlap) => {
            if overlap {
                if let Ok(v) = format!("bytes */{total}").parse() {
                    response.headers_mut().insert("content-range", v);
                }
            }
            let text = if overlap {
                "invalid range: failed to overlap\n"
            } else {
                "invalid range\n"
            };
            *response.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
            for name in [
                "cache-control",
                "content-encoding",
                "etag",
                "last-modified",
                "content-length",
            ] {
                response.headers_mut().remove(name);
            }
            response.headers_mut().insert(
                "cache-control",
                hyper::header::HeaderValue::from_static("no-store"),
            );
            response.headers_mut().insert(
                "content-type",
                hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            response
                .headers_mut()
                .insert("content-length", text.len().into());
            *response.body_mut() = full(if req.method() == Method::HEAD {
                Bytes::new()
            } else {
                Bytes::from_static(text.as_bytes())
            });
            return Ok(response);
        }
    };
    // Go ignores a set of ranges whose combined payload exceeds the object.
    if ranges.iter().map(|(_, len)| *len as u128).sum::<u128>() > total as u128 {
        ranges.clear();
    }
    let mut pieces = vec![];
    let length = match ranges.len() {
        0 => {
            pieces.push(Piece::Object(None, total));
            total
        }
        1 => {
            let (start, len) = ranges[0];
            *response.status_mut() = StatusCode::PARTIAL_CONTENT;
            if let Ok(v) =
                format!("bytes {start}-{}/{total}", start as i128 + len as i128 - 1).parse()
            {
                response.headers_mut().insert("content-range", v);
            }
            pieces.push(Piece::Object(Some(start), len));
            len
        }
        _ => {
            let a = random_bytes_16().ok_or(BlobReadError::Incomplete)?;
            let b = random_bytes_16().ok_or(BlobReadError::Incomplete)?;
            let boundary = format!("{}{}", hex_lower(&a), &hex_lower(&b)[..28]);
            let ct = response
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            if let Ok(v) = format!("multipart/byteranges; boundary={boundary}").parse() {
                response.headers_mut().insert("content-type", v);
            }
            *response.status_mut() = StatusCode::PARTIAL_CONTENT;
            let mut length = 0;
            for (index, (start, len)) in ranges.into_iter().enumerate() {
                let prelude = format!(
                    "{}--{boundary}\r\nContent-Range: bytes {start}-{}/{total}\r\nContent-Type: {ct}\r\n\r\n",
                    if index == 0 { "" } else { "\r\n" },
                    start as i128 + len as i128 - 1
                );
                length += prelude.len() as u64 + len;
                pieces.push(Piece::Bytes(Bytes::from(prelude)));
                pieces.push(Piece::Object(Some(start), len));
            }
            let end = format!("\r\n--{boundary}--\r\n");
            length += end.len() as u64;
            pieces.push(Piece::Bytes(Bytes::from(end)));
            length
        }
    };
    response
        .headers_mut()
        .insert("content-length", length.into());
    response.headers_mut().insert(
        "accept-ranges",
        hyper::header::HeaderValue::from_static("bytes"),
    );
    if req.method() == Method::HEAD {
        *response.body_mut() = full(Bytes::new());
        return Ok(response);
    }
    let hash = hash.to_owned();
    let stream = futures_util::stream::iter(pieces)
        .then(move |piece| {
            let store = store.clone();
            let hash = hash.clone();
            let buffered = buffered.clone();
            async move {
                let body = match piece {
                    Piece::Bytes(bytes) => full(bytes),
                    Piece::Object(_, 0) => full(Bytes::new()),
                    Piece::Object(start, len) => {
                        if let Some(bytes) = buffered {
                            let start = start.unwrap_or(0) as usize;
                            full(bytes.slice(start..start + len as usize))
                        } else {
                            store
                                .stream_blob(&hash, len, start.map(|s| (s, s + len - 1)))
                                .await
                                .map_err(|_| -> BoxError { "blob storage read failed".into() })?
                        }
                    }
                };
                Ok::<_, BoxError>(body.into_data_stream())
            }
        })
        .try_flatten()
        .map_ok(Frame::data);
    *response.body_mut() = LockedBody(Mutex::new(Box::pin(stream))).boxed();
    Ok(response)
}

enum Piece {
    Bytes(Bytes),
    Object(Option<u64>, u64),
}

type FrameStream = Pin<Box<dyn Stream<Item = Result<Frame<Bytes>, BoxError>> + Send>>;
struct LockedBody(Mutex<FrameStream>);
impl hyper::body::Body for LockedBody {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
            .poll_next(cx)
    }
}
fn full(bytes: Bytes) -> Body {
    Full::new(bytes).map_err(|n| match n {}).boxed()
}
