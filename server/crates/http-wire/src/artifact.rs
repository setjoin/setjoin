//! Bounded artifact framing shared by mail downloads and compliance exports.
use crate::response::{Body, BoxError};
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::Response;
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use tokio::sync::{mpsc, oneshot};
pub enum Ready {
    Full(Vec<u8>),
    Stream,
    Error(String),
}
pub struct Writer {
    prefix: Vec<u8>,
    head: bool,
    overflow: bool,
    ready: Option<oneshot::Sender<Ready>>,
    finished: oneshot::Sender<()>,
    tx: mpsc::Sender<Result<Bytes, String>>,
}
impl Writer {
    pub async fn write(&mut self, bytes: Bytes) -> Result<(), String> {
        if self.head && self.overflow {
            return Ok(());
        }
        if self.ready.is_some() && self.prefix.len() + bytes.len() <= 2048 {
            self.prefix.extend_from_slice(&bytes);
            return Ok(());
        }
        if self.head {
            self.overflow = true;
            self.prefix.clear();
            return Ok(());
        }
        if let Some(ready) = self.ready.take() {
            ready.send(Ready::Stream).map_err(|_| "client closed")?;
            self.tx
                .send(Ok(Bytes::from(std::mem::take(&mut self.prefix))))
                .await
                .map_err(|_| "client closed")?;
        }
        self.tx
            .send(Ok(bytes))
            .await
            .map_err(|_| "client closed".into())
    }
    pub async fn fail(mut self, err: String) {
        if let Some(ready) = self.ready.take() {
            let _ = ready.send(Ready::Error(err));
        } else {
            let _ = self.tx.send(Err(err)).await;
        }
    }
    pub fn finish(mut self) {
        let _ = self.finished.send(());
        if let Some(ready) = self.ready.take() {
            let _ = ready.send(if self.head && self.overflow {
                Ready::Stream
            } else {
                Ready::Full(self.prefix)
            });
        }
    }
}
pub struct Stream {
    chunks: mpsc::Receiver<Result<Bytes, String>>,
    finished: Option<oneshot::Receiver<()>>,
}
impl hyper::body::Body for Stream {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        match std::task::ready!(self.chunks.poll_recv(cx)) {
            Some(Ok(bytes)) => Poll::Ready(Some(Ok(hyper::body::Frame::data(bytes)))),
            Some(Err(err)) => {
                self.finished = None;
                Poll::Ready(Some(Err(err.into())))
            }
            None => {
                // A dropped writer closes the channel even for a partial download.
                if self
                    .finished
                    .take()
                    .is_some_and(|mut rx| rx.try_recv().is_err())
                {
                    return Poll::Ready(Some(Err("incomplete artifact".into())));
                }
                Poll::Ready(None)
            }
        }
    }
}
/// Shared Go 2 KiB framing for bounded artifact producers. Cancellation drops
/// the producer future (and its snapshot/socket); HEAD still drains the work.
pub async fn produce<F, Fut>(
    head: bool,
    produce: F,
) -> (Result<Ready, oneshot::error::RecvError>, Stream)
where
    F: FnOnce(Writer) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (ready, rx) = oneshot::channel();
    let (finished, completion) = oneshot::channel();
    let (tx, chunks) = mpsc::channel(2);
    let closed = tx.clone();
    let writer = Writer {
        prefix: Vec::new(),
        head,
        overflow: false,
        ready: Some(ready),
        finished,
        tx,
    };
    tokio::spawn(async move {
        tokio::select! {_=closed.closed()=>{},_=produce(writer)=>{}}
    });
    let stream = Stream {
        chunks,
        finished: Some(completion),
    };
    (rx.await, stream)
}

/// Shared Go 2 KiB framing for bounded artifact producers. Cancellation drops
/// the producer future (and its snapshot/socket); HEAD still drains the work.
pub async fn stream<F, Fut>(
    head: bool,
    kind: &'static str,
    disposition: String,
    scheme: &str,
    id: String,
    produce: F,
) -> Response<Body>
where
    F: FnOnce(Writer) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (ready, stream) = self::produce(head, produce).await;
    let mut r = crate::response::json_response(String::new(), hyper::StatusCode::OK, scheme, &id);
    match ready {
        Ok(Ready::Full(bytes)) => {
            *r.body_mut() = http_body_util::Full::new(Bytes::from(bytes))
                .map_err(|never| match never {})
                .boxed()
        }
        Ok(Ready::Stream) => {
            *r.body_mut() = stream.boxed();
            r.headers_mut().insert(
                "transfer-encoding",
                hyper::header::HeaderValue::from_static("chunked"),
            );
        }
        Ok(Ready::Error(_)) | Err(_) => {
            return crate::response::status_problem(500, "artifact generation failed", scheme, &id);
        }
    }
    r.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static(kind),
    );
    if let Ok(value) = disposition.parse() {
        r.headers_mut().insert("content-disposition", value);
    }
    r
}
