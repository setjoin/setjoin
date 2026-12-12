//! Bind JMAP object operations to the configured blob store.
use crate::recovery_worker::ObjectStore as _;
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_jmap::ports::{Body, BoxFuture, JmapObjectStore, RecoveryHead, RecoveryObject};
use std::{sync::Arc, time::Duration};

pub(super) struct GatewayJmapObjectStore(pub(super) Arc<crate::recovery_worker::S3Store>);

struct Selected(s3::Bucket);
impl RecoveryObject for Selected {
    fn fetch<'a>(
        mut self: Box<Self>,
        reference: &'a str,
        start: u64,
        end: u64,
        validator: hyper::header::HeaderValue,
    ) -> BoxFuture<'a, Result<reqwest::Response, ()>> {
        Box::pin(async move {
            self.0
                .extra_headers
                .insert(hyper::header::IF_MATCH, validator);
            use s3::{
                command::Command,
                request::{tokio_backend::ReqwestRequest, Request as _},
            };
            let request = ReqwestRequest::new(
                &self.0,
                reference,
                Command::GetObjectRange {
                    start,
                    end: Some(end),
                },
            )
            .await
            .map_err(|_| ())?;
            request.response().await.map_err(|_| ())
        })
    }
}
impl JmapObjectStore for GatewayJmapObjectStore {
    fn recovery_object<'a>(
        &'a self,
        reference: &'a str,
    ) -> BoxFuture<'a, Result<RecoveryHead, ()>> {
        Box::pin(async move {
            let client = self.0.bucket().await.map_err(|_| ())?;
            let (head, status) = client.head_object(reference).await.map_err(|_| ())?;
            if status != 200 {
                return Err(());
            }
            let size = u64::try_from(head.content_length.ok_or(())?).map_err(|_| ())?;
            let etag = head.e_tag.ok_or(())?;
            Ok(RecoveryHead {
                size,
                etag,
                object: Box::new(Selected(client)),
            })
        })
    }
    fn stat_size<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<u64>, String>> {
        Box::pin(async move { self.0.stat_size(key).await })
    }

    fn read<'a>(
        &'a self,
        key: &'a str,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move { self.0.as_ref().read(key, max_bytes).await })
    }

    fn digest_object<'a>(
        &'a self,
        key: &'a str,
        max_bytes: u64,
    ) -> BoxFuture<'a, Result<(u64, String), String>> {
        Box::pin(self.0.digest_object(key, max_bytes))
    }
    fn stream_blob<'a>(
        &'a self,
        key: &'a str,
        len: u64,
        range: Option<(u64, u64)>,
    ) -> BoxFuture<'a, Result<Body, String>> {
        Box::pin(async move {
            self.0
                .stream_blob(key, len, range)
                .await
                .map_err(|_| "unavailable".to_owned())
        })
    }

    fn blob_object<'a>(&'a self, sha: &'a str) -> BoxFuture<'a, Result<reqwest::Response, String>> {
        Box::pin(self.0.blob_object(sha))
    }
    fn put<'a>(
        &'a self,
        key: &'a str,
        body: &'a [u8],
        content_type: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { self.0.as_ref().put(key, body, content_type).await })
    }

    fn put_file<'a>(
        &'a self,
        key: &'a str,
        path: &'a std::path::Path,
        size: u64,
        content_type: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.0
                .as_ref()
                .put_file(key, path, size, content_type)
                .await
        })
    }

    fn promote<'a>(
        &'a self,
        temp_key: &'a str,
        final_key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { self.0.promote(temp_key, final_key).await })
    }

    fn delete_blob_checked<'a>(
        &'a self,
        key: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<(), ()>> {
        Box::pin(async move {
            self.0
                .as_ref()
                .delete_blob_checked(key, timeout)
                .await
                .map(|_| ())
                .map_err(|_| ())
        })
    }

    fn blob_reference(&self, hash: &str) -> String {
        self.0.blob_reference(hash)
    }

    fn staging_prefix(&self) -> &'static str {
        setjoin_blobs::retention::BLOB_STAGING_PREFIX
    }

    fn default_http_timeout(&self) -> Duration {
        setjoin_blobs::store::DEFAULT_S3_HTTP_TIMEOUT
    }

    fn complete_promote_recover<'a>(
        &'a self,
        tx: &'a TxFactory,
        user: &'a UserPrincipal,
        work_item_id: i64,
        hash: &'a str,
        temp_key: &'a str,
        operation: [u8; 16],
    ) -> BoxFuture<'a, Result<bool, ()>> {
        Box::pin(async move {
            setjoin_blobs::complete_promote_recover(
                tx,
                user,
                work_item_id,
                hash,
                temp_key,
                operation,
            )
            .await
            .map_err(|_| ())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response};
    use setjoin_jmap::http::recovery::recovery_range;
    #[tokio::test]
    async fn recovery_range_reads_only_selected_s3_bytes_with_its_opaque_validator() {
        use hyper::{service::service_fn, Method};
        use hyper_util::rt::TokioIo;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for method in [Method::HEAD, Method::GET] {
                let (socket, _) = listener.accept().await.unwrap();
                let service = service_fn(move |request: Request<hyper::body::Incoming>| {
                    assert_eq!(request.method(), method);
                    assert_eq!(request.uri().path(), "/mailblobs/recovery-object");
                    let response = Response::builder()
                        .header("connection", "close")
                        .header("etag", r#""stored-v3""#);
                    let response = if method == Method::HEAD {
                        response
                            .header("content-length", "16")
                            .body(Full::new(bytes::Bytes::new()))
                    } else {
                        assert_eq!(request.headers()["range"], "bytes=4-7");
                        assert_eq!(request.headers()["if-match"], r#""stored-v3""#);
                        response
                            .status(206)
                            .header("content-range", "bytes 4-7/16")
                            .body(Full::new(bytes::Bytes::from_static(b": x\r")))
                    };
                    std::future::ready(Ok::<_, std::convert::Infallible>(response.unwrap()))
                });
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(socket), service)
                    .await
                    .unwrap();
            }
        });
        let store = crate::recovery_worker::S3Store::new(&origin, "mailblobs", "test", "test")
            .unwrap()
            .with_region("us-east-1".into());
        let empty = || {
            Full::new(bytes::Bytes::new())
                .map_err(|n| match n {})
                .boxed()
        };
        let request = Request::get("/")
            .header("range", "bytes=4-7")
            .body(empty())
            .unwrap();
        let response = recovery_range(
            &request,
            Response::new(empty()),
            "recovery-object",
            Some(&GatewayJmapObjectStore(Arc::new(store))),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), 206);
        assert_eq!(response.headers()["etag"], r#""stored-v3""#);
        assert_eq!(
            response.collect().await.unwrap().to_bytes().as_ref(),
            b": x\r"
        );
        server.await.unwrap();
    }
}
