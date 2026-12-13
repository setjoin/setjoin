//! Observe the real signed GET requests and serve isolated preview objects.
use super::{common, image_s3, json, BoxError, Request, Response, Value};
use http_body_util::BodyExt;
use std::sync::{Arc, Mutex};

#[derive(Default)]
pub(super) struct Storage {
    requests: Arc<Mutex<Vec<Value>>>,
}

impl Storage {
    pub(super) async fn open(
        &self,
        image: Vec<u8>,
        case: &str,
    ) -> Result<Arc<setjoin_worker_adapters::recovery_worker::S3Store>, BoxError> {
        let requests = self.requests.clone();
        let missing = case == "storage_missing";
        let partial = case == "storage_partial";
        let endpoint = common::fake_upstream(move |request| {
            let requests = requests.clone();
            let image = image.clone();
            async move {
                let (parts, body) = request.into_parts();
                let bytes = body.collect().await.unwrap().to_bytes();
                let request = Request::from_parts(parts, ());
                let observation = image_s3::observe(&request, &bytes)
                    .unwrap_or_else(|_| json!({"signature_valid":false}));
                requests.lock().unwrap().push(observation);

                if request.uri().query() == Some("location=") {
                    return Response::new(common::full(
                        "<LocationConstraint>us-east-1</LocationConstraint>",
                    ));
                }
                if missing && request.uri().path().trim_end_matches('/') != "/mailblobs" {
                    return Response::builder()
                        .status(404)
                        .header("content-type", "application/xml")
                        .body(common::full("<Error><Code>NoSuchKey</Code></Error>"))
                        .unwrap();
                }
                let response = Response::builder()
                    .header("content-type", "image/svg+xml")
                    .header("content-length", image.len())
                    .header("etag", "\"chat3\"")
                    .header("last-modified", "Sat, 31 Oct 2026 00:00:00 GMT");
                let body = match *request.method() {
                    hyper::Method::GET if partial => short_body(&image[..16]),
                    hyper::Method::HEAD => common::full(Vec::new()),
                    _ => common::full(image),
                };
                response.body(body).unwrap()
            }
        })
        .await;
        let store = setjoin_worker_adapters::recovery_worker::S3Store::new(
            &format!("http://{endpoint}"),
            "mailblobs",
            "test-access",
            "test-secret",
        )?;
        Ok(Arc::new(store))
    }

    pub(super) fn take(&self) -> Vec<Value> {
        std::mem::take(&mut *self.requests.lock().unwrap())
    }
}

/// Send the first part of a valid object before interrupting its body.
fn short_body(prefix: &[u8]) -> common::TestBody {
    use bytes::Bytes;
    use hyper::body::Frame;
    let initial = Bytes::copy_from_slice(prefix);
    let body = futures_util::stream::unfold(0, move |state| {
        let prefix = initial.clone();
        async move {
            match state {
                0 => Some((Ok::<_, BoxError>(Frame::data(prefix)), 1)),
                1 => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    let fault = std::io::Error::other("chat3 injected truncated S3 body");
                    Some((Err(fault.into()), 2))
                }
                _ => None,
            }
        }
    });
    http_body_util::StreamBody::new(body).boxed()
}
