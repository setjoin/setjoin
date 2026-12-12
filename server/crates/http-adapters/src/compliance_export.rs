//! Bounded, cancellation-aware responses for MBOX and chat evidence archives.
use crate::{recovery_worker::S3Store, Body, RequestContext};
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::Response;
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_http_wire::artifact::{self, Ready, Writer};
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub(crate) struct Selection {
    pub head: bool,
    pub case: i64,
    pub ids: Vec<i64>,
    pub original: Vec<String>,
    pub raw: Vec<u8>,
}

pub(crate) async fn response(
    factory: TxFactory,
    admin: AdminPermissionProof,
    store: Option<Arc<S3Store>>,
    selection: Selection,
    c: &RequestContext,
    request_id: String,
) -> Response<Body> {
    let Selection {
        head,
        case,
        ids,
        original,
        raw,
    } = selection;
    // The full selection must be available before any custody header can be flushed.
    let Ok(messages) = setjoin_compliance::export::messages(&factory, &admin, &ids).await else {
        return crate::compliance::problem(500, "failed to load messages", c, &request_id);
    };
    let now = jiff::Timestamp::now().to_zoned(jiff::tz::TimeZone::UTC);
    let disposition = format!(
        "attachment; filename=ediscovery-{}.mbox",
        now.strftime("%Y%m%d-%H%M%S")
    );
    stream(
        head,
        "application/mbox",
        disposition,
        c,
        request_id,
        move |mut w| async move {
            let digest = Sha256::digest(&raw);
            let from_date = now.strftime("%a %b %d %H:%M:%S %Y");
            let requested = now.strftime("%Y-%m-%dT%H:%M:%SZ");
            let count = original.len();
            let mut header = format!(
                "From custody-chain@mailserver {from_date}\r\n\
                 X-Custody-Case-ID: {case}\r\n\
                 X-Custody-Message-Count: {count}\r\n\
                 X-Custody-Checksum: sha256:{digest:x}\r\n\
                 X-Custody-Requested-At: {requested}\r\n\
                 X-Custody-Message-IDs: "
            )
            .into_bytes();
            header.extend_from_slice(&raw);
            header.extend_from_slice(b"\r\n\r\n");
            if w.write(Bytes::from(header)).await.is_err() {
                return;
            }
            for (id, key, from, subject, date) in messages {
                if w.write(Bytes::from(format!(
                    "From {from} {date}\r\nSubject: {subject}\r\nX-Custody-Message-ID: {id}\r\n"
                )))
                .await
                .is_err()
                {
                    return;
                }
                if !key.is_empty() {
                    match &store {
                        Some(store) => {
                            let copy = async {
                                let mut response = store.blob_object(&key).await?;
                                while let Some(chunk) =
                                    response.chunk().await.map_err(|e| e.to_string())?
                                {
                                    w.write(chunk).await?;
                                }
                                Ok::<(), String>(())
                            };
                            if let Err(err) = copy.await {
                                w.fail(err).await;
                                return;
                            }
                        }
                        None => {
                            w.fail("blob store unavailable".into()).await;
                            return;
                        }
                    }
                }
                if w.write(Bytes::from_static(b"\r\n")).await.is_err() {
                    return;
                }
            }
            w.finish();
        },
        |id| crate::compliance::problem(500, "failed to export message blob", c, &id),
    )
    .await
}

/// The MBOX custody digest uses the original query bytes after percent decoding.
pub(crate) fn query_bytes(uri: &hyper::Uri, name: &str) -> Option<Vec<u8>> {
    setjoin_http_wire::query::query_param_bytes(uri.query()?, name)
}

/// Buffer up to 2 KiB so an early error can still return a problem response.
/// Once the headers have been sent a stream error terminates the transfer.
/// HEAD drains the same producer and advertises a size only for small outputs.
pub(crate) async fn stream<F, Fut>(
    head: bool,
    kind: &'static str,
    disposition: String,
    c: &RequestContext,
    id: String,
    produce: F,
    failed: impl FnOnce(String) -> Response<Body>,
) -> Response<Body>
where
    F: FnOnce(Writer) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (ready, stream) = artifact::produce(head, produce).await;
    let mut response = crate::jmap::reply::response(String::new(), c.identity.proto, id.clone());
    match ready {
        Ok(Ready::Full(bytes)) => {
            *response.body_mut() = http_body_util::Full::new(Bytes::from(bytes))
                .map_err(|never| match never {})
                .boxed();
        }
        Ok(Ready::Stream) => {
            *response.body_mut() = stream.boxed();
            response.headers_mut().insert(
                "transfer-encoding",
                hyper::header::HeaderValue::from_static("chunked"),
            );
        }
        Ok(Ready::Error(_)) | Err(_) => {
            eprintln!(
                "{}",
                serde_json::json!({"level":"WARN","msg":"ediscovery export failed","type":kind})
            );
            return failed(id);
        }
    }
    response.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static(kind),
    );
    if let Ok(value) = disposition.parse() {
        response.headers_mut().insert("content-disposition", value);
    }
    response
}
