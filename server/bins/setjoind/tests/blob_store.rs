//! Region discovery, credentials and private trust roots for the shared object store.
use http_body_util::Full;
use hyper::{body::Bytes, service::service_fn, Request, Response};
use hyper_util::rt::TokioIo;
use setjoin_worker_adapters::blob_store::{ObjectStore, S3Store};
use std::{
    convert::Infallible,
    sync::{Arc, Mutex},
};
use tokio::net::TcpListener;

#[tokio::test]
async fn deletes_the_exact_object_using_the_bucket_region() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let observed = seen.clone();
    let server = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let observed = observed.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let observed = observed.clone();
                    async move {
                        let method = req.method().to_string();
                        let uri = req.uri().to_string();
                        let auth = req
                            .headers()
                            .get("authorization")
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_owned();
                        observed
                            .lock()
                            .unwrap()
                            .push((method.clone(), uri.clone(), auth));
                        let (status, body) = if method == "GET" {
                            (200, "<LocationConstraint>eu-central-1</LocationConstraint>")
                        } else {
                            (204, "")
                        };
                        let response = Response::builder()
                            .status(status)
                            .body(Full::new(Bytes::from(body)))
                            .unwrap();
                        Ok::<_, Infallible>(response)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    let store = S3Store::new(&endpoint, "mailblobs", "test-access", "test-secret").unwrap();
    store.remove("staging/a/b").await.unwrap();
    server.abort();
    let requests = seen.lock().unwrap();
    assert_eq!(requests.len(), 2);
    // An empty location parameter requests region discovery.
    assert_eq!(
        (&requests[0].0[..], &requests[0].1[..]),
        ("GET", "/mailblobs/?location=")
    );
    assert_eq!(
        (&requests[1].0[..], &requests[1].1[..]),
        ("DELETE", "/mailblobs/staging/a/b")
    );
    assert!(
        requests[1].2.contains("/eu-central-1/s3/aws4_request"),
        "{}",
        requests[1].2
    );
}

#[tokio::test]
async fn denied_location_with_region_header_still_deletes_in_that_region() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let auth = Arc::new(Mutex::new(String::new()));
    let observed = auth.clone();
    let server = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let observed = observed.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let observed = observed.clone();
                    async move {
                        let response = if req.method() == hyper::Method::GET {
                            Response::builder()
                                .status(403)
                                .header("x-amz-bucket-region", "us-west-2")
                        } else {
                            *observed.lock().unwrap() = req
                                .headers()
                                .get("authorization")
                                .unwrap()
                                .to_str()
                                .unwrap()
                                .to_owned();
                            Response::builder().status(204)
                        };
                        Ok::<_, Infallible>(response.body(Full::new(Bytes::new())).unwrap())
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    let store = S3Store::new(&endpoint, "mailblobs", "test-access", "test-secret").unwrap();
    let result = store.remove("staging/a/b").await;
    server.abort();
    assert!(result.is_ok(), "{result:?}");
    assert!(auth.lock().unwrap().contains("/us-west-2/s3/aws4_request"));
}

#[test]
fn refuses_plaintext_for_non_loopback_object_stores() {
    assert!(S3Store::new(
        "http://storage.example.test:9000",
        "mailblobs",
        "key",
        "secret"
    )
    .is_err());
    assert!(S3Store::new("http://127.0.0.1:9000", "mailblobs", "key", "secret").is_ok());
}

#[tokio::test]
async fn trusts_private_ca_from_the_system_certificate_file() {
    const CHILD: &str = "SETJOIN_BLOB_TLS_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        use std::os::unix::process::CommandExt;
        let root = tempfile::tempdir().unwrap();
        let cert_file = root.path().join("ca.pem");
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg0("gofree-blobs1-tls")
            .env(CHILD, "1")
            .env("SSL_CERT_FILE", cert_file)
            .env("SSL_CERT_DIR", "/nonexistent-gofree-blobs1")
            .args([
                "--exact",
                "blob_store::trusts_private_ca_from_the_system_certificate_file",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    use tokio_rustls::rustls::{self, pki_types::PrivatePkcs8KeyDer};
    setjoin_tls::install_default_provider();

    // Only the ephemeral public root reaches disk. The server key stays in this child.
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "S3 test root");
    let cert_file = std::env::var_os("SSL_CERT_FILE").unwrap();
    std::io::Write::write_all(
        &mut std::fs::File::create_new(cert_file).unwrap(),
        ca.self_signed(&ca_key).unwrap().pem().as_bytes(),
    )
    .unwrap();
    let issuer = rcgen::Issuer::from_params(&ca, &ca_key);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    let config =
        rustls::ServerConfig::builder_with_provider(setjoin_tls::standard_server_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("https://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                let service = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let (status, body) = if req.method() == hyper::Method::GET {
                        (200, "<LocationConstraint>us-east-1</LocationConstraint>")
                    } else {
                        (204, "")
                    };
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(status)
                            .body(Full::new(Bytes::from(body)))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    let store = S3Store::new(&endpoint, "mailblobs", "test-access", "test-secret").unwrap();
    let result = store.remove("staging/a/b").await;
    server.abort();
    assert!(result.is_ok(), "private CA should be trusted: {result:?}");
}

#[tokio::test]
async fn missing_or_partial_credentials_send_anonymous_requests() {
    use http_body_util::BodyExt;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let observed = requests.clone();
    let server = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let observed = observed.clone();
            tokio::spawn(async move {
                let service = service_fn(move |mut request: Request<hyper::body::Incoming>| {
                    let observed = observed.clone();
                    async move {
                        let body = request.body_mut().collect().await.unwrap().to_bytes();
                        assert!(body.is_empty());
                        for name in ["authorization", "x-amz-date", "x-amz-content-sha256"] {
                            assert!(!request.headers().contains_key(name), "{name}");
                        }
                        observed
                            .lock()
                            .unwrap()
                            .push((request.method().clone(), request.uri().to_string()));
                        let response = if request.uri().query() == Some("location=") {
                            Response::new(Full::new(Bytes::from(
                                "<LocationConstraint>eu-central-1</LocationConstraint>",
                            )))
                        } else {
                            Response::builder()
                                .status(204)
                                .body(Full::new(Bytes::new()))
                                .unwrap()
                        };
                        Ok::<_, Infallible>(response)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    for (access, secret) in [("", ""), ("test-access", ""), ("", "test-secret")] {
        let store = S3Store::new(&endpoint, "mailblobs", access, secret)
            .expect("incomplete credentials select anonymous access");
        store.remove("staging/a/b").await.unwrap();
        let observed = std::mem::take(&mut *requests.lock().unwrap());
        assert_eq!(
            observed,
            [
                (hyper::Method::GET, "/mailblobs/?location=".to_owned()),
                (hyper::Method::DELETE, "/mailblobs/staging/a/b".to_owned()),
            ]
        );
    }
    server.abort();
}

mod reads {
    use super::{Arc, Mutex, ObjectStore, Response, S3Store};
    use crate::common;
    use http_body_util::BodyExt;
    use hyper::{Method, Uri};
    use setjoin_worker_adapters::blob_store::{
        ObjectRetentionInfo, ObjectVersionEntry, RetentionError, VersionListing,
    };
    use std::{future::Future, time::Duration};

    const LIMIT: Duration = Duration::from_secs(5);
    const UNAVAILABLE: &str =
        "<Error><Code>ServiceUnavailable</Code><Message>try later</Message></Error>";

    type WireRequest = (Method, Uri, usize);
    struct Requests(Arc<Mutex<Vec<WireRequest>>>);

    // Check the entire transcript in the test task, outside the detached HTTP handler.
    impl Requests {
        fn assert_gets(&self, path: &str, queries: &[&[(&str, &str)]]) {
            let requests = self.0.lock().unwrap();
            assert_eq!(requests.len(), queries.len(), "{requests:?}");
            for ((method, uri, bytes), expected) in requests.iter().zip(queries) {
                assert_eq!(*method, Method::GET);
                assert_eq!(uri.path(), path);
                assert_eq!(*bytes, 0);
                let query = url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
                    .collect::<Vec<_>>();
                let mut pairs: Vec<(&str, &str)> = query
                    .iter()
                    .map(|(k, v)| (k.as_ref(), v.as_ref()))
                    .collect();
                pairs.sort_unstable();
                assert_eq!(pairs, *expected, "{uri}");
            }
        }
    }

    async fn peer(replies: &'static [(u16, &str)]) -> (S3Store, Requests) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let addr = common::fake_upstream(move |request| {
            let log = log.clone();
            async move {
                let (parts, body) = request.into_parts();
                let bytes = body.collect().await.unwrap().to_bytes().len();
                let mut log = log.lock().unwrap();
                let (status, xml) = replies.get(log.len()).copied().unwrap_or((500, ""));
                log.push((parts.method, parts.uri, bytes));
                Response::builder()
                    .status(status)
                    .body(common::full(xml))
                    .unwrap()
            }
        })
        .await;
        let store = S3Store::new(&format!("http://{addr}"), "mailblobs", "", "").unwrap();
        (store, Requests(seen))
    }

    async fn within<T>(read: impl Future<Output = T>) -> T {
        tokio::time::timeout(LIMIT, read)
            .await
            .expect("local S3 read timed out")
    }

    // S3 ListObjectVersions resumes from the returned key and version ID together.
    // An exact key is also a prefix, so the peer can legitimately return a sibling.
    const KEY: &str = "reports/A&B";
    const FIRST: &str = "<ListVersionsResult>
        <IsTruncated><![CDATA[true]]></IsTruncated>
        <NextKeyMarker>reports/A&amp;B</NextKeyMarker>
        <NextVersionIdMarker>v&#43;1</NextVersionIdMarker>
        <Version><Key>reports/A&amp;B</Key><VersionId>v&#43;1</VersionId>
        <LastModified>1970-01-01T00:00:09Z</LastModified></Version>
    </ListVersionsResult>";
    const LAST: &str = "<ListVersionsResult>
        <IsTruncated>false</IsTruncated>
        <Version><Key><![CDATA[reports/A&B]]></Key><VersionId><![CDATA[v/0]]></VersionId>
        <LastModified>1970-01-01T00:00:01Z</LastModified></Version>
        <Version><Key>reports/A&amp;B-copy</Key><VersionId>sibling</VersionId>
        <LastModified>1970-01-01T00:00:03Z</LastModified></Version>
    </ListVersionsResult>";

    fn version(key: &str, id: &str, seconds: i64) -> ObjectVersionEntry {
        ObjectVersionEntry {
            key: key.into(),
            version_id: id.into(),
            is_delete_marker: false,
            last_modified_unix: seconds,
        }
    }

    fn assert_pages(requests: &Requests, prefix: &str) {
        requests.assert_gets(
            "/mailblobs/",
            &[
                &[("prefix", prefix), ("versions", "")],
                &[
                    ("key-marker", KEY),
                    ("prefix", prefix),
                    ("version-id-marker", "v+1"),
                    ("versions", ""),
                ],
            ],
        );
    }

    #[tokio::test]
    async fn exact_listing_joins_pages_and_excludes_a_sibling_key() {
        let (store, requests) = peer(&[(200, FIRST), (200, LAST)]).await;
        let store = store.with_region("us-east-1".into());
        let listing = within(store.list_object_versions_exact(KEY, LIMIT))
            .await
            .unwrap();
        assert_eq!(
            listing,
            VersionListing::Versioned(vec![version(KEY, "v+1", 9), version(KEY, "v/0", 1)])
        );
        assert_pages(&requests, KEY);
    }

    #[tokio::test]
    async fn prefix_listing_keeps_siblings_in_page_order() {
        let (store, requests) = peer(&[(200, FIRST), (200, LAST)]).await;
        let store = store.with_region("us-east-1".into());
        let listing = within(store.list_object_versions_prefix("reports/", LIMIT))
            .await
            .unwrap();
        assert_eq!(
            listing,
            VersionListing::Versioned(vec![
                version(KEY, "v+1", 9),
                version(KEY, "v/0", 1),
                version("reports/A&B-copy", "sibling", 3),
            ])
        );
        assert_pages(&requests, "reports/");
    }

    #[tokio::test]
    async fn empty_version_listing_is_still_versioned() {
        let (store, requests) = peer(&[(200, "<ListVersionsResult/>")]).await;
        let store = store.with_region("us-east-1".into());
        let listing = within(store.list_object_versions_exact(KEY, LIMIT))
            .await
            .unwrap();
        assert_eq!(listing, VersionListing::Versioned(vec![]));
        requests.assert_gets("/mailblobs/", &[&[("prefix", KEY), ("versions", "")]]);
    }

    #[tokio::test]
    async fn failed_second_page_returns_the_storage_error_without_partial_results() {
        let (store, requests) = peer(&[(200, FIRST), (503, UNAVAILABLE)]).await;
        let store = store.with_region("us-east-1".into());
        let error = within(store.list_object_versions_prefix("reports/", LIMIT))
            .await
            .unwrap_err();
        assert_eq!(
            error,
            "S3 ListObjectVersions returned HTTP 503 (ServiceUnavailable try later)"
        );
        assert_pages(&requests, "reports/");
    }

    const RETENTION: &[(&str, &str)] = &[("retention", "")];

    #[tokio::test]
    async fn current_retention_normalizes_mode_and_preserves_timestamp_precision() {
        let (store, requests) = peer(&[(
            200,
            "<Retention><Mode>GOVERNANCE</Mode>\
            <RetainUntilDate>2035-01-02T03:04:05.125Z</RetainUntilDate></Retention>",
        )])
        .await;
        let store = store.with_region("us-east-1".into());
        let retention = within(store.object_retention("reports/item")).await;
        assert_eq!(
            retention,
            Ok(Some(ObjectRetentionInfo {
                mode: "governance".into(),
                retain_until: "2035-01-02T03:04:05.125Z".into(),
            }))
        );
        requests.assert_gets("/mailblobs/reports/item", &[RETENTION]);
    }

    #[tokio::test]
    async fn retention_distinguishes_unconfigured_missing_and_unavailable() {
        let (store, requests) = peer(&[
            (
                404,
                "<Error><Code>NoSuchObjectLockConfiguration</Code></Error>",
            ),
            (404, "<Error><Code>NoSuchKey</Code></Error>"),
            (503, UNAVAILABLE),
        ])
        .await;
        let store = store.with_region("us-east-1".into());
        let read = || within(store.object_retention("reports/item"));
        assert_eq!(read().await, Ok(None));
        assert_eq!(read().await, Err(RetentionError::NotFound));
        let failure = read().await;
        assert!(
            matches!(failure, Err(RetentionError::Transient(503, _))),
            "{failure:?}"
        );
        requests.assert_gets("/mailblobs/reports/item", &[RETENTION; 3]);
    }

    #[tokio::test]
    async fn location_retries_after_failure_and_caches_the_resolved_region() {
        // S3 GetBucketLocation's legacy EU value denotes eu-west-1.
        const LOCATED: &str = "<LocationConstraint>EU</LocationConstraint>";
        let (store, requests) = peer(&[(503, UNAVAILABLE), (200, LOCATED)]).await;
        let failure = within(store.bucket()).await.err();
        assert_eq!(
            failure.as_deref(),
            Some("S3 bucket location failed: ServiceUnavailable")
        );
        for _ in 0..2 {
            let bucket = within(store.bucket()).await.unwrap();
            assert_eq!(bucket.region.to_string(), "eu-west-1");
        }
        requests.assert_gets("/mailblobs/", &[&[("location", "")], &[("location", "")]]);
    }
}
