//! Disposable unversioned storage for HTTP upload and recovery tests. Verify
//! signed writes and reads, then compare the full operation order and contents.
use crate::common::{self, BoxError};
use http_body_util::BodyExt;
use hyper::{body::Incoming, Method, Request, Response};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

#[derive(Debug, Clone, PartialEq)]
pub enum Op {
    Read(String),
    Put(String, String, Vec<u8>),
    Copy(String, String),
    Delete(String),
    ConditionalDelete(String),
    ListVersions(String),
    Retention(String, String),
    Invalid,
}

#[derive(Default)]
struct Bucket {
    events: Vec<Op>,
    objects: BTreeMap<String, Vec<u8>>,
    refuse_retention: bool,
}

pub struct Storage {
    pub address: SocketAddr,
    state: Arc<Mutex<Bucket>>,
}

fn response(status: u16, bytes: Vec<u8>) -> Response<common::TestBody> {
    Response::builder()
        .status(status)
        .header("etag", "\"fixture-etag\"")
        .header("content-length", bytes.len())
        .body(common::full(bytes))
        .unwrap()
}

impl Bucket {
    fn serve(
        &mut self,
        req: &Request<Incoming>,
        body: &[u8],
        region: &str,
    ) -> Option<Response<common::TestBody>> {
        let headers = req.headers();
        let path = req.uri().path();
        let query = req.uri().query();
        if *req.method() != Method::PUT && !body.is_empty() {
            return None;
        }
        if req.method() == Method::GET && path.trim_end_matches('/') == "/mailblobs" {
            if query == Some("location=") {
                return Some(Response::new(common::full(format!(
                    "<LocationConstraint>{region}</LocationConstraint>"
                ))));
            }
            // ListObjectVersions is sent through the dedicated GC HTTP client.
            // Model a backend that doesn't support versioning.
            let mut params = url::form_urlencoded::parse(query?.as_bytes()).collect::<Vec<_>>();
            params.sort();
            if params.len() != 2
                || params[0].0 != "prefix"
                || params[1].0 != "versions"
                || !params[1].1.is_empty()
                || !headers.contains_key("authorization")
            {
                return None;
            }
            self.events.push(Op::ListVersions(params[0].1.to_string()));
            return Some(response(
                501,
                b"<Error><Code>NotImplemented</Code></Error>".to_vec(),
            ));
        }
        let key = path.strip_prefix("/mailblobs/")?;
        let signed = common::s3::observe(req, body).ok()?;
        if signed["scope"] != format!("test-access/<date>/{region}/s3/aws4_request") {
            return None;
        }
        let op = match (req.method().clone(), query) {
            (Method::PUT, Some("retention=")) => {
                if headers.contains_key("x-amz-bypass-governance-retention")
                    || headers.get("content-type")? != "application/xml"
                    || !self.objects.contains_key(key)
                {
                    return None;
                }
                self.events.push(Op::Retention(
                    key.into(),
                    std::str::from_utf8(body).ok()?.into(),
                ));
                if self.refuse_retention {
                    response(500,b"<Error><Code>InternalError</Code><Message>retention refused</Message></Error>".to_vec())
                } else {
                    response(200, vec![])
                }
            }
            (Method::PUT, None) if headers.contains_key("x-amz-copy-source") => {
                if !body.is_empty() {
                    return None;
                }
                let source = headers
                    .get("x-amz-copy-source")?
                    .to_str()
                    .ok()?
                    .trim_start_matches('/')
                    .strip_prefix("mailblobs/")?;
                let bytes = self.objects.get(source)?.clone();
                self.events.push(Op::Copy(source.into(), key.into()));
                self.objects.insert(key.into(), bytes);
                response(
                    200,
                    b"<CopyObjectResult><ETag>\"canonical-etag\"</ETag></CopyObjectResult>"
                        .to_vec(),
                )
            }
            (Method::PUT, None) => {
                let media = headers.get("content-type")?.to_str().ok()?;
                self.events
                    .push(Op::Put(key.into(), media.into(), body.to_vec()));
                self.objects.insert(key.into(), body.to_vec());
                response(200, vec![])
            }
            (Method::DELETE, None) => {
                self.events.push(match headers.get("if-match") {
                    Some(condition) if condition == "\"00000000000000000000000000000000\"" => {
                        Op::ConditionalDelete(key.into())
                    }
                    None => Op::Delete(key.into()),
                    _ => return None,
                });
                self.objects.remove(key);
                response(204, vec![])
            }
            (Method::GET, None) => {
                self.events.push(Op::Read(key.into()));
                match self.objects.get(key) {
                    Some(bytes) => response(200, bytes.clone()),
                    None => response(404, vec![]),
                }
            }
            _ => return None,
        };
        Some(op)
    }
}

impl Storage {
    pub async fn new(region: &'static str, initial: Option<(&str, &[u8])>) -> Self {
        Self::configured(region, initial, false).await
    }

    pub async fn configured(
        region: &'static str,
        initial: Option<(&str, &[u8])>,
        refuse_retention: bool,
    ) -> Self {
        let mut bucket = Bucket {
            refuse_retention,
            ..Bucket::default()
        };
        if let Some((key, bytes)) = initial {
            bucket.objects.insert(key.into(), bytes.to_vec());
        }
        let state = Arc::new(Mutex::new(bucket));
        let shared = state.clone();
        let address = common::fake_upstream(move |mut req| {
            let shared = shared.clone();
            async move {
                let bytes = req.body_mut().collect().await.unwrap().to_bytes();
                let mut bucket = shared.lock().unwrap();
                bucket.serve(&req, &bytes, region).unwrap_or_else(|| {
                    bucket.events.push(Op::Invalid);
                    response(400, vec![])
                })
            }
        })
        .await;
        Self { address, state }
    }

    pub fn check(&self, events: &[Op], object: Option<(&str, &[u8])>) -> Result<(), BoxError> {
        let mut bucket = self.state.lock().unwrap();
        let operations = std::mem::take(&mut bucket.events);
        if operations != events {
            return Err(format!("wrong storage operations: {operations:?}").into());
        }
        let expected = object
            .into_iter()
            .map(|(key, data)| (key.to_owned(), data.to_vec()))
            .collect();
        if bucket.objects != expected {
            return Err("unexpected stored objects".into());
        }
        Ok(())
    }

    pub fn events(&self) -> Vec<Op> {
        self.state.lock().unwrap().events.clone()
    }

    pub fn temp_key(&self, prefix: &str) -> Result<String, BoxError> {
        for event in self.events() {
            if let Op::Put(key, _, _) = event {
                if let Some(suffix) = key.strip_prefix(prefix) {
                    if suffix.len() == 32
                        && suffix
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                    {
                        return Ok(key);
                    }
                }
            }
        }
        Err("missing or invalid temporary key".into())
    }

    pub fn expect_cleanup(
        &self,
        events: &mut Vec<Op>,
        stage: &str,
        first: bool,
    ) -> Result<(), BoxError> {
        events.push(Op::ListVersions(stage.into()));
        if first {
            // Only the first unversioned cleanup on this client needs a probe.
            let probe = self.temp_key("tmp/blob-upload/.cond-delete-probe-")?;
            events.extend([
                Op::Put(
                    probe.clone(),
                    "application/octet-stream".into(),
                    b"probe".to_vec(),
                ),
                Op::ConditionalDelete(probe.clone()),
                Op::Delete(probe),
            ]);
        }
        events.push(Op::Delete(stage.into()));
        Ok(())
    }
}
