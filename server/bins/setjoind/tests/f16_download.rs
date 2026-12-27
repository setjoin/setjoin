//! Expectations for normal blob reads and immutable attachment transfers.
use crate::{
    common::{self, BoxError},
    f16_http::{json_rows, Window},
};
use http_body_util::BodyExt;
use hyper::{body::Incoming, Method, Request, Response};
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture::Account, harness::Db};
use setjoin_http_adapters::{
    blobs::{BlobCommands, BlobRoute},
    jmap::jwks::Jwks,
};
use setjoin_worker_adapters::blob_store::S3Store;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use tokio_postgres::Client;

pub const MODIFIED: &str = "Sat, 31 Oct 2026 00:00:00 GMT";
pub const ID: &str = "blob-download";
pub const SAMPLE: &[u8] = b"scoped attachment";

#[derive(Clone, Copy)]
pub enum Fault {
    None,
    Missing,
    GetFailed,
    Truncated,
    WrongSize,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Read {
    Head,
    Full,
    Part(usize, usize),
    Invalid,
}

impl Read {
    fn parse(req: &Request<Incoming>, key: &str, body: &[u8], size: usize) -> Option<Self> {
        if req.uri().path() != key || req.uri().query().is_some() || !body.is_empty() {
            return None;
        }
        let signed = common::s3::observe(req, body).ok()?;
        if signed["scope"] != "test-access/<date>/us-east-1/s3/aws4_request" {
            return None;
        }
        match (req.method(), req.headers().get("range")) {
            (&Method::HEAD, None) => Some(Self::Head),
            (&Method::GET, None) => Some(Self::Full),
            (&Method::GET, Some(raw)) => {
                let range = raw.to_str().ok()?.strip_prefix("bytes=")?;
                let (start, end) = range.split_once('-')?;
                let start = start.parse().ok()?;
                let end = end.parse().ok()?;
                (start <= end && end < size).then_some(Self::Part(start, end))
            }
            _ => None,
        }
    }
}

fn read_reply(read: Read, payload: bytes::Bytes, fault: Fault) -> Response<common::TestBody> {
    if read == Read::Invalid || matches!(fault, Fault::Missing) {
        return Response::builder()
            .status(404)
            .header("content-type", "application/xml")
            .body(common::full(
                "<Error><Code>NoSuchKey</Code><Message>missing object</Message></Error>",
            ))
            .unwrap();
    }
    if matches!(fault, Fault::GetFailed) && read != Read::Head {
        return Response::builder()
            .status(403)
            .header("content-type", "application/xml")
            .body(common::full(
                "<Error><Code>AccessDenied</Code><Message>denied</Message></Error>",
            ))
            .unwrap();
    }
    let mut reply = Response::builder()
        .header("content-type", "text/plain")
        .header("etag", "\"fixture\"")
        .header("last-modified", MODIFIED);
    let bytes = match read {
        Read::Part(start, end) => {
            reply = reply.status(206).header(
                "content-range",
                format!("bytes {start}-{end}/{}", payload.len()),
            );
            payload.slice(start..=end)
        }
        Read::Full if matches!(fault, Fault::Truncated) => payload.slice(..payload.len() - 3),
        _ => payload,
    };
    let length = bytes.len() + usize::from(matches!(fault, Fault::WrongSize));
    let body = if read == Read::Head {
        bytes::Bytes::new()
    } else {
        bytes
    };
    reply
        .header("content-length", length)
        .body(common::full(body))
        .unwrap()
}

pub struct Source {
    pub store: Arc<S3Store>,
    calls: Arc<Mutex<Vec<Read>>>,
}

impl Source {
    pub async fn new(hash: &str, bytes: &[u8], fault: Fault) -> Result<Self, BoxError> {
        let key = format!("/mailblobs/{hash}");
        let payload = bytes::Bytes::copy_from_slice(bytes);
        let calls = Arc::new(Mutex::new(vec![]));
        let capture = calls.clone();
        let endpoint = common::fake_upstream(move |mut req| {
            let key = key.clone();
            let payload = payload.clone();
            let calls = capture.clone();
            async move {
                let body = req.body_mut().collect().await.unwrap().to_bytes();
                if req.method() == Method::GET
                    && req.uri().path().trim_end_matches('/') == "/mailblobs"
                    && req.uri().query() == Some("location=")
                {
                    return Response::new(common::full(
                        "<LocationConstraint>us-east-1</LocationConstraint>",
                    ));
                }
                let read = Read::parse(&req, &key, &body, payload.len()).unwrap_or(Read::Invalid);
                calls.lock().unwrap().push(read);
                read_reply(read, payload, fault)
            }
        })
        .await;
        let store = Arc::new(S3Store::new(
            &format!("http://{endpoint}"),
            "mailblobs",
            "test-access",
            "test-secret",
        )?);
        Ok(Self { store, calls })
    }

    pub fn check(&self, expected: &[Read]) -> Result<(), BoxError> {
        let calls = std::mem::take(&mut *self.calls.lock().unwrap());
        if calls != expected {
            return Err(format!("expected S3 reads {expected:?}, got {calls:?}").into());
        }
        Ok(())
    }
}

pub async fn attach(
    owner: &Client,
    account: &Account,
    hash: &str,
    size: usize,
    filename: &str,
) -> Result<(), BoxError> {
    let size = size as i64;
    owner
        .execute(
            "INSERT INTO blobs (sha256,minio_ref,size_bytes,content_type) \
         VALUES ($1,$1,$2,'text/plain')",
            &[&hash, &size],
        )
        .await?;
    let inserted = owner
        .execute(
            "INSERT INTO message_attachments \
         (message_id,received_at,blob_sha256,filename,content_type,disposition,size_bytes) \
         SELECT id,received_at,$1,$2,'text/plain','attachment',$3 FROM messages \
         WHERE id=$4 AND mailbox_id=$5",
            &[
                &hash,
                &filename,
                &size,
                &account.two_labels,
                &account.mailbox,
            ],
        )
        .await?;
    if inserted != 1 {
        return Err("missing message to attach to".into());
    }
    Ok(())
}

pub fn route(db: &Db, store: Arc<S3Store>, worker: &str) -> Result<BlobRoute<Jwks>, BoxError> {
    let exec = common::patient_exec(db.app_dsn(), 4)?;
    let worker_exec = common::patient_worker(worker, 4)?;
    Ok(BlobRoute(Arc::new(BlobCommands {
        tx_factory: common::tx_factory_with(&exec, &worker_exec),
        exec,
        worker_exec,
        keys: common::recovery_keys(),
        issuer: "mailserver".into(),
        store,
    })))
}

pub async fn metrics(address: SocketAddr) -> Result<(), BoxError> {
    let response = common::send(
        address,
        Request::get("/_gateway/metrics").body(common::full(""))?,
    )
    .await;
    if response.status() != 200
        || !setjoin_conformance::active_metrics(std::str::from_utf8(
            &common::body_bytes(response).await,
        )?)
    {
        return Err("invalid gateway metrics".into());
    }
    Ok(())
}

/// Each request is read-only, including refusals and transitions between
/// the cached and streaming paths. Re-open after a fixture grant is revoked.
pub struct ReadWindow<'a> {
    owner: &'a Client,
    accounts: &'a [&'a Account],
    hash: &'a str,
    window: Window,
    expected: Value,
}

async fn delivery_rows(
    owner: &Client,
    accounts: &[&Account],
    hash: &str,
) -> Result<Value, BoxError> {
    let mailboxes = accounts.iter().map(|a| a.mailbox).collect::<Vec<_>>();
    let users = accounts.iter().map(|a| a.user).collect::<Vec<_>>();
    let blobs = json_rows(
        owner,
        "SELECT to_jsonb(b)::text FROM blobs b WHERE sha256=$1",
        &[&hash],
    )
    .await?;
    let attachments = json_rows(
        owner,
        "SELECT to_jsonb(a)::text FROM message_attachments a JOIN messages m \
         ON a.message_id=m.id AND a.received_at=m.received_at \
         WHERE m.mailbox_id=ANY($1) ORDER BY a.id",
        &[&mailboxes],
    )
    .await?;
    let grants = json_rows(
        owner,
        "SELECT to_jsonb(g)::text FROM mailbox_delegates g \
        WHERE mailbox_id=ANY($1) ORDER BY mailbox_id,user_id,permission",
        &[&mailboxes],
    )
    .await?;
    let devices = json_rows(
        owner,
        "SELECT to_jsonb(d)::text FROM user_devices d WHERE user_id=ANY($1) ORDER BY id",
        &[&users],
    )
    .await?;
    let policies = json_rows(
        owner,
        "SELECT to_jsonb(p)::text FROM offline_policies p \
        WHERE scope_type='user' AND scope_id=ANY($1) ORDER BY id",
        &[&users],
    )
    .await?;
    Ok(
        json!({"blobs":blobs,"attachments":attachments,"grants":grants,"devices":devices,"policies":policies}),
    )
}

impl<'a> ReadWindow<'a> {
    pub async fn open(
        db: &Db,
        owner: &'a Client,
        accounts: &'a [&'a Account],
        hash: &'a str,
    ) -> Result<Self, BoxError> {
        let window = Window::open(db, owner, accounts).await?;
        let expected = delivery_rows(owner, accounts, hash).await?;
        Ok(Self {
            owner,
            accounts,
            hash,
            window,
            expected,
        })
    }

    pub async fn check(self) -> Result<(), BoxError> {
        check::same(
            "download state",
            &self.expected,
            &delivery_rows(self.owner, self.accounts, self.hash).await?,
        )?;
        self.window.check(self.owner, None).await
    }
}

pub async fn plain(
    response: Response<Incoming>,
    status: u16,
    expected: &[u8],
) -> Result<(), BoxError> {
    let actual = response.status().as_u16();
    let headers = response.headers().clone();
    let raw = common::body_bytes(response).await;
    check::reply(
        actual,
        &headers,
        &raw,
        status,
        Some("text/plain; charset=utf-8"),
    )?;
    check::api_headers(&headers, ID, &[])?;
    if raw.as_ref() != expected {
        return Err("unexpected plain text download error".into());
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Representation {
    Full,
    Partial(usize, usize), // inclusive start, exclusive end
    Multipart,
    Unmodified,
    PreconditionFailed,
    InvalidRange,
    Disjoint,
    Truncated,
}

fn multipart(boundary: &str) -> Result<Vec<u8>, BoxError> {
    if boundary.len() != 60 || !boundary.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("multipart boundary must be 60 hexadecimal characters".into());
    }
    // Both fixtures request the first two and final three bytes of SAMPLE.
    Ok(format!(
        "--{boundary}\r\nContent-Range: bytes 0-1/17\r\nContent-Type: text/plain\r\n\r\nsc\r\n\
         --{boundary}\r\nContent-Range: bytes 14-16/17\r\nContent-Type: text/plain\r\n\r\nent\r\n\
         --{boundary}--\r\n"
    )
    .into_bytes())
}

impl Representation {
    pub async fn check(
        self,
        response: Response<Incoming>,
        bytes: &[u8],
        attachment: Option<&str>,
        head: bool,
    ) -> Result<(), BoxError> {
        self.check_attachment(response, bytes, attachment, head, false)
            .await
    }
    pub async fn check_attachment(
        self,
        response: Response<Incoming>,
        bytes: &[u8],
        attachment: Option<&str>,
        head: bool,
        delegated: bool,
    ) -> Result<(), BoxError> {
        let headers = response.headers();
        let mut media = Some("text/plain");
        let mut range = None;
        let mut parts = Vec::new();
        let (status, expected) = match self {
            Self::Full | Self::Truncated => (200, bytes),
            Self::Partial(start, end) => {
                range = Some(format!("bytes {start}-{}/{}", end - 1, bytes.len()));
                (206, &bytes[start..end])
            }
            Self::Multipart => {
                let content = headers
                    .get("content-type")
                    .ok_or("missing multipart media type")?
                    .to_str()?;
                let boundary = content
                    .strip_prefix("multipart/byteranges; boundary=")
                    .ok_or("missing boundary")?;
                media = Some(content);
                parts.extend(multipart(boundary)?);
                (206, parts.as_slice())
            }
            Self::Unmodified => {
                media = None;
                (304, &b""[..])
            }
            Self::PreconditionFailed => (412, &b""[..]),
            Self::InvalidRange | Self::Disjoint => {
                media = Some("text/plain; charset=utf-8");
                if self == Self::Disjoint {
                    range = Some(format!("bytes */{}", bytes.len()));
                    (416, &b"invalid range: failed to overlap\n"[..])
                } else {
                    (416, &b"invalid range\n"[..])
                }
            }
        };
        if response.status() != status {
            return Err(format!("expected HTTP {status}, got {}", response.status()).into());
        }
        let etag = attachment
            .filter(|_| status != 416)
            .map(|hash| format!("\"{hash}\""));
        let disposition = attachment.map(|hash| format!("attachment; filename=\"{hash}\""));
        let modified = (attachment.is_none() && status != 416).then_some(MODIFIED);
        let cache = if delegated && status < 400 {
            "private, no-store"
        } else if attachment.is_some() && status < 400 {
            "private, max-age=31536000, immutable, no-transform"
        } else {
            "no-store"
        };
        let accept = (attachment.is_some() || matches!(status, 200 | 206)).then_some("bytes");
        let length = (status != 304).then(|| expected.len().to_string());
        let date = headers.get("date").ok_or("missing HTTP date")?.to_str()?;
        httpdate::parse_http_date(date)?;
        const PERMISSIONS: &str = "camera=(self), microphone=(self), autoplay=(self), \
            geolocation=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=()";
        let fields = [
            (
                "content-security-policy",
                Some("default-src 'none'; sandbox"),
            ),
            ("x-request-id", Some(ID)),
            ("x-content-type-options", Some("nosniff")),
            ("x-frame-options", Some("DENY")),
            ("referrer-policy", Some("strict-origin-when-cross-origin")),
            ("cross-origin-opener-policy", Some("same-origin")),
            ("permissions-policy", Some(PERMISSIONS)),
            ("cache-control", Some(cache)),
            ("content-disposition", disposition.as_deref()),
            ("etag", etag.as_deref()),
            ("last-modified", modified),
            ("content-type", media),
            ("content-length", length.as_deref()),
            ("content-range", range.as_deref()),
            ("date", Some(date)),
            ("accept-ranges", accept),
        ];
        for (name, value) in fields {
            check::header(headers, name, value)?;
        }
        if headers.len() != fields.iter().filter(|(_, v)| v.is_some()).count() {
            return Err("unexpected download headers".into());
        }
        let mut body = response.into_body();
        if self == Self::Truncated {
            let prefix = &bytes[..bytes.len() - 3];
            let mut received = Vec::new();
            while let Some(frame) = body.frame().await {
                // The gateway may close the response immediately on the short
                // upstream read. Any bytes delivered first must be the prefix.
                let Ok(frame) = frame else { return Ok(()) };
                let data = frame
                    .into_data()
                    .map_err(|_| "unexpected download trailers")?;
                received.extend_from_slice(&data);
                if !prefix.starts_with(&received) {
                    return Err("truncated stream changed the returned prefix".into());
                }
            }
            if received != prefix {
                return Err("unexpected short stream".into());
            }
        } else if body.collect().await?.to_bytes().as_ref() != if head { &[][..] } else { expected }
        {
            return Err("wrong download bytes".into());
        }
        Ok(())
    }
}

pub async fn problem(
    response: Response<Incoming>,
    status: u16,
    expected: Value,
) -> Result<(), BoxError> {
    let actual = response.status().as_u16();
    let headers = response.headers().clone();
    let bytes = common::body_bytes(response).await;
    check::reply(
        actual,
        &headers,
        &bytes,
        status,
        Some("application/problem+json"),
    )?;
    check::api_headers(&headers, ID, &[])?;
    common::problem_bytes::check(status, &bytes)?;
    check::same(
        "download problem",
        &expected,
        &setjoin_http_wire::input::parse_json(&bytes)?,
    )?;
    Ok(())
}
