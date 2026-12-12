//! Drive a real DAV client through the same per-request checks used by the
//! direct cases. Each HTTP exchange reaches the running test gateway. The
//! client receives that response only after its committed effects are visible.
use crate::calendar_mail_checks::Reply;
use crate::common::{self, BoxError};
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{HeaderMap, Request, Response};
use serde_json::Value;
use std::{future::Future, net::SocketAddr, path::Path, process::Stdio, time::Duration};
use tokio::sync::{mpsc, oneshot};

pub const REQUEST_ID: &str = "dav-http";

pub struct RequestData {
    pub method: String,
    pub path: String,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl RequestData {
    pub fn new(
        method: &str,
        path: &str,
        body: &str,
        headers: &[(&str, String)],
    ) -> Result<Self, BoxError> {
        let mut builder = Request::builder()
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("x-request-id", REQUEST_ID);
        for (name, value) in headers {
            builder = builder.header(*name, value);
        }
        Ok(Self {
            method: method.to_owned(),
            path: path.to_owned(),
            headers: builder.body(())?.into_parts().0.headers,
            body: Bytes::copy_from_slice(body.as_bytes()),
        })
    }

    pub async fn send(&self, address: SocketAddr, actor: i64) -> Result<Reply, BoxError> {
        let mut request = Request::builder()
            .method(self.method.as_str())
            .uri(&self.path)
            .body(common::full(self.body.clone()))?;
        *request.headers_mut() = self.headers.clone();
        request.headers_mut().insert(
            "authorization",
            format!("Bearer {}", common::recovery_token(actor)).parse()?,
        );
        Ok(Reply::read(common::send(address, request).await).await)
    }
}

fn ledger(description: &str) -> Result<(), BoxError> {
    use std::io::Write;
    if let Some(path) = std::env::var_os("SETJOIN_TEST_RESOURCE_LEDGER") {
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        writeln!(log, "DAV test {} {description}", std::process::id())?;
    }
    Ok(())
}

type Message = (RequestData, oneshot::Sender<Response<common::TestBody>>);

async fn accept(
    request: Request<hyper::body::Incoming>,
    tx: mpsc::Sender<Message>,
) -> Result<Response<common::TestBody>, BoxError> {
    let (parts, body) = request.into_parts();
    let step = RequestData {
        method: parts.method.to_string(),
        path: parts
            .uri
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .to_owned(),
        headers: parts.headers,
        body: body.collect().await?.to_bytes(),
    };
    let (respond, reply) = oneshot::channel();
    tx.send((step, respond))
        .await
        .map_err(|_| "DAV client relay stopped")?;
    Ok(reply.await?)
}

pub async fn drive<F, Fut>(protocol: &str, mut exchange: F) -> Result<(usize, Value), BoxError>
where
    F: FnMut(usize, RequestData) -> Fut,
    Fut: Future<Output = Result<Reply, BoxError>>,
{
    let (tx, mut requests) = mpsc::channel::<Message>(8);
    let observer = common::fake_upstream(move |request| {
        let tx = tx.clone();
        async move {
            accept(request, tx).await.unwrap_or_else(|_| {
                let mut response = Response::new(common::full("DAV client relay stopped"));
                *response.status_mut() = hyper::StatusCode::INTERNAL_SERVER_ERROR;
                response
            })
        }
    })
    .await;
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/conformance")
        .join(protocol)
        .join("live-client.py");
    let python = std::env::var_os("SETJOIN_DAV_PYTHON").unwrap_or_else(|| "python3".into());
    ledger(&format!("starting {protocol} client on loopback"))?;
    let child = tokio::process::Command::new(python)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .arg("-I")
        .arg("-B")
        .arg(script)
        .arg(format!("http://{observer}"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    ledger(&format!("started {protocol} client pid={:?}", child.id()))?;
    let output = child.wait_with_output();
    tokio::pin!(output);
    let mut count = 0;
    let deadline = tokio::time::sleep(Duration::from_secs(180));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => {
                return Err(format!("{protocol} client deadline after {count} requests").into());
            }
            result = &mut output => {
                let result = result?;
                ledger(&format!("reaped {protocol} client after {count} requests"))?;
                if !result.status.success() {
                    return Err(format!(
                        "{protocol} live client failed after {count} requests, verify SETJOIN_DAV_PYTHON and pinned client packages"
                    ).into());
                }
                return Ok((count, setjoin_http_wire::input::parse_json(&result.stdout)?));
            }
            Some((step, send)) = requests.recv() => {
                let reply = exchange(count, step).await.map_err(|e| {
                    format!("{protocol} client exchange {}: {e}", count + 1)
                })?;
                let mut response = Response::builder()
                    .status(reply.status)
                    .body(common::full(reply.body))?;
                *response.headers_mut() = reply.headers;
                send.send(response).map_err(|_| "DAV client left during response")?;
                count += 1;
            }
        }
    }
}

pub async fn executable(address: SocketAddr, app: &str) -> Result<common::boot::Child, BoxError> {
    use common::boot::CommandBootExt;
    use std::process::{Command, Stdio};
    let jwks = common::fake_upstream(|_| async {
        Response::new(common::full(include_str!(
            "../../../tests/conformance/jmap/test-jwks.json"
        )))
    })
    .await;
    let mut command = Command::new(env!("CARGO_BIN_EXE_setjoind"));
    command.arg("--subsystems=http");
    command
        .env_clear()
        .env("GATEWAY_LISTEN", address.to_string())
        .env("AUTHSERVER_URL", "http://127.0.0.1:1")
        .env("AUTHSERVER_JWKS_URL", format!("http://{jwks}/jwks"))
        .env("DB_DSN", app)
        .env("DB_DIRECT_DSN", std::env::var("DB_DIRECT_DSN")?)
        .env("GATEWAY_DB_POOL", "4")
        .env("CORE_RATE_LIMIT", "100000")
        .env("SETJOIN_PG_DEADLINE_MS", "30000")
        .env("SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS", "30000")
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
        command.env("LLVM_PROFILE_FILE", profile);
    }
    ledger("starting setjoind HTTP gateway on loopback")?;
    let mut child = command.spawn_boot()?;
    ledger(&format!("setjoind HTTP gateway pid={} started", child.id()))?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        if let Some(status) = child.try_wait()? {
            return Err(format!("production gateway exited: {status}").into());
        }
        if tokio::net::TcpStream::connect(address).await.is_ok() {
            break;
        }
        if tokio::time::Instant::now() > deadline {
            return Err("production gateway never listened".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    Ok(child)
}
