//! Public connection-registry lifecycle and native legacy-profile refusal (#356a).

use super::super::{
    event, expect_frame, initial_state, mail, push, stream_headers, BoxError, Frames, REQUEST_ID,
    SERIAL,
};
use crate::common;
use crate::common::boot::CommandBootExt;
use http_body_util::BodyExt;
use hyper::{Request, Response};

use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::{
    jmap::{push::WebSocketRoute, sse::EventSourceRoute, JmapCommands},
    TrustedProxies,
};
use setjoind::{Config, Gateway, RouteTable};
use std::{sync::Arc, time::Duration};

async fn service(
    db: &Db,
) -> Result<WebSocketRoute<setjoin_http_adapters::jmap::jwks::Jwks>, BoxError> {
    let denylist = common::loaded_denylist(db).await?;
    let commands = Arc::new({
        let __tx_app = common::patient_exec(db.app.as_deref().ok_or("DB_APP_DSN required")?, 4)?;
        let __tx_worker = Some(common::patient_worker(
            db.worker.as_deref().ok_or("DB_WORKER_DSN required")?,
            4,
        )?);
        JmapCommands {
            tx_factory: crate::common::tx_factory_with(&__tx_app, &__tx_worker),
            services: None,
            exec: __tx_app,
            worker: __tx_worker,
            keys: common::recovery_keys(),
            issuer: "mailserver".into(),
            denylist: Some(denylist),
        }
    });
    Ok(WebSocketRoute::new(commands, db.direct.clone()))
}
async fn open(
    address: std::net::SocketAddr,
    account: &fixture::Account,
) -> Result<Frames, BoxError> {
    let response = common::send(
        address,
        Request::builder()
            .header("x-request-id", REQUEST_ID)
            .uri(format!("http://{address}/jmap/eventsource"))
            .header(
                "authorization",
                format!("Bearer {}", common::recovery_token(account.user)),
            )
            .body(common::full(""))?,
    )
    .await;
    stream_headers(&response, false)?;
    let mut stream = Frames {
        body: response.into_body(),
        buffer: Vec::new(),
    };
    expect_frame(&initial_state(account), &stream.next().await?)?;
    Ok(stream)
}
pub async fn eviction() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("sse-public-registry") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "sse-registry").await?;
    let b = fixture::account(&owner, "sse-registry-other").await?;
    let result = async {
        let mut ws = service(&db).await?;
        ws.max_clients = 2;
        let registry = ws.registry.clone();
        let routes = RouteTable::default()
            .with(EventSourceRoute::new(&ws))
            .with(ws);
        crate::common::assert_native_route(18, "GET", "/jmap/eventsource");
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: Duration::from_secs(10),
                edge_limit: None,
            },
            routes,
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let observed = async {
            let scope = mail::push_scope(&[&a, &b]);
            let watch = scope.watch(&db, &owner, &mail::channels(&a, &b)).await?;
            let mut first = open(address, &a).await?;
            let mut other = open(address, &b).await?;
            if !registry.is_online(a.user) || !registry.is_online(b.user) {
                return Err("SSE did not use public presence registry".into());
            }
            let denied = common::send(
                address,
                Request::builder()
                    .header("x-request-id", REQUEST_ID)
                    .uri(format!(
                        "http://{address}/jmap/eventsource?closeafter=state"
                    ))
                    .header(
                        "authorization",
                        format!("Bearer {}", common::recovery_token(a.user)),
                    )
                    .body(common::full(""))?,
            )
            .await;

            let (head, body) = denied.into_parts();
            let bytes = body.collect().await?.to_bytes();
            push::Failure::Plain(503, "too many connections\n").check(
                head.status.as_u16(),
                &head.headers,
                &bytes,
            )?;
            registry.evict_mailbox(a.mailbox);
            first.ended(Duration::from_secs(5)).await?;
            if registry.is_online(a.user) || !registry.is_online(b.user) {
                return Err("mailbox eviction removed wrong presence".into());
            }
            owner
                .query(
                    "SELECT pg_notify($1,$2)",
                    &[&format!("chat:{}", b.user), &r#"{"marker":"untargeted"}"#],
                )
                .await?;
            expect_frame(
                &event("chat", r#"{"marker":"untargeted"}"#),
                &other.next().await?,
            )?;
            let mut first = open(address, &a).await?;
            registry.evict_user(a.user);
            first.ended(Duration::from_secs(5)).await?;
            let first = open(address, &a).await?;
            drop(first);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while registry.is_online(a.user) {
                if tokio::time::Instant::now() >= deadline {
                    return Err("body drop leaked registry or budget".into());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let mut first = open(address, &a).await?;
            registry.shutdown();
            first.ended(Duration::from_secs(5)).await?;
            other.ended(Duration::from_secs(5)).await?;
            if registry.is_online(a.user) || registry.is_online(b.user) {
                return Err("shutdown retained presence".into());
            }
            let denied = common::send(
                address,
                Request::builder()
                    .header("x-request-id", REQUEST_ID)
                    .uri(format!(
                        "http://{address}/jmap/eventsource?closeafter=state"
                    ))
                    .header(
                        "authorization",
                        format!("Bearer {}", common::recovery_token(a.user)),
                    )
                    .body(common::full(""))?,
            )
            .await;

            let (head, body) = denied.into_parts();
            let bytes = body.collect().await?.to_bytes();
            push::Failure::Plain(401, "invalid token\n").check(
                head.status.as_u16(),
                &head.headers,
                &bytes,
            )?;
            watch.finish(&scope, &owner).await?.verify()?;
            Ok::<_, BoxError>(())
        }
        .await;
        server.abort();
        let _ = server.await;
        observed
    }
    .await;
    fixture::remove(&owner, &a).await?;
    fixture::remove(&owner, &b).await?;
    result
}
pub async fn legacy() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("sse-identity331") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "sse-identity").await?;
    let b = fixture::account(&owner, "sse-identity-other").await?;
    let result = async {
        // #356a: an HS256-shaped header grants nothing and selects no Go handoff;
        // the shared legacy key seam verifies it and this forgery fails.
        let legacy = "eyJhbGciOiJIUzI1NiJ9.e30.unverified";
        let upstream = common::fake_upstream(|_| async {
            Response::builder()
                .status(502)
                .body(common::full("Go must not be reached"))
                .unwrap()
        })
        .await;
        let ws = service(&db).await?;
        let routes = RouteTable::default().with(EventSourceRoute::new(&ws));
        crate::common::assert_native_route(18, "GET", "/jmap/eventsource");
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: Duration::from_secs(10),
                edge_limit: None,
            },
            routes,
        )?;
        let gateway = crate::common::with_auth_probe(gateway, Some(upstream));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let observed = async {
            let scope = mail::push_scope(&[&a, &b]);
            let watch = scope.watch(&db, &owner, &mail::channels(&a, &b)).await?;
            // A forged legacy Bearer takes precedence over a valid cookie (Go's
            // Bearer-first selection) and is refused natively.
            let response = common::send(
                address,
                Request::builder()
                    .uri(format!(
                        "http://{address}/jmap/eventsource?closeafter=state"
                    ))
                    .header("authorization", format!("Bearer {legacy}"))
                    .header(
                        "cookie",
                        format!("access_token={}", common::recovery_token(a.user)),
                    )
                    .body(common::full(""))?,
            )
            .await;
            let status = response.status();
            let body = response.into_body().collect().await?.to_bytes();
            if status != 401 || body.as_ref() != b"invalid token\n" {
                return Err(
                    format!("forged legacy Bearer was not refused natively: {status}").into(),
                );
            }
            // An unused legacy cookie cannot redirect an ordinary verified Bearer stream.
            let response = common::send(
                address,
                Request::builder()
                    .uri(format!(
                        "http://{address}/jmap/eventsource?closeafter=state"
                    ))
                    .header(
                        "authorization",
                        format!("Bearer {}", common::recovery_token(a.user)),
                    )
                    .header("cookie", format!("access_token={legacy}"))
                    .body(common::full(""))?,
            )
            .await;
            if response.status() != 200 {
                return Err("unused legacy cookie stole Bearer authority".into());
            }
            let _ = common::body_bytes(response).await;
            watch.finish(&scope, &owner).await?.verify()?;
            let response = common::send(
                address,
                Request::builder()
                    .uri(format!("http://{address}/_gateway/metrics"))
                    .body(common::full(""))?,
            )
            .await;
            let metrics = String::from_utf8(common::body_bytes(response).await.to_vec())?;
            if !setjoin_conformance::active_metrics(&metrics) {
                return Err(format!("invalid host metrics {metrics}").into());
            }
            Ok::<_, BoxError>(())
        }
        .await;
        server.abort();
        let _ = server.await;
        observed
    }
    .await;
    fixture::remove(&owner, &a).await?;
    fixture::remove(&owner, &b).await?;
    result
}

pub async fn executable() -> Result<(), BoxError> {
    use std::{
        io::Read,
        os::unix::process::CommandExt,
        process::{Command, Stdio},
    };
    struct Process(crate::common::boot::Child);
    impl Drop for Process {
        fn drop(&mut self) {
            let pid = self.0.id();
            unsafe {
                libc::kill(pid as i32, libc::SIGTERM);
            }
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while self.0.try_wait().ok().flatten().is_none() {
                if std::time::Instant::now() >= deadline {
                    let _ = self.0.kill();
                    break;
                }
                #[allow(
                    clippy::disallowed_methods,
                    reason = "synchronous test harness polling/teardown"
                )]
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = self.0.wait();
            if let Ok(path) = std::env::var("GOFREE_RESOURCE_LEDGER") {
                use std::io::Write;
                if let Ok(mut ledger) = std::fs::OpenOptions::new().append(true).open(path) {
                    let _ = writeln!(
                        ledger,
                        "Stopped and reaped gofree-jmap5-executable PID {pid}"
                    );
                }
            }
        }
    }
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("sse-executable") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "sse-executable").await?;
    let result=async {
  let jwks=common::fake_upstream(|_|async {Response::builder().header("content-type","application/json").body(common::full(include_bytes!("../../../../tests/conformance/jmap/test-jwks.json").as_slice())).unwrap()}).await;
  let reserved = setjoin_conformance::ports::listener().await;let address=reserved.local_addr()?;drop(reserved);
  if let Ok(path)=std::env::var("GOFREE_RESOURCE_LEDGER") {
   use std::io::Write;writeln!(std::fs::OpenOptions::new().append(true).open(path)?,"Planned process gofree-jmap5-executable, assigned DB only, Go upstream unset, listener {address}")?;
  }
  let mut command=Command::new(env!("CARGO_BIN_EXE_setjoind"));
    command.arg("--subsystems=http");
  command.arg0("gofree-jmap5-executable").env_clear().env("GATEWAY_LISTEN",address.to_string()).env("AUTHSERVER_URL","http://127.0.0.1:1").env("DB_DSN", db.app_dsn()).env("DB_WORKER_DSN", db.worker_dsn()).env("DB_DIRECT_DSN",&db.direct).env("DB_ENCRYPTION_KEY","22".repeat(32)).env("AUTHSERVER_JWKS_URL",format!("http://{jwks}/.well-known/jwks.json")).env("GATEWAY_DB_POOL","4").env("SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS","15000").env("SETJOIN_PG_DEADLINE_MS","30000").stdout(Stdio::null()).stderr(Stdio::piped());
  if let Some(path)=std::env::var_os("LLVM_PROFILE_FILE"){
    command.env("LLVM_PROFILE_FILE",path);
}
let mut process=Process(command.spawn_boot()?);
  if let Ok(path)=std::env::var("GOFREE_RESOURCE_LEDGER") {
   use std::io::Write;writeln!(std::fs::OpenOptions::new().append(true).open(path)?,"Started gofree-jmap5-executable PID {}",process.0.id())?;
  }
  let deadline=tokio::time::Instant::now()+Duration::from_secs(15);
  loop {
   if process.0.try_wait()?.is_some(){let mut log=String::new();if let Some(mut e)=process.0.stderr.take(){let _=e.read_to_string(&mut log);}return Err(format!("SSE executable exited: {log}").into())}
   if tokio::net::TcpStream::connect(address).await.is_ok(){break}
   if tokio::time::Instant::now()>=deadline{return Err("SSE executable did not bind".into())}tokio::time::sleep(Duration::from_millis(20)).await;
  }
  let response=common::send(address,Request::builder().header("x-request-id",REQUEST_ID).uri(format!("http://{address}/jmap/eventsource?closeafter=state")).header("authorization",format!("Bearer {}",common::recovery_token(a.user))).body(common::full(""))?).await;

stream_headers(&response,false)?;
expect_frame(&initial_state(&a),std::str::from_utf8(&common::body_bytes(response).await)?)?;
  let metrics=common::send(address,Request::builder().uri(format!("http://{address}/_gateway/metrics")).body(common::full(""))?).await;
  if !setjoin_conformance::active_metrics(&String::from_utf8(common::body_bytes(metrics).await.to_vec())?){return Err("invalid host metrics".into())}
  drop(process);Ok::<_,BoxError>(())
 }.await;
    fixture::remove(&owner, &a).await?;
    result
}
