//! Operator seams: native catch-alls without Go, both rollbacks and build refusal.
use crate::common;
use common::BoxError;
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_edge_contract::routes::{edge_routes, Target};
use std::{
    path::PathBuf,
    process::{Child, Command, Stdio},
};
#[path = "catchall_oracle/assets.rs"]
mod assets;

fn ledger(text: &str) {
    use std::io::Write;
    if let Ok(path) = std::env::var("GOFREE_RESOURCE_LEDGER") {
        writeln!(
            std::fs::OpenOptions::new().append(true).open(path).unwrap(),
            "{text}"
        )
        .unwrap();
    }
}
struct Process {
    child: Child,
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        self.child.wait().expect("reap owned gateway");
    }
}
fn start(
    address: std::net::SocketAddr,
    auth: std::net::SocketAddr,
    valid_proxies: bool,
    website: Option<&std::path::Path>,
    config: bool,
) -> Process {
    ledger("Planned setjoind HTTP listener for catchall tests");
    let mut command = Command::new(env!("CARGO_BIN_EXE_setjoind"));
    command.arg("--subsystems=http");
    command
        .env_clear()
        .envs(setjoin_conformance::coverage_env())
        .env("GATEWAY_LISTEN", address.to_string())
        .env("AUTHSERVER_URL", format!("http://{auth}"))
        .envs((!valid_proxies).then_some(("GATEWAY_TRUSTED_PROXIES", "127.0.0.1/33")))
        .env("CORE_RATE_LIMIT", "10000")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(website) = website {
        command.env("WEBSITE_DIR", website);
    }
    if config {
        command.env("SETJOIN_CONFIG", "/operator/setjoin.yaml");
    }
    let child = command.spawn().unwrap();
    ledger(&format!(
        "Started owned gofree-catchall-gateway pid {}",
        child.id()
    ));
    Process { child }
}
async fn reserve() -> std::net::SocketAddr {
    setjoin_conformance::ports::address()
}
fn listens_here(pid: u32, addr: std::net::SocketAddr) -> bool {
    setjoin_conformance::ports::listens_here(pid, addr)
}
async fn ready(process: &mut Process, address: std::net::SocketAddr) {
    let end = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        assert!(
            process.child.try_wait().unwrap().is_none(),
            "gateway exited before listening"
        );
        if tokio::net::TcpStream::connect(address).await.is_ok()
            && listens_here(process.child.id(), address)
        {
            return;
        }
        assert!(tokio::time::Instant::now() < end, "gateway did not start");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}
#[tokio::test]
async fn executable_answers_all_six_catchalls_and_refuses_invalid_proxies() -> Result<(), BoxError>
{
    let go = common::fake_upstream(|r| async move {
        use http_body_util::BodyExt;
        let method = r.method().to_string();
        let uri = r.uri().to_string();
        let bytes = r.into_body().collect().await.unwrap().to_bytes();
        Response::builder()
            .status(207)
            .body(common::full(format!(
                "{method} {uri} {}",
                String::from_utf8_lossy(&bytes)
            )))
            .unwrap()
    })
    .await;
    {
        let address = reserve().await;
        let mut process = start(address, go, true, None, false);
        ready(&mut process, address).await;
        for (method, path, status) in [
            ("GET", "/catchall-unknown", 404),
            ("PATCH", "/api/phantom", 404),
            ("GET", "/api/chat/phantom", 401),
            ("GET", "/api/drive/phantom", 401),
            ("GET", "/api/meet/phantom/path", 401),
            ("PATCH", "/api/meet", 401),
            ("GET", "/a//b?x=%20", 307),
        ] {
            let reply = common::send(
                address,
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(common::full("opaque"))?,
            )
            .await;
            assert_eq!(reply.status().as_u16(), status, "{method} {path}");
            common::body_bytes(reply).await;
        }
        let response = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        let metrics = String::from_utf8(common::body_bytes(response).await.to_vec())?;
        assert!(setjoin_conformance::active_metrics(&metrics), "{metrics}");
    }
    let address = reserve().await;
    let mut disabled = start(address, go, false, None, false);
    let end = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let exited = loop {
        if let Some(status) = disabled.child.try_wait()? {
            break Some(status);
        }
        if tokio::time::Instant::now() >= end {
            break None;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };
    assert_eq!(exited.and_then(|s| s.code()), Some(1));
    let mut message = String::new();
    std::io::Read::read_to_string(disabled.child.stderr.as_mut().unwrap(), &mut message)?;
    assert!(
        message.contains("invalid trusted proxy prefix"),
        "{message}"
    );
    Ok(())
}
#[test]
fn all_fallbacks_are_local_in_the_compiled_edge_contract() {
    for path in ["/", "/api/", "/chat/", "/drive/", "/meet/", "/meet"] {
        let mut routes =
            edge_routes().filter(|r| r.scope.gateway() && r.method == "*" && r.path == path);
        assert_eq!(
            routes.next().map(|r| r.target),
            Some(Target::LocalRust),
            "{path}"
        );
        assert!(routes.all(|r| r.target == Target::LocalRust), "{path}");
    }
}
#[tokio::test]
async fn executable_serves_a_valid_build_and_refuses_invalid_artifacts() -> Result<(), BoxError> {
    let go = common::fake_upstream(|_| async {
        Response::builder()
            .status(418)
            .body(common::full("unexpected Go request"))
            .unwrap()
    })
    .await;
    let website = assets::website("startup-valid")?;
    let address = reserve().await;
    {
        let mut process = start(address, go, true, Some(&website.0), false);
        ready(&mut process, address).await;
        let response =
            common::send(address, Request::get("/style.css").body(common::full(""))?).await;
        assert_eq!(response.status().as_u16(), 200);
        assert_eq!(response.headers()["cache-control"], "public, max-age=3600");
        assert_eq!(
            response.headers()["content-type"],
            "text/css; charset=utf-8"
        );
        assert_eq!(common::body_bytes(response).await, "body {color: red}\n");
    }
    for kind in [
        "missing-manifest",
        "wrong-build",
        "corrupt-identity",
        "undeclared-file",
        "symlink",
        "escape",
    ] {
        let website = assets::website(kind)?;
        match kind {
            "missing-manifest" => {
                std::fs::remove_file(website.0.join("static-representations.v1.json"))?
            }
            "corrupt-identity" => std::fs::write(website.0.join("style.css"), "corrupt")?,
            "undeclared-file" => std::fs::write(website.0.join("extra.txt"), "undeclared")?,
            "symlink" => std::os::unix::fs::symlink(
                website.0.join("style.css"),
                website.0.join("linked.css"),
            )?,
            _ => {
                let file = website.0.join("static-representations.v1.json");
                let mut manifest: Value = serde_json::from_slice(&std::fs::read(&file)?)?;
                if kind == "wrong-build" {
                    manifest["buildId"] = json!("wrong");
                } else {
                    manifest["assets"][0]["path"] = json!("/../escape");
                }
                std::fs::write(file, serde_json::to_vec(&manifest)?)?;
            }
        }
        let address = reserve().await;
        let mut process = start(address, go, true, Some(&website.0), false);
        let end = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if let Some(status) = process.child.try_wait()? {
                assert!(!status.success(), "accepted {kind}");
                break;
            }
            assert!(
                tokio::time::Instant::now() < end,
                "invalid artifact started a listener: {kind}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            tokio::net::TcpStream::connect(address).await.is_err(),
            "invalid artifact opened a listener: {kind}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn executable_refuses_unreadable_operator_config() -> Result<(), BoxError> {
    let address = reserve().await;
    let mut process = start(address, address, true, None, true);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if let Some(status) = process.child.try_wait()? {
            assert!(!status.success());
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "unreadable config did not refuse startup"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(tokio::net::TcpStream::connect(address).await.is_err());
    Ok(())
}
