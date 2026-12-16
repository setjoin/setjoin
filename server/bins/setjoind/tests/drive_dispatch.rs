//! Exercise the compiled routes and fail closed on invalid listener settings.
use crate::common::boot::CommandBootExt;
use crate::common::boot::{Child, HttpStartup};
mod common;
use common::BoxError;
use http_body_util::BodyExt;
use hyper::{Request, Response};
use serde_json::json;
use setjoin_conformance::{fixture, harness::Db};
use std::{
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

#[tokio::test]
async fn executable_serves_all_ten_sharing_routes_natively() -> Result<(), BoxError> {
    run(HttpStartup::Native).await
}
#[tokio::test]
async fn invalid_connection_capacity_refuses_startup() -> Result<(), BoxError> {
    run(HttpStartup::BadCapacity).await
}
#[tokio::test]
async fn invalid_proxy_configuration_refuses_startup() -> Result<(), BoxError> {
    run(HttpStartup::BadProxy).await
}

struct Owned(Child);
impl Drop for Owned {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            // The unreaped Child owns this PID; it cannot be reused by another task.
            unsafe {
                libc::kill(self.0.id() as i32, libc::SIGTERM);
            }
            for _ in 0..50 {
                if self.0.try_wait().ok().flatten().is_some() {
                    return;
                }
                #[allow(
                    clippy::disallowed_methods,
                    reason = "synchronous test harness polling/teardown"
                )]
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}
async fn run(startup: HttpStartup) -> Result<(), BoxError> {
    use std::os::unix::process::CommandExt;
    let Some(db) = Db::for_case("drive1-executable") else {
        return Ok(());
    };
    let c = db.connect().await?;
    let a = fixture::account(&c, "drive1-exec-owner").await?;
    let b = fixture::account(&c, "drive1-exec-grantee").await?;
    let role: i64 = c
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions) VALUES('drive1-exec-'||$1::bigint::text,ARRAY['sharing.read','sharing.manage']) RETURNING id",
            &[&a.user],
        )
        .await?
        .get(0);
    let result = std::panic::AssertUnwindSafe(async {
        c.execute("INSERT INTO admin_role_assignments(user_id,role_group_id) VALUES($1,$2)", &[&a.user, &role]).await?;
        let calendar: i64 = c.query_one("INSERT INTO calendars(mailbox_id,name,is_default) VALUES($1,'Drive executable',true) RETURNING id", &[&a.mailbox]).await?.get(0);
        let user_default: i64 = c
            .query_one(
                "INSERT INTO sharing_defaults(resource,owner_scope,owner_ref,audience,audience_ref,level,created_by) VALUES('calendar','user',$1,'everyone',$2,'none',$1) RETURNING id",
                &[&a.user, &a.domain],
            )
            .await?
            .get(0);
        let org_default: i64 = c
            .query_one(
                "INSERT INTO sharing_defaults(resource,owner_scope,owner_ref,audience,audience_ref,level,created_by) VALUES('calendar','org',$1,'everyone',$1,'none',$2) RETURNING id",
                &[&a.domain, &a.user],
            )
            .await?
            .get(0);
        let email: String = c.query_one("SELECT email FROM users WHERE id=$1", &[&b.user]).await?.get(0);
        let hits = Arc::new(AtomicUsize::new(0));
        let observed = hits.clone();
        let auth_probe = common::fake_upstream(move |mut request| {
            let observed = observed.clone();
            async move {
                observed.fetch_add(1, Ordering::SeqCst);
                let bytes = request.body_mut().collect().await.unwrap().to_bytes();
                Response::builder()
                    .status(218)
                    .body(common::full(
                        json!({"method":request.method().as_str(),"uri":request.uri().to_string(),"body":String::from_utf8_lossy(&bytes),"probe":request.headers()["x-drive-probe"].to_str().unwrap()}).to_string(),
                    ))
                    .unwrap()
            }
        })
        .await;
        let jwks = common::fake_upstream(|_| async {
            Response::builder()
                .header("content-type", "application/json")
                .body(common::full(include_bytes!("../../../tests/conformance/jmap/test-jwks.json").as_slice()))
                .unwrap()
        })
        .await;
        let reserved = setjoin_conformance::ports::listener().await;
        let address = reserved.local_addr()?;
        drop(reserved);
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../test-results/gofree-drive1");
        std::fs::create_dir_all(&dir)?;
        let log = std::fs::File::create(dir.join(format!("gofree-drive1-exec-{}-{startup:?}.log", a.user)))?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_setjoind"));
        command.arg("--subsystems=http");
        command.arg0("gofree-drive1-gateway").env_clear();
        for (key, value) in [
            ("GATEWAY_LISTEN", address.to_string()),
            ("AUTHSERVER_URL", format!("http://{auth_probe}")),
            ("DB_DSN", db.app_dsn().to_owned()),
            ("DB_WORKER_DSN", db.worker_dsn().to_owned()),
            ("DB_DIRECT_DSN", db.direct.clone()),
            ("DB_ENCRYPTION_KEY", "22".repeat(32)),
            ("AUTHSERVER_JWKS_URL", format!("http://{jwks}/.well-known/jwks.json")),
            ("CORE_RATE_LIMIT", "100000".into()),
            ("ADMIN_RATE_LIMIT", "100000".into()),
        ] {
            command.env(key, value);
        }
        let invalid = startup.configure(&mut command);

        if let Ok(path) = std::env::var("LLVM_PROFILE_FILE") {
            command.env("LLVM_PROFILE_FILE", path);
        }
        ledger(&format!("Plan gofree-drive1-gateway executable at {address}, assigned DB only"))?;
        let mut child = Owned(command.stdout(Stdio::from(log.try_clone()?)).stderr(if invalid.is_some() { Stdio::piped() } else { Stdio::from(log) }).spawn_boot()?);
        ledger(&format!("Started gofree-drive1-gateway PID {}", child.0.id()))?;
        if let Some(diagnostic) = invalid {
            child.0.expect_refusal(diagnostic).await?;
            let pid = child.0.id();
            drop(child);
            ledger(&format!("Stopped/reaped gofree-drive1-gateway PID {pid}"))?;

            if hits.load(Ordering::SeqCst) != 0 {
                return Err("unexpected auth forwarding".into());
            }
            return Ok::<_, BoxError>(());
        }
        child.0.expect_ready().await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = child.0.try_wait()? {
                return Err(format!("gateway exited: {status}").into());
            }
            if tokio::net::TcpStream::connect(address).await.is_ok() {
                break;
            }
            if tokio::time::Instant::now() > deadline {
                return Err("gateway startup timeout".into());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let requests = vec![
            ("GET", "/api/me/sharing".to_owned(), String::new(), 200),
            ("POST", "/api/me/sharing/delegates".to_owned(), json!({"granteeEmail":email,"permission":"read"}).to_string(), 201),
            ("DELETE", format!("/api/me/sharing/delegates/{}", b.user), String::new(), 204),
            ("PUT", "/api/me/sharing/default".to_owned(), json!({"audience":"everyone","level":"read"}).to_string(), 200),
            ("DELETE", format!("/api/me/sharing/default/{user_default}"), String::new(), 204),
            ("GET", "/api/admin/sharing/defaults".to_owned(), String::new(), 200),
            (
                "POST",
                "/api/admin/sharing/defaults".to_owned(),
                json!({"ownerScope":"org","ownerRef":a.domain,"audience":"everyone","audienceRef":a.domain,"level":"read"}).to_string(),
                200,
            ),
            ("DELETE", format!("/api/admin/sharing/defaults/{org_default}"), String::new(), 204),
            ("GET", format!("/api/admin/sharing/users/{}", a.user), String::new(), 200),
            ("GET", format!("/api/admin/sharing/audit?user_id={}", a.user), String::new(), 200),
        ];
        for (index, (method, path, body, status)) in requests.iter().enumerate() {
            let uri = format!("{path}{}probe={index}", if path.contains('?') { "&" } else { "?" });
            let response = common::send(
                address,
                Request::builder()
                    .method(*method)
                    .uri(&uri)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("authorization", format!("Bearer {}", token(a.user)))
                    .header("x-drive-probe", index.to_string())
                    .header("x-audit-reason", "executable fixture")
                    .header("content-type", "application/json")
                    .body(common::full(body.clone()))?,
            )
            .await;
            let got = response.status().as_u16();
            let headers = response.headers().clone();
            let bytes = common::body_bytes(response).await;
            if got != *status {
                return Err(format!(
                    "native {uri}: {got} {} headers={:?} gateway log: {}",
                    String::from_utf8_lossy(&bytes),
                    headers,
                    std::fs::read_to_string(dir.join(format!("gofree-drive1-exec-{}-{startup:?}.log", a.user))).unwrap_or_default()
                )
                .into());
            }
        }
        let response = common::send(address, Request::get("/_gateway/metrics").body(common::full(""))?).await;
        assert_eq!(response.status(), 200);
        let metrics = String::from_utf8(common::body_bytes(response).await.to_vec())?;
        assert!(setjoin_conformance::active_metrics(&metrics), "{metrics}");
        if hits.load(Ordering::SeqCst) != 0 {
            return Err("unexpected auth forwarding".into());
        }
        let state: i64 = c.query_one("SELECT jmap_state FROM calendars WHERE id=$1 AND mailbox_id=$2", &[&calendar, &a.mailbox]).await?.get(0);
        if state != 2 {
            return Err("native calendar writes missing".into());
        }
        let pid = child.0.id();
        drop(child);
        ledger(&format!("Stopped/reaped gofree-drive1-gateway PID {pid}"))?;
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    c.execute(
        "DELETE FROM sharing_defaults WHERE created_by=$1",
        &[&a.user],
    )
    .await?;
    c.execute(
        "DELETE FROM calendars WHERE mailbox_id IN($1,$2)",
        &[&a.mailbox, &b.mailbox],
    )
    .await?;
    c.batch_execute(&format!(
        "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE user_id={} OR before_state->>'actor'='drive1@test'; DELETE FROM admin_role_assignments WHERE role_group_id={role}; COMMIT;",
        a.user
    ))
    .await?;
    c.execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
        .await?;
    fixture::remove(&c, &a).await?;
    fixture::remove(&c, &b).await?;
    match result {
        Ok(r) => r,
        Err(p) => std::panic::resume_unwind(p),
    }
}
use futures_util::FutureExt;
fn token(user: i64) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let h = B.encode(json!({"alg":"ES256","kid":"test-es256-1","typ":"JWT"}).to_string());
    let b = B.encode(
        json!({"uid":user,"email":"drive1@test","admin":true,"perms":["sharing.manage"],"typ":"access","jti":"drive1-exec","fam":"drive1-exec","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-10,"exp":now+600}).to_string(),
    );
    let sig: p256::ecdsa::Signature = SigningKey::from_slice(&[0x11; 32])
        .unwrap()
        .sign(format!("{h}.{b}").as_bytes());
    format!("{h}.{b}.{}", B.encode(sig.to_bytes()))
}
fn ledger(line: &str) -> Result<(), BoxError> {
    use std::io::Write;
    if let Ok(path) = std::env::var("GOFREE_RESOURCE_LEDGER") {
        writeln!(
            std::fs::OpenOptions::new().append(true).open(path)?,
            "{line}"
        )?;
    }
    Ok(())
}
