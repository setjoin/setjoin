//! File, environment and live configuration through the executable's HTTP listener.
use crate::reply::Expected;
use crate::static_assets::documents::{autoconfig, favicon, login, redirect, well_known};
use setjoin_conformance::check;
use std::net::SocketAddr;

const REQUEST_ID: &str = "gateway-config-test";
const PROFILE: &str = "/.well-known/setjoin";
const RELOAD: &str = "/api/admin/reload";
const DOWNLOAD: &str = "/downloads/asset/SetJoin_latest_linux-x86_64.deb";
const LOCAL: &str = "/updates/SetJoin_latest_linux-x86_64.deb";
const INVALID_ALGORITHM: &str =
    r#"SMIME_ENCRYPT_ALGORITHM must be "aes-256-gcm" or "aes-256-cbc" (got "typo")"#;
const INVALID_FILE: &str = "smime:\n  encrypt_algorithm: typo\n";
use crate::common;
use crate::common::boot::Child;
use crate::common::boot::CommandBootExt;
use common::BoxError;
use hyper::{Request, Response};
use setjoin_conformance::harness::Db;
use std::{
    os::unix::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn grant_admin_role(
    owner: &tokio_postgres::Client,
    user_id: i64,
    label: &str,
    perms: &[&str],
) -> Result<i64, BoxError> {
    let name = format!("gwconfig-{label}-{user_id}");
    let role_id: i64 = owner.query_one("INSERT INTO admin_role_groups(name,permissions,sod_class) VALUES($1,$2,'system') RETURNING id", &[&name, &perms]).await?.get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&user_id, &role_id],
        )
        .await?;
    Ok(role_id)
}

async fn revoke_admin_role(owner: &tokio_postgres::Client, role_id: i64) -> Result<(), BoxError> {
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=$1",
            &[&role_id],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role_id])
        .await?;
    Ok(())
}

struct Process {
    child: Child,
    dir: PathBuf,
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        self.child.wait().expect("reap owned gateway");
        std::fs::remove_dir_all(&self.dir).expect("remove owned configuration");
    }
}
async fn start(db: &Db, yaml: &str) -> Result<(Process, std::net::SocketAddr), BoxError> {
    start_configured(db, yaml, &[]).await
}
async fn start_configured(
    db: &Db,
    yaml: &str,
    extra: &[(&str, String)],
) -> Result<(Process, std::net::SocketAddr), BoxError> {
    let keys = common::fake_upstream(|_| async {
        Response::new(common::full(
            include_bytes!("../../../tests/conformance/jmap/test-jwks.json").as_slice(),
        ))
    })
    .await;
    let listener = setjoin_conformance::ports::listener().await;
    let address = listener.local_addr()?;
    drop(listener);
    let dir = std::env::temp_dir().join(format!(
        "gwconfig-{}-{}",
        std::process::id(),
        address.port()
    ));
    std::fs::create_dir(&dir)?;
    let file = dir.join("config.yaml");
    // Fixture paths are selected by this operator-owned configuration only.
    std::fs::write(&file, yaml)?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_setjoind"));
    command.arg("--subsystems=http");
    command
        .arg0("gwconfig-gateway")
        .env_clear()
        .env("GATEWAY_LISTEN", address.to_string())
        .env("AUTHSERVER_URL", "http://127.0.0.1:1")
        .env("SETJOIN_CONFIG", &file)
        .env("DB_DSN", db.app_dsn())
        .env("DB_WORKER_DSN", db.worker_dsn())
        .env("DB_DIRECT_DSN", &db.direct)
        .env("JWT_SECRET", "blobs1-test-jwt-secret-for-recording")
        .env("DB_ENCRYPTION_KEY", "22".repeat(32))
        .env("S3_ACCESS_KEY", "test-access")
        .env("S3_SECRET_KEY", "test-secret")
        .env("IMAP_ADDR", "127.0.0.1:0")
        .env("SMTP_SUBMISSION_ADDR", "127.0.0.1:0")
        .env(
            "AUTHSERVER_JWKS_URL",
            format!("http://{keys}/.well-known/jwks.json"),
        )
        .env("SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS", "15000")
        .env("SETJOIN_PG_DEADLINE_MS", "30000")
        .env("CORE_RATE_LIMIT", "100000")
        .env("ADMIN_RATE_LIMIT", "100000")
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(dir.join("stderr.log"))?);
    if let Some(file) = std::env::var_os("LLVM_PROFILE_FILE") {
        command.env("LLVM_PROFILE_FILE", file);
    }
    for (key, value) in extra {
        command.env(key, value);
    }
    let child = command.spawn_boot()?;
    let mut process = Process { child, dir };
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        if let Some(status) = process.child.try_wait()? {
            return Err(format!(
                "gateway exited at startup: {status}: {}",
                std::fs::read_to_string(process.dir.join("stderr.log"))?
            )
            .into());
        }
        if tokio::net::TcpStream::connect(address).await.is_ok() {
            break;
        }
        if tokio::time::Instant::now() > deadline {
            return Err("gateway failed to listen".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    Ok((process, address))
}
async fn check_metrics(address: std::net::SocketAddr) -> Result<(), BoxError> {
    let response = common::send(
        address,
        Request::get("/_gateway/metrics").body(common::full(""))?,
    )
    .await;
    if response.status() != 200 {
        return Err("gateway metrics unavailable".into());
    }
    let text = String::from_utf8(common::body_bytes(response).await.to_vec())?;
    if !setjoin_conformance::active_metrics(&text) {
        return Err("gateway metrics did not report the active runtime".into());
    }
    Ok(())
}
#[tokio::test]
async fn airgap_download_uses_local_updates() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("gwconfig-download").expect("required disposable database");
    let (_process, address) = start(&db, "network:\n  mode: airgap\n").await?;
    get(address, DOWNLOAD, "mail.test", None, redirect(302, LOCAL)).await?;
    check_metrics(address).await
}

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

struct Workspace(PathBuf);
impl Drop for Workspace {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).expect("remove owned gateway workspace");
    }
}
fn workspace() -> Result<Workspace, BoxError> {
    let parent = std::env::temp_dir();
    let path = parent.join(format!("gwconfig-fixture-{}", std::process::id()));
    std::fs::create_dir(&path)?;
    Ok(Workspace(path))
}
fn website(path: &std::path::Path) -> Result<(), BoxError> {
    std::fs::create_dir_all(path.join("_app"))?;
    let mut assets = vec![];
    for (name, body) in [
        ("index.html", "<html>GWCONFIG</html>\n"),
        ("_app/version.json", "{\"version\":\"gwconfig-v1\"}\n"),
    ] {
        std::fs::write(path.join(name), body)?;
        assets.push(json!({"path":format!("/{name}"),"identityBytes":body.len(),"identitySha256":format!("{:x}",Sha256::digest(body.as_bytes())),"representations":{}}));
    }
    std::fs::write(
        path.join("static-representations.v1.json"),
        serde_json::to_vec(&json!({"schemaVersion":1,"buildId":"gwconfig-v1","assets":assets}))?,
    )?;
    for relative in [
        "index.html",
        "_app/version.json",
        "static-representations.v1.json",
    ] {
        std::fs::File::open(path.join(relative))?.set_times(
            std::fs::FileTimes::new().set_modified(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
            ),
        )?;
    }
    Ok(())
}
async fn verify(
    response: Response<hyper::body::Incoming>,
    expected: Expected,
) -> Result<(), BoxError> {
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = common::body_bytes_unchecked(response).await;
    expected.verify(REQUEST_ID, status, &headers, &body)
}

async fn get(
    address: SocketAddr,
    path: &str,
    domain: &str,
    token: Option<&str>,
    expected: Expected,
) -> Result<(), BoxError> {
    let mut request = Request::get(path)
        .header("host", domain)
        .header("x-request-id", REQUEST_ID);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    verify(
        common::send(address, request.body(common::full(""))?).await,
        expected,
    )
    .await
    .map_err(|err| format!("GET {path}: {err}").into())
}

fn scim_error(detail: &str) -> Expected {
    Expected::json_media(
        401,
        "application/scim+json",
        json!({
            "schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],
            "status":"401","scimType":"invalidToken","detail":detail
        }),
    )
}

#[tokio::test]
async fn yaml_enables_scim_and_selects_public_documents() -> Result<(), BoxError> {
    f7_case(true).await
}
async fn f7_case(scim: bool) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("gwconfig-f7").expect("required disposable database");
    let owner = db.connect().await?;
    let actor = setjoin_conformance::fixture::account(&owner, "gwconfig").await?;
    let role = grant_admin_role(&owner, actor.user, "f7", &["users.read"]).await?;
    let domain: String = owner
        .query_one("SELECT name FROM domains WHERE id=$1", &[&actor.domain])
        .await?
        .get(0);
    let work = workspace()?;
    let website_path = work.0.join("website");
    website(&website_path)?;
    // These are global operator settings, restored after the child exits.
    let saved: Vec<_> = owner
        .query(
            "SELECT key,value::text,encrypted,description FROM system_config WHERE key=ANY($1)",
            &[&vec![
                "ad_sync_domain",
                "ad_sync_ldap_host",
                "ldap_sync_enabled",
                "ldap_sync_host",
            ]],
        )
        .await?;
    owner.batch_execute("DELETE FROM system_config WHERE key IN ('ad_sync_domain','ad_sync_ldap_host','ldap_sync_enabled','ldap_sync_host'); INSERT INTO system_config(key,value) VALUES ('ad_sync_domain','\"gwconfig.test\"'),('ad_sync_ldap_host','\"127.0.0.1\"'),('ldap_sync_enabled','\"true\"'),('ldap_sync_host','\"127.0.0.1\"')").await?;
    let yaml = |website: &str| {
        format!("network:\n  mode: airgap\nscim:\n  enabled: {scim}\nad:\n  sync_enabled: true\nimap:\n  tls_addr: \"\"\ncrypto:\n  algorithm_profile: hybrid\nwebsite:\n  dir: {website}\n")
    };
    let result = async {
        let (_process, address) = start(&db, &yaml(website_path.to_str().ok_or("fixture path")?)).await?;
        let token = common::recovery_token_with(actor.user, json!({"admin":true,"perms":["users.read"]}));
        let registration = if scim {
            scim_error("Missing or invalid Authorization header")
        } else {
            let body = std::fs::read(website_path.join("index.html"))?;
            let tag = format!("\"sha256-{:x}\"", Sha256::digest(&body));
            Expected::bytes(200, Some("text/html; charset=utf-8"), body)
                .cache("no-cache")
                .with("etag", tag)
                .with("accept-ranges", "bytes")
                .with("vary", "Accept-Encoding")
                .with("last-modified", "Tue, 14 Nov 2023 22:13:20 GMT")
        };
        get(address, "/scim/v2/ServiceProviderConfig", &domain, None, registration).await?;
        for path in ["/api/admin/ad/health", "/api/admin/ldap/health"] {
            let health = json!({"lastSync":null,"status":"unknown","checked":0,"created":0,"updated":0,
                "disabled":0,"skipped":0,"errors":0,"pendingConflicts":0});
            get(address, path, &domain, Some(&token), Expected::json(200, health)).await?;
        }
        for (path, expected) in [
            (PROFILE, well_known("hybrid")),
            ("/.well-known/autoconfig/mail/config-v1.1.xml", autoconfig(&domain, false)),
            (DOWNLOAD, redirect(302, LOCAL)),
            ("/favicon.ico", favicon()),
        ] {
            get(address, path, &domain, None, expected).await?;
        }
        check_metrics(address).await
    }
    .await;
    owner.batch_execute("DELETE FROM system_config WHERE key IN ('ad_sync_domain','ad_sync_ldap_host','ldap_sync_enabled','ldap_sync_host')").await?;
    for row in saved {
        let key: String = row.get(0);
        let value: String = row.get(1);
        let encrypted: bool = row.get(2);
        let description: Option<String> = row.get(3);
        owner.execute("INSERT INTO system_config(key,value,encrypted,description) VALUES($1,$2::text::jsonb,$3,$4)", &[&key, &value, &encrypted, &description]).await?;
    }
    revoke_admin_role(&owner, role).await?;
    setjoin_conformance::fixture::remove(&owner, &actor).await?;
    result
}

fn reload_ok() -> Expected {
    Expected::json(200, json!({"status":"reloaded"}))
}
fn reload_error() -> Expected {
    Expected::json_media(
        500,
        "application/json",
        json!({"error":format!("config reload failed: {INVALID_ALGORITHM}")}),
    )
}

async fn reload_request(
    address: SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    expected: Expected,
) -> Result<(), BoxError> {
    // The command has no body schema. Even malformed body bytes must be ignored.
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "mail.test")
        .header("x-request-id", REQUEST_ID)
        .header("x-forwarded-for", "198.51.100.7")
        .header("authorization", format!("Bearer {token}"))
        .body(common::full("ignored malformed JSON"))?;
    verify(common::send(address, request).await, expected)
        .await
        .map_err(|err| format!("{method} {path}: {err}").into())
}

#[derive(Clone, Copy, PartialEq)]
enum Reload {
    Sequence,
    Success,
    Scoped,
    Invalid,
    Denied,
    Repeat,
}

#[tokio::test]
async fn reload_http_preserves_registration_and_last_good_settings() -> Result<(), BoxError> {
    reload_http_case(Reload::Sequence).await
}

async fn audit_after(
    owner: &tokio_postgres::Client,
    floor: i64,
    since: &str,
    denied: bool,
) -> Result<(), BoxError> {
    let rows = owner
        .query(
            "SELECT (to_jsonb(a)-ARRAY['id','occurred_at','checksum','prev_checksum'])::text,
        occurred_at BETWEEN $2::text::timestamptz AND clock_timestamp(), checksum IS NOT NULL
        FROM admin_audit_log a WHERE id>$1 ORDER BY id",
            &[&floor, &since],
        )
        .await?;
    if rows.len() != usize::from(denied) {
        return Err("unexpected reload audit count".into());
    }
    if let Some(row) = rows.first() {
        let expected = json!({"user_id":null,"ip":null,"action":"console.denied","target_type":"console","target_id":null,
            "before_state":{"actor":"x@test","target":"/admin/reload","missingPermission":"system.config"},
            "after_state":null,"notes":"/admin/reload"});
        check::same(
            "reload audit",
            &expected,
            &serde_json::from_str(row.get(0))?,
        )?;
        if !row.get::<_, bool>(1) || !row.get::<_, bool>(2) {
            return Err("reload audit outside call window or unsigned".into());
        }
    }
    Ok(())
}

async fn reload_http_case(case: Reload) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("gwconfig-reload").expect("required disposable database");
    let owner = db.connect().await?;
    let actor = setjoin_conformance::fixture::account(&owner, "gwconfig-reload").await?;
    let role = grant_admin_role(&owner, actor.user, "reload", &["system.config"]).await?;
    let saved = owner.query_opt("SELECT value::text,encrypted,description FROM system_config WHERE key='trusted_proxy_ips'", &[]).await?;
    owner
        .batch_execute("INSERT INTO system_config(key,value) VALUES('trusted_proxy_ips','[\"127.0.0.1\"]') ON CONFLICT(key) DO UPDATE SET value=excluded.value,encrypted=false")
        .await?;
    let before: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let result = async {
        let (process, address) = start(&db, "network:\n  mode: airgap\nscim:\n  enabled: true\n").await?;
        let file = process.dir.join("config.yaml");
        let mut alerts = db.listen("admin:alert").await?;
        let original = setjoin_conformance::fixture::snapshot(&owner, actor.mailbox).await?;
        let since: String = owner.query_one("SELECT clock_timestamp()::text", &[]).await?.get(0);
        let allowed = common::recovery_token_with(actor.user, json!({"admin":true,"perms":["system.config"]}));
        let denied = common::recovery_token(actor.user);
        let scoped = common::recovery_token_with(actor.user, json!({"admin":true,"perms":["system.config"],"domain":actor.domain}));
        let includes = |step| case == Reload::Sequence || case == step;
        let denied_attempt = includes(Reload::Denied);
        reload_request(address, "GET", PROFILE, &allowed, well_known("standard")).await?;
        audit_after(&owner, before, &since, false).await?;
        if denied_attempt {
            reload_request(address, "POST", RELOAD, &denied, Expected::problem(403, "Forbidden")).await?;
            audit_after(&owner, before, &since, true).await?;
            reload_request(address, "GET", PROFILE, &allowed, well_known("standard")).await?;
        }
        if includes(Reload::Scoped) {
            // The actor has a global system.config grant and a token scoped to their own domain.
            reload_request(address, "POST", RELOAD, &scoped, reload_ok()).await?;
            audit_after(&owner, before, &since, denied_attempt).await?;
            reload_request(address, "GET", PROFILE, &allowed, well_known("standard")).await?;
        }
        if includes(Reload::Success) || includes(Reload::Invalid) || includes(Reload::Repeat) {
            std::fs::write(&file, "network:\n  mode: china\ncrypto:\n  algorithm_profile: hybrid\nscim:\n  enabled: false\n")?;
            owner.batch_execute("UPDATE system_config SET value='[\"192.0.2.1\"]' WHERE key='trusted_proxy_ips'").await?;
            let calls = if includes(Reload::Repeat) { 2 } else { 1 };
            for _ in 0..calls {
                reload_request(address, "POST", RELOAD, &allowed, reload_ok()).await?;
                audit_after(&owner, before, &since, denied_attempt).await?;
                reload_request(address, "GET", PROFILE, &allowed, well_known("hybrid")).await?;
            }
            // The file changes, but route registration is fixed at boot.
            reload_request(address, "GET", "/scim/v2/Users", "opaque-invalid", scim_error("Invalid or expired SCIM token")).await?;
        }
        if includes(Reload::Invalid) {
            owner.batch_execute("UPDATE system_config SET value='[\"127.0.0.1\"]' WHERE key='trusted_proxy_ips'").await?;
            std::fs::write(&file, INVALID_FILE)?;
            reload_request(address, "POST", RELOAD, &allowed, reload_error()).await?;
            reload_request(address, "GET", PROFILE, &allowed, well_known("hybrid")).await?;
        }
        audit_after(&owner, before, &since, denied_attempt).await?;
        if original != setjoin_conformance::fixture::snapshot(&owner, actor.mailbox).await? || !alerts.drain(&owner).await?.is_empty() {
            return Err("reload changed mailbox or delivered an administrative alert".into());
        }
        check_metrics(address).await
    }
    .await;
    let audit_ids: Vec<i64> = owner.query("SELECT id FROM admin_audit_log WHERE id>$1 AND action='console.denied' AND notes='/admin/reload'", &[&before]).await?.iter().map(|r| r.get(0)).collect();
    owner
        .batch_execute("DELETE FROM system_config WHERE key='trusted_proxy_ips'")
        .await?;
    if let Some(row) = saved {
        let value: String = row.get(0);
        let encrypted: bool = row.get(1);
        let description: Option<String> = row.get(2);
        owner
            .execute("INSERT INTO system_config(key,value,encrypted,description) VALUES('trusted_proxy_ips',$1::text::jsonb,$2,$3)", &[&value, &encrypted, &description])
            .await?;
    }
    if !audit_ids.is_empty() {
        owner
            .batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
            .await?;
        owner
            .execute(
                "DELETE FROM admin_audit_log WHERE id=ANY($1)",
                &[&audit_ids],
            )
            .await?;
        owner.batch_execute("COMMIT").await?;
    }
    revoke_admin_role(&owner, role).await?;
    setjoin_conformance::fixture::remove(&owner, &actor).await?;
    result
}

async fn check_budget(address: SocketAddr, ip: Option<&str>, admit: bool) -> Result<(), BoxError> {
    let mut request = Request::get(PROFILE)
        .header("host", "mail.test")
        .header("x-request-id", REQUEST_ID);
    if let Some(ip) = ip {
        request = request.header("x-forwarded-for", ip)
    }
    let response = common::send(address, request.body(common::full(""))?).await;
    if admit {
        return verify(response, well_known("standard")).await;
    }
    // The global budget rejects the request before route headers are attached.
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = common::body_bytes_unchecked(response).await;
    check::reply(
        status,
        &headers,
        &body,
        429,
        Some("application/problem+json"),
    )?;
    check::header(&headers, "x-request-id", Some(REQUEST_ID))?;
    check::header(&headers, "cache-control", Some("no-store"))?;
    let date = headers.get("date").ok_or("missing date")?.to_str()?;
    httpdate::parse_http_date(date)?;
    check::header(&headers, "date", Some(date))?;
    if headers.len() != 5 {
        return Err("unexpected response headers on global throttle".into());
    }
    common::problem_bytes::check(status, &body)?;
    check::same(
        "rate limit",
        &check::problem(429, "", "rate limit exceeded"),
        &setjoin_http_wire::input::parse_json(&body)?,
    )?;
    Ok(())
}

async fn signal_and_wait(process: &mut Process, expected: &str) -> Result<(), BoxError> {
    let path = process.dir.join("stderr.log");
    let before = std::fs::read_to_string(&path)?.matches(expected).count();
    let pid = process.child.id();
    // The PID belongs to this child until it is reaped.
    if unsafe { libc::kill(pid as i32, libc::SIGHUP) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if let Some(status) = process.child.try_wait()? {
            return Err(format!("gateway exited after SIGHUP: {status}").into());
        }
        if std::fs::read_to_string(&path)?.matches(expected).count() > before {
            return Ok(());
        }
        if tokio::time::Instant::now() > deadline {
            return Err(format!("missing signal receipt: {expected}").into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

async fn proxy_reload_input(
    signal: bool,
    trust: &str,
    peer_still_trusted: bool,
) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("gwconfig-proxy-refresh").expect("required disposable database");
    let owner = db.connect().await?;
    let actor = setjoin_conformance::fixture::account(&owner, "gwconfig-proxy").await?;
    let role = grant_admin_role(&owner, actor.user, "proxy", &["system.config"]).await?;
    let saved = owner.query_opt("SELECT value::text,encrypted,description FROM system_config WHERE key='trusted_proxy_ips'", &[]).await?;
    owner
        .batch_execute("INSERT INTO system_config(key,value) VALUES('trusted_proxy_ips','[\"127.0.0.1\"]') ON CONFLICT(key) DO UPDATE SET value=excluded.value,encrypted=false")
        .await?;
    let ips = vec![
        "127.0.0.1",
        "198.51.100.61",
        "198.51.100.62",
        "198.51.100.63",
        "198.51.100.64",
    ];
    let counters = owner
        .query(
            "SELECT to_jsonb(r)::text FROM rate_limit_counters r WHERE key=ANY($1)",
            &[&ips],
        )
        .await?
        .into_iter()
        .map(|r| serde_json::from_str::<Value>(&r.get::<_, String>(0)))
        .collect::<Result<Vec<_>, _>>()?;
    owner
        .execute("DELETE FROM rate_limit_counters WHERE key=ANY($1)", &[&ips])
        .await?;
    let result = async {
        let yaml = "network:\n  mode: airgap\n";
        let (mut process, address) =
            start_configured(&db, yaml, &[("CORE_RATE_LIMIT", "2".into())]).await?;
        let file = process.dir.join("config.yaml");
        let token = common::recovery_token_with(
            actor.user,
            json!({"admin":true,"perms":["system.config"]}),
        );
        // Start the checks early enough in a fresh minute for both signal receipts.
        let seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs()
            % 60;
        if seconds > 35 {
            tokio::time::sleep(std::time::Duration::from_secs(61 - seconds)).await;
        }
        // Saturate both the socket peer and the first forwarded address independently.
        for ip in [None, Some(ips[1])] {
            for admit in [true, true, false] {
                check_budget(address, ip, admit).await?;
            }
        }
        owner
            .execute(
                "UPDATE system_config SET value=$1::text::jsonb WHERE key='trusted_proxy_ips'",
                &[&trust],
            )
            .await?;
        for valid in [false, true] {
            std::fs::write(&file, if valid { yaml } else { INVALID_FILE })?;
            if signal {
                signal_and_wait(
                    &mut process,
                    if valid {
                        "config reloaded successfully"
                    } else {
                        "config reload failed"
                    },
                )
                .await?;
            } else {
                let command = Request::post(RELOAD)
                    .header("host", "mail.test")
                    .header("x-forwarded-for", ips[2])
                    .header("x-request-id", REQUEST_ID)
                    .header("authorization", format!("Bearer {token}"))
                    .body(common::full(""))?;
                verify(
                    common::send(address, command).await,
                    if valid { reload_ok() } else { reload_error() },
                )
                .await?;
            }
            if !valid {
                check_budget(address, Some(ips[3]), true).await?;
            }
        }
        check_budget(address, Some(ips[1]), false).await?;
        check_budget(address, Some(ips[4]), peer_still_trusted).await?;
        check_metrics(address).await
    }
    .await;
    owner
        .batch_execute("DELETE FROM system_config WHERE key='trusted_proxy_ips'")
        .await?;
    if let Some(row) = saved {
        let value: String = row.get(0);
        let encrypted: bool = row.get(1);
        let description: Option<String> = row.get(2);
        owner
            .execute("INSERT INTO system_config(key,value,encrypted,description) VALUES('trusted_proxy_ips',$1::text::jsonb,$2,$3)", &[&value, &encrypted, &description])
            .await?;
    }
    owner
        .execute("DELETE FROM rate_limit_counters WHERE key=ANY($1)", &[&ips])
        .await?;
    let rows = serde_json::to_string(&counters)?;
    owner.execute("INSERT INTO rate_limit_counters SELECT * FROM jsonb_populate_recordset(NULL::rate_limit_counters,$1::text::jsonb)", &[&rows]).await?;
    revoke_admin_role(&owner, role).await?;
    setjoin_conformance::fixture::remove(&owner, &actor).await?;
    result
}
#[tokio::test]
async fn http_reload_refreshes_client_ip_budget_after_success_only() -> Result<(), BoxError> {
    proxy_reload_input(false, r#"["192.0.2.1"]"#, false).await
}
#[tokio::test]
async fn sighup_refreshes_client_ip_budget_after_success_only() -> Result<(), BoxError> {
    proxy_reload_input(true, r#"["192.0.2.1"]"#, false).await
}

#[tokio::test]
async fn double_underscore_environment_controls_startup_registration() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("gwconfig-alias").expect("required disposable database");
    let (_process, address) = start_configured(
        &db,
        "",
        &[
            ("SCIM__ENABLED", "true".into()),
            ("NETWORK__MODE", "airgap".into()),
        ],
    )
    .await?;
    get(
        address,
        "/scim/v2/Users",
        "mail.test",
        None,
        scim_error("Missing or invalid Authorization header"),
    )
    .await?;
    check_metrics(address).await
}

#[tokio::test]
async fn bare_reload_redirects_to_api_without_reaching_auth_listener() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("gwconfig-reload-alias").expect("required disposable database");
    let (_process, address) = start(&db, "network:\n  mode: airgap\n").await?;
    let request = Request::post("/admin/reload?x=1")
        .header("x-request-id", REQUEST_ID)
        .body(common::full("opaque"))?;
    verify(
        common::send(address, request).await,
        Expected::empty(308).with("location", "/api/admin/reload?x=1"),
    )
    .await?;
    check_metrics(address).await
}

#[tokio::test]
async fn reload_success_applies_new_settings() -> Result<(), BoxError> {
    reload_http_case(Reload::Success).await
}
#[tokio::test]
async fn reload_scoped_actor_with_global_grant() -> Result<(), BoxError> {
    reload_http_case(Reload::Scoped).await
}
#[tokio::test]
async fn reload_invalid_preserves_last_good_settings() -> Result<(), BoxError> {
    reload_http_case(Reload::Invalid).await
}
#[tokio::test]
async fn reload_denied_records_permission() -> Result<(), BoxError> {
    reload_http_case(Reload::Denied).await
}
#[tokio::test]
async fn reload_repeat_is_idempotent() -> Result<(), BoxError> {
    reload_http_case(Reload::Repeat).await
}

#[tokio::test]
async fn platform_reload_dispatch_returns_success() -> Result<(), BoxError> {
    use setjoin_http_adapters::TrustedProxies;
    use setjoind::{Config, Gateway, RouteTable};
    use std::sync::Arc;
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("gwconfig-status").expect("required disposable database");
    let owner = db.connect().await?;
    let actor = setjoin_conformance::fixture::account(&owner, "gwconfig-dispatch").await?;
    let role = grant_admin_role(&owner, actor.user, "dispatch", &["system.config"]).await?;
    let environment = std::collections::BTreeMap::from([
        (
            "DB_DSN".into(),
            db.app.clone().unwrap_or_else(|| db.dsn.clone()),
        ),
        (
            "JWT_SECRET".into(),
            "blobs1-test-jwt-secret-for-recording".into(),
        ),
        ("S3_ACCESS_KEY".into(), "test-access".into()),
        ("S3_SECRET_KEY".into(), "test-secret".into()),
        ("IMAP_ADDR".into(), "127.0.0.1:0".into()),
        ("SMTP_SUBMISSION_ADDR".into(), "127.0.0.1:0".into()),
    ]);
    let settings = setjoin_http_adapters::configuration::Settings::parse("", &environment)?;
    let runtime = Arc::new(setjoin_http_adapters::configuration::Runtime::new(
        environment,
        settings,
    )?);
    let exec = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 2)?;
    let worker = common::patient_worker(db.worker_dsn(), 2)?;
    let token =
        common::recovery_token_with(actor.user, json!({"admin":true,"perms":["system.config"]}));
    let result = async {
        let route = setjoin_admin_adapters::platform::PlatformRoute::new(
            exec.clone(),
            Arc::new(common::recovery_keys()),
            "mailserver".into(),
        )
        .with_worker(worker.clone())
        .with_configuration(runtime.clone());
        let routes = RouteTable::default().with(route);
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::default(),
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            routes,
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(gateway.serve_until(listener, async {
            let _ = stopped.await;
        }));
        let result = async {
            reload_request(address, "POST", RELOAD, &token, reload_ok()).await?;
            check_metrics(address).await
        }
        .await;
        let _ = stop.send(());
        task.await?;
        result
    }
    .await;
    revoke_admin_role(&owner, role).await?;
    setjoin_conformance::fixture::remove(&owner, &actor).await?;
    result
}

#[tokio::test]
async fn proxy_list_whitespace_is_not_an_ip() -> Result<(), BoxError> {
    proxy_reload_input(false, "[\" 127.0.0.1 \"]", false).await
}
#[tokio::test]
async fn proxy_list_member_cannot_contain_a_second_ip() -> Result<(), BoxError> {
    proxy_reload_input(false, "[\"127.0.0.1,192.0.2.1\"]", false).await
}
#[tokio::test]
async fn proxy_list_ipv4_mapped_cidr_preserves_forwarded_budget() -> Result<(), BoxError> {
    proxy_reload_input(false, "[\"::ffff:127.0.0.1/128\"]", true).await
}

#[tokio::test]
async fn yaml_startup_and_reload_reject_the_same_invalid_algorithm() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("gwconfig-invalid-startup").expect("required disposable database");
    match start(&db, INVALID_FILE).await {
        Ok((_process, _)) => Err("invalid configuration opened a listener".into()),
        Err(error) if error.to_string().contains(INVALID_ALGORITHM) => Ok(()),
        Err(_) => Err("unexpected validation error at startup".into()),
    }
}

#[tokio::test]
async fn disabled_scim_uses_the_configured_root_fallback() -> Result<(), BoxError> {
    f7_case(false).await
}

#[tokio::test]
async fn gateway_serves_public_config_without_jwks_url_and_rejects_hs256() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("gwconfig-legacy-only").expect("required disposable database");
    let owner = db.connect().await?;
    let actor = setjoin_conformance::fixture::account(&owner, "gwconfig-legacy").await?;
    let role = grant_admin_role(&owner, actor.user, "legacy", &["system.config"]).await?;
    let (process, address) = start_configured(
        &db,
        "network:\n  mode: airgap\n",
        &[("AUTHSERVER_JWKS_URL", "".into())],
    )
    .await?;
    let result = async {
        get(address, PROFILE, "mail.test", None, well_known("standard")).await?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
        let claims = json!({"uid":actor.user,"email":"x@test","typ":"access","jti":"gwconfig-legacy","fam":"gwconfig-legacy","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-10,"exp":now+600,"admin":true,"perms":["system.config"]});
        let header = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, r#"{"alg":"HS256","kid":"authserver-hmac-1","typ":"JWT"}"#);
        let payload = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, claims.to_string());
        let signing = format!("{header}.{payload}");
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"blobs1-test-jwt-secret-for-recording");
        let sig = ring::hmac::sign(&key, signing.as_bytes());
        let hs_token = format!("{signing}.{}", base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, sig.as_ref()));
        reload_request(address, "POST", RELOAD, &hs_token, Expected::problem(401, "Unauthorized").with("www-authenticate", r#"Negotiate, Bearer realm="mailserver""#)).await?;
        check_metrics(address).await
    }
    .await;
    drop(process);
    revoke_admin_role(&owner, role).await?;
    setjoin_conformance::fixture::remove(&owner, &actor).await?;
    result
}

#[tokio::test]
async fn reload_updates_surface_crypto_profile_login_fields_and_network_mode(
) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("gwconfig-live-surface").expect("required disposable database");
    let owner = db.connect().await?;
    let actor = setjoin_conformance::fixture::account(&owner, "gwconfig-surface").await?;
    let role = grant_admin_role(&owner, actor.user, "surface", &["system.config"]).await?;
    let before_audit: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let initial_yaml = "\
network:\n  mode: airgap\n\
crypto:\n  algorithm_profile: standard\n\
auth:\n  login_field: email\n  login_domain_hint: before.test\n";
    let (process, address) = start(&db, initial_yaml).await?;
    let file = process.dir.join("config.yaml");
    let token =
        common::recovery_token_with(actor.user, json!({"admin":true,"perms":["system.config"]}));
    let result = async {
        get(address, PROFILE, "mail.test", None, login("standard", "email", Some("before.test"))).await?;
        get(address, DOWNLOAD, "mail.test", None, redirect(302, LOCAL)).await?;

        std::fs::write(
            &file,
            "\
network:\n  mode: china\n\
crypto:\n  algorithm_profile: hybrid\n\
auth:\n  login_field: upn\n  login_domain_hint: after.test\n",
        )?;
        reload_request(address, "POST", RELOAD, &token, reload_ok()).await?;
        get(address, PROFILE, "mail.test", None, login("hybrid", "upn", Some("after.test"))).await?;
        get(address, DOWNLOAD, "mail.test", None, redirect(302, "https://gitee.com/setjoin/setjoin/releases/download/SetJoin_latest_linux-x86_64.deb")).await?;
        Ok::<_, BoxError>(())
    }
    .await;
    drop(process);
    let audit_ids: Vec<i64> = owner
        .query(
            "SELECT id FROM admin_audit_log WHERE id>$1 ORDER BY id",
            &[&before_audit],
        )
        .await?
        .into_iter()
        .map(|r| r.get(0))
        .collect();
    if !audit_ids.is_empty() {
        owner
            .batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
            .await?;
        owner
            .execute(
                "DELETE FROM admin_audit_log WHERE id=ANY($1)",
                &[&audit_ids],
            )
            .await?;
        owner.batch_execute("COMMIT").await?;
    }
    revoke_admin_role(&owner, role).await?;
    setjoin_conformance::fixture::remove(&owner, &actor).await?;
    result
}
