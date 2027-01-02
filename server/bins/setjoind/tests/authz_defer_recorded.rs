//! #406: terminal admission answers through the real front-door HTTP seam.
use crate::common;
use crate::common::boot::Child;
use crate::common::boot::CommandBootExt;
use common::{body_bytes, full, send};
use hyper::Request;
use setjoin_http_adapters::jmap::limit::{EdgeLimit, Limiter};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::time::Duration;
use tokio::net::TcpListener;

/// The cases share one database, fixed addresses and ids: libtest's threads must take turns.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn csrf_rejection_is_a_problem_document() {
    let _serial = SERIAL.lock().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let gateway = Gateway::new(
        Config {
            upstream_header_timeout: Duration::from_secs(2),
            trusted_proxies: TrustedProxies::parse("").unwrap(),
            edge_limit: Some(EdgeLimit::for_front_door(Limiter::new(600, 60))),
        },
        RouteTable::default(),
    )
    .unwrap();
    let task = tokio::spawn(gateway.serve(listener));
    let response = send(
        address,
        Request::builder()
            .method("POST")
            .uri("/api/admin/users")
            .header("host", "mail.example.test")
            .header("origin", "https://evil.example")
            .header("x-request-id", REQUEST_ID)
            .body(full("{}"))
            .unwrap(),
    )
    .await;
    csrf("cross-site request", &observe(response).await);
    task.abort();
    let _ = task.await;
}

use common::BoxError;
use serde_json::json;
use setjoin_conformance::harness::Db;
use std::process::{Command, Stdio};

const SECRET: &str = "blobs1-test-jwt-secret-for-recording";
struct Process {
    child: Child,
    address: std::net::SocketAddr,
    log: std::path::PathBuf,
}
impl Drop for Process {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            unsafe {
                libc::kill(self.child.id() as i32, libc::SIGTERM);
            }
            for _ in 0..50 {
                if self.child.try_wait().ok().flatten().is_some() {
                    break;
                }
                #[allow(
                    clippy::disallowed_methods,
                    reason = "synchronous test harness polling/teardown"
                )]
                std::thread::sleep(Duration::from_millis(20));
            }
            if self.child.try_wait().ok().flatten().is_none() {
                let _ = self.child.kill();
            }
        }
        let _ = self.child.wait();
        if !std::thread::panicking() {
            let _ = std::fs::remove_file(&self.log);
        }
    }
}
impl Process {
    async fn start(db: &Db) -> Result<Self, BoxError> {
        Self::start_with(db, &[]).await
    }
    async fn start_with(db: &Db, extra: &[(&str, String)]) -> Result<Self, BoxError> {
        use std::os::unix::process::CommandExt;
        let listener = setjoin_conformance::ports::listener().await;
        let address = listener.local_addr()?;
        drop(listener);
        let jwks = common::fake_upstream(|_| async {
            hyper::Response::builder()
                .header("content-type", "application/json")
                .body(full(
                    include_bytes!("../../../tests/conformance/jmap/test-jwks.json").as_slice(),
                ))
                .unwrap()
        })
        .await;
        let log =
            std::env::temp_dir().join(format!("gofree-authzdefer-gateway-{}.log", address.port()));
        let output = std::fs::File::create(&log)?;
        if let Ok(ledger) = std::env::var("GOFREE_RESOURCE_LEDGER") {
            use std::io::Write;
            writeln!(
                std::fs::OpenOptions::new().append(true).open(ledger)?,
                "Plan owned gofree-authzdefer-gateway at {address}; log {}; own DB only",
                log.display()
            )?;
        }
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_setjoind"));
        cmd.arg("--subsystems=http");
        cmd.arg0("gofree-authzdefer-gateway").env_clear();
        for (key, value) in [
            ("GATEWAY_LISTEN", address.to_string()),
            ("AUTHSERVER_URL", "http://127.0.0.1:1".into()),
            ("DB_DSN", db.app_dsn().into()),
            ("DB_WORKER_DSN", db.worker_dsn().to_owned()),
            ("DB_DIRECT_DSN", db.direct.clone()),
            ("DB_ENCRYPTION_KEY", "22".repeat(32)),
            (
                "AUTHSERVER_JWKS_URL",
                format!("http://{jwks}/.well-known/jwks.json"),
            ),
            ("CORE_RATE_LIMIT", "100000".into()),
            ("S3_ENDPOINT", "http://127.0.0.1:1".into()),
            ("S3_ACCESS_KEY", "test-access".into()),
            ("S3_SECRET_KEY", "test-secret".into()),
            ("S3_BUCKET", "mailblobs".into()),
            ("S3_SECURE", "false".into()),
            ("ADMIN_RATE_LIMIT", "100000".into()),
        ] {
            cmd.env(key, value);
        }
        for (key, value) in extra {
            cmd.env(key, value);
        }
        let child = cmd
            .stdout(Stdio::from(output.try_clone()?))
            .stderr(Stdio::from(output))
            .spawn_boot()?;
        let mut process = Self {
            child,
            address,
            log,
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = process.child.try_wait()? {
                return Err(format!(
                    "gateway exited {status}: {}",
                    std::fs::read_to_string(&process.log)?
                )
                .into());
            }
            if tokio::net::TcpStream::connect(address).await.is_ok() {
                return Ok(process);
            }
            if tokio::time::Instant::now() > deadline {
                return Err("gateway startup timed out".into());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

#[tokio::test]
async fn expired_token_is_rejected_by_the_native_executable() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("authzdefer-expired").expect("assigned DB required");
    let process = Process::start(&db).await?;
    let claims = json!({"uid":1,"typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":1,"exp":2});
    let token = common::sign_test_es256(&claims);
    let response = send(
        process.address,
        Request::builder()
            .method("POST")
            .uri("/jmap")
            .header("host", "mail.test")
            .header("authorization", format!("Bearer {token}"))
            .header("x-request-id", REQUEST_ID)
            .body(full("{}"))
            .unwrap(),
    )
    .await;
    unauthorized("expired", &observe(response).await, true);
    Ok(())
}

const FAMILIES: &[(&str, &str, &str)] = &[
    ("F01", "GET", "/api/admin/departments"),
    ("F02", "GET", "/api/admin/ad/config"),
    ("F03", "GET", "/api/admin/conditional-access/policies"),
    ("F04", "GET", "/api/admin/audit"),
    ("F05", "GET", "/api/admin/mailboxes"),
    ("F06", "GET", "/api/admin/anti-phish"),
    ("F07", "GET", "/api/admin/mdm/devices"),
    ("F08", "GET", "/api/admin/alerts"),
    ("F09", "GET", "/api/settings/rules-list"),
    ("F10", "GET", "/api/me/approvals"),
    ("F11", "GET", "/api/admin/guests"),
    ("F12", "GET", "/api/chat/channels/browse"),
    ("F13", "GET", "/api/meet"),
    ("F14", "GET", "/api/drive/nodes"),
    ("F15", "GET", "/api/admin/office"),
    ("F16", "GET", "/api/blobs/abc"),
    ("F17", "GET", "/api/booking/pages"),
    ("F18", "POST", "/jmap"),
    ("F19", "GET", "/api/settings/imap"),
    ("F20", "POST", "/api/assist/complete"),
    ("F22", "GET", "/api/openapi.full.json"),
];

use serde_json::Value;
use setjoin_conformance::check;

const REQUEST_ID: &str = "gate-contract";
const CHALLENGE: &str = r#"Negotiate, Bearer realm="mailserver""#;
const JSON: &str = "application/json";
const PROBLEM: &str = "application/problem+json";
const TEXT: &str = "text/plain; charset=utf-8";

async fn observe_for_uri(response: hyper::Response<hyper::body::Incoming>, uri: &str) -> Value {
    let status = response.status().as_u16();
    let headers = response.headers();
    let mut custom = Vec::new();
    for k in ["location", "www-authenticate", "content-language", "allow"] {
        if let Some(value) = headers.get(k) {
            custom.push((k, value.to_str().unwrap()));
        }
    }
    let mut extra: serde_json::Map<String, Value> = custom
        .iter()
        .map(|(k, v)| (k.to_string(), json!(v)))
        .collect();
    if uri == "/.well-known/jmap" {
        if let Some(wakeup) = headers.get("x-setjoin-sync-wakeup") {
            custom.push(("x-setjoin-sync-wakeup", wakeup.to_str().unwrap()));
        }
    }
    check::api_headers(headers, REQUEST_ID, &custom).unwrap();
    if let Some(mime) = headers.get("content-type") {
        let mime = mime.to_str().unwrap();
        check::header(headers, "content-type", Some(mime)).unwrap();
        extra.insert("content-type".into(), json!(mime));
    }
    let length = headers
        .get("content-length")
        .map(|v| v.to_str().unwrap().parse::<usize>().unwrap());
    let bytes = body_bytes(response).await;
    if let Some(n) = length {
        assert_eq!(bytes.len(), n, "body length");
    }
    json!({"status":status,"headers":extra,"body":String::from_utf8(bytes.to_vec()).unwrap()})
}
async fn observe(response: hyper::Response<hyper::body::Incoming>) -> Value {
    observe_for_uri(response, "").await
}

fn response(label: &str, v: &Value, status: u16, mime: Option<&str>, extra: &[(&str, &str)]) {
    let mut headers = json!({});
    if let Some(mt) = mime {
        headers["content-type"] = json!(mt);
    }
    for (name, value) in extra {
        headers[*name] = json!(value);
    }
    assert_eq!(v["status"], status, "{label}: HTTP status");
    assert_eq!(v["headers"], headers, "{label}: response headers");
}
fn document(label: &str, v: &Value, status: u16, expected: Value, extra: &[(&str, &str)]) {
    let mime = if status >= 400 { PROBLEM } else { JSON };
    response(label, v, status, Some(mime), extra);
    let body: Value = serde_json::from_str(v["body"].as_str().unwrap()).expect("complete JSON");
    check::same(label, &expected, &body).unwrap();
}
fn unauthorized(label: &str, v: &Value, challenge: bool) {
    let extra = &[("www-authenticate", CHALLENGE)];
    document(
        label,
        v,
        401,
        check::problem(401, "", "Unauthorized"),
        if challenge { extra } else { &[] },
    );
}
fn csrf(label: &str, v: &Value) {
    document(
        label,
        v,
        403,
        json!({"type":"about:blank","title":"csrf_failed","status":403,"detail":"CSRF validation failed","instance":""}),
        &[],
    );
}
fn hidden(label: &str, v: &Value) {
    response(label, v, 404, Some(TEXT), &[]);
    assert_eq!(v["body"], "404 page not found\n", "{label}");
}
fn imap(label: &str, v: &Value) {
    document(
        label,
        v,
        200,
        json!({"exposeAll":false,"exposedTagIds":[],"folderSeparator":"/","showSubscribedOnly":true}),
        &[],
    );
}
fn guest_session(label: &str, v: &Value) {
    let mut apps = json!({});
    for app in [
        "mail",
        "calendar",
        "chat",
        "contacts",
        "tasks",
        "meet",
        "drive",
        "approvals",
    ] {
        apps[app] = json!(false);
    }
    let permissions = json!({
        "apps":apps,
        "features":{"agent_access":false,"external_labels":false,"guest_accounts":false,"guest_invite":false},
        "guest":{"allowDownload":false,"allowMeetCreate":false,"allowMeetHost":false},
        "offline":{"allowed":false,"approvalState":"pending","biometricUnlock":false,"maxOfflineDays":0,
            "requireApproval":true,"windowsSsoUnlock":false,"wipeOnLogout":"admin_default"}
    });
    document(
        label,
        v,
        200,
        json!({"accounts":{},"capabilities":{},"isGuest":true,"effectiveCapabilities":permissions}),
        &[],
    );
}
fn guest_domain(family: &str, v: &Value) {
    let english = &[("content-language", "en")];
    match family {
        "chat-read" => document(
            family,
            v,
            200,
            json!({"attachmentsEnabled":false,"conversations":[]}),
            &[],
        ),
        "chat-create" => document(
            family,
            v,
            403,
            json!({"type":"https://setjoin.com/problems/chat/forbidden","title":"Forbidden","status":403,"detail":"forbidden","instance":"/chat/channels","code":"BZ215"}),
            english,
        ),
        "meet-read" => document(family, v, 200, json!([]), &[]),
        "meet-create" => document(
            family,
            v,
            403,
            check::problem(403, "/meet", "forbidden"),
            english,
        ),
        "drive-read" => document(
            family,
            v,
            404,
            check::problem(404, "", "version not found"),
            &[],
        ),
        _ => panic!("unmapped guest route {family}"),
    }
}
fn full_spec(v: &Value, format: &str, admitted: bool) {
    let r = &v["response"];
    if admitted {
        let (bytes, mime) = match format {
            "yaml" => (
                setjoin_static::openapi::FULL_YAML,
                "application/yaml; charset=utf-8",
            ),
            "json" => (
                setjoin_static::openapi::FULL_JSON,
                "application/json; charset=utf-8",
            ),
            _ => unreachable!(),
        };
        response(format, r, 200, Some(mime), &[]);
        assert!(
            r["body"].as_str().unwrap().as_bytes() == bytes,
            "{format} must match the current API document"
        );
        assert_eq!(v["audit"], json!([]));
    } else {
        document(format, r, 403, check::problem(403, "", "Forbidden"), &[]);
        let path = format!("/api/openapi.full.{format}");
        assert_eq!(
            v["audit"],
            json!([{
                "action":"console.denied","target_type":"console","target_id":null,"user_id":null,"ip":null,
                "notes":path,"before_state":{"actor":"authzdefer-actor@example.test","missingPermission":"system.config","target":path},
                "after_state":null
            }])
        );
    }
}
fn meet_denied(label: &str, v: &Value) {
    let instance = if label.contains("-get-") {
        "/meet/0"
    } else {
        "/meet"
    };
    document(
        label,
        &v["response"],
        403,
        json!({
            "type":"https://setjoin.com/errors/forbidden","title":"Forbidden","status":403,
            "detail":"Access to this application is not permitted for your account.","instance":instance
        }),
        &[("content-language", "en")],
    );
    // Only full audit persists the blocked application event.
    if label.starts_with("lean-") {
        assert_eq!(v["audit"], json!([]), "{label} audit");
        return;
    }
    assert!(label.starts_with("full-"));
    assert_eq!(
        v["audit"],
        json!([{"action":"app_blocked","target_type":"app","target_id":null,
        "user_id":"<actor>","notes":"meet","ip":"127.0.0.1","before_state":null,"after_state":null}]),
        "{label} audit"
    );
}
fn dispatch(label: &str, v: &Value) {
    let (_, key) = label.split_once('-').unwrap();
    match key {
        "api-expired"
        | "auth-unlisted-guest"
        | "auth-unlisted-member-claim"
        | "bare-get-inactive"
        | "bare-post"
        | "spa-inactive"
        | "unknown-api" => hidden(label, v),
        "auth-inactive" | "disabled-false" | "disabled-true" | "expired-false" | "expired-true" => {
            unauthorized(label, v, false)
        }
        "chat-unknown-expired" => unauthorized(label, v, true),
        "alias-expired" => {
            response(label, v, 308, None, &[("location", "/api/drive/spaces")]);
            assert_eq!(v["body"], "");
        }
        "api-method-expired" => {
            response(label, v, 405, Some(TEXT), &[("allow", "GET, HEAD, POST")]);
            assert_eq!(v["body"], "Method Not Allowed\n");
        }
        "canonical-inactive" => {
            response(
                label,
                v,
                307,
                Some("text/html; charset=utf-8"),
                &[("location", "/api/admin/departments")],
            );
            assert_eq!(
                v["body"],
                "<a href=\"/api/admin/departments\">Temporary Redirect</a>.\n\n"
            );
        }
        _ => panic!("missing router expectation {label}"),
    }
}
fn check_routes(scenario: &str, cases: serde_json::Map<String, Value>) -> Result<(), BoxError> {
    let count = match scenario {
        "profiles" => 6 * (FAMILIES.len() + 1),
        "db-slow" => FAMILIES.len() + 1,
        "jwks-down" => FAMILIES.len(),
        "csrf" => FAMILIES.len() + 8,
        "guest-dispatch" => 32,
        "authority-error" => 2,
        _ => panic!("unknown scenario {scenario}"),
    };
    assert_eq!(cases.len(), count, "{scenario} routing checks");
    for (k, v) in &cases {
        match scenario {
            "csrf" => match k.as_str() {
                "safe-get-cross-origin" => imap(k, v),
                "origin-wins" | "referer-userinfo" | "userinfo" | "ipv6-mixed-port" => {
                    unauthorized(k, v, true)
                }
                "opaque" | "referer-cross-site" | "invalid-port" => csrf(k, v),
                _ if k.ends_with("-cross-origin") => csrf(k, v),
                _ => panic!("missing CSRF expectation {k}"),
            },
            "db-slow" if k == "recovered" => unauthorized(k, v, false),
            "db-slow" => document(
                k,
                v,
                503,
                check::problem(503, "", "service unavailable"),
                &[],
            ),
            "profiles" => {
                let supported = k.starts_with("hybrid-sm2-") || k.starts_with("smx-sm2-");
                if supported && k.ends_with("-member") {
                    imap(k, v)
                } else {
                    unauthorized(k, v, !supported)
                }
            }
            "guest-dispatch" => dispatch(k, v),
            "authority-error" => full_spec(v, "json", false),
            "jwks-down" => unauthorized(k, v, true),
            _ => unreachable!(),
        }
    }
    Ok(())
}

async fn assert_zero_proxy(address: std::net::SocketAddr) -> Result<(), BoxError> {
    let metrics = send(
        address,
        Request::builder()
            .uri("/_gateway/metrics")
            .body(full(""))
            .unwrap(),
    )
    .await;
    let text = String::from_utf8(body_bytes(metrics).await.to_vec())?;
    assert!(setjoin_conformance::active_metrics(&text), "{text}");
    Ok(())
}

#[tokio::test]
async fn invalid_tokens_require_authentication_across_families() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("authzdefer-invalid-families").expect("assigned DB required");

    let native = Process::start(&db).await?;
    let address = native.address;

    let mut seen = std::collections::BTreeSet::new();

    for &(family, method, uri) in FAMILIES {
        for kind in ["expired", "wrong-audience"] {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let mut claims = json!({"uid":1,"typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-10,"exp":now+600});
            if kind == "expired" {
                claims["exp"] = json!(2);
            } else {
                claims["aud"] = json!(["other"]);
            }
            let token = common::sign_test_es256(&claims);
            let response = send(
                address,
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("host", "mail.test")
                    .header("authorization", format!("Bearer {token}"))
                    .header("x-request-id", REQUEST_ID)
                    .body(full("{}"))
                    .unwrap(),
            )
            .await;
            let value = observe(response).await;
            let key = format!("{family}-{kind}");
            unauthorized(&key, &value, true);
            assert!(seen.insert(key), "duplicate case");
        }
    }
    assert_eq!(seen.len(), 2 * FAMILIES.len());
    assert_zero_proxy(address).await?;
    Ok(())
}

#[tokio::test]
async fn guest_claim_requires_satellite_across_families() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("authzdefer-guest-mismatch").expect("assigned DB required");

    let native = Process::start(&db).await?;
    let address = native.address;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let claims = json!({"uid":9000000000i64,"typ":"access","acct":"guest","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-10,"exp":now+600});
    let token = common::sign_test_es256(&claims);
    let mut seen = std::collections::BTreeSet::new();

    for &(family, method, uri) in FAMILIES {
        let response = send(
            address,
            Request::builder()
                .method(method)
                .uri(uri)
                .header("host", "mail.test")
                .header("authorization", format!("Bearer {token}"))
                .header("x-request-id", REQUEST_ID)
                .body(full("{}"))
                .unwrap(),
        )
        .await;
        let value = observe(response).await;
        unauthorized(family, &value, false);
        assert!(seen.insert(family), "duplicate case");
    }
    assert_eq!(seen.len(), FAMILIES.len());
    assert_zero_proxy(address).await?;
    Ok(())
}

struct GuestFixture {
    user: i64,
    domain: i64,
}
impl GuestFixture {
    async fn seed(c: &tokio_postgres::Client) -> Result<Self, BoxError> {
        let domain:i64=c.query_one("INSERT INTO domains(name,is_local) VALUES('authzdefer-'||gen_random_uuid()::text||'.test',true) RETURNING id",&[]).await?.get(0);
        let user:i64=c.query_one("INSERT INTO users(username,domain_id,email,display_name,password_hash) VALUES('authzdefer-'||gen_random_uuid()::text,(SELECT id FROM domains WHERE name='guest.invalid'),'authzdefer-guest@example.test','authzdefer guest','x') RETURNING id",&[]).await?.get(0);
        c.execute("INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status) VALUES($1,'authzdefer-guest@example.test','inviter@example.test',$2,'active')",&[&user,&domain]).await?;
        Ok(Self { user, domain })
    }
    async fn cleanup(&self, c: &tokio_postgres::Client) -> Result<(), BoxError> {
        c.execute("DELETE FROM guest_accounts WHERE user_id=$1", &[&self.user])
            .await?;
        c.execute("DELETE FROM users WHERE id=$1", &[&self.user])
            .await?;
        c.execute("DELETE FROM domains WHERE id=$1", &[&self.domain])
            .await?;
        Ok(())
    }
    fn token(&self, claimed: bool) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut c = json!({"uid":self.user,"email":"authzdefer-guest@example.test","typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-10,"exp":now+600});
        if claimed {
            c["acct"] = json!("guest");
        }
        common::sign_test_es256(&c)
    }
}

#[tokio::test]
async fn active_guests_are_hidden_on_every_family_when_program_is_off() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("authzdefer-guest-off").expect("assigned DB required");
    let c = db.connect().await?;
    let fixture = GuestFixture::seed(&c).await?;
    let saved: bool = c
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.guest_accounts'",
            &[],
        )
        .await?
        .get(0);
    c.execute(
        "UPDATE feature_toggles SET enabled=false WHERE key='feature.guest_accounts'",
        &[],
    )
    .await?;
    use futures_util::FutureExt;
    let result = std::panic::AssertUnwindSafe(async {
        let native = Process::start(&db).await?;
        let address = native.address;

        let mut seen = std::collections::BTreeSet::new();

        for &(family, method, uri) in FAMILIES.iter().chain(
            [
                ("public", "GET", "/api/openapi.json"),
                ("rtc", "GET", "/rtc"),
            ]
            .iter(),
        ) {
            for claimed in [false, true] {
                let token = fixture.token(claimed);
                let response = send(
                    address,
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("host", "mail.test")
                        .header("authorization", format!("Bearer {token}"))
                        .header("x-request-id", REQUEST_ID)
                        .body(full("{}"))
                        .unwrap(),
                )
                .await;
                let value = observe_for_uri(response, uri).await;
                let key = format!("{family}-claimed-{claimed}");
                hidden(&key, &value);
                assert!(seen.insert(key), "duplicate case");
            }
        }
        assert_eq!(seen.len(), 46);
        assert_zero_proxy(address).await?;
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    c.execute(
        "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.guest_accounts'",
        &[&saved],
    )
    .await?;
    fixture.cleanup(&c).await?;
    match result {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[tokio::test]
async fn active_guests_follow_route_allowlist_when_program_is_on() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("authzdefer-guest-on").expect("assigned DB required");
    let c = db.connect().await?;
    let fixture = GuestFixture::seed(&c).await?;
    let saved: bool = c
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.guest_accounts'",
            &[],
        )
        .await?
        .get(0);
    c.execute(
        "UPDATE feature_toggles SET enabled=true WHERE key='feature.guest_accounts'",
        &[],
    )
    .await?;
    use futures_util::FutureExt;
    let result = std::panic::AssertUnwindSafe(async {
        let native = Process::start(&db).await?;
        let address = native.address;

        let mut seen = std::collections::BTreeSet::new();

        for &(family, method, uri) in FAMILIES
            .iter()
            .filter(|(f, _, _)| !matches!(*f, "F12" | "F13" | "F14"))
            .chain([("public", "GET", "/api/openapi.json")].iter())
        {
            for claimed in [false, true] {
                let token = fixture.token(claimed);
                let response = send(
                    address,
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("host", "mail.test")
                        .header("authorization", format!("Bearer {token}"))
                        .header("x-request-id", REQUEST_ID)
                        .body(full("{}"))
                        .unwrap(),
                )
                .await;
                let value = observe_for_uri(response, uri).await;
                let key = format!("{family}-claimed-{claimed}");
                hidden(&key, &value);
                assert!(seen.insert(key), "duplicate case");
            }
        }
        assert_eq!(seen.len(), 38);
        assert_zero_proxy(address).await?;
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    c.execute(
        "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.guest_accounts'",
        &[&saved],
    )
    .await?;
    fixture.cleanup(&c).await?;
    match result {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[tokio::test]
async fn guest_jmap_session_never_resolves_a_mailbox() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("authzdefer-guest-session").expect("assigned DB required");
    let c = db.connect().await?;
    let fixture = GuestFixture::seed(&c).await?;
    let saved: bool = c
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.guest_accounts'",
            &[],
        )
        .await?
        .get(0);
    c.execute(
        "UPDATE feature_toggles SET enabled=true WHERE key='feature.guest_accounts'",
        &[],
    )
    .await?;
    use futures_util::FutureExt;
    let result = std::panic::AssertUnwindSafe(async {
        let native = Process::start(&db).await?;
        let address = native.address;

        let mut seen = std::collections::BTreeSet::new();

        for &(family, method, uri) in [("jmap-session", "GET", "/.well-known/jmap")].iter() {
            for claimed in [false, true] {
                let token = fixture.token(claimed);
                let response = send(
                    address,
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("host", "mail.test")
                        .header("authorization", format!("Bearer {token}"))
                        .header("x-request-id", REQUEST_ID)
                        .body(full("{}"))
                        .unwrap(),
                )
                .await;
                let value = observe_for_uri(response, uri).await;
                let key = format!("{family}-claimed-{claimed}");
                guest_session(&key, &value);
                assert!(seen.insert(key), "duplicate case");
            }
        }
        assert_eq!(seen.len(), 2);
        assert_zero_proxy(address).await?;
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    c.execute(
        "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.guest_accounts'",
        &[&saved],
    )
    .await?;
    fixture.cleanup(&c).await?;
    match result {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[tokio::test]
async fn guest_user_domains_do_not_invent_mailbox_authority() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("authzdefer-guest-domains").expect("assigned DB required");
    let c = db.connect().await?;
    let fixture = GuestFixture::seed(&c).await?;
    let keys = vec![
        "feature.guest_accounts",
        "feature.chat",
        "feature.meet",
        "feature.drive",
    ];
    let saved = c
        .query(
            "SELECT key,enabled FROM feature_toggles WHERE key=ANY($1)",
            &[&keys],
        )
        .await?;
    c.execute(
        "UPDATE feature_toggles SET enabled=true WHERE key=ANY($1)",
        &[&keys],
    )
    .await?;
    c.execute("INSERT INTO user_app_entitlements(user_id,app,enabled) SELECT $1,app,true FROM unnest(ARRAY['chat','meet','drive']) app",&[&fixture.user]).await?;
    use futures_util::FutureExt;
    let result = std::panic::AssertUnwindSafe(async {
        let livekit = vec![
            ("LIVEKIT_API_KEY", "authzdefer".into()),
            ("LIVEKIT_API_SECRET", "authzdefer-secret".into()),
            ("LIVEKIT_URL", "ws://127.0.0.1:1".into()),
        ];

        let native = Process::start_with(&db, &livekit).await?;
        let address = native.address;

        let mut seen = std::collections::BTreeSet::new();

        for &(family, method, uri) in [
            ("chat-read", "GET", "/api/chat/conversations"),
            ("chat-create", "POST", "/api/chat/channels"),
            ("meet-read", "GET", "/api/meet"),
            ("meet-create", "POST", "/api/meet"),
            ("drive-read", "GET", "/api/drive/versions/0/preview"),
        ]
        .iter()
        {
            for claimed in [false, true] {
                let token = fixture.token(claimed);
                let response = send(
                    address,
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("host", "mail.test")
                        .header("authorization", format!("Bearer {token}"))
                        .header("x-request-id", REQUEST_ID)
                        .body(full(if family == "chat-create" {
                            "{\"name\":\"authzdefer denied\",\"visibility\":\"private\"}"
                        } else if family == "meet-create" {
                            "{\"title\":\"authzdefer denied\"}"
                        } else {
                            "{}"
                        }))
                        .unwrap(),
                )
                .await;
                let value = observe_for_uri(response, uri).await;
                let key = format!("{family}-claimed-{claimed}");
                guest_domain(family, &value);
                assert!(seen.insert(key), "duplicate case");
            }
        }
        assert_eq!(seen.len(), 10);
        assert_zero_proxy(address).await?;
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    for row in saved {
        let key: String = row.get(0);
        let enabled: bool = row.get(1);
        c.execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key=$2",
            &[&enabled, &key],
        )
        .await?;
    }
    fixture.cleanup(&c).await?;
    match result {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

fn member_token(user: i64, admin: bool, permissions: &[&str], domain: Option<i64>) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut claims = json!({"uid":user,"email":"authzdefer-actor@example.test","admin":admin,"perms":permissions,"typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-10,"exp":now+600});
    if let Some(domain) = domain {
        claims["domain"] = json!(domain);
    }
    common::sign_test_es256(&claims)
}

async fn audit_rows(
    c: &tokio_postgres::Client,
    after: i64,
    actor: i64,
) -> Result<serde_json::Value, BoxError> {
    let rows=c.query("SELECT jsonb_build_object('user_id',user_id,'ip',host(ip),'action',action,'target_type',target_type,'target_id',target_id,'before_state',before_state,'after_state',after_state,'notes',notes)::text FROM admin_audit_log WHERE id>$1 ORDER BY id",&[&after]).await?;
    let mut out = vec![];
    for row in rows {
        let mut value: serde_json::Value = serde_json::from_str(row.get(0))?;
        if value["user_id"] == json!(actor) {
            value["user_id"] = json!("<actor>");
        }
        out.push(value);
    }
    Ok(json!(out))
}

#[tokio::test]
async fn full_spec_uses_live_grants_and_records_console_denials() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    use futures_util::FutureExt;
    use setjoin_conformance::fixture;
    let db = Db::for_case("authzdefer-full-spec").expect("assigned DB required");
    let c = db.connect().await?;
    let actor = fixture::account(&c, "authzdefer-audit").await?;
    let role:i64=c.query_one("INSERT INTO admin_role_groups(name,permissions) VALUES('authzdefer-'||gen_random_uuid()::text,ARRAY['system.config']) RETURNING id",&[]).await?.get(0);
    let first: i64 = c
        .query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let result=std::panic::AssertUnwindSafe(async{
        let native = Process::start(&db).await?;
        let address = native.address;

        let mut seen = std::collections::BTreeSet::new();
        for kind in [
            "no-grant",
            "stale-signed-admin",
            "signed-member",
            "signed-scoped-member",
            "live-admin",
        ] {
            if kind == "live-admin" {
                c.execute("INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",&[&actor.user,&role]).await?;
            }
            let admin = matches!(kind, "stale-signed-admin" | "live-admin");
            let perms = if matches!(
                kind,
                "stale-signed-admin" | "signed-member" | "signed-scoped-member"
            ) {
                &["system.config"][..]
            } else {
                &[][..]
            };
            let token = member_token(
                actor.user,
                admin,
                perms,
                (kind == "signed-scoped-member").then_some(actor.domain),
            );
            for format in ["yaml", "json"] {
                let last: i64 = c
                    .query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[])
                    .await?
                    .get(0);
                let response = send(
                    address,
                    Request::builder()
                        .uri(format!("/api/openapi.full.{format}"))
                        .header("host", "mail.test")
                        .header("authorization", format!("Bearer {token}"))
                        .header("x-request-id", REQUEST_ID)
                        .body(full(""))
                        .unwrap(),
                )
                .await;
                let value = observe(response).await;
                let value = json!({"response":value,"audit":audit_rows(&c,last,actor.user).await?});
                let key = format!("{kind}-{format}");
                full_spec(
                    &value,
                    format,
                    matches!(
                        kind,
                        "signed-member" | "signed-scoped-member" | "live-admin"
                    ),
                );
                assert!(seen.insert(key), "duplicate case");
            }
        }
        assert_eq!(seen.len(), 10);
        assert_zero_proxy(address).await?;
        Ok::<_, BoxError>(())
    }).catch_unwind().await;
    c.execute(
        "DELETE FROM admin_role_assignments WHERE user_id=$1 AND role_group_id=$2",
        &[&actor.user, &role],
    )
    .await?;
    c.execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
        .await?;
    c.batch_execute(&format!("BEGIN;SET LOCAL session_replication_role=replica;DELETE FROM admin_audit_log WHERE id>{first} AND before_state->>'actor'='authzdefer-actor@example.test';COMMIT;")).await?;
    fixture::remove(&c, &actor).await?;
    match result {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[tokio::test]
async fn meet_entitlement_denials_write_app_blocked_audits() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    use futures_util::FutureExt;
    use setjoin_conformance::fixture;
    let db = Db::for_case("authzdefer-meet-denial").expect("assigned DB required");
    let c = db.connect().await?;
    let actor = fixture::account(&c, "authzdefer-meet").await?;
    let saved: bool = c
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.meet'",
            &[],
        )
        .await?
        .get(0);
    let level: String = c
        .query_one("SELECT level FROM audit_policy WHERE id=1", &[])
        .await?
        .get(0);
    c.execute(
        "UPDATE feature_toggles SET enabled=true WHERE key='feature.meet'",
        &[],
    )
    .await?;
    c.execute(
        "INSERT INTO user_app_entitlements(user_id,app,enabled) VALUES($1,'meet',false)",
        &[&actor.user],
    )
    .await?;
    let result=std::panic::AssertUnwindSafe(async{
        let native = Process::start(&db).await?;
        let address = native.address;

        let token = member_token(actor.user, false, &[], None);
        let mut seen = std::collections::BTreeSet::new();
        for policy in ["full", "lean"] {
            c.execute("UPDATE audit_policy SET level=$1 WHERE id=1", &[&policy])
                .await?;
            for (name, method, uri) in [
                ("list", "GET", "/api/meet"),
                ("create", "POST", "/api/meet"),
                ("get", "GET", "/api/meet/0"),
            ] {
                for repeat in 0..2 {
                    let last: i64 = c
                        .query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[])
                        .await?
                        .get(0);
                    let response = send(
                        address,
                        Request::builder()
                            .method(method)
                            .uri(uri)
                            .header("host", "mail.test")
                            .header("authorization", format!("Bearer {token}"))
                            .header("x-request-id", REQUEST_ID)
                            .body(full("{\"title\":\"must not create\"}"))
                            .unwrap(),
                    )
                    .await;
                    let value = json!({"response":observe(response).await,"audit":audit_rows(&c,last,actor.user).await?});
                    let key = format!("{policy}-{name}-{repeat}");
                    meet_denied(&key, &value);
                    assert!(seen.insert(key), "duplicate case");
                }
            }
        }
        assert_eq!(seen.len(), 12);
        assert_zero_proxy(address).await?;
        Ok::<_, BoxError>(())
    }).catch_unwind().await;
    c.execute(
        "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.meet'",
        &[&saved],
    )
    .await?;
    c.execute("UPDATE audit_policy SET level=$1 WHERE id=1", &[&level])
        .await?;
    c.batch_execute(&format!("BEGIN;SET LOCAL session_replication_role=replica;DELETE FROM admin_audit_log WHERE user_id={};COMMIT;",actor.user)).await?;
    fixture::remove(&c, &actor).await?;
    match result {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[tokio::test]
async fn invalid_jwt_spends_route_budget_after_the_guest_belt() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("authzdefer-jwt-route-budget").expect("assigned DB required");

    let extra = vec![
        ("ADMIN_RATE_LIMIT", "1".into()),
        // The guest-belt membership check forwards (and spends no budget) when it overruns its
        // 1 s bound; a loaded host took 1 s per request here and all three came back 401. The
        // bound is the product's, so the test widens it rather than the product changing.
        ("SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS", "30000".into()),
    ];

    let native = Process::start_with(&db, &extra).await?;
    let address = native.address;

    let token = common::sign_test_es256(
        &json!({"uid":1,"typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":1,"exp":2}),
    );
    // Three requests must share one epoch-minute bucket even on a busy host.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let remaining = 60 - now % 60;
    if remaining < 10 {
        tokio::time::sleep(Duration::from_secs(remaining + 1)).await;
    }
    let mut values = vec![];
    for _ in 0..3 {
        values.push(
            observe(
                send(
                    address,
                    Request::builder()
                        .uri("/api/admin/departments")
                        .header("host", "mail.test")
                        .header("authorization", format!("Bearer {token}"))
                        .header("x-request-id", REQUEST_ID)
                        .body(full(""))
                        .unwrap(),
                )
                .await,
            )
            .await,
        );
    }
    assert_eq!(values.len(), 3);
    unauthorized("before route limit", &values[0], true);
    for value in &values[1..] {
        document(
            "route limit",
            value,
            429,
            check::problem(429, "", "rate limit exceeded"),
            &[],
        );
    }
    assert_zero_proxy(address).await?;
    Ok(())
}

#[tokio::test]
async fn revocations_block_all_families() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    use futures_util::FutureExt;
    use setjoin_conformance::fixture;
    let db = Db::for_case("authzdefer-denylist").expect("assigned DB required");
    let c = db.connect().await?;
    let actor = fixture::account(&c, "authzdefer-denylist").await?;
    c.execute("INSERT INTO session_revocations(user_id,scope,not_before,reason,expires_at) VALUES($1,'all',now(),'authzdefer oracle',now()+interval '1 hour')",&[&actor.user]).await?;
    let result = std::panic::AssertUnwindSafe(async {
        let native = Process::start(&db).await?;
        let address = native.address;

        let token = member_token(actor.user, false, &[], None);
        let mut seen = std::collections::BTreeSet::new();

        for (family, method, uri) in FAMILIES {
            let value = observe(
                send(
                    address,
                    Request::builder()
                        .method(*method)
                        .uri(*uri)
                        .header("host", "mail.test")
                        .header("authorization", format!("Bearer {token}"))
                        .header("x-request-id", REQUEST_ID)
                        .body(full("{}"))
                        .unwrap(),
                )
                .await,
            )
            .await;
            document(
                family,
                &value,
                401,
                json!({"type":"about:blank","status":401,"detail":"Session has been revoked. Sign in again.","title":"session_revoked","instance":""}),
                &[],
            );
            assert!(seen.insert(*family), "duplicate case");
        }
        assert_eq!(seen.len(), FAMILIES.len());
        assert_zero_proxy(address).await?;
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    c.execute(
        "DELETE FROM session_revocations WHERE user_id=$1",
        &[&actor.user],
    )
    .await?;
    fixture::remove(&c, &actor).await?;
    match result {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[tokio::test]
async fn slow_guest_probe_returns_503_and_recovers() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    use futures_util::FutureExt;
    let db = Db::for_case("authzdefer-db-slow").expect("assigned DB required");
    let c = db.connect().await?;

    let mut worker = url::Url::parse(db.worker_dsn())?;
    worker
        .query_pairs_mut()
        .append_pair("options", "-cstatement_timeout=1100");
    let extra = vec![
        ("DB_WORKER_DSN", worker.to_string()),
        ("SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS", "1000".into()),
    ];

    let native = Process::start_with(&db, &extra).await?;
    let address = native.address;
    let token = member_token(9000000000, false, &[], None);
    c.batch_execute("BEGIN;LOCK TABLE guest_accounts IN ACCESS EXCLUSIVE MODE")
        .await?;
    let result = std::panic::AssertUnwindSafe(async {
        let mut cases = serde_json::Map::new();
        for (family, method, uri) in FAMILIES {
            let started = std::time::Instant::now();
            let value = observe(
                send(
                    address,
                    Request::builder()
                        .method(*method)
                        .uri(*uri)
                        .header("host", "mail.test")
                        .header("authorization", format!("Bearer {token}"))
                        .header("x-request-id", REQUEST_ID)
                        .body(full("{}"))
                        .unwrap(),
                )
                .await,
            )
            .await;
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "unbounded guest probe"
            );
            cases.insert((*family).into(), value);
        }
        Ok::<_, BoxError>(cases)
    })
    .catch_unwind()
    .await;
    c.batch_execute("ROLLBACK").await?;
    let mut cases = match result {
        Ok(value) => value?,
        Err(panic) => std::panic::resume_unwind(panic),
    };
    // The guest-mismatch outcome proves the same process can query after cancellation.
    let token = GuestFixture {
        user: 9000000000,
        domain: 0,
    }
    .token(true);
    cases.insert(
        "recovered".into(),
        observe(
            send(
                address,
                Request::builder()
                    .uri("/api/settings/imap")
                    .header("host", "mail.test")
                    .header("authorization", format!("Bearer {token}"))
                    .header("x-request-id", REQUEST_ID)
                    .body(full(""))
                    .unwrap(),
            )
            .await,
        )
        .await,
    );
    check_routes("db-slow", cases)?;
    assert_zero_proxy(address).await?;
    Ok(())
}

struct SecretFile(std::path::PathBuf);
impl SecretFile {
    fn sm2(public_only: bool) -> Result<Self, BoxError> {
        use sm2::pkcs8::{DecodePrivateKey, EncodePublicKey, LineEnding};
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let path = std::env::temp_dir().join(format!(
            "gofree-authzdefer-sm2-{}-{}.pem",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        if let Ok(ledger) = std::env::var("GOFREE_RESOURCE_LEDGER") {
            writeln!(
                std::fs::OpenOptions::new().append(true).open(ledger)?,
                "Plan owned fixture SM2 PEM {} (delete on drop)",
                path.display()
            )?;
        }
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/conformance/identity-login/keys.json"
        ))?;
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        let key_file = Self(path);
        let private_pem = fixture["sm2_pem"].as_str().unwrap();
        if public_only {
            let key = if private_pem.contains("BEGIN EC PRIVATE KEY") {
                sm2::SecretKey::from_sec1_pem(private_pem).unwrap()
            } else {
                sm2::SecretKey::from_pkcs8_pem(private_pem).unwrap()
            };
            file.write_all(
                key.public_key()
                    .to_public_key_pem(LineEnding::LF)?
                    .as_bytes(),
            )?;
        } else {
            file.write_all(private_pem.as_bytes())?;
        }
        Ok(key_file)
    }
}
impl Drop for SecretFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[tokio::test]
async fn auth_profiles_apply_consistently_across_families() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    use futures_util::FutureExt;
    use setjoin_conformance::fixture;
    let db = Db::for_case("authzdefer-profiles").expect("assigned DB required");
    let c = db.connect().await?;
    let actor = fixture::account(&c, "authzdefer-profiles").await?;
    let result=std::panic::AssertUnwindSafe(async{
        let key = SecretFile::sm2(false)?;
        let public_key = SecretFile::sm2(true)?;
        let pem = std::fs::read_to_string(&key.0)?;
        let mut cases = serde_json::Map::new();
        for profile in ["standard", "hybrid", "smx"] {
            let native_extra = vec![
                ("CRYPTO_ALGORITHM_PROFILE", profile.into()),
                (
                    "SM2_PUBLIC_KEY_FILE",
                    public_key.0.to_string_lossy().into_owned(),
                ),
            ];
            let native = Process::start_with(&db, &native_extra).await?;
            let address = native.address;
            for alg in ["hs256", "sm2"] {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs();
                let mut claims = json!({"uid":9000000000i64,"acct":"guest","typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-10,"exp":now+600});
                let sign = |claims: &serde_json::Value| -> Result<String, BoxError> {
                    Ok(if alg == "hs256" {
                        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
                        let h = URL_SAFE_NO_PAD
                            .encode(r#"{"alg":"HS256","kid":"authserver-hmac-1","typ":"JWT"}"#);
                        let p = URL_SAFE_NO_PAD.encode(claims.to_string());
                        let s = format!("{h}.{p}");
                        let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, SECRET.as_bytes());
                        format!(
                            "{s}.{}",
                            URL_SAFE_NO_PAD.encode(ring::hmac::sign(&k, s.as_bytes()).as_ref())
                        )
                    } else {
                        setjoin_authz::profile_jwt::sign_sm2(&pem, &claims.to_string())?
                    })
                };
                let token = sign(&claims)?;
                for (family, method, uri) in FAMILIES {
                    cases.insert(
                        format!("{profile}-{alg}-{family}"),
                        observe(
                            send(
                                address,
                                Request::builder()
                                    .method(*method)
                                    .uri(*uri)
                                    .header("host", "mail.test")
                                    .header("authorization", format!("Bearer {token}"))
                                    .header("x-request-id", REQUEST_ID)
                                    .body(full("{}"))
                                    .unwrap(),
                            )
                            .await,
                        )
                        .await,
                    );
                }
                claims["uid"] = json!(actor.user);
                claims.as_object_mut().unwrap().remove("acct");
                let token = sign(&claims)?;
                cases.insert(
                    format!("{profile}-{alg}-member"),
                    observe(
                        send(
                            address,
                            Request::builder()
                                .uri("/api/settings/imap")
                                .header("host", "mail.test")
                                .header("authorization", format!("Bearer {token}"))
                                .header("x-request-id", REQUEST_ID)
                                .body(full(""))
                                .unwrap(),
                        )
                        .await,
                    )
                    .await,
                );
            }
            if profile != "smx" {
                let es_token = common::recovery_token(actor.user);
                let es_resp = send(
                    address,
                    Request::builder()
                        .uri("/api/settings/imap")
                        .header("host", "mail.test")
                        .header("authorization", format!("Bearer {es_token}"))
                        .header("x-request-id", REQUEST_ID)
                        .body(full(""))
                        .unwrap(),
                )
                .await;
                assert_eq!(es_resp.status(), 200, "ES256 member must work in {profile}");
            }
            assert_zero_proxy(address).await?;
        }
        check_routes("profiles", cases)
    }).catch_unwind().await;
    fixture::remove(&c, &actor).await?;
    match result {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[tokio::test]
async fn unavailable_jwks_returns_unauthorized() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    let db = Db::for_case("authzdefer-jwks-down").expect("assigned DB required");

    let extra = vec![(
        "AUTHSERVER_JWKS_URL",
        "http://127.0.0.1:1/.well-known/jwks.json".into(),
    )];

    let native = Process::start_with(&db, &extra).await?;
    let address = native.address;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let claims = json!({"uid":1,"typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-10,"exp":now+600});
    let unsigned = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","kid":"unavailable-key","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature: Signature = SigningKey::from_slice(&[0x11; 32])?.sign(unsigned.as_bytes());
    let token = format!(
        "{unsigned}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    );
    let mut cases = serde_json::Map::new();
    for (family, method, uri) in FAMILIES {
        cases.insert(
            (*family).into(),
            observe(
                send(
                    address,
                    Request::builder()
                        .method(*method)
                        .uri(*uri)
                        .header("host", "mail.test")
                        .header("authorization", format!("Bearer {token}"))
                        .header("x-request-id", REQUEST_ID)
                        .body(full("{}"))
                        .unwrap(),
                )
                .await,
            )
            .await,
        );
    }
    check_routes("jwks-down", cases)?;
    assert_zero_proxy(address).await?;
    Ok(())
}

#[tokio::test]
async fn absent_registry_refuses_startup() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    use futures_util::FutureExt;
    let db = Db::for_case("authzdefer-registry-absent").expect("assigned DB required");
    let c = db.connect().await?;
    let saved: String = c
        .query_one(
            "SELECT row_to_json(s)::text FROM feature_toggle_registry_state s WHERE singleton",
            &[],
        )
        .await?
        .get(0);
    c.execute(
        "DELETE FROM feature_toggle_registry_state WHERE singleton",
        &[],
    )
    .await?;
    let result = std::panic::AssertUnwindSafe(async {
        let message = {
            match Process::start(&db).await {
                Err(e) => e.to_string(),
                Ok(_) => panic!("native gateway served without the registry"),
            }
        };
        assert!(
            message.contains("registry"),
            "unexpected startup error: {message}"
        );
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    c.execute("INSERT INTO feature_toggle_registry_state SELECT * FROM json_populate_record(NULL::feature_toggle_registry_state,$1::text::json)",&[&saved]).await?;
    match result {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

async fn assert_cold_denylist_boot_refusal(db: &Db, extra: &[(&str, String)]) {
    let err = match Process::start_with(db, extra).await {
        Ok(_) => panic!("gateway must refuse startup when initial session_revocations load fails"),
        Err(err) => err,
    };
    let msg = err.to_string();
    assert!(
        msg.contains("gateway exited exit status: 1:"),
        "expected exit status 1 on cold denylist boot refusal, got: {msg}"
    );
    assert!(
        msg.contains(
            "load initial session revocations: permission denied for table session_revocations"
        ),
        "expected initial session_revocations permission error, got: {msg}"
    );
}

#[tokio::test]
async fn cold_denylist_with_cae_refuses_boot() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    use futures_util::FutureExt;
    use setjoin_conformance::fixture;
    let db = Db::for_case("authzdefer-cold-denylist").expect("assigned DB required");
    let c = db.connect().await?;
    let actor = fixture::account(&c, "authzdefer-cold").await?;
    // Wave 1.9 (#547): DB_DSN and DB_WORKER_DSN must use distinct roles.
    // Provision a throwaway BYPASSRLS worker role lacking SELECT on
    // session_revocations (dropped unconditionally in cleanup) instead of
    // reusing setjoin_app as DB_WORKER_DSN.
    let tmp_worker_role = format!("setjoin_w547_cold_{}", std::process::id());
    let tmp_worker_pw = "w547_cold_pw";
    c.batch_execute(&format!(
        "DROP ROLE IF EXISTS {tmp_worker_role}; \
         CREATE ROLE {tmp_worker_role} LOGIN NOSUPERUSER BYPASSRLS PASSWORD '{tmp_worker_pw}'; \
         GRANT USAGE ON SCHEMA public TO {tmp_worker_role}; \
         GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {tmp_worker_role}; \
         GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {tmp_worker_role}; \
         GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO {tmp_worker_role}; \
         REVOKE SELECT ON session_revocations FROM {tmp_worker_role};"
    ))
    .await?;
    let tmp_worker_dsn = setjoin_pg::rls_preflight::rewrite_dsn_credentials(
        &db.dsn,
        &tmp_worker_role,
        tmp_worker_pw,
    )
    .map_err(|e| format!("rewrite throwaway worker dsn: {e}"))?;
    let result = std::panic::AssertUnwindSafe(async {
        let extra = vec![
            ("DB_WORKER_DSN", tmp_worker_dsn.clone()),
            ("RUST_WORKERS_ON", "session-denylist-refresh".into()),
        ];
        assert_cold_denylist_boot_refusal(&db, &extra).await;
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    c.batch_execute(&format!(
        "REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM {tmp_worker_role}; \
         REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM {tmp_worker_role}; \
         REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM {tmp_worker_role}; \
         REVOKE ALL PRIVILEGES ON SCHEMA public FROM {tmp_worker_role}; \
         DROP ROLE IF EXISTS {tmp_worker_role};"
    ))
    .await?;
    fixture::remove(&c, &actor).await?;
    match result {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

/// W2 `PolicyRuntime` boot contract: native gateway refuses startup (exit 1)
/// if loading initial `session_revocations` fails, independent of CAE.
#[tokio::test]
async fn unreadable_revocations_with_cae_off_refuses_boot() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    use futures_util::FutureExt;
    use setjoin_conformance::fixture;
    let db = Db::for_case("authzdefer-revocations-503").expect("assigned DB required");
    let c = db.connect().await?;
    let actor = fixture::account(&c, "authzdefer-rev503").await?;
    // Wave 1.9 (#547): DB_DSN and DB_WORKER_DSN must use distinct roles.
    // Provision a throwaway BYPASSRLS worker role lacking SELECT on
    // session_revocations (dropped unconditionally in cleanup).
    let tmp_worker_role = format!("setjoin_w547_rev503_{}", std::process::id());
    let tmp_worker_pw = "w547_rev503_pw";
    c.batch_execute(&format!(
        "DROP ROLE IF EXISTS {tmp_worker_role}; \
         CREATE ROLE {tmp_worker_role} LOGIN NOSUPERUSER BYPASSRLS PASSWORD '{tmp_worker_pw}'; \
         GRANT USAGE ON SCHEMA public TO {tmp_worker_role}; \
         GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {tmp_worker_role}; \
         GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {tmp_worker_role}; \
         GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO {tmp_worker_role}; \
         REVOKE SELECT ON session_revocations FROM {tmp_worker_role};"
    ))
    .await?;
    let tmp_worker_dsn = setjoin_pg::rls_preflight::rewrite_dsn_credentials(
        &db.dsn,
        &tmp_worker_role,
        tmp_worker_pw,
    )
    .map_err(|e| format!("rewrite throwaway worker dsn: {e}"))?;
    let result = std::panic::AssertUnwindSafe(async {
        // Session admission reads revocations on DB_WORKER_DSN: prove our
        // distinct throwaway worker credential cannot read session_revocations.
        let (worker_client, worker_conn) =
            tokio_postgres::connect(&tmp_worker_dsn, tokio_postgres::NoTls).await?;
        let worker_driver = tokio::spawn(async move {
            let _ = worker_conn.await;
        });
        assert!(
            worker_client
                .query("SELECT 1 FROM session_revocations LIMIT 1", &[])
                .await
                .is_err(),
            "throwaway worker role must be unable to SELECT session_revocations"
        );
        drop(worker_client);
        let _ = worker_driver.await;
        let extra = vec![("DB_WORKER_DSN", tmp_worker_dsn.clone())];
        assert_cold_denylist_boot_refusal(&db, &extra).await;
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    let restore = async {
        c.batch_execute(&format!(
            "REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM {tmp_worker_role}; \
             REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM {tmp_worker_role}; \
             REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM {tmp_worker_role}; \
             REVOKE ALL PRIVILEGES ON SCHEMA public FROM {tmp_worker_role}; \
             DROP ROLE IF EXISTS {tmp_worker_role};"
        ))
        .await?;
        fixture::remove(&c, &actor).await?;
        Ok::<_, BoxError>(())
    }
    .await;
    match result {
        Ok(value) => {
            restore?;
            value
        }
        Err(panic) => {
            if let Err(e) = restore {
                eprintln!("restore after panic failed: {e}");
            }
            std::panic::resume_unwind(panic)
        }
    }
}

#[tokio::test]
async fn origin_and_referrer_precedence_is_consistent() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    use futures_util::FutureExt;
    use setjoin_conformance::fixture;
    let db = Db::for_case("authzdefer-csrf-matrix").expect("assigned DB required");
    let c = db.connect().await?;
    let actor = fixture::account(&c, REQUEST_ID).await?;
    let result=std::panic::AssertUnwindSafe(async{
        let native = Process::start(&db).await?;
        let address = native.address;
        let expired = common::sign_test_es256(
            &json!({"uid":1,"typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":1,"exp":2}),
        );
        let mut cases = serde_json::Map::new();
        for (family, _, uri) in FAMILIES {
            cases.insert(
                format!("{family}-cross-origin"),
                observe(
                    send(
                        address,
                        Request::builder()
                            .method("POST")
                            .uri(*uri)
                            .header("host", "mail.test")
                            .header("origin", "http://foreign.test")
                            .header("authorization", format!("Bearer {expired}"))
                            .header("x-request-id", REQUEST_ID)
                            .body(full("{}"))
                            .unwrap(),
                    )
                    .await,
                )
                .await,
            );
        }
        for (name, host, headers) in [
            (
                "userinfo",
                "mail.test",
                vec![("origin", "http://reader:secret@mail.test")],
            ),
            (
                "referer-userinfo",
                "mail.test",
                vec![("referer", "http://reader@mail.test/path?q=1")],
            ),
            (
                "referer-cross-site",
                "mail.test",
                vec![
                    ("referer", "http://mail.test/path"),
                    ("sec-fetch-site", "cross-site"),
                ],
            ),
            (
                "origin-wins",
                "mail.test",
                vec![
                    ("origin", "http://mail.test"),
                    ("sec-fetch-site", "cross-site"),
                ],
            ),
            ("opaque", "mail.test", vec![("origin", "null")]),
            (
                "ipv6-mixed-port",
                "[::1]",
                vec![("origin", "http://[::1]:80")],
            ),
            (
                "invalid-port",
                "mail.test",
                vec![("origin", "http://mail.test:bad")],
            ),
        ] {
            let mut req = Request::builder()
                .method("POST")
                .uri("/jmap")
                .header("host", host)
                .header("authorization", format!("Bearer {expired}"))
                .header("x-request-id", REQUEST_ID);
            for (key, value) in headers {
                req = req.header(key, value);
            }
            cases.insert(
                name.into(),
                observe(send(address, req.body(full("{}")).unwrap()).await).await,
            );
        }
        let token = member_token(actor.user, false, &[], None);
        cases.insert(
            "safe-get-cross-origin".into(),
            observe(
                send(
                    address,
                    Request::builder()
                        .uri("/api/settings/imap")
                        .header("host", "mail.test")
                        .header("origin", "http://foreign.test")
                        .header("authorization", format!("Bearer {token}"))
                        .header("x-request-id", REQUEST_ID)
                        .body(full(""))
                        .unwrap(),
                )
                .await,
            )
            .await,
        );
        check_routes("csrf", cases)?;
        assert_zero_proxy(address).await?;
        Ok::<_, BoxError>(())
    }).catch_unwind().await;
    fixture::remove(&c, &actor).await?;
    match result {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[tokio::test]
async fn authority_read_failure_drops_signed_admin_grants() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    use futures_util::FutureExt;
    use setjoin_conformance::fixture;
    let db = Db::for_case("authzdefer-authority-error").expect("assigned DB required");
    let c = db.connect().await?;
    let actor = fixture::account(&c, "authzdefer-authority-error").await?;
    assert!(c
        .query_one(
            "SELECT has_table_privilege('setjoin_app','admin_role_assignments','SELECT')",
            &[]
        )
        .await?
        .get::<_, bool>(0));
    let first: i64 = c
        .query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let result = std::panic::AssertUnwindSafe(async {
        let native = Process::start(&db).await?;
        let address = native.address;
        c.batch_execute("REVOKE SELECT ON admin_role_assignments FROM setjoin_app")
            .await?;
        let mut cases = serde_json::Map::new();
        for (name, perms) in [
            ("signed-grant", vec!["system.config"]),
            ("no-signed-grant", vec![]),
        ] {
            let last: i64 = c
                .query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[])
                .await?
                .get(0);
            let token = member_token(actor.user, true, &perms, None);
            let response = observe(
                send(
                    address,
                    Request::builder()
                        .uri("/api/openapi.full.json")
                        .header("host", "mail.test")
                        .header("authorization", format!("Bearer {token}"))
                        .header("x-request-id", REQUEST_ID)
                        .body(full(""))
                        .unwrap(),
                )
                .await,
            )
            .await;
            cases.insert(
                name.into(),
                json!({"response":response,"audit":audit_rows(&c,last,actor.user).await?}),
            );
        }
        check_routes("authority-error", cases)?;
        assert_zero_proxy(address).await?;
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    c.batch_execute("GRANT SELECT ON admin_role_assignments TO setjoin_app")
        .await?;
    c.batch_execute(&format!("BEGIN;SET LOCAL session_replication_role=replica;DELETE FROM admin_audit_log WHERE id>{first} AND before_state->>'actor'='authzdefer-actor@example.test';COMMIT;")).await?;
    fixture::remove(&c, &actor).await?;
    match result {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[tokio::test]
async fn smx_requires_an_sm2_key_at_startup() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("authzdefer-smx-key-absent").expect("assigned DB required");

    let message = {
        let mut auth = Command::new(env!("CARGO_BIN_EXE_setjoind"))
            .env_clear()
            .arg("--subsystems=auth")
            .env(
                "LISTEN_ADDR",
                setjoin_conformance::ports::address().to_string(),
            )
            .env("DB_DSN", db.app_dsn())
            .env("DB_DIRECT_DSN", db.app_dsn())
            .env("DB_WORKER_DSN", db.worker_dsn())
            .env("JWT_SECRET", SECRET)
            .env("JWT_SIGNING_ALG", "ES256")
            .env("CRYPTO_ALGORITHM_PROFILE", "smx")
            .stderr(Stdio::piped())
            .spawn_boot()?;
        auth.expect_refusal("SM2_PRIVATE_KEY_FILE is required")
            .await?
    };
    assert!(
        message.to_ascii_lowercase().contains("sm2"),
        "unexpected startup failure: {message}"
    );
    Ok(())
}

#[tokio::test]
async fn guest_checks_cover_auth_spa_and_redirects() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    use futures_util::FutureExt;
    let db = Db::for_case("authzdefer-dispatch-belt").expect("assigned DB required");
    let c = db.connect().await?;
    let first_health: i64 = c
        .query_one("SELECT coalesce(max(id),0) FROM health_history", &[])
        .await?
        .get(0);
    let guest = GuestFixture::seed(&c).await?;
    let saved: bool = c
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.guest_accounts'",
            &[],
        )
        .await?
        .get(0);
    let result = std::panic::AssertUnwindSafe(async {
        let mut cases = serde_json::Map::new();
        for enabled in [false, true] {
            c.execute(
                "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.guest_accounts'",
                &[&enabled],
            )
            .await?;

            let native = Process::start(&db).await?;
            let address = native.address;
            let expired = common::sign_test_es256(
                &json!({"uid":1,"typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":1,"exp":2}),
            );
            for (name, method, uri, token) in [
                (
                    "api-expired",
                    "GET",
                    "/api/not-a-real-route",
                    expired.clone(),
                ),
                ("alias-expired", "POST", "/drive/spaces", expired.clone()),
                (
                    "chat-unknown-expired",
                    "GET",
                    "/api/chat/missing_route",
                    expired.clone(),
                ),
                (
                    "api-method-expired",
                    "PUT",
                    "/api/admin/departments",
                    expired.clone(),
                ),
                (
                    "auth-inactive",
                    "GET",
                    "/auth/me",
                    GuestFixture {
                        user: 9000000000,
                        domain: 0,
                    }
                    .token(true),
                ),
                (
                    "auth-unlisted-guest",
                    "GET",
                    "/auth/me/org-chart",
                    guest.token(true),
                ),
                (
                    "auth-unlisted-member-claim",
                    "GET",
                    "/auth/me/org-chart",
                    guest.token(false),
                ),
                (
                    "unknown-api",
                    "GET",
                    "/api/not-a-real-route",
                    guest.token(true),
                ),
                (
                    "spa-inactive",
                    "GET",
                    "/unregistered-spa-path",
                    GuestFixture {
                        user: 9000000000,
                        domain: 0,
                    }
                    .token(true),
                ),
                (
                    "bare-get-inactive",
                    "GET",
                    "/drive/spaces",
                    GuestFixture {
                        user: 9000000000,
                        domain: 0,
                    }
                    .token(true),
                ),
                (
                    "canonical-inactive",
                    "GET",
                    "/api/admin//departments",
                    GuestFixture {
                        user: 9000000000,
                        domain: 0,
                    }
                    .token(true),
                ),
                ("bare-post", "POST", "/drive/spaces", guest.token(true)),
            ] {
                cases.insert(
                    format!("{enabled}-{name}"),
                    observe(
                        send(
                            address,
                            Request::builder()
                                .method(method)
                                .uri(uri)
                                .header("host", "mail.test")
                                .header("authorization", format!("Bearer {token}"))
                                .header("x-request-id", REQUEST_ID)
                                .body(full("{}"))
                                .unwrap(),
                        )
                        .await,
                    )
                    .await,
                );
            }
            for (state, status, expired) in
                [("disabled", "disabled", false), ("expired", "active", true)]
            {
                c.execute("UPDATE guest_accounts SET status=$2,expires_at=CASE WHEN $3 THEN now()-interval '1 hour' ELSE NULL END WHERE user_id=$1", &[&guest.user, &status, &expired]).await?;
                for claimed in [false, true] {
                    let token = guest.token(claimed);
                    cases.insert(
                        format!("{enabled}-{state}-{claimed}"),
                        observe(
                            send(
                                address,
                                Request::builder()
                                    .uri("/auth/me")
                                    .header("host", "mail.test")
                                    .header("authorization", format!("Bearer {token}"))
                                    .header("x-request-id", REQUEST_ID)
                                    .body(full(""))
                                    .unwrap(),
                            )
                            .await,
                        )
                        .await,
                    );
                }
            }
            c.execute(
                "UPDATE guest_accounts SET status='active',expires_at=NULL WHERE user_id=$1",
                &[&guest.user],
            )
            .await?;
            assert_zero_proxy(address).await?;
        }
        check_routes("guest-dispatch", cases)
    }).catch_unwind().await;
    c.execute(
        "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.guest_accounts'",
        &[&saved],
    )
    .await?;
    c.execute(
        "DELETE FROM health_history WHERE id>$1 AND check_name='minio_connectivity'",
        &[&first_health],
    )
    .await?;
    guest.cleanup(&c).await?;
    match result {
        Ok(value) => value,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}
