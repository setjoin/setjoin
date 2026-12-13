//! Admin user operations against the HTTP host and disposable PostgreSQL.
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::admin_identity::AdminIdentityRoute;
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;
fn admin_token(user: i64) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let source = common::recovery_token(user);
    let fields = source.split('.').collect::<Vec<_>>();
    let mut claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(fields[1]).unwrap()).unwrap();
    claims["admin"] = json!(true);
    claims["perms"] = json!(["forged.permission"]);
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let signature: p256::ecdsa::Signature = key.sign(format!("{}.{payload}", fields[0]).as_bytes());
    format!(
        "{}.{payload}.{}",
        fields[0],
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "users" => ("GET", "/admin/users"),
        "user" => ("GET", "/admin/users/{id}"),
        "aliases" => ("GET", "/admin/users/{id}/aliases"),
        "alias-add" => ("POST", "/admin/users/{id}/aliases"),
        "alias-remove" => ("DELETE", "/admin/users/{id}/aliases/{aliasId}"),
        "quota" => ("GET", "/admin/users/{id}/quota"),
        "quota-set" => ("PUT", "/admin/users/{id}/quota"),
        "app-passwords" => ("GET", "/admin/users/{id}/app-passwords"),
        "app-access" => ("GET", "/admin/users/{id}/app-access"),
        "app-access-set" => ("PUT", "/admin/users/{id}/app-access/{app}"),
        "sessions" => ("GET", "/admin/users/{id}/sessions"),
        _ => panic!("unknown F01 users action {action}"),
    }
}

async fn rows(c: &tokio_postgres::Client, sql: &str, ids: &[i64]) -> Result<Vec<Value>, BoxError> {
    c.query(sql, &[&ids])
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}

async fn snapshot(
    c: &tokio_postgres::Client,
    users: &[i64],
    mailboxes: &[i64],
) -> Result<Value, BoxError> {
    Ok(json!({
        "aliases": rows(c, "SELECT to_jsonb(a)::text FROM aliases a WHERE mailbox_id=ANY($1) ORDER BY id", mailboxes).await?,
        "quota": rows(c, "SELECT to_jsonb(m)::text FROM mailboxes m WHERE id=ANY($1) ORDER BY id", mailboxes).await?,
        "users": rows(c, "SELECT to_jsonb(u)::text FROM users u WHERE id=ANY($1) ORDER BY id", users).await?,
        "entitlements": rows(c, "SELECT to_jsonb(e)::text FROM user_app_entitlements e WHERE user_id=ANY($1) ORDER BY user_id,app", users).await?,
        "passwords": rows(c, "SELECT to_jsonb(p)::text FROM app_passwords p WHERE user_id=ANY($1) ORDER BY user_id,id", users).await?,
        "sessions": rows(c, "SELECT to_jsonb(s)::text FROM sessions s WHERE user_id=ANY($1) ORDER BY user_id,id", users).await?,
        "tokens": rows(c, "SELECT to_jsonb(o)::text FROM oauth_tokens o WHERE user_id=ANY($1) ORDER BY user_id,id", users).await?,
    }))
}

async fn timestamp(c: &tokio_postgres::Client) -> Result<String, BoxError> {
    Ok(c.query_one("SELECT clock_timestamp()::text", &[])
        .await?
        .get(0))
}

async fn generated(
    c: &tokio_postgres::Client,
    start: &str,
    value: &Value,
) -> Result<Value, BoxError> {
    let stamp = value.as_str().ok_or("missing generated timestamp")?;
    if !c
        .query_one(
            "SELECT $1::text::timestamptz BETWEEN $2::text::timestamptz AND clock_timestamp()",
            &[&stamp, &start],
        )
        .await?
        .get::<_, bool>(0)
    {
        return Err("timestamp outside command window".into());
    }
    Ok(value.clone())
}
const REQUEST_ID: &str = "admin-user-api";
const APPS: [&str; 7] = [
    "mail", "calendar", "contacts", "tasks", "chat", "drive", "meet",
];

/// Match the public status and problem payload, including endpoint-specific extensions.
fn refusal(action: &str, label: &str, path: &str) -> Option<Value> {
    let blank = |status, detail| Some(check::problem(status, path, detail));
    let typed = |status, kind: &str, title: &str, detail| {
        let mut value = check::problem(status, path, detail);
        value["type"] = json!(format!("https://setjoin.com/errors/{kind}"));
        value["title"] = json!(title);
        value
    };
    match (action, label) {
        (_, "denied") => Some(check::problem(403, "", "Forbidden")),
        ("users", "invalid") => Some(check::problem(400, "", "invalid URL encoding")),
        ("users", "bad-user-row" | "flags-unavailable") => blank(500, "database error"),
        ("sessions", "invalid") => Some(check::problem(400, "", "bad id")),
        ("sessions", "foreign" | "missing") => Some(check::problem(404, "", "not found")),
        ("app-passwords", "invalid") => Some(check::problem(400, "", "invalid user id")),
        ("alias-remove", "invalid") => blank(400, "invalid id"),
        ("alias-add", "invalid" | "folded") | ("quota-set", "bad-json" | "folded") => {
            blank(400, "invalid JSON")
        }
        ("alias-add", "empty") => blank(400, "email required"),
        ("alias-add", "bad-email") => blank(400, "invalid email format"),
        ("alias-add", "reserved") => blank(400, "email local-part is reserved (RFC 2142)"),
        ("alias-add", "foreign") => blank(404, "primary mailbox not found"),
        ("alias-add", "dup" | "repeat") => blank(409, "alias already exists"),
        ("quota-set", "invalid" | "nonpositive") => blank(400, "no fields to update"),
        ("quota" | "quota-set", "foreign" | "missing") => blank(404, "mailbox not found"),
        ("user", "foreign" | "missing") => blank(404, "user not found"),
        ("app-access", "invalid") => Some(typed(
            400,
            "validation-failed",
            "Bad Request",
            "invalid user id",
        )),
        ("app-access-set", "invalid") => Some(typed(
            400,
            "validation-failed",
            "Validation Failed",
            "invalid user id",
        )),
        ("app-access-set", "empty" | "bad-body") => Some(typed(
            400,
            "validation-failed",
            "Bad Request",
            "request body must be JSON with an 'enabled' boolean",
        )),
        ("app-access-set", "foreign") => {
            Some(typed(404, "not-found", "Not Found", "user not found"))
        }
        ("app-access-set", "missing-user") => {
            let mut v = check::problem(404, path, "notFound");
            v["type"] = json!("https://setjoin.com/problems/reducer/bz033");
            v["code"] = json!("BZ033");
            v["retryable"] = json!(false);
            v["remediation"] =
                json!("Refresh the target identifier and retry only if the resource still exists.");
            Some(v)
        }
        ("app-access-set", "bad-app") => {
            let mut v = typed(
                422,
                "validation-failed",
                "Validation Failed",
                "unknown app; must be one of mail, calendar, contacts, tasks, chat, drive, meet",
            );
            v["invalid-params"] = json!([{"field":"app","message":"unknown app"}]);
            Some(v)
        }
        (_, "invalid" | "zero") => blank(400, "invalid user id"),
        _ => None,
    }
}

fn view(
    account: &fixture::Account,
    label: &str,
    domain: &str,
    timestamp: &str,
    list: bool,
) -> Value {
    let name = format!("admin1-{label}");
    let mut v = json!({"id":account.user,"email":format!("{name}@{domain}"),"displayName":name,
        "enabled":true,"isLocalAdmin":false,"createdAt":timestamp,"manageable":list,"isSelf":label=="admin"});
    if list {
        v["mailboxId"] = json!(account.mailbox);
    }
    v
}

struct Users<'a> {
    admin: &'a fixture::Account,
    other: &'a fixture::Account,
    target: &'a fixture::Account,
    domains: [&'a str; 3],
    alias: i64,
    oauth: i64,
    passwords: &'a [(i64, String)],
}

impl Users<'_> {
    fn read(&self, action: &str, label: &str) -> Result<Value, BoxError> {
        let [a, b, t] = self.domains;
        let target = || {
            view(
                self.target,
                "target",
                t,
                "2026-10-01T12:00:02.25Z",
                action == "users",
            )
        };
        let other = || view(self.other, "other", b, "2026-10-01T12:00:01.5Z", true);
        let admin = || view(self.admin, "admin", a, "2026-10-01T12:00:00Z", true);
        Ok(match (action, label) {
            ("user", _) => target(),
            ("users", "foreign" | "filtered" | "paged") => json!([other()]),
            ("users", "scoped") => json!([target()]),
            ("users", _) => json!([target(), other(), admin()]),
            ("aliases" | "app-passwords", "foreign") => json!([]),
            ("aliases", _) => {
                json!([{"id":self.alias,"isPrimary":false,"email":format!("admin1-alt@{t}")}])
            }
            ("quota", _) => {
                json!({"quotaBytes":50_i64*1024*1024*1024,"usedBytes":0,"sendingQuotaDay":500,"sendingSentToday":0})
            }
            ("app-access", _) => {
                json!(APPS.map(|app| json!({"app":app,"enabled":label=="foreign"||app!="chat"})))
            }
            ("app-passwords", _) => {
                let password = |name: &str| -> Result<Value, BoxError> {
                    let id = self
                        .passwords
                        .iter()
                        .find(|p| p.1 == name)
                        .ok_or("missing password fixture")?
                        .0;
                    Ok(json!({"id":id,"name":name,"createdAt":"2026-10-01T09:00:00Z"}))
                };
                let mut laptop = password("laptop")?;
                laptop["lastUsedAt"] = json!("2026-10-01T10:00:00.125Z");
                let mut phone = password("phone")?;
                phone["expiresAt"] = json!("2100-01-01T00:00:00Z");
                phone["revokedAt"] = json!("2026-10-01T11:00:00Z");
                json!([laptop, password("watch")?, phone])
            }
            ("sessions", _) => json!({"sessions":[
                {"id":"admin1-session","kind":"web","client_id":"","device":"Agent <1>","location":"192.0.2.7","last_used_at":"2026-10-01T10:00:00Z","auth_method":"password"},
                {"id":self.oauth.to_string(),"kind":"oauth","client_id":"admin1-client","device":"","location":"","last_used_at":"2026-10-01T08:00:00Z","auth_method":"imap"}]}),
            _ => return Err(format!("unspecified action {action}/{label}").into()),
        })
    }
}

pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
pub async fn run(action: &str, label: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("admin1-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "admin1-admin").await?;
    let b = fixture::account(&owner, "admin1-other").await?;
    let t = fixture::account(&owner, "admin1-target").await?;
    let domain_of = |id: i64| {
        let owner = &owner;
        async move {
            Ok::<String, BoxError>(
                owner
                    .query_one("SELECT name FROM domains WHERE id=$1", &[&id])
                    .await?
                    .get(0),
            )
        }
    };
    let (domain_a, domain_b, domain_t) = (
        domain_of(a.domain).await?,
        domain_of(b.domain).await?,
        domain_of(t.domain).await?,
    );
    // Include both whole-second and fractional creation times.
    for (user, at) in [
        (a.user, "2026-10-01T12:00:00Z"),
        (b.user, "2026-10-01T12:00:01.5Z"),
        (t.user, "2026-10-01T12:00:02.25Z"),
    ] {
        owner
            .execute(
                "UPDATE users SET created_at=$2::text::timestamptz WHERE id=$1",
                &[&user, &at],
            )
            .await?;
    }
    // Grant shapes: global admin, scoped to the other (or the target's) domain, or none.
    let granted = vec!["users.read", "users.create"];
    let (permissions, scope): (Vec<&str>, Option<i64>) = match label {
        "denied" => (vec![], None),
        "foreign" => (granted, Some(b.domain)),
        "scoped" => (granted, Some(t.domain)),
        _ => (granted, None),
    };
    let role: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,$3) RETURNING id",
            &[&format!("admin1-{}", a.user), &permissions, &scope],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&a.user, &role],
        )
        .await?;
    // Deterministic rows, removed with the fixture.
    let alt = format!("admin1-alt@{domain_t}");
    owner
        .execute(
            "INSERT INTO aliases(mailbox_id,email,domain_id) VALUES($1,$2,$3)",
            &[&t.mailbox, &alt, &t.domain],
        )
        .await?;
    for (name, last, expires, revoked) in [
        ("laptop", Some("2026-10-01T10:00:00.125Z"), None, None),
        (
            "phone",
            None,
            Some("2100-01-01T00:00:00Z"),
            Some("2026-10-01T11:00:00Z"),
        ),
        ("watch", None, None, None),
    ] {
        owner
            .execute(
                "INSERT INTO app_passwords(user_id,name,token_hash,created_at,last_used_at,expires_at,revoked_at) VALUES($1,$2,$3,'2026-10-01T09:00:00Z',$4::text::timestamptz,$5::text::timestamptz,$6::text::timestamptz)",
                &[&t.user, &name, &format!("admin1-{name}-{}", t.user), &last, &expires, &revoked],
            )
            .await?;
    }
    owner
        .execute(
            "INSERT INTO user_app_entitlements(user_id,app,enabled,updated_by) VALUES($1,'chat',false,$1)",
            &[&t.user],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO sessions(id,user_id,expires_at,last_seen_at,ip,user_agent,auth_method) VALUES('admin1-session',$1,now()+interval '1 day','2026-10-01T10:00:00.9Z','192.0.2.7','Agent <1>','password')",
            &[&t.user],
        )
        .await?;
    let oauth: i64 = owner
        .query_one(
            "INSERT INTO oauth_tokens(user_id,client_id,token_hash,token_type,issued_at,expires_at,last_used_at,last_used_protocol) VALUES($1,'admin1-client',$2,'refresh','2026-10-01T08:00:00Z',now()+interval '1 day',NULL,'imap') RETURNING id",
            &[&t.user, &format!("admin1-oauth-{}", t.user).into_bytes()],
        )
        .await?
        .get(0);

    let alias_id: i64 = owner
        .query_one(
            "SELECT id FROM aliases WHERE mailbox_id=$1 AND email=$2",
            &[&t.mailbox, &alt],
        )
        .await?
        .get(0);
    let passwords: Vec<(i64, String)> = owner
        .query(
            "SELECT id,name FROM app_passwords WHERE user_id=$1",
            &[&t.user],
        )
        .await?
        .iter()
        .map(|r| (r.get(0), r.get::<_, String>(1)))
        .collect();
    // These cases start with an empty mailbox for each principal.
    for mailbox in [a.mailbox, b.mailbox, t.mailbox] {
        owner
            .execute("DELETE FROM messages WHERE mailbox_id=$1", &[&mailbox])
            .await?;
        owner
            .execute("UPDATE mailboxes SET used_bytes=0 WHERE id=$1", &[&mailbox])
            .await?;
    }
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F01'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();
    let result = async {
        let exec = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 4)?
            .with_audit_keys("22".repeat(32), String::new());
        let worker =
            common::patient_worker(&db.dsn, 4)?.with_audit_keys("22".repeat(32), String::new());
        let adapter = AdminIdentityRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &Some(&worker)),
            exec,
            worker: Some(worker),
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
        };
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(adapter),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let (method, pattern) = route(action);
        // Request shape per case; mutators repeat the committed request once first.
        let user_part = match label {
            "invalid" if !matches!(action, "quota-set" | "alias-add") => "bad".to_string(),
            "zero" => "0".to_string(),
            "missing-user" | "missing" => "99999999".to_string(),
            _ => t.user.to_string(),
        };
        let alias_part = match (action, label) {
            ("alias-remove", "invalid") => "bad".to_string(),
            _ => alias_id.to_string(),
        };
        let app_part = match (action, label) {
            ("app-access-set", "bad-app") => "nope".to_string(),
            ("app-access-set", "update") => "chat".to_string(),
            _ => "tasks".to_string(),
        };
        let mut path = pattern
            .replace("{id}", &user_part)
            .replace("{aliasId}", &alias_part)
            .replace("{app}", &app_part);
        let mut query = String::new();
        let mut body = String::new();
        match (action, label) {
            ("users", "invalid") => query = "limit=abc&offset=-5&q=%zz&x=1;2".into(),
            ("users", "filtered") => query = "q=ADMIN1-oth".into(),
            ("users", "paged") => query = "q=admin1-&limit=1&offset=1".into(),
            ("users", _) => query = "q=admin1-".into(),
            ("alias-add", l) => {
                body = match l {
                    "invalid" => "{\"email\":".into(),
                    "empty" => json!({"email":""}).to_string(),
                    "bad-email" => json!({"email":"not-an-email"}).to_string(),
                    "reserved" => json!({"email":format!("postmaster@{domain_t}")}).to_string(),
                    "dup" => json!({"email":alt}).to_string(),
                    "folded" => {
                        json!({"EMAIL":format!(" Admin1-New@{} ", domain_t.to_uppercase())}).to_string()
                            + " trailing"
                    }
                    _ => json!({"email":format!("Admin1-New@{domain_t}")}).to_string(),
                }
            }
            ("quota-set", l) => {
                body = match l {
                    "invalid" => "{}".into(),
                    "bad-json" => "{\"quotaBytes\":".into(),
                    "partial" => json!({"quotaBytes":5000}).to_string(),
                    "nonpositive" => json!({"quotaBytes":-1,"sendingQuotaDay":0}).to_string(),
                    "folded" => {
                        json!({"QUOTABYTES":4096,"sendingQuotaDay":null}).to_string() + " trailing"
                    }
                    _ => json!({"quotaBytes":123456789,"sendingQuotaDay":77}).to_string(),
                }
            }
            ("app-access-set", l) => {
                body = match l {
                    "bad-body" => json!({"enabled":"yes"}).to_string(),
                    "empty" => String::new(),
                    "update" => json!({"enabled":true}).to_string(),
                    _ => json!({"enabled":false}).to_string(),
                }
            }
            _ => {}
        }
        if !query.is_empty() {
            path = format!("{path}?{query}");
        }
        let send = |body: String| {
            let uri = format!("/api{path}");
            let token = admin_token(a.user);
            async move {
                Ok::<_, BoxError>(
                    common::send(
                        address,
                        Request::builder()
                            .method(method)
                            .uri(uri)
                            .header("host", "mail.test")
                            .header("origin", "http://mail.test")
                            .header("content-type", "application/json")
                            .header("x-request-id", REQUEST_ID)
                            .header("authorization", format!("Bearer {token}"))
                            .body(common::full(body))?,
                    )
                    .await,
                )
            }
        };
        let users = [t.user, a.user, b.user];
        let mailboxes = [a.mailbox, b.mailbox, t.mailbox];
        let accounts = Users {
            admin: &a,
            other: &b,
            target: &t,
            domains: [&domain_a, &domain_b, &domain_t],
            alias: alias_id,
            oauth,
            passwords: &passwords,
        };
        let endpoint = path.split('?').next().ok_or("missing path")?;
        let attempts = if label == "repeat" { 2 } else { 1 };
        for attempt in 0..attempts {
            let case = if attempts == 2 && attempt == 0 {
                "success"
            } else {
                label
            };
            let mut expected = snapshot(&owner, &users, &mailboxes).await?;
            let last: i64 = owner
                .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
                .await?
                .get(0);
            let mut alerts = db.listen("admin:alert").await?;
            let started = timestamp(&owner).await?;
            let bad_user = format!(
                "ALTER TABLE users RENAME COLUMN display_name TO saved_name; \
                 ALTER TABLE users ADD COLUMN display_name text GENERATED ALWAYS AS \
                 (CASE WHEN id = {} THEN NULL ELSE saved_name END) STORED",
                b.user
            );
            let change = match label {
                "bad-user-row" => Some((
                    bad_user.as_str(),
                    "ALTER TABLE users DROP COLUMN display_name; \
                     ALTER TABLE users RENAME COLUMN saved_name TO display_name",
                )),
                "flags-unavailable" => Some((
                    "ALTER FUNCTION admin_can_reach(bigint,bigint) RENAME TO unavailable_admin_can_reach",
                    "ALTER FUNCTION unavailable_admin_can_reach(bigint,bigint) RENAME TO admin_can_reach",
                )),
                _ => None,
            };
            let response = common::with_read_fixture(&owner, change, send(body.clone())).await??;
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            let raw = common::body_bytes_unchecked(response).await;
            let after = snapshot(&owner, &users, &mailboxes).await?;
            let audit: Vec<Value> = owner
                .query(
                    "SELECT to_jsonb(a)::text FROM admin_audit_log a WHERE id>$1 ORDER BY id",
                    &[&last],
                )
                .await?
                .iter()
                .map(|r| serde_json::from_str(&r.get::<_, String>(0)))
                .collect::<Result<_, _>>()?;
            if !alerts.drain(&owner).await?.is_empty() {
                return Err("unexpected admin alert".into());
            }
            let mut expected_audit = None;
            let (want, doc) = if let Some(problem) = refusal(action, case, endpoint) {
                if case == "denied" {
                    let permission = if action == "users" {
                        "users.read|identity.write|access.policy_read|access.policy_write"
                    } else {
                        "users.create"
                    };
                    expected_audit = Some(
                        json!({"user_id":null,"action":"console.denied","target_type":"console","target_id":null,"ip":null,
                  "before_state":{"actor":"x@test","missingPermission":permission,"target":endpoint},"after_state":null,"notes":endpoint}),
                    );
                }
                (
                    problem["status"].as_u64().ok_or("invalid refusal")? as u16,
                    Some(problem),
                )
            } else {
                match action {
                    "alias-add" => {
                        let email = format!("admin1-new@{domain_t}");
                        let id:i64=owner.query_one("SELECT id FROM aliases WHERE mailbox_id=$1 AND email=$2 AND domain_id=$3",&[&t.mailbox,&email,&t.domain]).await?.get(0);
                        if id <= 0 || id == alias_id {
                            return Err("new alias must have its own id".into());
                        }
                        let created = after["aliases"]
                            .as_array()
                            .and_then(|rows| rows.iter().find(|r| r["id"] == id))
                            .ok_or("missing created alias")?;
                        let time = generated(&owner, &started, &created["created_at"]).await?;
                        expected["aliases"].as_array_mut().ok_or("missing aliases")?.push(json!({"id":id,
                      "email":email,"mailbox_id":t.mailbox,"domain_id":t.domain,"is_primary":false,"display_name":null,
                      "signature":null,"reply_to":null,"bcc_send":null,"updated_at":time,"created_at":time}));
                        (201, Some(json!({"id":id})))
                    }
                    "alias-remove" => {
                        if case != "foreign" && case != "repeat" {
                            let rows = expected["aliases"]
                                .as_array_mut()
                                .ok_or("missing aliases")?;
                            let i = rows
                                .iter()
                                .position(|r| r["id"] == alias_id && r["mailbox_id"] == t.mailbox)
                                .ok_or("missing seeded alias")?;
                            rows.remove(i);
                        }
                        (204, None)
                    }
                    "quota-set" => {
                        let quota = check::row_mut(&mut expected["quota"], "id", &json!(t.mailbox))?;
                        let changed = after["quota"]
                            .as_array()
                            .and_then(|rows| rows.iter().find(|r| r["id"] == t.mailbox))
                            .ok_or("missing target mailbox")?;
                        quota["updated_at"] =
                            generated(&owner, &started, &changed["updated_at"]).await?;
                        if case == "partial" {
                            quota["quota_bytes"] = json!(5000);
                        } else {
                            quota["quota_bytes"] = json!(123456789);
                            quota["sending_quota_day"] = json!(77);
                        }
                        (204, None)
                    }
                    "app-access-set" => {
                        let enabled = case == "update";
                        let actual = after["entitlements"]
                            .as_array()
                            .and_then(|rows| {
                                rows.iter()
                                    .find(|r| r["app"] == app_part && r["user_id"] == t.user)
                            })
                            .ok_or("missing entitlement")?;
                        let updated = generated(&owner, &started, &actual["updated_at"]).await?;
                        let row = json!({"app":app_part,"user_id":t.user,"updated_by":a.user,"enabled":enabled,"updated_at":updated});
                        if case == "success" {
                            expected["entitlements"]
                                .as_array_mut()
                                .ok_or("entitlements")?
                                .push(row);
                        } else {
                            *check::row_mut(&mut expected["entitlements"], "app", &json!(app_part))? =
                                row;
                        }
                        expected_audit = Some(
                            json!({"action":"set_app_entitlement","user_id":a.user,"target_type":"user",
                      "target_id":t.user,"ip":null,"notes":null,"before_state":null,"after_state":{"app":app_part,"enabled":enabled}}),
                        );
                        (204, None)
                    }
                    _ => (200, Some(accounts.read(action, case)?)),
                }
            };
            let media = match want {
                204 => None,
                400..=599 => Some("application/problem+json"),
                _ => Some("application/json"),
            };
            check::reply(status, &headers, &raw, want, media)?;
            let extra = if want >= 400 && doc.as_ref().is_some_and(|v| v["instance"] != "") {
                &[("content-language", "en")][..]
            } else {
                &[]
            };
            check::api_headers(&headers, REQUEST_ID, extra)?;
            if let Some(doc) = doc {
                if want >= 400 {
                    common::problem_bytes::check(status, &raw)?;
                }
                let value: Value = setjoin_http_wire::input::parse_json(&raw)?;
                check::same("response", &doc, &value)?;
            }
            check::same("account state", &expected, &after)?;
            match (expected_audit, audit.as_slice()) {
                (None, []) => {}
                (Some(mut want), [row]) => {
                    if row["id"].as_i64().is_none_or(|id| id <= last)
                        || row["checksum"].as_str().is_none_or(str::is_empty)
                    {
                        return Err("invalid audit sequence or checksum".into());
                    }
                    want["id"] = row["id"].clone();
                    want["checksum"] = row["checksum"].clone();
                    want["occurred_at"] = generated(&owner, &started, &row["occurred_at"]).await?;
                    check::same("admin audit", &want, row)?;
                }
                _ => return Err("unexpected admin audit count".into()),
            }
        }
        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        let metrics = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
        if !setjoin_conformance::active_metrics(&metrics) {
            return Err("invalid host metrics".into());
        }
        server.abort();
        Ok::<_, BoxError>(())
    }
    .await;
    // Cleanup runs on every path and touches only this case's rows.
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F01' AND operation_id::text<>ALL($1)", &[&receipts]).await?;
    let all = vec![t.user, a.user, b.user];
    let boxes = vec![a.mailbox, b.mailbox, t.mailbox];
    owner
        .execute(
            "DELETE FROM aliases WHERE mailbox_id=ANY($1) AND NOT is_primary",
            &[&boxes],
        )
        .await?;
    owner
        .execute("DELETE FROM app_passwords WHERE user_id=ANY($1)", &[&all])
        .await?;
    owner
        .execute(
            "DELETE FROM user_app_entitlements WHERE user_id=ANY($1)",
            &[&all],
        )
        .await?;
    owner
        .execute("DELETE FROM sessions WHERE user_id=ANY($1)", &[&all])
        .await?;
    owner
        .execute("DELETE FROM oauth_tokens WHERE user_id=ANY($1)", &[&all])
        .await?;
    owner.execute("UPDATE admin_role_assignments SET expires_at=now()-interval '1 hour' WHERE role_group_id=$1", &[&role]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=$1",
            &[&role],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
        .await?;
    for account in [&a, &b, &t] {
        common::remove_blob_account(&owner, account).await?;
    }
    result
}
