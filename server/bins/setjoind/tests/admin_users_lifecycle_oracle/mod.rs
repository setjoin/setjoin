//! Local users, import results, account events and scoped lifecycle operations.
//!
//! Parallel safety: every case shares the global webhook-outbox and mailbox-lifecycle
//! toggles, the common-password list, the admin audit window and the operation receipts,
//! so each case holds `SERIAL` for its whole run (taken in `run`, not re-entrant).
use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_admin_adapters::admin_users_lifecycle::AdminUsersLifecycleRoute;
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoin_pg::AppPool;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::{Arc, Mutex};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const INTERNAL_KEY: &str = "local-test-admin6";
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
        "create" => ("POST", "/admin/users"),
        "import" => ("POST", "/admin/users/import"),
        "update" => ("PUT", "/admin/users/{id}"),
        "delete" => ("DELETE", "/admin/users/{id}"),
        "password" => ("PUT", "/admin/users/{id}/password"),
        "secure" => ("POST", "/admin/users/{id}/secure-account"),
        "sign-ins" => ("GET", "/admin/users/{id}/sign-ins"),
        "app-password-revoke" => ("DELETE", "/admin/users/{userId}/app-passwords/{apId}"),
        _ => panic!("unknown F01 user-lifecycle action {action}"),
    }
}

const ROLE: i64 = 950001;
const MISSING: i64 = 99999999;
const PASSWORD: &str = "Str0ng!Passw0rd";

async fn rows(c: &tokio_postgres::Client, sql: &str) -> Result<Vec<Value>, BoxError> {
    c.query(sql, &[])
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}

/// The committed state this slice can touch, keyed by the fixture email prefix.
async fn snapshot(c: &tokio_postgres::Client) -> Result<Value, BoxError> {
    let mine = "u.email LIKE 'admin6-%'";
    Ok(json!({
        "users": rows(c, &format!("SELECT jsonb_build_object('email',u.email,'username',u.username,'display_name',u.display_name,'enabled',u.enabled,'is_local_admin',u.is_local_admin,'must_change_password',u.must_change_password,'hash',CASE WHEN u.password_hash IS NULL THEN NULL WHEN u.password_hash='x' THEN 'x' WHEN u.password_hash ~ '^\\$2a\\$10\\$[./A-Za-z0-9]{{53}}$' THEN 'bcrypt' ELSE '<other-hash>' END,'domain',d.name,'department',u.department_id IS NOT NULL)::text FROM users u JOIN domains d ON d.id=u.domain_id WHERE {mine} ORDER BY u.email")).await?,
        "mailboxes": rows(c, "SELECT jsonb_build_object('email',m.email,'type',m.type,'primary',m.is_primary,'quota',m.quota_bytes)::text FROM mailboxes m WHERE m.email LIKE 'admin6-%' ORDER BY m.email").await?,
        "sessions": rows(c, &format!("SELECT jsonb_build_object('user',u.email)::text FROM sessions s JOIN users u ON u.id=s.user_id WHERE {mine} ORDER BY u.email,s.id")).await?,
        "oauth_tokens": rows(c, &format!("SELECT jsonb_build_object('user',u.email,'type',t.token_type,'revoked',t.revoked_at IS NOT NULL,'revoked_by',(SELECT email FROM users r WHERE r.id=t.revoked_by))::text FROM oauth_tokens t JOIN users u ON u.id=t.user_id WHERE {mine} ORDER BY u.email,t.id")).await?,
        "app_passwords": rows(c, &format!("SELECT jsonb_build_object('user',u.email,'name',p.name,'revoked',p.revoked_at IS NOT NULL)::text FROM app_passwords p JOIN users u ON u.id=p.user_id WHERE {mine} ORDER BY u.email,p.name")).await?,
        "role_assignments": rows(c, &format!("SELECT jsonb_build_object('user',u.email,'role',g.name)::text FROM admin_role_assignments a JOIN users u ON u.id=a.user_id JOIN admin_role_groups g ON g.id=a.role_group_id WHERE {mine} AND g.id<>{ROLE} ORDER BY u.email,g.name")).await?,

    "publications":rows(c,"SELECT jsonb_build_object('type',event_type,'source',source,'audience',audience,'subject',subject_user_id,'payload',payload,'event_prefix',split_part(event_id,'-',1),'valid_id',length(split_part(event_id,'-',2))=8)::text FROM webhook_publications WHERE event_id LIKE 'usr%' ORDER BY id").await?,
        "welcome": rows(c, "SELECT jsonb_build_object('user',(SELECT email FROM users s WHERE s.id=mb.user_id),'subject',m.subject,'from',m.from_addr,'to',m.to_addrs,'raw_ref',m.raw_ref)::text FROM messages m JOIN mailboxes mb ON mb.id=m.mailbox_id WHERE m.raw_ref LIKE 'system:welcome:%' AND mb.email LIKE 'admin6-%' ORDER BY mb.email").await?,
    }))
}

pub async fn run(action: &str, label: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    run_inner(action, label).await
}

fn scoped_label(label: &str) -> bool {
    label.starts_with("scoped") || label == "foreign"
}

/// A multipart form with one part named `field`.
fn form(field: &str, filename: Option<&str>, content: &str) -> String {
    let disposition = match filename {
        Some(name) => format!("form-data; name=\"{field}\"; filename=\"{name}\""),
        None => format!("form-data; name=\"{field}\""),
    };
    format!("--accounts-boundary\r\nContent-Disposition: {disposition}\r\nContent-Type: text/csv\r\n\r\n{content}\r\n--accounts-boundary--\r\n")
}

const COMMON: &str =
    "This password is too common and easily guessed. Please choose a stronger password.";
const RESERVED: &str = "email local-part is reserved (RFC 2142)";
const LOCAL: &str = "email domain is not a local domain";
const SCOPED: &str = "email domain is not in your domain scope";
const EXISTS: &str = "user already exists";
const CSV: &str = "Failed to parse CSV row. The file may be malformed.";
const REQUIRED: &str = "email and password required";

fn refusal(action: &str, label: &str, path: &str, again: bool) -> Option<Value> {
    let bad = |detail| check::problem(400, path, detail);
    let missing = || check::problem(404, "", "not found");
    Some(match(action,label){
        (_,"denied")|("sign-ins","foreign")=>check::problem(403,"","Forbidden"),
        (_,"bad-json"|"oversize"|"typed"|"folded")=>bad("invalid JSON"),
        (_,"required"|"no-email")=>bad("invalid JSON"),
        (_,"bad-email")=>bad("invalid email format"),
        (_,"reserved")=>bad(RESERVED),
        (_,"display-long")=>bad("display name exceeds 128 characters"),
        (_,"weak")=>bad("password too short"),
        (_,"no-upper")=>bad("password must contain an uppercase letter"),
        (_,"too-long")=>bad("password exceeds 72 UTF-8 bytes"),
        (_,"contains-email")=>bad("password must not contain your email address"),
        (_,"common")=>bad(COMMON),
        (_,"non-local")=>bad(LOCAL),
        ("create","scoped-foreign")=>check::problem(403,path,SCOPED),
        (_,"duplicate")=>check::problem(409,path,EXISTS),
        ("create","repeat") if again=>check::problem(409,path,EXISTS),
        (_,"missing-column")=>bad("missing required CSV column: password"),
        (_,"missing-email")=>bad("missing required CSV column: email"),
        (_,"empty-file"|"invalid-utf8-header")=>bad("unable to read CSV headers"),
        (_,"no-file"|"value-file")=>bad("file required"),
        (_,"not-multipart"|"no-boundary"|"truncated-form")=>bad("invalid multipart form"),
        (_,"no-fields"|"empty-name")=>bad("no fields to update"),
        ("secure"|"sign-ins","bad-id")=>check::problem(400,"","bad id"),
        ("app-password-revoke","bad-id")=>check::problem(400,"","invalid user id"),
        (_,"bad-id")=>bad("invalid user id"),
        (_,"bad-ap")=>check::problem(400,"","invalid app password id"),
        ("update","missing"|"foreign")=>check::problem(404,path,"admin user not found"),
        ("delete"|"password","missing"|"foreign")=>check::problem(404,path,"user not found"),
        ("delete","repeat") if again=>check::problem(404,path,"user not found"),
        ("update","self")=>admin::reducer(403,path,"BZ066","cannot suspend your own account"),
        ("delete","self")=>admin::reducer(403,path,"BZ066","cannot delete your own account"),
        (_,"guest")=>check::problem(409,path,"guest accounts are managed via the guest console (/admin/guests), not the generic user endpoints"),
        (_,"lifecycle")=>check::problem(409,path,"direct user deletion is disabled; suspend or detach and retain the mailbox, then use the approved purge workflow"),
        ("password","empty")=>bad("invalid JSON"),
        (_,"foreign"|"missing"|"missing-ap")=>missing(),
        ("app-password-revoke","repeat") if again=>missing(),
        _=>return None
    })
}
fn permission(action: &str, label: &str, domain: i64) -> String {
    let read = "users.read|identity.write|access.policy_read|access.policy_write|audit.read";
    match action {
        "update" => "users.suspend",
        "delete" => "users.delete",
        "password" | "secure" => "users.password_reset",
        "sign-ins" if label == "foreign" => {
            return format!(
                "{read} (domain-scoped principal; org-wide-only surface, domain={domain})"
            )
        }
        "sign-ins" => read,
        _ => "users.create",
    }
    .into()
}

fn mail(local: &str, domain: &str) -> String {
    format!("admin6-{local}@{domain}")
}
fn imported(label: &str, again: bool, domain: &str, other: &str) -> (Vec<&'static str>, Value) {
    let failure =
        |row: i32, email: String, error: &str| json!({"row":row,"email":email,"error":error});
    let addr = |id| mail(id, domain);
    match label {
        "success" => (
            vec!["i1", "i2"],
            json!([
                failure(4, addr("i3"), "password too short"),
                failure(5, addr("peer"), EXISTS),
                failure(6, mail("i4", "nowhere.example"), LOCAL),
                failure(7, String::new(), REQUIRED),
                failure(8, "not-an-address".into(), "invalid email format"),
                failure(9, format!("postmaster@{domain}"), RESERVED)
            ]),
        ),
        "headers-only" => (vec![], Value::Null),
        "malformed" => (
            vec![],
            json!([
                failure(2, String::new(), CSV),
                failure(3, String::new(), CSV)
            ]),
        ),
        "bare-quote" => (vec!["q2"], json!([failure(2, String::new(), CSV)])),
        "invalid-utf8-row" => (vec!["u1", "u3"], json!([failure(3, String::new(), CSV)])),
        "common-row" => (vec![], json!([failure(2, addr("c1"), COMMON)])),
        "scoped" => (vec!["s1"], json!([failure(3, mail("s2", other), SCOPED)])),
        "crlf" => (vec!["r1", "r2"], Value::Null),
        "blank-lines" => (vec!["b1", "b2"], Value::Null),
        "repeat" if again => (vec![], json!([failure(2, addr("d1"), EXISTS)])),
        "repeat" | "single-row" => (vec!["d1"], Value::Null),
        _ => panic!("invalid import label {label}"),
    }
}
fn append(table: &mut Value, row: Value) -> Result<(), BoxError> {
    let list = table.as_array_mut().ok_or("table")?;
    list.push(row);
    list.sort_by(|x, y| x["email"].as_str().cmp(&y["email"].as_str()));
    Ok(())
}
fn publication(state: &mut Value, kind: &str, id: i64) -> Result<(), BoxError> {
    let deleted = kind == "user.deleted";
    append(
        &mut state["publications"],
        json!({"type":kind,"source":"mailserver/auth","audience":"user",
        "subject":id,"payload":{"user_id":id},"event_prefix":if deleted{"usrdel"}else{"usrchg"},"valid_id":true}),
    )
}
async fn sign_ins(
    owner: &tokio_postgres::Client,
    target: i64,
    empty: bool,
) -> Result<Value, BoxError> {
    let events=owner.query("SELECT id,to_char(occurred_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') FROM login_events WHERE user_id=$1 ORDER BY occurred_at DESC",&[&target]).await?;
    if events.len() != if empty { 0 } else { 2 } {
        return Err("unexpected login fixture".into());
    }
    let items=events.iter().enumerate().map(|(index,row)|{
        let mut item=json!({"id":row.get::<_,i64>(0),"occurred_at":row.get::<_,String>(1),"source_ip":"203.0.113.9","location":"Oslo","device_name":"Laptop",
            "platform":"linux","client":"web","protocol":"http","auth_method":"password","success":index==0});
        if index==1{item["fail_reason"]=json!("bad_password");}
        item
    }).collect::<Vec<_>>();
    Ok(json!({"items":items}))
}
async fn run_inner(action: &str, label: &str) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("admin6-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "admin6-admin").await?;
    let b = fixture::account(&owner, "admin6-other").await?;
    let t = fixture::account(&owner, "admin6-third").await?;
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
    let (domain_a, domain_b, _domain_t) = (
        domain_of(a.domain).await?,
        domain_of(b.domain).await?,
        domain_of(t.domain).await?,
    );
    // Extra accounts inside the admin's domain: an ordinary target, a guest, and an
    // account carrying credentials a reset, a secure or a delete must clear.
    let make = |label: &'static str| {
        let owner = &owner;
        let domain_a = domain_a.clone();
        let domain = a.domain;
        async move {
            let email = format!("{label}@{domain_a}");
            let user: i64 = owner
                .query_one(
                    "INSERT INTO users (username, domain_id, email, display_name, password_hash) VALUES ($1,$2,$1,$3,'x') RETURNING id",
                    &[&email, &domain, &label],
                )
                .await?
                .get(0);
            let mut mailbox: i64 = owner
                .query_one("SELECT nextval('mailboxes_id_seq')", &[])
                .await?
                .get(0);
            if mailbox == user {
                mailbox = owner
                    .query_one("SELECT nextval('mailboxes_id_seq')", &[])
                    .await?
                    .get(0);
            }
            owner
                .execute(
                    "INSERT INTO mailboxes (id,user_id,domain_id,email,display_name,type,is_primary) VALUES ($1,$2,$3,$4,$5,'personal',TRUE)",
                    &[&mailbox, &user, &domain, &email, &label],
                )
                .await?;
            Ok::<(i64, i64), BoxError>((user, mailbox))
        }
    };
    let peer = make("admin6-peer").await?;
    let guest = make("admin6-guest").await?;
    owner
        .execute(
            "INSERT INTO guest_accounts(user_id,invited_email,invited_by,invited_by_email,host_domain_id,status) VALUES ($1,'guest@outside.test',$2,'admin6-admin',$3,'active')",
            &[&guest.0, &a.user, &a.domain],
        )
        .await?;
    // Credentials of the ordinary target and of the foreign account.
    for user in [peer.0, b.user] {
        owner
            .execute(
                "INSERT INTO sessions(user_id,expires_at) VALUES($1,now()+interval '1 hour')",
                &[&user],
            )
            .await?;
        owner.execute("INSERT INTO oauth_tokens(user_id,token_hash,token_type) VALUES($1,decode('aa','hex'),'refresh')", &[&user]).await?;
        owner
            .execute(
                "INSERT INTO app_passwords(user_id,name,token_hash) VALUES($1,'laptop','h')",
                &[&user],
            )
            .await?;
    }
    let peer_ap: i64 = owner
        .query_one("SELECT id FROM app_passwords WHERE user_id=$1", &[&peer.0])
        .await?
        .get(0);
    let foreign_ap: i64 = owner
        .query_one("SELECT id FROM app_passwords WHERE user_id=$1", &[&b.user])
        .await?
        .get(0);
    if action == "sign-ins" {
        for (when, ok, reason) in [
            ("0 hours", true, None),
            ("1 hour", false, Some("bad_password")),
        ] {
            owner
                .execute(
                    "INSERT INTO login_events(user_id,success,occurred_at,source_ip,location,device_name,platform,client,protocol,auth_method,fail_reason) VALUES($1,$2,now()-$3::text::interval,'203.0.113.9','Oslo','Laptop','linux','web','http','password',$4)",
                    &[&peer.0, &ok, &when, &reason],
                )
                .await?;
        }
    }
    // The governing role: the four user permissions (plus audit.read for sign-ins), narrowed
    // to the admin's domain for the scoped labels, or something else for denial.
    let permissions: Vec<&str> = if label == "denied" {
        vec!["roles.manage"]
    } else {
        vec![
            "users.create",
            "users.suspend",
            "users.delete",
            "users.password_reset",
            "users.read",
            "audit.read",
        ]
    };
    let domain_scope: Option<i64> = scoped_label(label).then_some(a.domain);
    owner
        .execute(
            "INSERT INTO admin_role_groups(id,name,permissions,domain_scope) OVERRIDING SYSTEM VALUE VALUES($1,'admin6-role',$2,$3)",
            &[&ROLE, &permissions, &domain_scope],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) VALUES($1,$2,$1,false)",
            &[&a.user, &ROLE],
        )
        .await?;
    let toggle = |key: &'static str| {
        let owner = &owner;
        async move {
            Ok::<Option<bool>, BoxError>(
                owner
                    .query_opt("SELECT enabled FROM feature_toggles WHERE key=$1", &[&key])
                    .await?
                    .map(|r| r.get(0)),
            )
        }
    };
    let lifecycle_before = toggle("feature.mailbox_lifecycle_retention").await?;
    owner
        .execute(
            "INSERT INTO feature_toggles(key,enabled) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET enabled=EXCLUDED.enabled",
            &[&"feature.mailbox_lifecycle_retention", &(label == "lifecycle")],
        )
        .await?;
    let common_hash = "sha256(convert_to(lower('Common!Passw0rd'),'UTF8'))";
    if label == "common" || label == "common-row" {
        owner
            .batch_execute(&format!(
                "INSERT INTO common_passwords(password_hash) SELECT {common_hash} WHERE NOT EXISTS (SELECT 1 FROM common_passwords WHERE password_hash={common_hash})"
            ))
            .await?;
    }
    let publications_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM webhook_publications", &[])
        .await?
        .get(0);
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = crate::common::operation_receipts(&owner).await?;

    let result = async {
        let exec_dsn = db.app.clone().unwrap_or_else(|| db.dsn.clone());
        let worker_dsn = db.dsn.clone();
        let calls: Arc<Mutex<Vec<Value>>> = Arc::default();
        let sink = calls.clone();
        let authserver = common::fake_upstream(move |req| {
               let sink = sink.clone();
               async move {
                   let (parts, body) = req.into_parts();
                   use http_body_util::BodyExt;
                   let bytes = body.collect().await.map(|b| b.to_bytes()).unwrap_or_default();
                   sink.lock().unwrap().push(json!({
                       "method": parts.method.as_str(),
                       "path": parts.uri.path(),
                       "authorization": parts.headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or(""),
                       "content_type": parts.headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or(""),
                       "body": String::from_utf8(bytes.to_vec()).expect("UTF-8 request"),
                   }));
                   Response::new(common::full(""))
               }
           })
           .await;
        let patient = std::time::Duration::from_secs(30);
        let mk = |dsn: &str| -> Result<AppPool, BoxError> {
            Ok(setjoin_pg::AppPool::from_dsn_with(
                dsn,
                4,
                setjoin_pg::Timeouts {
                    pool_wait: patient,
                    create: patient,
                    statement: patient,
                },
            )
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new()))
        };
        let mk_worker = |dsn: &str| -> Result<setjoin_pg::WorkerPool, BoxError> {
            Ok(setjoin_pg::WorkerPool::from_dsn_with(
                dsn,
                4,
                setjoin_pg::Timeouts {
                    pool_wait: patient,
                    create: patient,
                    statement: patient,
                },
            )
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new()))
        };
        let adapter = {
            let __tx_app = mk(&exec_dsn)?;
            let __tx_worker = mk_worker(&worker_dsn)?;
            AdminUsersLifecycleRoute {
                tx_factory: crate::common::tx_factory_with(&__tx_app, &__tx_worker),
                exec: __tx_app,
                worker: __tx_worker,
                keys: Arc::new(common::recovery_keys()),
                issuer: "mailserver".into(),
                authserver_url: format!("http://{authserver}"),
                internal_key: INTERNAL_KEY.into(),
                authority: None,
                dispatcher: setjoin_worker_adapters::webhook::Dispatcher::unguarded_for_tests(
                    setjoin_pg::WorkerPool::from_dsn(&db.dsn, 4).map_err(|e| e.to_string())?,
                    None,
                ),
            }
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

        // The target named by the path: an ordinary account, the foreign one, a guest,
        // the caller itself, a missing id or a malformed one.
        let target = match label {
            "foreign" => b.user.to_string(),
            "empty" => b.user.to_string(),
            "missing" => MISSING.to_string(),
            "bad-id" => "bad".to_string(),
            "self" => a.user.to_string(),
            "guest" => guest.0.to_string(),
            _ => peer.0.to_string(),
        };
        let ap = match label {
            "foreign" => foreign_ap.to_string(),
            "missing-ap" => MISSING.to_string(),
            "bad-ap" => "bad".to_string(),
            _ => peer_ap.to_string(),
        };
        let path = pattern
            .replace("{id}", &target)
            .replace("{userId}", &target)
            .replace("{apId}", &ap);
        let new_email = |name: &str, domain: &str| format!("admin6-{name}@{domain}");
        let long_name = "n".repeat(129);

        let same = |text: String| text;
        let json_body = |v: Value| same(v.to_string());
        let (content_type, body): (&str, String) = match (action, label) {
            ("create", l) => {
                let a_domain = domain_a.as_str();
                let sent = match l {
                       "bad-json" => same("{\"email\":".into()),
                       "required" => same("{\"email\":\"admin6-x@host-a.test\"}".into()),
                       "no-email" => json_body(json!({"password": PASSWORD})),
                       "bad-email" => json_body(json!({"email":"not-an-address","password":PASSWORD})),
                       "reserved" => json_body(json!({"email":format!("postmaster@{a_domain}"),"password":PASSWORD})),
                       "display-long" => json_body(json!({"email":new_email("long",a_domain),"displayName":long_name,"password":PASSWORD})),
                       "weak" => json_body(json!({"email":new_email("weak",a_domain),"password":"short"})),
                       "no-upper" => json_body(json!({"email":new_email("upper",a_domain),"password":"alllower1!"})),
                       "too-long" => json_body(json!({"email":new_email("toolong",a_domain),"password":format!("Aa1!{}", "x".repeat(70))})),
                       "contains-email" => json_body(json!({"email":new_email("pwlocal",a_domain),"password":"My-Admin6-PwLocal!9"})),
                       "common" => json_body(json!({"email":new_email("common",a_domain),"password":"Common!Passw0rd"})),
                       "non-local" => json_body(json!({"email":"admin6-new@nowhere.example","password":PASSWORD})),
                       "scoped-foreign" => json_body(json!({"email":new_email("foreign",&domain_b),"password":PASSWORD})),
                       "duplicate" => json_body(json!({"email":format!("admin6-peer@{a_domain}"),"password":PASSWORD})),
                       "derived-name" | "delete-retained" => json_body(json!({"email":new_email("derived",a_domain),"password":PASSWORD})),
                       "folded" => same(format!("{{\"EMAIL\":\"{}\",\"Password\":\"{PASSWORD}\",\"DISPLAYNAME\":null,\"extra\":[1]}} trailing", new_email("folded", a_domain))),
                       "quoted" => json_body(json!({"email":format!("Admin6-Quoted <admin6-quoted@{a_domain}>"),"password":PASSWORD,"displayName":"  Quoted  "})),
    "oversize"=>                        format!("{{\"email\":\"admin6-big@{a_domain}\",\"password\":\"{}\"}}", "x".repeat(1 << 20)),
                       _ => json_body(json!({"email":new_email("new",a_domain),"displayName":"New Person","password":PASSWORD,"isLocalAdmin":true})),
                   };
                ("application/json", sent)
            }
            ("update", l) => {
                let sent = match l {
                    "bad-json" => same("{\"enabled\":".into()),
                    "disable" | "self" | "guest" | "foreign" | "missing" | "denied" | "bad-id" => {
                        json_body(json!({"enabled":false}))
                    }
                    "enable" => json_body(json!({"enabled":true})),
                    "no-fields" => same("{}".into()),
                    "empty-name" => json_body(json!({"displayName":""})),
                    "folded" => same(
                        "{\"DISPLAYNAME\":\"Folded\",\"ENABLED\":true,\"other\":1} trailing".into(),
                    ),
                    "typed" => json_body(json!({"enabled":"no"})),
                    "all" => json_body(
                        json!({"displayName":"All Fields","enabled":false,"isLocalAdmin":true}),
                    ),
                    _ => json_body(json!({"displayName":"Renamed Person","isLocalAdmin":true})),
                };
                ("application/json", sent)
            }
            ("password", l) => {
                let sent = match l {
                    "bad-json" => same("{\"password\":".into()),
                    "weak" => json_body(json!({"password":"short"})),
                    "empty" => json_body(json!({})),
                    "contains-email" => json_body(json!({"password":"My-Admin6-Peer!9"})),
                    "common" => json_body(json!({"password":"Common!Passw0rd"})),
                    "keep" => json_body(json!({"password":"N3w!Passw0rd","mustChange":false})),
                    "must-change-null" => {
                        json_body(json!({"password":"N3w!Passw0rd","mustChange":null}))
                    }
                    _ => json_body(json!({"password":"N3w!Passw0rd"})),
                };
                ("application/json", sent)
            }
            ("import", l) => {
                let a_domain = domain_a.as_str();
                let csv = match l {
                       "success" => format!(
                           "email,password,display_name,is_local_admin,quota_bytes\nadmin6-i1@{a_domain},{PASSWORD},Imported One,true,1048576\n  admin6-i2@{a_domain}  ,  {PASSWORD}  ,,no,0\nadmin6-i3@{a_domain},weak,Weak,,\nadmin6-peer@{a_domain},{PASSWORD},Dup,,\nadmin6-i4@nowhere.example,{PASSWORD},,,\n,{PASSWORD},,,\nnot-an-address,{PASSWORD},,,\npostmaster@{a_domain},{PASSWORD},,,\n"
                       ),
                       "headers-only" => "Email , Password\n".to_string(),
                       "invalid-utf8-header" => format!("email,password,display_name!INVALID!\nadmin6-u1@{a_domain},{PASSWORD},Name\n"),
                       "invalid-utf8-row" => format!("email,password,display_name\nadmin6-u1@{a_domain},{PASSWORD},\nadmin6-u2@{a_domain},{PASSWORD},\"Valid prefix\n!INVALID!\"\nadmin6-u3@{a_domain},{PASSWORD},\n"),
                       "malformed" => format!("email,password\nadmin6-m1@{a_domain},{PASSWORD},extra\nadmin6-m2@{a_domain},\"unterminated\nadmin6-m3@{a_domain},{PASSWORD}\nadmin6-m4@{a_domain},{PASSWORD}\n"),
                       "bare-quote" => format!("email,password\nadmin6-q1@{a_domain},Pa\"ss1!word\nadmin6-q2@{a_domain},{PASSWORD}\n"),
                       "missing-column" => "email,name\nadmin6-x@host-a.test,X\n".to_string(),
                       "missing-email" => "password\nsecret\n".to_string(),
                       "empty-file" => String::new(),
                       "common-row" => format!("email,password\nadmin6-c1@{a_domain},Common!Passw0rd\n"),
                       "scoped" | "scoped-foreign" => format!("email,password\nadmin6-s1@{a_domain},{PASSWORD}\nadmin6-s2@{domain_b},{PASSWORD}\n"),
                       "crlf" => format!("email,password,department_id\r\nadmin6-r1@{a_domain},{PASSWORD},-3\r\nadmin6-r2@{a_domain},{PASSWORD},\"abc\"\r\n"),
                       "blank-lines" => format!("email,password\n\nadmin6-b1@{a_domain},{PASSWORD}\n\n\nadmin6-b2@{a_domain},{PASSWORD}"),
                       _ => format!("email,password\nadmin6-d1@{a_domain},{PASSWORD}\n"),
                   };
                match l {
                       "no-file" => ("multipart/form-data; boundary=accounts-boundary", form("other", None, "x")),
                       "value-file" => ("multipart/form-data; boundary=accounts-boundary", form("file", None, &csv)),
                       "not-multipart" => ("application/json", "{\"file\":1}".into()),
                       "no-boundary" => ("multipart/form-data", "x".into()),
                       "truncated-form" => ("multipart/form-data; boundary=accounts-boundary", "--accounts-boundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"u.csv\"\r\n\r\nemail,password\r\n".into()),
                       _ => ("multipart/form-data; boundary=accounts-boundary", form("file", Some("users.csv"), &csv)),
                   }
            }
            _ => ("application/json", String::new()),
        };
        let caller = a.user;
        let send = |method: &'static str, path: &str, content_type: &'static str, body: String| {
            let uri = format!("/api{path}");
            let token = admin_token(caller);
            let body = if label.starts_with("invalid-utf8-") {
                let (before, after) = body.split_once("!INVALID!").expect("malformed CSV fixture");
                [before.as_bytes(), b"\xe2\x82", after.as_bytes()].concat()
            } else {
                body.into_bytes()
            };
            async move {
                let request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", content_type)
                    .header("x-request-id", admin::REQUEST)
                    .header("authorization", format!("Bearer {token}"));
                Ok::<_, BoxError>(common::send(address, request.body(common::full(body))?).await)
            }
        };

        let peer_email = mail("peer", &domain_a);
        let admin_email = mail("admin", &domain_a);
        let mut expected_calls = Vec::new();
        for attempt in 0..=usize::from(label == "repeat") {
            let mut expected = snapshot(&owner).await?;
            let prior = owner
                .query_one(
                    "SELECT coalesce(max(id),0) FROM session_revocations WHERE user_id=$1",
                    &[&peer.0],
                )
                .await?
                .get::<_, i64>(0);
            let window = admin::Window::open(&db, &owner).await?;
            let response = send(method, &path, content_type, body.clone()).await?;
            let reply = admin::Reply::read(response).await?;
            let window = window.collect().await?;
            let mut audits = Vec::new();
            let mut alerts = Vec::new();
            let mut provision = Vec::new();
            let revocations=owner.query("SELECT id, jsonb_build_object('user_id',user_id,'scope',scope,'not_before',not_before,'jti',jti,'family_id',family_id,'expires_at',expires_at)::text,reason='admin_password_reset' AND created_by=$3 AND scope='all' AND jti IS NULL AND family_id IS NULL AND expires_at BETWEEN $4::text::timestamptz + interval '31 days' AND clock_timestamp() + interval '31 days' FROM session_revocations WHERE user_id=$1 AND id>$2 ORDER BY id",&[&peer.0,&prior,&a.user,&window.started]).await?;
            if let Some(error) = refusal(action, label, &path, attempt > 0) {
                reply.problem(&error)?;
                if error["detail"] == "Forbidden" {
                    audits.push(admin::denied(&path, &permission(action, label, a.domain)));
                }
                if label == "self" {
                    let mut rec = admin::audit(a.user, "admin_protection.denied", "user", a.user);
                    rec["ip"] = json!("127.0.0.1");
                    rec["notes"] = json!("");
                    rec["after_state"] = json!({"actor_id":a.user,"target_id":a.user,"code":"BZ066"});
                    audits.push(rec);
                }
            } else {
                match action {
                    "create" => provision.push(match label {
                        "derived-name" | "delete-retained" => "derived",
                        "quoted" => "quoted",
                        _ => "new",
                    }),
                    "import" => {
                        let (new, failed) = imported(label, attempt > 0, &domain_a, &domain_b);
                        reply.expect(200, &json!({"created":new.len(),"failed":failed}))?;
                        provision = new;
                    }
                    "update" => {
                        reply.empty(204)?;
                        let row = check::row_mut(&mut expected["users"], "email", &json!(peer_email))?;
                        if label != "disable" && label != "enable" {
                            row["display_name"] = json!(if label == "all" {
                                "All Fields"
                            } else {
                                "Renamed Person"
                            });
                            row["is_local_admin"] = json!(true);
                        }
                        if matches!(label, "disable" | "all") {
                            row["enabled"] = json!(false);
                            expected_calls.push(json!({"authorization":format!("Bearer {INTERNAL_KEY}"),"content_type":"application/json","method":"POST","path":"/auth/scim/disable","body":json!({"user_id":peer.0}).to_string()}));
                        }
                        publication(&mut expected, "user.updated", peer.0)?;
                    }
                    "delete" => {
                        reply.empty(204)?;
                        for table in [
                            "app_passwords",
                            "mailboxes",
                            "oauth_tokens",
                            "sessions",
                            "users",
                        ] {
                            expected[table]
                                .as_array_mut()
                                .ok_or("account table")?
                                .retain(|r| r["user"] != peer_email && r["email"] != peer_email);
                        }
                        publication(&mut expected, "user.deleted", peer.0)?;
                    }
                    "password" | "secure" => {
                        expected["sessions"]
                            .as_array_mut()
                            .ok_or("sessions")?
                            .retain(|r| r["user"] != peer_email);
                        let token =
                            check::row_mut(&mut expected["oauth_tokens"], "user", &json!(peer_email))?;
                        token["revoked"] = json!(true);
                        token["revoked_by"] = json!(admin_email);
                        let user = check::row_mut(&mut expected["users"], "email", &json!(peer_email))?;
                        let must_change = label != "keep";
                        user["must_change_password"] = json!(must_change);
                        if action == "password" {
                            reply.empty(204)?;
                            user["hash"] = json!("bcrypt");
                            let row = revocations.first().ok_or("no revocation")?;
                            if !row.get::<_, bool>(2) {
                                return Err("invalid reset scope or expiry".into());
                            }
                            let mut rec = admin::audit(a.user, "revoke_user_sessions", "user", peer.0);
                            rec["after_state"] = serde_json::from_str(&row.get::<_, String>(1))?;
                            window.timestamp(&rec["after_state"]["not_before"]).await?;
                            audits.push(rec);
                            let mut rec = admin::audit(a.user, "admin_reset_password", "user", peer.0);
                            rec["after_state"] = json!({"must_change_password":must_change,"sessions_revoked":row.get::<_,i64>(0)});
                            audits.push(rec);
                        } else {
                            reply.expect(200, &json!({"status":"secured"}))?;
                            let mut rec = admin::audit(a.user, "secure_account", "user", peer.0);
                            rec["ip"] = json!("127.0.0.1");
                            rec["notes"] = json!("admin_secure");
                            audits.push(rec);
                            let at = window
                                .timestamp(&window.alerts.first().ok_or("missing alert")?["at"])
                                .await?;
                            alerts.push(json!({"actor":a.user,"at":at,"kind":"secure_account","reason":"admin_secure","user_id":peer.0}));
                        }
                    }
                    "sign-ins" => reply.expect(
                        200,
                        &sign_ins(&owner, target.parse()?, label == "empty").await?,
                    )?,
                    "app-password-revoke" => {
                        reply.empty(204)?;
                        check::row_mut(&mut expected["app_passwords"], "user", &json!(peer_email))?
                            ["revoked"] = json!(true);
                        let mut rec =
                            admin::audit(a.user, "app_password_revoke", "app_password", peer_ap);
                        rec["ip"] = json!("127.0.0.1");
                        rec["notes"] = json!("");
                        rec["before_state"] = json!({"revoked_by":"x@test","user_id":peer.0});
                        audits.push(rec);
                    }
                    _ => return Err("unknown lifecycle operation".into()),
                }
            }
            if revocations.len() != usize::from(action == "password" && reply.status == 204) {
                return Err("unexpected revocations".into());
            }
            for name in provision {
                let email = mail(name, &domain_a);
                let account=owner.query_one("SELECT u.id,m.id FROM users u JOIN mailboxes m ON m.user_id=u.id AND m.is_primary WHERE u.email=$1 AND u.domain_id=$2",&[&email,&a.domain]).await?;
                let id = account.get::<_, i64>(0);
                let mb = account.get::<_, i64>(1);
                let user = format!("admin6-{name}");
                let display = match name {
                    "i1" => "Imported One",
                    "new" => "New Person",
                    "quoted" => "Quoted",
                    "derived" => &user,
                    _ => &email,
                };
                append(
                    &mut expected["users"],
                    json!({"email":email,"username":user,"display_name":display,"enabled":true,
                   "is_local_admin":matches!(name,"i1"|"new"),"must_change_password":false,"hash":"bcrypt","domain":domain_a,"department":false}),
                )?;
                append(
                    &mut expected["mailboxes"],
                    json!({"email":email,"type":"personal","primary":true,"quota":if name=="i1"{1048576_i64}else{53687091200_i64}}),
                )?;
                let mut rec = admin::audit(a.user, "account_provision", "user", id);
                rec["notes"] = json!("local");
                rec["after_state"] = json!({"domain_id":a.domain,"email":email,"guest":false,"mailbox_id":mb,"sync_source":"local"});
                audits.push(rec);
                if action == "create" {
                    reply.expect(201, &json!({"id":id}))?;
                    publication(&mut expected, "user.created", id)?;
                    let raw = format!("system:welcome:{id}");
                    append(
                        &mut expected["welcome"],
                        json!({"user":email,"subject":"Welcome to SetJoin — Your New Email Is Ready","from":format!("noreply@{domain_a}"),"to":[{"email":email,"name":""}],"raw_ref":raw}),
                    )?;
                    for _ in 0..80 {
                        if owner
                            .query_opt(
                                "SELECT 1 FROM messages WHERE mailbox_id=$1 AND raw_ref=$2",
                                &[&mb, &raw],
                            )
                            .await?
                            .is_some()
                        {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                    if label == "delete-retained" {
                        // Exercise the real asynchronous welcome delivery. The account
                        // snapshot below also rejects any committed user.deleted event.
                        let retained = "SELECT t::text FROM messages m
                            JOIN message_retention_tags t
                              ON (t.message_id,t.received_at)=(m.id,m.received_at)
                            WHERE m.mailbox_id=$1 AND m.raw_ref=$2 AND t.expires_at > now()";
                        let before: String = owner.query_one(retained, &[&mb, &raw]).await?.get(0);
                        let path = format!("/admin/users/{id}");
                        let response =
                            send("DELETE", &path, "application/json", String::new()).await?;
                        admin::Reply::read(response).await?.problem(&admin::reducer(
                            403,
                            &path,
                            "BZ015",
                            "mail retention or a hold prevents user deletion",
                        ))?;
                        let after: String = owner.query_one(retained, &[&mb, &raw]).await?.get(0);
                        if before != after {
                            return Err("retained welcome message changed during delete".into());
                        }
                    }
                }
            }
            for _ in 0..50 {
                if calls.lock().unwrap().len() >= expected_calls.len() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            check::same(
                "auth requests",
                &json!(expected_calls),
                &json!(*calls.lock().unwrap()),
            )?;
            check::same("account state", &expected, &snapshot(&owner).await?)?;
            window.verify(&audits, &alerts)?;
        }

        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        let text = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
        if !setjoin_conformance::active_metrics(&text) {
            return Err("invalid host metrics".into());
        }
        server.abort();
        Ok::<_, BoxError>(())
    }
    .await;
    // Cleanup runs on every path and touches only this case's rows.
    match lifecycle_before {
        Some(value) => {
            owner
                .execute(
                    "UPDATE feature_toggles SET enabled=$2 WHERE key=$1",
                    &[&"feature.mailbox_lifecycle_retention", &value],
                )
                .await?
        }
        None => {
            owner
                .execute(
                    "DELETE FROM feature_toggles WHERE key=$1",
                    &[&"feature.mailbox_lifecycle_retention"],
                )
                .await?
        }
    };
    owner
        .batch_execute(&format!(
            "DELETE FROM common_passwords WHERE password_hash={common_hash}"
        ))
        .await?;
    owner
        .execute(
            "DELETE FROM webhook_publications WHERE id>$1",
            &[&publications_start],
        )
        .await?;
    assert_eq!(crate::common::operation_receipts(&owner).await?, receipts);
    owner.execute("UPDATE admin_role_assignments SET expires_at=now()-interval '1 hour' WHERE role_group_id=$1", &[&ROLE]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=$1",
            &[&ROLE],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&ROLE])
        .await?;
    // Every account this case made or imported, then the three fixture domains.
    let mine: Vec<i64> = owner
        .query("SELECT id FROM users WHERE email LIKE 'admin6-%'", &[])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    owner
        .execute("DELETE FROM login_events WHERE user_id=ANY($1)", &[&mine])
        .await?;
    owner
        .execute("DELETE FROM sessions WHERE user_id=ANY($1)", &[&mine])
        .await?;
    owner
        .execute("DELETE FROM oauth_tokens WHERE user_id=ANY($1)", &[&mine])
        .await?;
    owner
        .execute("DELETE FROM app_passwords WHERE user_id=ANY($1)", &[&mine])
        .await?;
    owner
        .execute("DELETE FROM guest_accounts WHERE user_id=ANY($1)", &[&mine])
        .await?;
    let mailboxes: Vec<i64> = owner
        .query("SELECT id FROM mailboxes WHERE user_id=ANY($1)", &[&mine])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM mailbox_audit_log WHERE mailbox_id=ANY(ARRAY[{}]::bigint[]); COMMIT;", mailboxes.iter().map(i64::to_string).collect::<Vec<_>>().join(","))).await?;
    // Release only this fixture's welcome tags after the rollback assertions.
    owner
        .execute(
            "DELETE FROM message_retention_tags t USING messages m, mailboxes mb
             WHERE (t.message_id,t.received_at)=(m.id,m.received_at)
               AND m.mailbox_id=mb.id AND mb.id=ANY($1) AND mb.domain_id=$2
               AND m.raw_ref='system:welcome:' || mb.user_id::text",
            &[&mailboxes, &a.domain],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM messages WHERE mailbox_id=ANY($1)",
            &[&mailboxes],
        )
        .await?;
    // The welcome mail's trace rows land in a partition (or the default one, where they
    // would block creating the month's partition for every later suite).
    let mailbox_texts: Vec<String> = mailboxes.iter().map(i64::to_string).collect();
    owner
        .execute(
            "DELETE FROM message_trace WHERE details->>'mailbox_id'=ANY($1)",
            &[&mailbox_texts],
        )
        .await?;
    // The mailbox and its user go in one transaction: primary-mailbox enforcement is deferred.
    for user in &mine {
        owner.batch_execute(&format!("BEGIN; DELETE FROM mailboxes WHERE user_id={user}; DELETE FROM users WHERE id={user}; COMMIT;")).await?;
    }
    for domain in [a.domain, b.domain, t.domain] {
        owner
            .execute("DELETE FROM domains WHERE id=$1", &[&domain])
            .await?;
    }
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    result
}
