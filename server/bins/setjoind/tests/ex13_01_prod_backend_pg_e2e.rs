//! EX13-01 (#1549) through the production HTTPS listener and PostgreSQL.

#[path = "exchange_tls.rs"]
mod exchange_tls;

use std::panic::AssertUnwindSafe;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;

use crate::common::{self, BoxError};
use futures_util::FutureExt;
use reqwest::{Client, RequestBuilder, StatusCode};
use serde_json::json;
use setjoin_authz::{
    auth_authority::{AuthFuture, AuthKeySource, RemoteAuthAuthority},
    policy_gate::PolicyGate,
    principals::TxFactory,
};
use setjoin_boot::{BootPosture, Subsystems};
use setjoin_conformance::{
    fixture::{self, Account},
    harness::Db,
};
use setjoin_http_adapters::{
    exchange_protocol_router::Endpoint, http_gate::PolicyGateHttpAdapter, RequestContext,
    TrustedProxies,
};
use setjoin_http_wire::{autodiscover, mapi_http};
use setjoind::{
    activation::{Activated, SdNotify},
    exchange_runtime_boot::ExchangeRuntimeBoot,
    runtime::RuntimeOptions,
    Config, ExchangeDenial, ExchangeHostProvider, ExchangeSession, Gateway, RouteTable,
};
use tokio::net::TcpListener;
use tokio_postgres::Client as Pg;
use tokio_util::sync::CancellationToken;

const DISCOVERY: &str = "/autodiscover/autodiscover.svc";
const EWS: &str = "/EWS/Exchange.asmx";
const STORE: &str = "/mapi/emsmdb/";
const NSPI: &str = "/mapi/nspi/";

// A denial from a fallback could look identical to a production denial.
// Count calls outside the server task so even a swallowed error fails the test.
#[derive(Default)]
struct Stub(AtomicUsize);

impl ExchangeHostProvider for Stub {
    fn authenticate<'a>(
        &'a self,
        _: Endpoint<'a>,
        _: &'a hyper::HeaderMap,
        _: &'a RequestContext,
    ) -> AuthFuture<'a, Result<ExchangeSession, ExchangeDenial>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(ExchangeDenial::Unauthorized) })
    }
}

struct Session {
    email: String,
    family: String,
    jti: String,
    token: String,
}

impl Session {
    async fn issue(owner: &Pg, account: &Account) -> Result<Self, BoxError> {
        let row = owner
            .query_one(
                "WITH mailbox AS (
                    SELECT user_id, email FROM mailboxes
                     WHERE id = $1 AND user_id = $2 AND domain_id = $3 AND is_primary
                 ), issued AS (
                    INSERT INTO oauth_tokens (user_id, token_type, token_hash, family_id, expires_at)
                    SELECT user_id, 'refresh', sha256(uuid_send(gen_random_uuid())),
                           gen_random_uuid(), now() + interval '1 hour' FROM mailbox
                    RETURNING family_id::text AS family, left(encode(sha256(token_hash), 'hex'), 32) AS jti
                 )
                 SELECT email, family, jti FROM mailbox CROSS JOIN issued",
                &[&account.mailbox, &account.user, &account.domain],
            )
            .await?;
        let email: String = row.try_get(0)?;
        let family: String = row.try_get(1)?;
        let jti: String = row.try_get(2)?;
        let token = common::recovery_token_with(
            account.user,
            json!({"email": email, "fam": family, "jti": jti}),
        );
        Ok(Self {
            email,
            family,
            jti,
            token,
        })
    }
}

struct Exchange {
    client: Client,
    base: String,
}

impl Exchange {
    fn post(&self, path: &str) -> RequestBuilder {
        self.client
            .post(format!("{}{path}", self.base))
            .header("x-request-id", "ex13-01")
    }

    fn discover(&self, email: &str) -> RequestBuilder {
        let xml = autodiscover::build_get_user_settings_request(
            email,
            "https://mail.exchange.test/autodiscover/autodiscover.svc",
        )
        .unwrap();
        self.post(DISCOVERY)
            .header("content-type", "text/xml")
            .body(xml)
    }

    fn folders(&self, session: &Session) -> RequestBuilder {
        self.post(EWS)
            .bearer_auth(&session.token)
            .header("content-type", "text/xml")
            .body(concat!(
                r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" "#,
                r#"xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages">"#,
                "<s:Body><m:FindFolder/></s:Body></s:Envelope>"
            ))
    }

    async fn bound(&self, session: &Session, name: &str) -> Result<(), BoxError> {
        let reply = self
            .discover(&session.email)
            .bearer_auth(&session.token)
            .send()
            .await?;
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(reply.headers()["x-request-id"], "ex13-01");
        let xml = reply.text().await?;
        for (key, value) in [
            ("AutoDiscoverSMTPAddress", session.email.as_str()),
            ("UserDisplayName", name),
            (
                "ExternalEwsUrl",
                "https://mail.exchange.test/EWS/Exchange.asmx",
            ),
        ] {
            assert!(
                xml.contains(&format!("<Name>{key}</Name><Value>{value}</Value>")),
                "{key}"
            );
        }
        Ok(())
    }

    fn connect(&self, session: &Session, tenant: i64, mailbox: i64) -> RequestBuilder {
        let dn = format!("/o=Setjoin/ou={tenant}/cn=Recipients/cn={mailbox}");
        let frame = mapi_http::encode_request(&mapi_http::Frame {
            body: mapi_http::Request::Connect {
                user_dn: &dn,
                flags: 0,
                default_code_page: 1252,
                lcid_string: 1033,
                lcid_sort: 1033,
            },
            auxiliary: vec![],
        })
        .unwrap();
        self.mapi(session, STORE, "Connect").body(frame)
    }

    fn nspi_bind(&self, session: &Session) -> RequestBuilder {
        // Zero flags, absent STAT, zero auxiliary bytes.
        self.mapi(session, NSPI, "Bind").body(vec![0; 9])
    }

    fn mapi(&self, session: &Session, path: &str, verb: &str) -> RequestBuilder {
        self.post(path)
            .bearer_auth(&session.token)
            .header("x-anchormailbox", &session.email)
            .header("content-type", mapi_http::CONTENT_TYPE)
            .header("x-requesttype", verb)
            .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
            .header("x-requestid", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23")
            .header("x-clientapplication", "Outlook/16.0.1234.5678")
    }
}

async fn denied(request: RequestBuilder, expected: StatusCode) -> Result<(), BoxError> {
    let reply = request.send().await?;
    assert_eq!(reply.status(), expected, "{}", reply.url().path());
    assert_eq!(reply.headers()["x-request-id"], "ex13-01");
    if expected == StatusCode::UNAUTHORIZED {
        assert_eq!(
            reply.headers().get_all("www-authenticate").iter().count(),
            1
        );
        assert_eq!(
            reply.headers()["www-authenticate"],
            r#"Bearer realm="mailserver""#
        );
    } else {
        assert!(!reply.headers().contains_key("www-authenticate"));
    }
    if reply.url().path().starts_with("/mapi/") {
        assert_eq!(reply.headers()["x-responsecode"], "1");
    }
    assert!(reply.bytes().await?.is_empty());
    Ok(())
}

async fn account_binding(
    pg: &Pg,
    api: &Exchange,
    own: &Account,
    other: &Account,
) -> Result<(), BoxError> {
    let a = Session::issue(pg, own).await?;
    let b = Session::issue(pg, other).await?;
    assert_ne!(own.domain, other.domain);
    assert_ne!(own.user, own.mailbox);
    assert_ne!(a.email, b.email);
    api.bound(&a, "ex13").await?;
    api.bound(&b, "ex13").await?;

    // Same local part on both domains. Only the directory row changes.
    assert_eq!(
        pg.execute(
            "UPDATE mailboxes SET display_name = 'Updated owner'
              WHERE id = $1 AND user_id = $2 AND domain_id = $3 AND is_primary",
            &[&own.mailbox, &own.user, &own.domain],
        )
        .await?,
        1
    );
    api.bound(&a, "Updated owner").await?;
    api.bound(&b, "ex13").await?;
    let reply = api.folders(&a).send().await?;
    assert_eq!(reply.status(), StatusCode::NOT_IMPLEMENTED);
    let fault = reply.text().await?;
    assert!(fault.contains("<s:Fault>"));
    assert!(fault.contains("<e:ResponseCode>ErrorUnsupported</e:ResponseCode>"));
    // SOAP reports per-user errors, while JSON hides the target with 404.
    // A case-only local-part mismatch must look like the foreign mailbox.
    let (local, domain) = a.email.split_once('@').ok_or("invalid fixture address")?;
    let wrong_case = format!("{}@{domain}", local.to_ascii_uppercase());
    assert_ne!(wrong_case, a.email);
    for target in [&b.email, &wrong_case] {
        let reply = api.discover(target).bearer_auth(&a.token).send().await?;
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(reply.headers()["x-request-id"], "ex13-01");
        assert_eq!(reply.headers()["content-type"], "text/xml; charset=utf-8");
        assert!(!reply.headers().contains_key("www-authenticate"));
        let body = reply.text().await?;
        assert!(body.contains(
            "<UserResponses><UserResponse><ErrorCode>InvalidUser</ErrorCode>\
             <ErrorMessage>The e-mail address cannot be found.</ErrorMessage>\
             <UserSettingErrors/><UserSettings/></UserResponse></UserResponses>"
        ));
        assert!(
            !body.contains('@')
                && !body.contains("<Value>")
                && !body.contains("mail.exchange.test")
        );
        denied(
            api.client
                .get(format!("{}/autodiscover/autodiscover.json", api.base))
                .query(&[("Email", target.as_str()), ("Protocol", "EWS")])
                .header("x-request-id", "ex13-01")
                .bearer_auth(&a.token),
            StatusCode::NOT_FOUND,
        )
        .await?;
    }
    denied(
        api.folders(&a).header("x-anchormailbox", &b.email),
        StatusCode::FORBIDDEN,
    )
    .await?;
    denied(
        api.connect(&a, own.domain, own.mailbox)
            .query(&[("MailboxId", &b.email)]),
        StatusCode::FORBIDDEN,
    )
    .await?;

    // Mix signed fields individually, then borrow a complete foreign refresh generation.
    for (actor, email, family, jti) in [
        (other.user, &a.email, &a.family, &a.jti),
        (own.user, &b.email, &a.family, &a.jti),
        (own.user, &a.email, &b.family, &a.jti),
        (own.user, &a.email, &a.family, &b.jti),
        (own.user, &a.email, &b.family, &b.jti),
    ] {
        let mixed =
            common::recovery_token_with(actor, json!({"email": email, "fam": family, "jti": jti}));
        denied(
            api.discover(email).bearer_auth(mixed),
            StatusCode::UNAUTHORIZED,
        )
        .await?;
    }

    // Only an exact owner DN reaches MAPI_E_NO_SUPPORT. No handle is issued.
    let reply = api.connect(&a, own.domain, own.mailbox).send().await?;
    assert_eq!(reply.status(), StatusCode::OK);
    let bytes = reply.bytes().await?;
    let payload = bytes
        .strip_prefix(b"DONE\r\n\r\n")
        .ok_or("missing MAPI payload")?;
    assert_eq!(
        mapi_http::parse_response(mapi_http::RequestType::Connect, payload)
            .unwrap()
            .body,
        mapi_http::Response::Failure {
            status_code: 0x8004_0102
        }
    );
    for (tenant, mailbox) in [
        (other.domain, own.mailbox),
        (own.domain, other.mailbox),
        (own.domain, own.user),
        (other.domain, other.mailbox),
    ] {
        denied(api.connect(&a, tenant, mailbox), StatusCode::FORBIDDEN).await?;
    }
    Ok(())
}

async fn revoked(api: &Exchange, own: &Account, session: &Session) -> Result<(), BoxError> {
    for request in [
        api.discover(&session.email).bearer_auth(&session.token),
        api.folders(session),
        api.connect(session, own.domain, own.mailbox),
        api.nspi_bind(session),
    ] {
        denied(request, StatusCode::UNAUTHORIZED).await?;
    }
    Ok(())
}

async fn session_denials(
    pg: &Pg,
    api: &Exchange,
    own: &Account,
    other: &Account,
) -> Result<(), BoxError> {
    let first = Session::issue(pg, own).await?;
    let second = Session::issue(pg, own).await?;
    let third = Session::issue(pg, own).await?;
    let peer = Session::issue(pg, other).await?;
    for session in [&first, &second, &third, &peer] {
        api.bound(session, "ex13").await?;
        // An admitted Bind reaches MAPI_E_NO_SUPPORT with no auxiliary data.
        let reply = api.nspi_bind(session).send().await?;
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(reply.headers()["x-responsecode"], "0");
        assert_eq!(
            reply.bytes().await?.as_ref(),
            b"DONE\r\n\r\n\x02\x01\x04\x80\0\0\0\0"
        );
    }
    for path in [DISCOVERY, EWS, STORE, NSPI] {
        denied(api.post(path), StatusCode::UNAUTHORIZED).await?;
        denied(
            api.post(path)
                .header("cookie", format!("access_token={}", first.token)),
            StatusCode::UNAUTHORIZED,
        )
        .await?;
    }
    denied(
        api.discover(&first.email)
            .bearer_auth(&first.token)
            .bearer_auth(&second.token),
        StatusCode::UNAUTHORIZED,
    )
    .await?;
    denied(
        api.discover(&first.email)
            .bearer_auth(rand::random::<u128>()),
        StatusCode::UNAUTHORIZED,
    )
    .await?;

    // Leave the gate's initial denylist snapshot alone. The very next request
    // must observe each committed revocation without waiting for a listener.
    pg.query_one(
        "SELECT revoke_user_sessions($1, 'jti', 'Exchange test', NULL, $2, NULL)",
        &[&own.user, &first.jti],
    )
    .await?;
    revoked(api, own, &first).await?;
    api.bound(&second, "ex13").await?;
    pg.query_one(
        "SELECT revoke_user_sessions($1, 'family', 'Exchange test', NULL, NULL, $2)",
        &[&own.user, &second.family],
    )
    .await?;
    revoked(api, own, &second).await?;
    api.bound(&third, "ex13").await?;

    // Isolate the backend's refresh check. No denylist entry covers this token.
    assert_eq!(
        pg.execute(
            "UPDATE oauth_tokens SET revoked_at = now()
              WHERE user_id = $1 AND family_id = $2::text::uuid AND token_type = 'refresh'
                AND revoked_at IS NULL AND rotated_at IS NULL",
            &[&own.user, &third.family],
        )
        .await?,
        1
    );
    revoked(api, own, &third).await?;
    api.bound(&peer, "ex13").await
}

// Boot reads process-wide settings. Keep them out of the shared suite and
// keep its process-wide advisory lock in the parent for the child's lifetime.
fn isolated_db(case: &str) -> Result<Option<Db>, BoxError> {
    const CHILD: &str = "SETJOIN_EX13_01_CHILD";
    if std::env::var(CHILD).as_deref() == Ok(case) {
        return Ok(Some(Db {
            dsn: std::env::var("TEST_DB_DSN")?,
            direct: std::env::var("DB_DIRECT_DSN")?,
            app: Some(std::env::var("DB_APP_DSN")?),
            worker: Some(std::env::var("DB_WORKER_DSN")?),
        }));
    }
    let Some(db) = Db::for_case(case) else {
        return Ok(None);
    };
    let full = format!("{}::{case}", module_path!());
    let (_, test) = full.split_once("::").unwrap();
    let output = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env_clear()
        .envs(setjoin_conformance::coverage_env())
        .env(CHILD, case)
        .env("HOSTNAME", "mail.exchange.test")
        .env("SETJOIN_EXCHANGE_PROTOCOLS", "autodiscover,ews,mapi_http")
        .env("TEST_DB_DSN", &db.dsn)
        .env("DB_DIRECT_DSN", &db.direct)
        .env("DB_APP_DSN", db.app_dsn())
        .env(
            "DB_WORKER_DSN",
            db.worker.as_ref().ok_or("DB_WORKER_DSN required")?,
        )
        .env(
            "SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS",
            std::env::var("SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS")?,
        )
        .env(
            "SETJOIN_PG_DEADLINE_MS",
            std::env::var("SETJOIN_PG_DEADLINE_MS")?,
        )
        .output()?;
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{test} failed ({})\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(None)
}

async fn remove_revocation_audit(pg: &mut Pg, own: &Account) -> Result<(), BoxError> {
    let tx = pg.transaction().await?;
    tx.batch_execute("SET LOCAL session_replication_role = replica")
        .await?;
    tx.execute(
        "DELETE FROM admin_audit_log
          WHERE action = 'revoke_user_sessions' AND target_type = 'user'
            AND target_id = $1 AND user_id IS NULL AND after_state->>'scope' IN ('jti', 'family')",
        &[&own.user],
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn exercise(
    case: &str,
    scenario: impl AsyncFn(&Pg, &Exchange, &Account, &Account) -> Result<(), BoxError>,
) -> Result<(), BoxError> {
    let Some(db) = isolated_db(case)? else {
        return Ok(());
    };
    let stub = Arc::new(Stub::default());
    let calls = stub.clone();
    let keys = common::fake_upstream(move |request| {
        if request.method() != hyper::Method::GET
            || request.uri().path() != "/.well-known/jwks.json"
        {
            calls.0.fetch_add(1, Ordering::SeqCst);
        }
        async {
            hyper::Response::new(common::full(include_str!(
                "../../../tests/conformance/jmap/test-jwks.json"
            )))
        }
    })
    .await;
    let authority = Arc::new(RemoteAuthAuthority::new(
        &format!("http://{keys}"),
        None,
        rand::random::<u128>().to_string(),
        None,
    )?);
    let pool = common::patient_exec(db.app_dsn(), 4)?;
    let roles = pool
        .run_public_read_pipelined(
            "SELECT session_user = 'setjoin_app' AND current_user = session_user
                AND row_security_active('public.users')
                AND row_security_active('public.mailboxes')
                AND row_security_active('public.oauth_tokens')
                AND row_security_active('public.session_revocations')",
            &[],
        )
        .await
        .map_err(|error| error.message)?;
    let [role] = roles.as_slice() else {
        return Err("missing or ambiguous Exchange request role".into());
    };
    assert!(
        role.try_get::<_, bool>(0)?,
        "expected setjoin_app with active RLS"
    );
    let factory = TxFactory::new(pool);
    let gate = Arc::new(
        PolicyGate::from_tx_factory(
            factory.clone(),
            Arc::new(AuthKeySource::new(authority.clone())),
            "mailserver",
        )
        .with_denylist(common::loaded_denylist(&db).await?),
    );
    gate.engine().initialize().await;
    let routes = RouteTable::default().with_policy_gate(PolicyGateHttpAdapter::new(gate));
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            edge_limit: None,
            upstream_header_timeout: Duration::from_secs(5),
        },
        routes,
    )?
    .with_exchange_host_provider(stub.clone());

    let (frontend, root) = exchange_tls::frontend();
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let stop = CancellationToken::new();
    let mut options = RuntimeOptions::new(
        Subsystems::parse("http")?,
        Activated {
            https: Some(listener),
            ..Default::default()
        },
        SdNotify::from_socket(None),
        stop.clone(),
        Arc::new(BootPosture::bare()),
    );
    options.auth_authority = Some(authority);
    options.exchange_host_provider = Some(stub.clone());
    assert!(matches!(
        ExchangeRuntimeBoot::prepare(&mut options, Some(&frontend), None),
        Err(reason) if reason.contains("service backend")
    ));
    options.tx_factory = Some(factory);
    assert!(matches!(
        ExchangeRuntimeBoot::prepare(&mut options, Some(&frontend), None),
        Err(reason) if reason.contains("header-only provider")
    ));
    assert_eq!(
        options.activated.https.as_ref().unwrap().local_addr()?,
        addr
    );
    options.exchange_host_provider = None;
    assert!(options.exchange_backend.is_none());
    let boot = ExchangeRuntimeBoot::prepare(&mut options, Some(&frontend), None)?
        .ok_or("production Exchange backend disabled")?;
    let api = Exchange {
        client: Client::builder()
            .no_proxy()
            .resolve("localhost", addr)
            .add_root_certificate(root)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20))
            .build()?,
        base: format!("https://localhost:{}", addr.port()),
    };

    let mut pg = db.connect().await?;
    let own = fixture::account(&pg, "ex13").await?;
    let other = match fixture::account(&pg, "ex13").await {
        Ok(account) => account,
        Err(error) => {
            fixture::remove(&pg, &own).await?;
            return Err(error);
        }
    };
    let server = tokio::spawn(boot.serve_until(gateway, stop.clone().cancelled_owned()));
    let result = AssertUnwindSafe(scenario(&pg, &api, &own, &other))
        .catch_unwind()
        .await;
    drop(api);
    stop.cancel();
    let stopped = server.await;
    let audit = remove_revocation_audit(&mut pg, &own).await;
    let removed = fixture::remove(&pg, &other).await;
    fixture::remove(&pg, &own).await?;
    removed?;
    audit?;
    stopped?;
    assert_eq!(
        stub.0.load(Ordering::SeqCst),
        0,
        "provider or introspection fallback reached"
    );
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[tokio::test]
async fn production_account_binding_and_cross_tenant_denials() -> Result<(), BoxError> {
    exercise(
        "production_account_binding_and_cross_tenant_denials",
        account_binding,
    )
    .await
}

#[tokio::test]
async fn production_missing_and_revoked_sessions_fail_closed() -> Result<(), BoxError> {
    exercise(
        "production_missing_and_revoked_sessions_fail_closed",
        session_denials,
    )
    .await
}

fn update_item(changes: &[(i64, i64, bool)]) -> String {
    let mut xml = String::from(
        "<m:UpdateItem ConflictResolution='NeverOverwrite' MessageDisposition='SaveOnly'>\
         <m:ItemChanges>",
    );
    for (id, state, seen) in changes {
        xml.push_str(&format!(
            "<t:ItemChange><t:ItemId Id='{id}' ChangeKey='{id}-{state}'/><t:Updates>\
             <t:SetItemField><t:FieldURI FieldURI='message:IsRead'/><t:Message>\
             <t:IsRead>{seen}</t:IsRead></t:Message></t:SetItemField></t:Updates></t:ItemChange>"
        ));
    }
    xml.push_str("</m:ItemChanges></m:UpdateItem>");
    xml
}

async fn update_item_batch(
    pg: &Pg,
    api: &Exchange,
    own: &Account,
    other: &Account,
) -> Result<(), BoxError> {
    let session = Session::issue(pg, own).await?;
    let send = async |operation: &str, expected: StatusCode| -> Result<String, BoxError> {
        let reply = api
            .post(EWS)
            .bearer_auth(&session.token)
            .header("content-type", "text/xml")
            .body(format!(
                "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
                 xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
                 xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
                 <s:Body>{operation}</s:Body></s:Envelope>"
            ))
            .send()
            .await?;
        assert_eq!(reply.status(), expected);
        assert_eq!(reply.headers()["x-request-id"], "ex13-01");
        Ok(reply.text().await?)
    };
    let audits = async || -> Result<i64, BoxError> {
        Ok(pg
            .query_one(
                "SELECT count(*) FROM mailbox_audit_log
              WHERE mailbox_id = $1 AND actor_user_id = $2 AND action = 'email_set'
                AND details ? 'operation'",
                &[&own.mailbox, &own.user],
            )
            .await?
            .try_get(0)?)
    };
    let before = fixture::snapshot(pg, own.mailbox).await?;
    let foreign = fixture::snapshot(pg, other.mailbox).await?;
    let initial_audits = audits().await?;
    let old = before.email_state;
    let (first, second) = (own.inbox_only, own.two_labels);
    assert!(!before.is_read[&first] && !before.is_read[&second]);
    let noop = update_item(&[(first, old, false)]);
    let bad = send(
        &noop.replace("SaveOnly", "SendOnly"),
        StatusCode::BAD_REQUEST,
    )
    .await?;
    assert!(bad.contains("<e:ResponseCode>ErrorSchemaValidation</e:ResponseCode>"));
    assert!(!bad.contains("NoError"));
    let oversized = update_item(&[(first, old, true); 101]);
    assert!(send(&oversized, StatusCode::PAYLOAD_TOO_LARGE)
        .await?
        .is_empty());
    let unsupported = noop
        .replace("message:IsRead", "item:Subject")
        .replace("t:IsRead", "t:Subject");
    let refused = send(&unsupported, StatusCode::OK).await?;
    assert!(refused.contains("<m:ResponseCode>ErrorInvalidPropertyUpdate</m:ResponseCode>"));
    assert!(!refused.contains("ChangeKey="));
    assert_eq!(audits().await?, initial_audits);

    let xml = send(&noop, StatusCode::OK).await?;
    assert!(xml.contains(&format!(
        r#"<t:ItemId Id="{first}" ChangeKey="{first}-{old}"/>"#
    )));
    assert_eq!(fixture::snapshot(pg, own.mailbox).await?, before);
    assert_eq!(audits().await?, initial_audits + 1);

    // A no-op and a changed item share the revision of this one commit.
    // A stale occurrence does not consume the next eligible occurrence.
    let mixed = update_item(&[
        (first, old, false),
        (second, -1, false),
        (other.two_labels, foreign.email_state, true),
        (second, old, true),
        (first, old, true),
        (i64::MAX, old, true),
    ]);
    let xml = send(&mixed, StatusCode::OK).await?;
    let committed = fixture::snapshot(pg, own.mailbox).await?;
    let new = committed.email_state;
    assert_eq!(new, old + 1);
    assert!(!committed.is_read[&first] && committed.is_read[&second]);
    assert_eq!(committed.journal.len(), before.journal.len() + 1);
    assert!(committed.journal.contains(&fixture::JournalRow {
        datatype: "email".into(),
        state_seq: new,
        entity_id: second,
        op: "updated".into(),
    }));
    let messages: Vec<_> = xml.split("<m:UpdateItemResponseMessage ").skip(1).collect();
    assert_eq!(messages.len(), 6);
    for (message, code) in messages.iter().zip([
        "NoError",
        "ErrorInvalidChangeKey",
        "ErrorItemNotFound",
        "NoError",
        "ErrorInvalidRequest",
        "ErrorItemNotFound",
    ]) {
        assert!(message.contains(&format!("<m:ResponseCode>{code}</m:ResponseCode>")));
    }
    for (index, id) in [(0, first), (3, second)] {
        assert!(
            messages[index].contains(&format!(r#"<t:ItemId Id="{id}" ChangeKey="{id}-{new}"/>"#))
        );
    }
    assert_eq!(xml.matches("<t:ItemId ").count(), 2);
    assert_eq!(audits().await?, initial_audits + 2);

    let replay = send(&mixed, StatusCode::OK).await?;
    assert!(!replay.contains("NoError") && !replay.contains("ChangeKey="));
    assert_eq!(replay.matches("ErrorInvalidChangeKey").count(), 4);
    assert_eq!(fixture::snapshot(pg, own.mailbox).await?, committed);
    assert_eq!(audits().await?, initial_audits + 2);

    // Reuse the returned version in two competing writes. Only one may win.
    let next = update_item(&[(second, new, false)]);
    let (left, right) = tokio::join!(send(&next, StatusCode::OK), send(&next, StatusCode::OK));
    let replies = [left?, right?];
    let after = fixture::snapshot(pg, own.mailbox).await?;
    assert_eq!(after.email_state, new + 1);
    assert_eq!(after.journal.len(), committed.journal.len() + 1);
    assert!(!after.is_read[&second]);
    assert_eq!(audits().await?, initial_audits + 3);
    let key = format!(r#"ChangeKey="{second}-{}""#, after.email_state);
    assert_eq!(
        replies
            .iter()
            .filter(|xml| xml.contains(&key) && xml.contains("NoError"))
            .count(),
        1
    );
    assert_eq!(
        replies
            .iter()
            .filter(|xml| xml.contains("ErrorInvalidChangeKey") && !xml.contains("NoError"))
            .count(),
        1
    );
    // Move and move-to-trash still use the status-only response contract.
    let mut state = after.email_state;
    for (name, attrs, destination, items) in [
        (
            "MoveItem",
            "",
            "<m:ToFolderId><t:DistinguishedFolderId Id='sentitems'/></m:ToFolderId>",
            "<m:Items/>",
        ),
        ("DeleteItem", " DeleteType='MoveToDeletedItems'", "", ""),
    ] {
        let body = format!(
            "<m:{name}{attrs}>{destination}<m:ItemIds><t:ItemId Id='{first}' \
             ChangeKey='{first}-{state}'/></m:ItemIds></m:{name}>"
        );
        let reply = send(&body, StatusCode::OK).await?;
        assert!(reply.contains(&format!(
            "<m:{name}ResponseMessage ResponseClass=\"Success\"><m:ResponseCode>NoError</m:ResponseCode>{items}</m:{name}ResponseMessage>"
        )));
        let moved = fixture::snapshot(pg, own.mailbox).await?;
        assert_eq!(moved.email_state, state + 1);
        state = moved.email_state;
    }
    assert_eq!(fixture::snapshot(pg, other.mailbox).await?, foreign);
    Ok(())
}

#[tokio::test]
async fn production_ews_update_item_committed_keys_and_retries() -> Result<(), BoxError> {
    exercise(
        "production_ews_update_item_committed_keys_and_retries",
        update_item_batch,
    )
    .await
}

async fn streaming_inbox(
    pg: &Pg,
    api: &Exchange,
    own: &Account,
    other: &Account,
) -> Result<(), BoxError> {
    let session = Session::issue(pg, own).await?;
    let peer = Session::issue(pg, other).await?;
    let request = |operation: &str| {
        api.post(EWS)
            .header("content-type", "text/xml")
            .body(format!(
                "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
                 xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
                 xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
                 <s:Body>{operation}</s:Body></s:Envelope>"
            ))
    };
    let subscribe = async || -> Result<String, BoxError> {
        let reply = request(
            "<m:Subscribe><m:StreamingSubscriptionRequest>\
             <t:FolderIds><t:DistinguishedFolderId Id='inbox'/></t:FolderIds>\
             <t:EventTypes><t:EventType>NewMailEvent</t:EventType></t:EventTypes>\
             </m:StreamingSubscriptionRequest></m:Subscribe>",
        )
        .bearer_auth(&session.token)
        .send()
        .await?;
        assert_eq!(reply.status(), StatusCode::OK);
        let xml = reply.text().await?;
        assert!(xml.contains("<m:ResponseCode>NoError</m:ResponseCode>"));
        let (_, rest) = xml
            .split_once("<m:SubscriptionId>")
            .ok_or("missing subscription")?;
        let (id, _) = rest
            .split_once("</m:SubscriptionId>")
            .ok_or("truncated subscription")?;
        assert!(!id.is_empty());
        Ok(id.to_owned())
    };
    let stream = |a: &str, b: &str| {
        request(&format!(
            "<m:GetStreamingEvents><m:SubscriptionIds>\
             <t:SubscriptionId>{a}</t:SubscriptionId><t:SubscriptionId>{b}</t:SubscriptionId>\
             </m:SubscriptionIds><m:ConnectionTimeout>1</m:ConnectionTimeout></m:GetStreamingEvents>"
        ))
    };
    let unsubscribe = async |id: &str| -> Result<(), BoxError> {
        let reply = request(&format!(
            "<m:Unsubscribe><m:SubscriptionId>{id}</m:SubscriptionId></m:Unsubscribe>"
        ))
        .bearer_auth(&session.token)
        .send()
        .await?;
        assert_eq!(reply.status(), StatusCode::OK);
        assert!(reply
            .text()
            .await?
            .contains("<m:ResponseCode>NoError</m:ResponseCode>"));
        Ok(())
    };
    let first = subscribe().await?;
    let second = subscribe().await?;
    let third = subscribe().await?;
    assert_ne!(first, second);
    assert_ne!(second, third);
    denied(stream(&first, &second), StatusCode::UNAUTHORIZED).await?;
    for (req, status, code) in [
        (
            stream(&first, &second).bearer_auth(&peer.token),
            StatusCode::NOT_FOUND,
            "ErrorSubscriptionNotFound",
        ),
        (
            stream(&first, "missing").bearer_auth(&session.token),
            StatusCode::NOT_FOUND,
            "ErrorSubscriptionNotFound",
        ),
        (
            stream(&first, &first).bearer_auth(&session.token),
            StatusCode::BAD_REQUEST,
            "ErrorInvalidRequest",
        ),
    ] {
        let reply = req.send().await?;
        assert_eq!(reply.status(), status);
        assert!(!reply.headers().contains_key("www-authenticate"));
        let xml = reply.text().await?;
        assert!(
            xml.contains("<s:Fault>")
                && xml.contains(&format!("<e:ResponseCode>{code}</e:ResponseCode>"))
        );
        assert!(!xml.contains(&first) && !xml.contains(&second));
    }
    let opened = stream(&first, &second)
        .bearer_auth(&session.token)
        .send()
        .await?;
    assert_eq!(opened.status(), StatusCode::OK);
    assert_eq!(opened.headers()["cache-control"], "no-store");
    assert!(!opened.headers().contains_key("content-length"));
    let busy = stream(&third, &first)
        .bearer_auth(&session.token)
        .send()
        .await?;
    assert_eq!(busy.status(), StatusCode::CONFLICT);
    assert!(busy
        .text()
        .await?
        .contains("<e:ResponseCode>ErrorExceededConnectionCount</e:ResponseCode>"));
    unsubscribe(&second).await?;
    assert!(opened.bytes().await?.is_empty());
    // The first stream closed as a unit. The rejected open released third.
    let resumed = stream(&first, &third)
        .bearer_auth(&session.token)
        .send()
        .await?;
    assert_eq!(resumed.status(), StatusCode::OK);
    unsubscribe(&first).await?;
    assert!(resumed.bytes().await?.is_empty());
    unsubscribe(&third).await
}

#[tokio::test]
async fn production_ews_streaming_releases_siblings_and_preserves_faults() -> Result<(), BoxError> {
    exercise(
        "production_ews_streaming_releases_siblings_and_preserves_faults",
        streaming_inbox,
    )
    .await
}
