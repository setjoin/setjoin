//! PG17, the real HTTPS boot path, and a live setjoin_app PolicyGate.
#![forbid(unsafe_code)]

mod common;

use std::{panic::AssertUnwindSafe, sync::Arc, time::Duration};

use common::BoxError;
use futures_util::FutureExt;
use reqwest::{Client, RequestBuilder, StatusCode};
use serde_json::{json, Value};
use setjoin_authz::{
    auth_authority::{AuthKeySource, RemoteAuthAuthority},
    policy_gate::PolicyGate,
    principals::TxFactory,
};
use setjoin_boot::{BootPosture, Subsystems};
use setjoin_conformance::{
    fixture::{self, Account},
    harness::Db,
};
use setjoin_http_adapters::{http_gate::PolicyGateHttpAdapter, TrustedProxies};
use setjoin_http_wire::mapi_http;
use setjoind::{
    activation::{Activated, SdNotify},
    exchange_runtime_boot::ExchangeRuntimeBoot,
    runtime::RuntimeOptions,
    Config, Gateway, RouteTable,
};
use tokio::net::TcpListener;
use tokio_postgres::Client as Pg;
use tokio_util::sync::CancellationToken;

async fn email(owner: &Pg, account: &Account) -> Result<String, BoxError> {
    Ok(owner
        .query_one(
            "SELECT email FROM mailboxes WHERE id = $1 AND user_id = $2",
            &[&account.mailbox, &account.user],
        )
        .await?
        .try_get(0)?)
}

async fn denied(request: RequestBuilder, status: StatusCode) -> Result<(), BoxError> {
    let reply = request.send().await?;
    assert_eq!(reply.status(), status);
    if status == StatusCode::UNAUTHORIZED {
        assert_eq!(
            reply.headers()["www-authenticate"],
            "Negotiate, Bearer realm=\"mailserver\""
        );
    }
    assert!(reply.bytes().await?.is_empty());
    Ok(())
}

async fn exercise(
    client: &Client,
    base: &str,
    owner: &Pg,
    own: &Account,
    foreign: &Account,
) -> Result<(), BoxError> {
    let address = email(owner, own).await?;
    let other = email(owner, foreign).await?;
    assert_ne!(own.domain, foreign.domain);
    assert_ne!(own.mailbox, own.user);
    let row = owner.query_one(
        "INSERT INTO oauth_tokens (user_id, token_type, token_hash, family_id, expires_at)
         VALUES ($1, 'refresh', sha256(uuid_send(gen_random_uuid())), gen_random_uuid(), now()+interval '1 hour')
         RETURNING family_id::text, left(encode(sha256(token_hash), 'hex'), 32)",
        &[&own.user],
    ).await?;
    let family: String = row.try_get(0)?;
    let jti: String = row.try_get(1)?;
    let issue = |user, email: &str, id: &str| {
        common::recovery_token_with(user, json!({"email":email, "fam":family, "jti":id}))
    };
    let token = issue(own.user, &address, &jti);
    let discover = |target: &str| {
        client.get(format!(
            "{base}/autodiscover/autodiscover.json?Email={target}&Protocol=EWS"
        ))
    };
    let authorized = || discover(&address).bearer_auth(&token);
    let (local, domain) = address.split_once('@').ok_or("invalid fixture address")?;
    let mixed = format!("{local}@{}", domain.to_ascii_uppercase());
    let reply = authorized()
        .header("x-request-id", "discovery-case")
        .header("x-anchormailbox", &mixed)
        .send()
        .await?;
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(reply.headers()["x-request-id"], "discovery-case");
    assert_eq!(
        serde_json::from_slice::<Value>(&reply.bytes().await?)?,
        json!({"Protocol":"EWS", "Url":"https://mail.exchange.test/EWS/Exchange.asmx"})
    );
    for target in [&address[..], &other, "absent@unknown.test"] {
        denied(discover(target), StatusCode::UNAUTHORIZED).await?;
    }
    denied(
        discover(&address).header("cookie", format!("access_token={token}")),
        StatusCode::UNAUTHORIZED,
    )
    .await?;
    let same_domain = format!("different-{local}@{domain}");
    for target in [&other[..], &same_domain, "absent@unknown.test"] {
        denied(discover(target).bearer_auth(&token), StatusCode::NOT_FOUND).await?;
        denied(
            client
                .post(format!("{base}/mapi/emsmdb/?MailboxId={target}"))
                .bearer_auth(&token),
            StatusCode::FORBIDDEN,
        )
        .await?;
        denied(
            client
                .post(format!("{base}/EWS/Exchange.asmx"))
                .header("X-AnchorMailbox", target)
                .bearer_auth(&token),
            StatusCode::FORBIDDEN,
        )
        .await?;
    }
    for invalid in [
        issue(own.user, &other, &jti),
        issue(foreign.user, &other, &jti),
        issue(own.user, &address, "stale"),
        common::recovery_token_with(
            own.user,
            json!({
                "email":address, "fam":family, "jti":jti, "scp":"drive"
            }),
        ),
    ] {
        denied(
            discover(&address).bearer_auth(invalid),
            StatusCode::UNAUTHORIZED,
        )
        .await?;
    }
    for (method, path) in [
        (
            reqwest::Method::POST,
            "/Microsoft-Server-ActiveSync?Cmd=Provision&DeviceId=Phone7",
        ),
        (reqwest::Method::GET, "/OAB/oab.xml"),
    ] {
        let request = || {
            client
                .request(method.clone(), format!("{base}{path}"))
                .header("x-request-id", "qualification")
        };
        assert_eq!(request().send().await?.status(), StatusCode::UNAUTHORIZED);
        denied(
            request()
                .bearer_auth(&token)
                .header("x-anchormailbox", &other),
            StatusCode::FORBIDDEN,
        )
        .await?;
        let reply = request().bearer_auth(&token).send().await?;
        assert_eq!(reply.status(), StatusCode::NOT_IMPLEMENTED);
        assert_eq!(reply.headers()["x-request-id"], "qualification");
        assert!(reply.bytes().await?.is_empty());
    }
    let ews = client.post(format!("{base}/EWS/Exchange.asmx"))
        .bearer_auth(&token)
        .header("x-request-id", "ews-read")
        .header("content-type", "text/xml")
        .body(r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"><s:Body><m:FindFolder/></s:Body></s:Envelope>"#)
        .send().await?;
    assert_eq!(ews.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(ews.headers()["x-request-id"], "ews-read");
    let body = ews.text().await?;
    assert!(body.contains("<s:Fault>"));
    assert!(body.contains("<e:ResponseCode>ErrorUnsupported</e:ResponseCode>"));

    // Only the authenticated mailbox DN should reach the protocol failure.
    let connect = |account: &Account| {
        let dn = format!(
            "/o=Setjoin/ou={}/cn=Recipients/cn={}",
            account.domain, account.mailbox
        );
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
        client
            .post(format!("{base}/MaPi/EmSmDb?MailboxId={mixed}"))
            .bearer_auth(&token)
            .header("x-anchormailbox", &address)
            .header("x-request-id", "mapi-connect")
            .header("content-type", mapi_http::CONTENT_TYPE)
            .header("x-requesttype", "Connect")
            .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
            .header("x-requestid", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23")
            .header("x-clientapplication", "Outlook/16.0.1234.5678")
            .body(frame)
    };
    let reply = connect(own).send().await?;
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(reply.headers()["x-request-id"], "mapi-connect");
    assert_eq!(reply.headers()["content-type"], mapi_http::CONTENT_TYPE);
    let bytes = reply.bytes().await?;
    let payload = bytes
        .strip_prefix(b"DONE\r\n\r\n")
        .ok_or("missing MAPI response")?;
    assert!(matches!(
        mapi_http::parse_response(mapi_http::RequestType::Connect, payload)
            .unwrap()
            .body,
        mapi_http::Response::Failure {
            status_code: 0x8004_0102
        }
    ));
    // Full request dispatch preserves the adapter's DN denial.
    denied(connect(foreign), StatusCode::FORBIDDEN).await?;

    for enabled in [false, true] {
        assert_eq!(
            owner
                .execute(
                    "UPDATE users SET enabled = $2 WHERE id = $1",
                    &[&own.user, &enabled]
                )
                .await?,
            1
        );
        if enabled {
            assert_eq!(authorized().send().await?.status(), StatusCode::OK);
        } else {
            denied(authorized(), StatusCode::UNAUTHORIZED).await?;
        }
    }
    for enabled in [false, true] {
        assert_eq!(
            owner
                .execute(
                    "UPDATE mailboxes SET enabled = $3 WHERE user_id = $1 AND id = $2",
                    &[&own.user, &own.mailbox, &enabled],
                )
                .await?,
            1
        );
        if enabled {
            assert_eq!(authorized().send().await?.status(), StatusCode::OK);
        } else {
            denied(authorized(), StatusCode::UNAUTHORIZED).await?;
        }
    }
    owner
        .execute(
            "INSERT INTO user_app_entitlements (user_id, app, enabled) VALUES ($1, 'mail', false)
         ON CONFLICT (user_id, app) DO UPDATE SET enabled = false",
            &[&own.user],
        )
        .await?;
    denied(authorized(), StatusCode::UNAUTHORIZED).await?;
    owner
        .execute(
            "UPDATE user_app_entitlements SET enabled = true WHERE user_id = $1 AND app = 'mail'",
            &[&own.user],
        )
        .await?;
    assert_eq!(authorized().send().await?.status(), StatusCode::OK);
    owner
        .execute(
            "INSERT INTO session_revocations(user_id, scope, jti, reason, expires_at)
         VALUES ($1, 'jti', $2, 'exchange integration', now()+interval '1 hour')",
            &[&own.user, &jti],
        )
        .await?;
    denied(authorized(), StatusCode::UNAUTHORIZED).await?;
    owner
        .execute(
            "DELETE FROM session_revocations WHERE user_id = $1 AND jti = $2",
            &[&own.user, &jti],
        )
        .await?;
    assert_eq!(authorized().send().await?.status(), StatusCode::OK);
    assert_eq!(owner.execute(
        "UPDATE oauth_tokens SET revoked_at = now() WHERE user_id = $1 AND family_id = $2::text::uuid",
        &[&own.user, &family],
    ).await?, 1);
    denied(authorized(), StatusCode::UNAUTHORIZED).await?;
    denied(connect(own), StatusCode::UNAUTHORIZED).await?;
    Ok(())
}

#[tokio::test]
async fn production_https_mailbox_binding_pg17() -> Result<(), BoxError> {
    // Dedicated test binary. Db::for_case fails on missing DSNs under REQUIRE_DB=1.
    let Some(db) = Db::for_case("exchange-prod-backend") else {
        return Ok(());
    };
    std::env::set_var("HOSTNAME", "mail.exchange.test");
    std::env::set_var(
        "SETJOIN_EXCHANGE_PROTOCOLS",
        "autodiscover,ews,mapi_http,eas,oab",
    );
    std::env::set_var("SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_EAS", "1");
    std::env::set_var("SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_OAB", "1");
    let owner = db.connect().await?;
    let pool = common::patient_exec(db.app_dsn(), 4)?;
    let role = pool.run_public_read_pipelined(
        "SELECT current_user::text, rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user",
        &[],
    ).await.map_err(|e| e.message)?;
    assert_eq!(role[0].try_get::<_, &str>(0)?, "setjoin_app");
    assert!(!role[0].try_get::<_, bool>(1)?);
    let factory = TxFactory::new(pool);
    let keys = common::fake_upstream(|request| async move {
        assert_eq!(request.uri().path(), "/.well-known/jwks.json");
        hyper::Response::new(common::full(include_str!(
            "../../../tests/conformance/jmap/test-jwks.json"
        )))
    })
    .await;
    let authority = Arc::new(RemoteAuthAuthority::new(
        &format!("http://{keys}"),
        None,
        "",
        None,
    )?);
    db.worker
        .as_ref()
        .ok_or("DB_WORKER_DSN required for the denylist")?;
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
    )?;
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("TLS_CERT"), pair.cert.pem())?;
    std::fs::write(dir.path().join("TLS_KEY"), pair.signing_key.serialize_pem())?;
    let frontend = setjoin_tls::Frontend::from_env(&|name| match name {
        "TLS_CERT" | "TLS_KEY" => Some(dir.path().join(name).display().to_string()),
        _ => None,
    })?
    .ok_or("missing frontend")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let client = Client::builder()
        .no_proxy()
        .resolve("localhost", addr)
        .timeout(Duration::from_secs(20))
        .add_root_certificate(reqwest::Certificate::from_der(pair.cert.der().as_ref())?)
        .build()?;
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
    options.tx_factory = Some(factory);
    assert!(options.exchange_backend.is_none() && options.exchange_host_provider.is_none());
    let boot = ExchangeRuntimeBoot::prepare(&mut options, Some(&frontend), None)?
        .ok_or("production Exchange boot disabled")?;
    assert!(options.activated.https.is_none());
    let task = tokio::spawn(boot.serve_until(gateway, stop.clone().cancelled_owned()));
    let own = fixture::account(&owner, "exchange-owner").await?;
    let foreign = fixture::account(&owner, "exchange-foreign").await?;
    let base = format!("https://localhost:{}", addr.port());
    let result = AssertUnwindSafe(exercise(&client, &base, &owner, &own, &foreign))
        .catch_unwind()
        .await;
    drop(client);
    stop.cancel();
    task.await?;
    fixture::remove(&owner, &foreign).await?;
    fixture::remove(&owner, &own).await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}
