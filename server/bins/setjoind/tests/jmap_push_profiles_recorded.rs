//! Live push profiles across WebSocket, EventSource and presence.
//! Reuse the established public sign-in fixtures for each profile.
use crate::common;
use crate::{
    jmap_checks::{
        self as wire,
        push::{self, Failure, Socket, REQUEST_ID},
    },
    jmap_effects::Scope,
    jmap_mail as mail,
};
use common::BoxError;
use futures_util::FutureExt;
use futures_util::StreamExt;
use http_body_util::BodyExt;
use hyper::Request;
use serde_json::{json, Value};
use setjoin_conformance::check;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::jmap::{
    jwks::Jwks, presence::PresenceRoute, push::WebSocketRoute, sse::EventSourceRoute, JmapCommands,
};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::panic::AssertUnwindSafe;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Error as WsError, Message};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// These fixture inputs include the two retired profile cases.
const SECRET: &str = "blobs1-test-jwt-secret-for-recording";
const OTHER_SECRET: &str = "push-profiles-unrelated-secret-of-32-bytes";
const KIDS: [&str; 2] = ["authserver-hmac-1", "mailserver-drive-native-1"];
const PROFILES: [&str; 3] = ["standard", "hybrid", "smx"];

#[derive(Clone, Copy)]
enum Via {
    Ws,
    Sse,
    Presence,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn claims(user: i64, extra: Value) -> Value {
    let now = now();
    let mut claims = json!({"uid":user,"email":"x@test","typ":"access","jti":"push-profiles","fam":"push-profiles","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-10,"exp":now+600});
    if let (Some(map), Some(more)) = (claims.as_object_mut(), extra.as_object()) {
        map.extend(more.clone());
    }
    claims
}

fn hs256_raw(secret: &[u8], header: &str, claims: &Value) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let signed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    format!(
        "{signed}.{}",
        URL_SAFE_NO_PAD.encode(ring::hmac::sign(&key, signed.as_bytes()).as_ref())
    )
}

fn hs256(secret: &[u8], kid: &str, claims: &Value) -> String {
    hs256_raw(
        secret,
        &json!({"alg":"HS256","kid":kid,"typ":"JWT"}).to_string(),
        claims,
    )
}

fn unsigned(claims: &Value) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

fn identity_keys() -> Value {
    serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap()
}

/// The fixture SM2 public point as bytes (HMAC-key confusion probe).
fn sm2_point() -> Vec<u8> {
    let s = identity_keys()["sm2_point"].as_str().unwrap().to_owned();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The test JWKS ES256 public point (04 || x || y).
fn es256_point() -> Vec<u8> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let jwks: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/jmap/test-jwks.json"
    ))
    .unwrap();
    let mut point = vec![4u8];
    for c in ["x", "y"] {
        point.extend(
            URL_SAFE_NO_PAD
                .decode(jwks["keys"][0][c].as_str().unwrap())
                .unwrap(),
        );
    }
    point
}

/// SEC1 private key d = 1: a valid SM2 key that is not the configured one.
fn foreign_sm2_pem() -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let mut der = vec![0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20];
    der.extend_from_slice(&[0u8; 31]);
    der.push(1);
    format!(
        "-----BEGIN EC PRIVATE KEY-----\n{}\n-----END EC PRIVATE KEY-----\n",
        STANDARD.encode(der)
    )
}

fn cases(user: i64, pem: &str) -> Result<Vec<(&'static str, Via, String)>, BoxError> {
    let secret = SECRET.as_bytes();
    let base = claims(user, json!({}));
    let sm2 = setjoin_authz::profile_jwt::sign_sm2(pem, &base.to_string())?;
    let mut missing_iat = base.clone();
    missing_iat
        .as_object_mut()
        .ok_or("claims object")?
        .remove("iat");
    let with = |extra: Value| hs256(secret, KIDS[0], &claims(user, extra));
    Ok(vec![
        ("ws-hs256", Via::Ws, hs256(secret, KIDS[0], &base)),
        ("ws-sm2", Via::Ws, sm2.clone()),
        ("sse-hs256", Via::Sse, hs256(secret, KIDS[0], &base)),
        ("sse-sm2", Via::Sse, sm2.clone()),
        (
            "presence-hs256",
            Via::Presence,
            hs256(secret, KIDS[0], &base),
        ),
        ("presence-sm2", Via::Presence, sm2),
        (
            "ws-hs256-drive-native-kid",
            Via::Ws,
            hs256(secret, KIDS[1], &base),
        ),
        (
            "sse-hs256-drive-native-scoped",
            Via::Sse,
            hs256(secret, KIDS[1], &claims(user, json!({"scp":"drive"}))),
        ),
        (
            "ws-hs256-retired-kid",
            Via::Ws,
            hs256(secret, "mailserver-hmac-1", &base),
        ),
        (
            "ws-hs256-wrong-secret",
            Via::Ws,
            hs256(OTHER_SECRET.as_bytes(), KIDS[0], &base),
        ),
        ("ws-alg-none", Via::Ws, unsigned(&base)),
        ("sse-hs256-expired", Via::Sse, with(json!({"exp":1}))),
        (
            "sse-hs256-refresh",
            Via::Sse,
            with(json!({"typ":"refresh"})),
        ),
        (
            "sse-hs256-guest-claim-without-row",
            Via::Sse,
            with(json!({"acct":"guest"})),
        ),
        // F3: claim separation from other first-party token types and audiences.
        (
            "sse-hs256-wrong-aud",
            Via::Sse,
            with(json!({"aud":["other-audience"]})),
        ),
        (
            "sse-hs256-wrong-iss",
            Via::Sse,
            with(json!({"iss":"other-issuer"})),
        ),
        (
            "sse-hs256-missing-iat",
            Via::Sse,
            hs256(secret, KIDS[0], &missing_iat),
        ),
        (
            "sse-hs256-mfa-pending",
            Via::Sse,
            with(json!({"typ":"mfa_pending"})),
        ),
        (
            "sse-hs256-force-pw-change",
            Via::Sse,
            with(json!({"typ":"force_pw_change"})),
        ),
        (
            "sse-hs256-password-reset",
            Via::Sse,
            with(json!({"typ":"password_reset"})),
        ),
        (
            "sse-hs256-nbf-future",
            Via::Sse,
            with(json!({"nbf":now() + 300})),
        ),
        // F4: key confusion.
        (
            "sse-sm2-foreign-key",
            Via::Sse,
            setjoin_authz::profile_jwt::sign_sm2(&foreign_sm2_pem(), &base.to_string())?,
        ),
        (
            "ws-hs256-keyed-with-sm2-point",
            Via::Ws,
            hs256(&sm2_point(), KIDS[0], &base),
        ),
        (
            "ws-hs256-keyed-with-es256-point",
            Via::Ws,
            hs256(&es256_point(), "test-es256-1", &base),
        ),
        (
            "sse-hs256-duplicate-alg-last-hs256",
            Via::Sse,
            hs256_raw(
                secret,
                r#"{"alg":"ES256","alg":"HS256","kid":"authserver-hmac-1","typ":"JWT"}"#,
                &base,
            ),
        ),
        (
            "sse-hs256-duplicate-alg-last-es256",
            Via::Sse,
            hs256_raw(
                secret,
                r#"{"alg":"HS256","alg":"ES256","kid":"authserver-hmac-1","typ":"JWT"}"#,
                &base,
            ),
        ),
    ])
}

/// The same profile material `main.rs` installs for a profile.
fn native_keys(profile: &str, pem: &str) -> Result<Jwks, BoxError> {
    let sm2 = matches!(profile, "smx" | "hybrid").then_some(pem);
    Ok(common::recovery_keys().with_profile_keys(
        setjoin_authz::profile_jwt::ProfileKeys::from_pem(sm2, Some(SECRET.as_bytes()))?,
    ))
}

async fn native_routes(db: &Db, keys: Jwks) -> Result<RouteTable, BoxError> {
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
            keys,
            issuer: "mailserver".into(),
            denylist: Some(denylist),
        }
    });
    let ws = WebSocketRoute::new(commands, db.direct.clone());
    let presence = PresenceRoute::new(ws.commands.clone(), ws.registry.clone());
    let sse = EventSourceRoute::new(&ws);
    Ok(RouteTable::default().with(sse).with(ws).with(presence))
}

struct Served(tokio::task::AbortHandle, SocketAddr);
impl Drop for Served {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn serve(routes: RouteTable) -> Result<Served, BoxError> {
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: Duration::from_secs(30),
            edge_limit: None,
        },
        routes,
    )?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(gateway.serve(listener));
    Ok(Served(server.abort_handle(), address))
}

#[derive(Clone, Copy, PartialEq)]
enum Expected {
    Active,
    Refused,
    Revoked,
}
use Expected::{Active, Refused, Revoked};

struct Transport<'a> {
    db: &'a Db,
    owner: &'a tokio_postgres::Client,
    account: &'a fixture::Account,
    address: SocketAddr,
}

impl Transport<'_> {
    fn scope(&self) -> Scope {
        let mut scope = mail::push_scope(&[self.account]);
        scope.include("session_revocations", "user_id=ANY($2)");
        scope
    }

    async fn check(&self, via: Via, token: &str, expected: Expected) -> Result<(), BoxError> {
        let scope = self.scope();
        let watch = scope
            .watch(
                self.db,
                self.owner,
                &[format!("tag:{}", self.account.mailbox)],
            )
            .await?;
        match via {
            Via::Ws => websocket(self.address, token, expected).await?,
            Via::Sse => eventsource(self.address, token, self.account, expected).await?,
            Via::Presence => presence(self.address, token, expected).await?,
        }
        watch.finish(&scope, self.owner).await?.verify()
    }

    async fn all(&self, token: &str, expected: Expected) -> Result<(), BoxError> {
        for via in [Via::Ws, Via::Sse, Via::Presence] {
            self.check(via, token, expected).await?;
        }
        Ok(())
    }
}

async fn websocket(address: SocketAddr, token: &str, expected: Expected) -> Result<(), BoxError> {
    let mut request = format!("ws://{address}/jmap/ws").into_client_request()?;
    request
        .headers_mut()
        .insert("cookie", format!("access_token={token}").parse()?);
    if expected != Active {
        request
            .headers_mut()
            .insert("x-request-id", REQUEST_ID.parse()?);
    }
    let connected = tokio::time::timeout(
        Duration::from_secs(30),
        tokio_tungstenite::connect_async(request),
    )
    .await?;

    match (expected, connected) {
        (Active, Ok((mut socket, response))) => {
            push::upgrade(&response)?;
            push::ready(&mut socket).await?;
            socket.close(None).await?;
            Ok(())
        }
        (Refused | Revoked, Err(WsError::Http(response))) => Failure::Plain(401, "invalid token\n")
            .check(
                response.status().as_u16(),
                response.headers(),
                response.body().as_deref().unwrap_or_default(),
            ),
        (_, Err(WsError::Http(response))) => {
            Err(format!("unexpected WebSocket refusal {}", response.status()).into())
        }
        (_, Err(error)) => Err(error.into()),
        (Refused | Revoked, Ok(_)) => Err("unexpected WebSocket acceptance".into()),
    }
}

async fn eventsource(
    address: SocketAddr,
    token: &str,
    account: &fixture::Account,
    expected: Expected,
) -> Result<(), BoxError> {
    let response = common::send(
        address,
        Request::builder()
            .header("x-request-id", REQUEST_ID)
            .uri(format!(
                "http://{address}/jmap/eventsource?closeafter=state"
            ))
            .header("authorization", format!("Bearer {token}"))
            .body(common::full(""))?,
    )
    .await;

    if expected == Active {
        push::stream_headers(&response, false)?;
    }
    let (head, body) = response.into_parts();
    let bytes = tokio::time::timeout(Duration::from_secs(15), body.collect())
        .await??
        .to_bytes();
    match expected {
        Active => push::expect_frame(&push::initial_state(account), std::str::from_utf8(&bytes)?),
        Refused | Revoked => Failure::Plain(401, "invalid token\n").check(
            head.status.as_u16(),
            &head.headers,
            &bytes,
        ),
    }
}

async fn presence(address: SocketAddr, token: &str, expected: Expected) -> Result<(), BoxError> {
    let response = common::send(
        address,
        Request::builder()
            .header("x-request-id", REQUEST_ID)
            .uri(format!("http://{address}/api/chat/presence?userIds=0"))
            .header("authorization", format!("Bearer {token}"))
            .body(common::full(""))?,
    )
    .await;

    let (head, body) = response.into_parts();
    let bytes = tokio::time::timeout(Duration::from_secs(15), body.collect())
        .await??
        .to_bytes();
    let want = match expected {
        Active => {
            wire::framed(
                head.status.as_u16(),
                &head.headers,
                &bytes,
                200,
                "application/json",
                REQUEST_ID,
                &[],
            )?;
            json!({"0":false})
        }
        Revoked => {
            // Presence rejects a previously valid session without issuing another challenge.
            Failure::Unauthorized.check(head.status.as_u16(), &head.headers, &bytes)?;
            return Ok(());
        }
        Refused => {
            wire::framed(
                head.status.as_u16(),
                &head.headers,
                &bytes,
                401,
                "application/problem+json",
                REQUEST_ID,
                &[(
                    "www-authenticate",
                    r#"Negotiate, Bearer realm="mailserver""#,
                )],
            )?;
            check::problem(401, "", "Unauthorized")
        }
    };
    check::same("presence", &want, &serde_json::from_slice(&bytes)?)?;
    Ok(())
}

async fn chat_on(owner: &tokio_postgres::Client) -> Result<bool, BoxError> {
    let saved: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.chat'",
            &[],
        )
        .await?
        .get(0);
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=true WHERE key='feature.chat'",
            &[],
        )
        .await?;
    Ok(saved)
}

#[tokio::test]

async fn push_profiles_cover_all_three_transports() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("push-profiles").ok_or("push profiles require a database")?;
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "pushprof").await?;
    let saved_chat = chat_on(&owner).await?;

    let result = AssertUnwindSafe(async {
        let pem = identity_keys()["sm2_pem"]
            .as_str()
            .ok_or("missing SM2 fixture")?
            .to_owned();
        for profile in PROFILES {
            let served = serve(native_routes(&db, native_keys(profile, &pem)?).await?).await?;
            let transport = Transport {
                db: &db,
                owner: &owner,
                account: &account,
                address: served.1,
            };
            for (name, via, token) in cases(account.user, &pem)? {
                // The standard profile omits SM2. All retired HS256 fixtures are refused.
                let expected = match name {
                    "ws-sm2" | "sse-sm2" | "presence-sm2"
                        if matches!(profile, "smx" | "hybrid") =>
                    {
                        Active
                    }
                    _ => Refused,
                };
                transport
                    .check(via, &token, expected)
                    .await
                    .map_err(|error| format!("{profile}/{name}: {error}"))?;
            }
            let es_tok = common::sign_test_es256(&claims(account.user, json!({})));

            transport.all(&es_tok, Active).await?;
            push::active(served.1).await?;
        }
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.chat'",
            &[&saved_chat],
        )
        .await?;
    fixture::remove(&owner, &account).await?;
    match result {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

/// Numeric dates permit a fractional component. The fixture also covers a
/// string-encoded date and a malformed nested field in each public profile.
fn claim_cases(user: i64) -> Vec<(&'static str, Via, String)> {
    let now = now();
    let with = |extra: Value| common::sign_test_es256(&claims(user, extra));
    let mut out = vec![
        (
            "ws-fractional-exp",
            Via::Ws,
            with(json!({"exp":(now + 600) as f64 + 0.5})),
        ),
        (
            "sse-fractional-exp",
            Via::Sse,
            with(json!({"exp":(now + 600) as f64 + 0.5})),
        ),
        (
            "presence-fractional-exp",
            Via::Presence,
            with(json!({"exp":(now + 600) as f64 + 0.5})),
        ),
        (
            "sse-fractional-exp-floors-to-expired",
            Via::Sse,
            with(json!({"exp":(now - 1) as f64 + 0.9})),
        ),
        (
            "sse-fractional-iat",
            Via::Sse,
            with(json!({"iat":(now - 10) as f64 + 0.5})),
        ),
        (
            "sse-fractional-nbf-past",
            Via::Sse,
            with(json!({"nbf":(now - 10) as f64 + 0.5})),
        ),
        (
            "sse-fractional-nbf-future",
            Via::Sse,
            with(json!({"nbf":(now + 300) as f64 + 0.5})),
        ),
        (
            "sse-exp-as-string",
            Via::Sse,
            with(json!({"exp":(now + 600).to_string()})),
        ),
    ];
    for (name, via) in [
        ("ws", Via::Ws),
        ("sse", Via::Sse),
        ("presence", Via::Presence),
    ] {
        let n: &'static str = match name {
            "ws" => "ws-mam-policy-version-string",
            "sse" => "sse-mam-policy-version-string",
            _ => "presence-mam-policy-version-string",
        };
        out.push((n, via, with(json!({"mam":{"policy_version":"bad"}}))));
    }
    out.extend([
        ("sse-mam-valid", Via::Sse, with(json!({"mam":{"policy_version":3,"copy_paste":"allow","watermark":true,"max_offline_days":7}}))),
        ("sse-mam-max-offline-days-string", Via::Sse, with(json!({"mam":{"max_offline_days":"7"}}))),
        ("sse-mam-watermark-string", Via::Sse, with(json!({"mam":{"watermark":"yes"}}))),
        ("sse-mam-copy-paste-number", Via::Sse, with(json!({"mam":{"copy_paste":1}}))),
        ("sse-mam-policy-version-fractional", Via::Sse, with(json!({"mam":{"policy_version":1.5}}))),
        ("sse-device-platform-number", Via::Sse, with(json!({"device":{"platform":1}}))),
        ("sse-identity-fence-source-id-string", Via::Sse, with(json!({"identity_fence":{"source_id":"1"}}))),
        ("sse-attachment-account-id-string", Via::Sse, with(json!({"attachment":{"account_id":"1"}}))),
        ("sse-attachment-sha256-number", Via::Sse, with(json!({"attachment":{"sha256":1}}))),
        ("sse-risk-user-score-string", Via::Sse, with(json!({"risk":{"user_score":"9"}}))),
    ]);
    out
}

#[tokio::test]

async fn push_claim_fixtures_cover_all_three_transports() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("push-profiles-claims").ok_or("push profiles require a database")?;
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "pushclaims").await?;
    let saved_chat = chat_on(&owner).await?;

    let result = AssertUnwindSafe(async {
        let pem = identity_keys()["sm2_pem"]
            .as_str()
            .ok_or("missing SM2 fixture")?
            .to_owned();
        let served = serve(native_routes(&db, native_keys("standard", &pem)?).await?).await?;
        let transport = Transport {
            db: &db,
            owner: &owner,
            account: &account,
            address: served.1,
        };
        for (name, via, token) in claim_cases(account.user) {
            let expected = match name {
                "ws-fractional-exp"
                | "sse-fractional-exp"
                | "presence-fractional-exp"
                | "sse-fractional-iat"
                | "sse-fractional-nbf-past"
                | "sse-exp-as-string"
                | "sse-mam-valid" => Active,
                _ => Refused,
            };
            transport
                .check(via, &token, expected)
                .await
                .map_err(|error| format!("{name}: {error}"))?;
        }
        push::active(served.1).await
    })
    .catch_unwind()
    .await;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.chat'",
            &[&saved_chat],
        )
        .await?;
    fixture::remove(&owner, &account).await?;
    match result {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}
async fn open_websocket(address: SocketAddr, token: &str) -> Result<Socket, BoxError> {
    let mut request = format!("ws://{address}/jmap/ws").into_client_request()?;
    request
        .headers_mut()
        .insert("cookie", format!("access_token={token}").parse()?);

    let (mut socket, response) = tokio_tungstenite::connect_async(request).await?;
    push::upgrade(&response)?;
    push::ready(&mut socket).await?;
    Ok(socket)
}

async fn websocket_revoked(socket: &mut Socket) -> Result<(), BoxError> {
    push::frame(socket, &json!({"@type":"SessionRevoked"})).await?;
    match tokio::time::timeout(Duration::from_secs(5), socket.next()).await? {
        None
        | Some(Ok(Message::Close(_)))
        | Some(Err(
            WsError::ConnectionClosed
            | WsError::Protocol(
                tokio_tungstenite::tungstenite::error::ProtocolError::ResetWithoutClosingHandshake,
            ),
        )) => Ok(()),
        _ => Err("revoked WebSocket did not close after its notice".into()),
    }
}

async fn open_eventsource(
    address: SocketAddr,
    token: &str,
    account: &fixture::Account,
) -> Result<hyper::body::Incoming, BoxError> {
    let response = common::send(
        address,
        Request::builder()
            .header("x-request-id", REQUEST_ID)
            .uri(format!("http://{address}/jmap/eventsource?closeafter=no"))
            .header("authorization", format!("Bearer {token}"))
            .body(common::full(""))?,
    )
    .await;
    push::stream_headers(&response, false)?;
    let mut body = response.into_body();
    let mut buffer = Vec::new();
    while !buffer.windows(2).any(|b| b == b"\n\n") {
        let frame = tokio::time::timeout(Duration::from_secs(15), body.frame())
            .await?
            .ok_or("SSE ended before its first event")??;
        if let Ok(data) = frame.into_data() {
            buffer.extend_from_slice(&data);
        }
    }

    push::expect_frame(&push::initial_state(account), std::str::from_utf8(&buffer)?)?;
    Ok(body)
}

async fn eventsource_ends(body: &mut hyper::body::Incoming) -> Result<(), BoxError> {
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(frame) = body.frame().await {
            if frame?
                .into_data()
                .map_err(|_| "unexpected SSE trailer")?
                .as_ref()
                != b": keepalive\n\n"
            {
                return Err("unexpected event after revocation".into());
            }
        }
        Ok::<(), BoxError>(())
    })
    .await?
}
/// Check refusal and live eviction on the same public push routes.
#[tokio::test]
async fn legacy_tokens_honour_revocation_and_eviction() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("push-profiles-revocation").ok_or("push profiles require a database")?;
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "pushprofrev").await?;
    let saved_chat = chat_on(&owner).await?;
    let user = account.user;
    let result = AssertUnwindSafe(async {
        let pem = identity_keys()["sm2_pem"].as_str().unwrap().to_owned();
        let served = serve(native_routes(&db, native_keys("hybrid", &pem)?).await?).await?;
        let address = served.1;
        let base = claims(user, json!({}));
        let tokens = [("es256", common::sign_test_es256(&base)), ("sm2", setjoin_authz::profile_jwt::sign_sm2(&pem, &base.to_string())?)];
        let rejected_hs = hs256(SECRET.as_bytes(), KIDS[0], &base);

        let transport = Transport {
            db: &db,
            owner: &owner,
            account: &account,
            address,
        };
        transport.all(&rejected_hs, Refused).await?;
        for (alg, token) in &tokens {
            transport.check(Via::Ws, token, Active).await.map_err(|error| format!("{alg}: {error}"))?;
            for scope in ["jti", "family", "all"] {
                let jti = (scope == "jti").then_some("push-profiles");
                let family = (scope == "family").then_some("push-profiles");
                owner.execute("INSERT INTO session_revocations(user_id,scope,reason,jti,family_id,not_before,expires_at) VALUES($1,$2,'pushprof',$3,$4,now(),now()+interval '10 minutes')", &[&user, &scope, &jti, &family]).await?;
                transport.all(token, Revoked).await.map_err(|error| format!("{alg}/{scope}: {error}"))?;
                owner.execute("DELETE FROM session_revocations WHERE user_id=$1", &[&user]).await?;
            }
            let scope = mail::push_scope(&[&account]);
            let watch = scope.watch(&db, &owner, &[format!("tag:{}", account.mailbox)]).await?;
            let mut socket = open_websocket(address, token).await?;
            let mut stream = open_eventsource(address, token, &account).await?;
            owner.execute("INSERT INTO session_revocations(user_id,scope,reason,jti,not_before,expires_at) VALUES($1,'jti','pushprof','push-profiles',now(),now()+interval '10 minutes')", &[&user]).await?;
            let payload = json!({"user_id":user,"scope":"jti","jti":"push-profiles"}).to_string();
            owner.query("SELECT pg_notify('session_revoke',$1)", &[&payload]).await?;
            websocket_revoked(&mut socket).await?;
            eventsource_ends(&mut stream).await?;
            owner.execute("DELETE FROM session_revocations WHERE user_id=$1", &[&user]).await?;

            watch.finish(&scope, &owner).await?.verify()?;
        }
        push::active(address).await
    })
    .catch_unwind()
    .await;
    owner
        .execute("DELETE FROM session_revocations WHERE user_id=$1", &[&user])
        .await?;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.chat'",
            &[&saved_chat],
        )
        .await?;
    fixture::remove(&owner, &account).await?;
    match result {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

/// An ordinary gateway without optional profile material refuses both
/// historical WebSocket sign-in fixtures at the public upgrade boundary.
#[tokio::test]
async fn push_without_optional_profile_rejects_upgrade() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("push-unconfigured-profile").ok_or("push profiles require a database")?;
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "pushprofmut").await?;
    let result = AssertUnwindSafe(async {
        let served = serve(native_routes(&db, common::recovery_keys()).await?).await?;
        let pem = identity_keys()["sm2_pem"].as_str().unwrap().to_owned();
        let token = setjoin_authz::profile_jwt::sign_sm2(
            &pem,
            &claims(account.user, json!({})).to_string(),
        )?;

        let transport = Transport {
            db: &db,
            owner: &owner,
            account: &account,
            address: served.1,
        };
        transport.check(Via::Ws, &token, Refused).await?;
        let hs_token = hs256(SECRET.as_bytes(), KIDS[0], &claims(account.user, json!({})));

        transport.check(Via::Ws, &hs_token, Refused).await?;
        push::active(served.1).await
    })
    .catch_unwind()
    .await;
    fixture::remove(&owner, &account).await?;
    match result {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}
