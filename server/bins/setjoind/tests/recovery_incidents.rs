//! HTTP seam for the user recovery incident list.
use crate::{
    common,
    f16_http::Server,
    recovery_fixture::{Attempt, Reply},
};

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{signature::Signer, SigningKey};
use serde_json::json;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::jmap::jwks::{jwk, Jwks};
use setjoin_http_adapters::recovery::{RecoveryCommands, RecoveryRoute};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use tokio_postgres::types::Type;

/// The gateway's verifying key for a RustCrypto test signer (production
/// verifies ES256 with ring).
fn public(key: &SigningKey) -> setjoin_http_adapters::jmap::token::VerifyingKey {
    setjoin_http_adapters::jmap::token::VerifyingKey::from_sec1(
        key.verifying_key().to_sec1_point(false).as_bytes(),
    )
    .unwrap()
}

#[derive(Clone, Copy)]
enum Case {
    Empty,
    Foreign,
    Visible,
    IgnoredInvalidQuery,
    EdgeBudget,
    Guest,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_with_no_incidents_receives_empty_list() -> Result<(), common::BoxError> {
    run_case(Case::Empty).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_cannot_list_another_users_incident() -> Result<(), common::BoxError> {
    run_case(Case::Foreign).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_can_list_own_incident() -> Result<(), common::BoxError> {
    run_case(Case::Visible).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_incident_list_ignores_invalid_limit_query() -> Result<(), common::BoxError> {
    run_case(Case::IgnoredInvalidQuery).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn front_door_serves_incidents_after_authenticated_guest_precheck(
) -> Result<(), common::BoxError> {
    run_case(Case::EdgeBudget).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guest_without_admission_verifier_fails_before_recovery_route_budget(
) -> Result<(), common::BoxError> {
    run_case(Case::Guest).await
}

async fn run_case(case: Case) -> Result<(), common::BoxError> {
    let case_name = match case {
        Case::Empty | Case::Guest => "recovery-incidents-empty",
        Case::Foreign => "recovery-incidents-foreign",
        Case::Visible | Case::EdgeBudget => "recovery-incidents-visible",
        Case::IgnoredInvalidQuery => "recovery-incidents-ignored-invalid-query",
    };
    let Some(db) = Db::for_case(case_name) else {
        return Ok(());
    };
    let _serial = common::recovery::SERIAL.lock().await;
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "recovery-list").await?;
    let foreign = if matches!(case, Case::Foreign) {
        Some(fixture::account(&owner, "recovery-foreign").await?)
    } else {
        None
    };
    let incident_owner = match case {
        Case::Empty | Case::Guest => None,
        Case::Foreign => foreign.as_ref(),
        Case::Visible | Case::IgnoredInvalidQuery | Case::EdgeBudget => Some(&account),
    };
    let incident = if let Some(other) = incident_owner {
        let rows = owner
            .query_typed(
                "INSERT INTO mail_recovery_incidents (id,installation_id,minimum_timeline,\
             maximum_timeline,reason,opened_by,step_up_binding,expires_at,\
             idempotency_key) VALUES (gen_random_uuid(),gen_random_uuid(),1,2,'fixture \
             incident',$1,decode(repeat('00',32),'hex'),now()+interval '1 day',\
             gen_random_uuid()) RETURNING id::text",
                &[(&other.user, Type::INT8)],
            )
            .await?;
        let id: String = rows[0].get(0);
        owner
            .query_typed(
                "INSERT INTO mail_recovery_incident_accounts (incident_id,mailbox_id,\
             affected_user_id,evidence_token_sha256) VALUES ($1::text::uuid,$2,$3,\
             decode(repeat('00',32),'hex'))",
                &[
                    (&id, Type::TEXT),
                    (&other.mailbox, Type::INT8),
                    (&other.user, Type::INT8),
                ],
            )
            .await?;
        Some(id)
    } else {
        None
    };
    let result = async {
        let key = SigningKey::from_slice(&[0x11; 32])?;
        let doc = json!({"keys": [jwk("test-es256-1", &public(&key))]})
            .to_string()
            .into_bytes();
        let jwks = Jwks::with_fetch(Box::new(move || {
            let doc = doc.clone();
            Box::pin(async move { Ok(doc) })
        }));
        let denylist = common::loaded_denylist(&db).await?;
        let app = common::patient_exec(db.app_dsn(), 4)?;
        let worker = common::patient_worker(db.worker_dsn(), 4)?;
        let route = RecoveryRoute(Arc::new(RecoveryCommands {
            tx_factory: common::tx_factory_with(&app, &worker),
            exec: app,
            worker_exec: worker,
            keys: jwks,
            issuer: "mailserver".into(),
            denylist: Some(denylist),
            control_plane_ready: true,
            store: None,
        }));
        crate::common::assert_native_route(16, "GET", "/recovery/incidents");
        let (called, mut calls) = tokio::sync::mpsc::unbounded_channel();
        let upstream = if matches!(case, Case::Guest) {
            let address = common::fake_upstream(move |_request| {
                let _ = called.send(());
                async move {
                    hyper::Response::builder()
                        .status(418)
                        .body(common::full("unexpected auth dispatch"))
                        .unwrap()
                }
            })
            .await;
            Some(format!("http://{address}").parse()?)
        } else {
            None
        };
        let routes = RouteTable::default().with(route);
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: if matches!(case, Case::EdgeBudget | Case::Guest) {
                    Some(
                        setjoin_http_adapters::jmap::limit::EdgeLimit::for_front_door(
                            setjoin_http_adapters::jmap::limit::Limiter::new(600, 60),
                        ),
                    )
                } else {
                    None
                },
            },
            routes,
        )?;
        let gateway = match upstream {
            Some(uri) => gateway.with_rust_auth_upstream(uri)?,
            None => gateway,
        };
        let server = Server::serve(gateway).await?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
        let header = URL_SAFE_NO_PAD
            .encode(json!({"alg":"ES256", "kid":"test-es256-1", "typ":"JWT"}).to_string());
        let mut claims = json!({
            "uid": account.user,
            "email": "x@test",
            "typ": "access",
            "jti": "recovery-test",
            "fam": "recovery-test",
            "iss": "mailserver",
            "aud": ["mailserver-gateway"],
            "iat": now-10,
            "exp": now+600
        });
        if matches!(case, Case::Guest) {
            claims["acct"] = "guest".into();
        }
        let claims = URL_SAFE_NO_PAD.encode(claims.to_string());
        let sig: p256::ecdsa::Signature = key.sign(format!("{header}.{claims}").as_bytes());
        let token = format!(
            "{header}.{claims}.{}",
            URL_SAFE_NO_PAD.encode(sig.to_bytes())
        );
        let path = if matches!(case, Case::IgnoredInvalidQuery) {
            "/api/recovery/incidents?limit=not-an-integer"
        } else {
            "/api/recovery/incidents"
        };

        let mut accounts = vec![&account];
        if let Some(other) = &foreign {
            accounts.push(other);
        }
        let attempt = Attempt::open(&db, &owner, &accounts).await?;
        let reply = match case {
            Case::Guest => Reply::Problem(503, "service unavailable"),
            Case::Visible | Case::IgnoredInvalidQuery | Case::EdgeBudget => Reply::Json(
                200,
                json!({"list":[{
                    "id":incident.as_ref().ok_or("incident missing")?,
                    "mailboxId":account.mailbox.to_string(), "minimumTimeline":"1",
                    "maximumTimeline":"2",
                    "expiresAt":attempt.expected["incidents"][0]["expires_at"],
                    "reason":"fixture incident"
                }]}),
            ),
            Case::Empty | Case::Foreign => Reply::Json(200, json!({"list":[]})),
        };
        let response = common::send(
            server.address,
            hyper::Request::get(path)
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("x-request-id", "recovery-incidents")
                .header("authorization", format!("Bearer {token}"))
                .body(common::full(""))?,
        )
        .await;

        reply.check("recovery-incidents", response).await?;
        if calls.try_recv().is_ok() {
            return Err("incident listing reached the auth upstream".into());
        }
        attempt.check().await
    }
    .await;
    if let Some(id) = incident {
        owner
            .query_typed(
                "DELETE FROM mail_recovery_incidents WHERE id=$1::text::uuid AND \
             opened_by=$2",
                &[
                    (&id, Type::TEXT),
                    (&incident_owner.ok_or("missing owner")?.user, Type::INT8),
                ],
            )
            .await?;
    }
    if let Some(other) = &foreign {
        common::remove_blob_account(&owner, other).await?;
    }
    common::remove_blob_account(&owner, &account).await?;
    result
}
