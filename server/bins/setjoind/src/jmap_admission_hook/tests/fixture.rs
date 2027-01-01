//! Issue sealed principals through the normal JWT verifier and TxFactory.
//! This loopback peer only supplies read results. It cannot mint authority.
use super::{AdmissionGuardChain, Request, Target};
use setjoin_authz::{
    authz_policy_version_pin_guard as policy, authz_resource_tenant_pin_guard as resource,
    authz_scope_wildcard_ban_guard as scope, authz_stepup_acr_floor_guard as step,
    bearer_token_aud_pin_guard as bearer, impersonation_grant_guard as impersonation,
    runtime_guard_chain as authz, session_idle_cap_guard as idle,
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId, OperationId};
use setjoin_jmap::{ports::JmapScope, runtime_guard_chain::JmapRuntimeGuardChain};
use sha2::{Digest, Sha256};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hyper::HeaderMap;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::json;
use setjoin_authz::{
    es256::VerifyingKey,
    principals::{AdminPrincipal, MailboxPrincipal, TxFactory, UserPrincipal},
    token::KeySource,
    Authorized,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const ISSUER: &str = "https://issuer.example";
const AUDIENCE: &str = "mailserver-gateway";

pub(super) struct Session {
    pub auth: Authorized,
    pub user: UserPrincipal,
    pub mailbox: MailboxPrincipal,
    admin: Option<AdminPrincipal>,
    headers: HeaderMap,
}

struct Keys(VerifyingKey);
impl KeySource for Keys {
    async fn key(&self, kid: &str) -> Option<VerifyingKey> {
        (kid == "fixture").then_some(self.0)
    }
}

fn credential(admin: bool) -> (Keys, HeaderMap, String) {
    let rng = ring::rand::SystemRandom::new();
    let alg = &ECDSA_P256_SHA256_FIXED_SIGNING;
    let der = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(alg, der.as_ref(), &rng).unwrap();
    let keys = Keys(VerifyingKey::from_sec1(key.public_key().as_ref()).unwrap());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let jti = format!("{:x}", Sha256::digest(key.public_key().as_ref()))[..32].to_owned();
    let claims = json!({
        "iss":ISSUER, "aud":AUDIENCE, "typ":"access", "uid":if admin {3} else {2},
        "admin":admin, "fam":"9adf612c-db2d-4db8-a5f0-12a70cd8c683", "iat":now, "auth_time":now, "nbf":now, "exp":now+100,
        "acr":"aal2","amr":["pwd","otp"], "jti":jti,
    });
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JWT","kid":"fixture"}"#);
    let message = format!("{header}.{}", URL_SAFE_NO_PAD.encode(claims.to_string()));
    let signature = key.sign(&rng, message.as_bytes()).unwrap();
    let bearer = format!(
        "Bearer {message}.{}",
        URL_SAFE_NO_PAD.encode(signature.as_ref())
    );
    let mut headers = HeaderMap::new();
    headers.insert("authorization", bearer.parse().unwrap());
    (keys, headers, jti)
}

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (
        listener,
        format!("host=127.0.0.1 port={port} user=fixture sslmode=disable"),
    )
}

pub(super) async fn session(admin: bool) -> Session {
    let (listener, dsn) = listener().await;
    let pool = setjoin_pg::AppPool::from_dsn(&dsn, 1).unwrap();
    let mint = async {
        let (keys, headers, _) = credential(admin);
        let auth =
            setjoin_authz::authorize_console_request(&pool, &keys, ISSUER, &headers, "https")
                .await
                .unwrap();
        let factory = TxFactory::new(pool);
        let user = factory.mint_user_from_authorized(&auth, "").await.unwrap();
        let mailbox = factory
            .mint_capability_mailbox(ActorId::new(2).unwrap(), MailboxId::new(5).unwrap(), "", "")
            .await
            .unwrap();
        let admin = if admin {
            Some(factory.mint_admin_from_authorized(&auth, "").await.unwrap())
        } else {
            None
        };
        Session {
            auth,
            user,
            mailbox,
            admin,
            headers,
        }
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            session = mint => session,
            _ = peer(listener, 7, "") => panic!("fixture disconnected"),
        }
    })
    .await
    .unwrap()
}

pub(super) async fn mounted(tenant: i64, stale: bool) -> Vec<hyper::Response<setjoin_jmap::Body>> {
    use http_body_util::{BodyExt, Full};
    use setjoin_authz::session_denylist::SessionDenylist;
    use setjoin_http_adapters::{ClientIdentity, Intercept, RequestContext};
    use std::sync::Arc;

    let (app, dsn) = listener().await;
    let (worker, worker_dsn) = listener().await;
    let (keys, headers, jti) = credential(false);
    let dispatch = async {
        let exec = setjoin_pg::AppPool::from_dsn(&dsn, 1).unwrap();
        let denylist =
            SessionDenylist::new(setjoin_pg::AdminWorkerPool::from_dsn(&worker_dsn, 1).unwrap());
        denylist.refresh_once().await.unwrap();
        let route = super::route(Arc::new(crate::jmap::JmapCommands {
            tx_factory: TxFactory::new(exec.clone()),
            exec,
            services: None,
            worker: None,
            denylist: Some(Arc::new(denylist)),
            issuer: ISSUER.into(),
            keys,
        }));
        let ctx = RequestContext {
            identity: ClientIdentity {
                client_ip: "127.0.0.1".parse().unwrap(),
                proto: "https",
            },
        };
        let batch = r#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{"n":1},"a"],["Core/echo",{"n":2},"b"]]}"#;
        let post = |body: &'static str| {
            hyper::Request::post("/jmap")
                .header("x-request-id", "request-7")
                .body(
                    Full::new(bytes::Bytes::from_static(body.as_bytes()))
                        .map_err(|e| match e {})
                        .boxed(),
                )
                .unwrap()
        };
        let bearer = |body| {
            let mut req = post(body);
            req.headers_mut()
                .insert("authorization", headers["authorization"].clone());
            req
        };
        let mut ambiguous = bearer(batch);
        ambiguous
            .headers_mut()
            .append("sec-fetch-site", "same-origin".parse().unwrap());
        ambiguous
            .headers_mut()
            .append("sec-fetch-site", "cross-site".parse().unwrap());
        let mut cookie = post(batch);
        let token = setjoin_authz::token::extract(&headers).unwrap();
        cookie
            .headers_mut()
            .insert("cookie", format!("access_token={token}").parse().unwrap());
        let oversized = bearer("").map(|_| {
            Full::new(bytes::Bytes::from(vec![0; 10_000_001]))
                .map_err(|e| match e {})
                .boxed()
        });
        let mut replies = Vec::new();
        for req in [bearer("{"), oversized, ambiguous, bearer(batch), cookie] {
            assert!(route.matches(&req));
            let req = req.map(|body| {
                body.map_frame(move |frame| {
                    assert!(tenant == 7 && !stale, "denied session polled the body");
                    frame
                })
                .boxed()
            });
            replies.push(route.handle(req, ctx.clone()).await);
        }
        replies
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            replies = dispatch => replies,
            _ = peer(app, tenant, if stale { "rotated" } else { &jti }) => panic!("app disconnected"),
            _ = peer(worker, 7, "") => panic!("worker disconnected"),
        }
    }).await.unwrap()
}

fn frame(out: &mut Vec<u8>, tag: u8, payload: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(payload.len() as u32 + 4).to_be_bytes());
    out.extend_from_slice(payload);
}

fn result(out: &mut Vec<u8>, query: &str, tenant: i64, jti: &str) {
    let int = |n: i64| (20u32, Some(n.to_be_bytes().to_vec()));
    let flag = |value: bool| (16, Some(vec![u8::from(value)]));
    let fields = if query.contains("feature_toggle_registry_state") {
        vec![(25, Some(b"enforce".to_vec())), (25, None), (16, None)]
    } else if query.contains("guest_account_status") {
        vec![
            int(0),
            flag(false),
            int(5),
            flag(true),
            int(1),
            int(1),
            int(1),
            int(1),
            int(1),
        ]
    } else if query.contains("MAX(jmap_state)") {
        vec![int(1); 3]
    } else if query.contains("SELECT domain_id FROM users") {
        vec![int(7)]
    } else if query.contains("oauth_tokens") {
        vec![int(5), int(tenant), (25, Some(jti.as_bytes().to_vec()))]
    } else if query.contains("mailbox_lifecycle_access_allowed") {
        vec![int(2), flag(true)]
    } else if query.contains("FROM admin_role_assignments") {
        // Binary text[] with one global permission.
        let perm = b"users.impersonate";
        let mut array: Vec<u8> = [1i32, 0, 25, 1, 1, perm.len() as i32]
            .into_iter()
            .flat_map(i32::to_be_bytes)
            .collect();
        array.extend_from_slice(perm);
        vec![
            int(1),
            (1009, Some(array)),
            (20, None),
            (25, None),
            (25, None),
            (25, None),
            flag(false),
            (20, None),
        ]
    } else {
        // No group memberships.
        frame(out, b'n', b"");
        frame(out, b'C', b"SELECT 0\0");
        return;
    };
    let mut columns = (fields.len() as u16).to_be_bytes().to_vec();
    let mut row = columns.clone();
    for (oid, value) in fields {
        columns.extend_from_slice(&[0; 7]);
        columns.extend_from_slice(&oid.to_be_bytes());
        columns.extend_from_slice(&[255, 255, 255, 255, 255, 255, 0, 1]);
        if let Some(bytes) = value {
            row.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            row.extend(bytes);
        } else {
            row.extend_from_slice(&(-1i32).to_be_bytes());
        }
    }
    frame(out, b'T', &columns);
    frame(out, b'D', &row);
    frame(out, b'C', b"SELECT 1\0");
}

async fn peer(listener: TcpListener, tenant: i64, jti: &str) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut startup = vec![0; stream.read_u32().await.unwrap() as usize - 4];
    stream.read_exact(&mut startup).await.unwrap();
    let mut out = Vec::new();
    frame(&mut out, b'R', &[0; 4]);
    frame(&mut out, b'Z', b"I");
    stream.write_all(&out).await.unwrap();
    let mut query = String::new();
    loop {
        let tag = stream.read_u8().await.unwrap();
        let mut payload = vec![0; stream.read_u32().await.unwrap() as usize - 4];
        stream.read_exact(&mut payload).await.unwrap();
        out.clear();
        match tag {
            b'Q' => {
                let commit = payload == b"COMMIT\0";
                frame(
                    &mut out,
                    b'C',
                    if commit { b"COMMIT\0" } else { b"BEGIN\0" },
                );
                frame(&mut out, b'Z', if commit { b"I" } else { b"T" });
            }
            b'P' => {
                query = String::from_utf8_lossy(&payload).into_owned();
                continue;
            }
            b'B' | b'D' | b'E' => continue,
            b'S' => {
                frame(&mut out, b'1', b"");
                frame(&mut out, b'2', b"");
                result(&mut out, &query, tenant, jti);
                frame(&mut out, b'Z', b"T");
            }
            _ => panic!("unexpected PostgreSQL message {tag}"),
        }
        stream.write_all(&out).await.unwrap();
    }
}

const SESSION: idle::Policy = idle::Policy {
    tenant_id: 7,
    idle_secs: 60,
    absolute_secs: 600,
};
const POLICY: policy::Policy = policy::Policy {
    min_version: 1,
    max_bundle_age_secs: 30,
};
const STEP: step::Policy = step::Policy {
    floor: step::Assurance::Mfa,
    max_age_secs: 60,
};
const BEARER: bearer::Policy = bearer::Policy {
    skew_seconds: 0,
    max_lifetime_seconds: 300,
};
const SCOPES: scope::Policy = scope::Policy {
    max_scopes: 4,
    max_scope_bytes: 40,
};
const RESOURCES: resource::Policy = resource::Policy { max_batch_ids: 4 };
const ROW: resource::Resource = resource::Resource {
    resource_id: 5,
    tenant_id: 7,
    owner_id: 2,
};

pub(super) fn with_chain<R>(
    context: &Session,
    run: impl FnOnce(&mut AdmissionGuardChain<'_, '_, '_>, Request<'_>, Target<'_>, i64) -> R,
) -> R {
    let user = &context.user;
    let authorized = &context.auth;
    let actor = user.user();
    let generation = user.generation();
    let now = authorized.issued_at();
    let mut headers = context.headers.clone();
    headers.insert("x-request-id", "request-7".parse().unwrap());
    let session = || idle::Binding::new(7, actor, [1; 16], generation).unwrap();
    let pin = policy::Binding {
        tenant_id: 7,
        policy_id: 8,
        generation: Generation(3),
    };
    let step = || step::Binding::new(7, actor, authorized.token_id(), generation).unwrap();
    let token = bearer::Binding {
        tenant_id: 7,
        user_id: actor.get(),
        generation,
    };
    let client = scope::Binding::new(7, "client-A", generation).unwrap();
    let owner = resource::Binding {
        tenant_id: 7,
        user_id: actor.get(),
        generation,
    };
    let authz = authz::AuthzRuntimeGuardChain {
        session: &mut idle::SessionIdleCapGuard::issue(session(), user, SESSION, now).unwrap(),
        policy: &mut policy::AuthzPolicyVersionPinGuard::new(pin, POLICY).unwrap(),
        step_up: &mut step::AuthzStepUpAcrFloorGuard::new(step()),
        user_floor: &mut step::UserFloor::new(&step(), STEP).unwrap(),
        bearer: &mut bearer::BearerTokenAudPinGuard::new(token, AUDIENCE, &[ISSUER], 2, BEARER)
            .unwrap(),
        scope: &mut scope::AuthzScopeWildcardBanGuard::new(&client, SCOPES).unwrap(),
    };
    let active = step::SessionStatus::ActiveDirectUser;
    let request = Request {
        headers: &headers,
        scheme: "https",
        session: Some(authz::Session {
            binding: &session(),
            status: idle::SessionStatus::Active,
            policy: SESSION,
        }),
        policy: policy::Live {
            binding: pin,
            policy: POLICY,
            status: policy::Status {
                equivocated: false,
                compromised: false,
                revoked: false,
                quarantined: false,
            },
        },
        bundle: policy::Bundle {
            binding: pin,
            version: 1,
            issued_at: now,
            sha256: [2; 32],
        },
        step_up: step::Live {
            binding: &step(),
            status: active,
            policy: STEP,
        },
        proof: step::Proof {
            user,
            authorized,
            issued: &step(),
            method: step::VerifiedMethod::Totp,
        },
        bearer: bearer::Live {
            binding: token,
            status: active,
            policy: BEARER,
        },
        verified_issuer: ISSUER,
        claims: &bearer::Claims {
            binding: token,
            issuer: ISSUER,
            audiences: &[AUDIENCE],
            jti_sha256: Sha256::digest(authorized.token_id().as_bytes()).into(),
            issued_at: now,
            not_before: now,
            expires_at: now + 100,
        },
        grant: scope::Live {
            binding: &client,
            evidence: scope::Evidence {
                active: true,
                ..Default::default()
            },
            subject: actor,
            admin: context.admin.as_ref(),
            policy: SCOPES,
            granted_scopes: &["mail.read"],
        },
        scopes: scope::Request {
            binding: &client,
            requested_scopes: &["mail.read"],
        },
    };
    let scope = JmapScope::from_principal(&context.mailbox);
    let mut chain = AdmissionGuardChain {
        authz,
        jmap: JmapRuntimeGuardChain {
            tenant_id: 7,
            scope: &scope,
        },
    };
    if let Some(admin) = &context.admin {
        let target = impersonation::Target {
            tenant_id: 7,
            user: context.mailbox.actor(),
            kind: impersonation::TargetKind::ActiveMember,
        };
        let binding = impersonation::Binding {
            grant_id: OperationId([1; 16]),
            tenant_id: 7,
            actor,
            generation,
            target: target.user,
        };
        let mut grant = impersonation::Grant::issue(
            binding,
            impersonation::Access {
                actor_tenant_id: 7,
                user,
                admin,
                target,
            },
            impersonation::Request {
                ttl_secs: 60,
                ticket: "SUP-1",
                reason: "Support request",
            },
            now,
            60,
        )
        .unwrap();
        return run(
            &mut chain,
            request,
            Target::Impersonate {
                grant: &mut grant,
                binding,
                status: impersonation::Status::Active,
                actor_tenant_id: 7,
                target,
                max_ttl_secs: 60,
            },
            now,
        );
    }
    let target = Target::Owned {
        guard: &mut resource::AuthzResourceTenantPinGuard::new(owner, RESOURCES).unwrap(),
        live: resource::Live {
            binding: owner,
            status: resource::Status {
                eligible: true,
                ..Default::default()
            },
            policy: RESOURCES,
        },
        request: resource::Request {
            url_tenant_id: Some(7),
            url_owner_id: None,
            resource_ids: &[5],
        },
        rows: Some(&[ROW]),
    };

    run(&mut chain, request, target, now)
}
