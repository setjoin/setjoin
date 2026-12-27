//! Requires the conformance database with the default SoD policy.
#![forbid(unsafe_code)]

use futures_util::FutureExt;
use hyper::{header::AUTHORIZATION, HeaderMap};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING},
};
use serde_json::json;
use setjoin_authz::{
    admit, authz_policy_version_pin_guard as policy, authz_resource_tenant_pin_guard as resource,
    authz_scope_wildcard_ban_guard as scope, authz_stepup_acr_floor_guard as step,
    bearer_token_aud_pin_guard as bearer, impersonation_grant_guard as impersonation,
    principals::{AdminPrincipal, TxFactory, UserPrincipal},
    runtime_guard_chain::{AuthzRuntimeGuardChain, Denial, Request, Session, Target},
    session_idle_cap_guard as idle,
    signing_keys::KeySet,
    token::AUDIENCE,
    Authorized, Scope,
};
use setjoin_config_secret::{seal_column, CryptoProfile};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_contracts::ids::{ActorId, Generation, OperationId};
use setjoin_pg::AppPool;
use sha2::{Digest, Sha256};
use std::{
    panic::AssertUnwindSafe,
    time::{SystemTime, UNIX_EPOCH},
};

const ISSUER: &str = "https://issuer.example";
const IP: &str = "192.0.2.1";
const TTL: i64 = 120;
const RESOURCES: resource::Policy = resource::Policy { max_batch_ids: 4 };

struct Identity {
    headers: HeaderMap,
    auth: Authorized,
    user: UserPrincipal,
    admin: Option<AdminPrincipal>,
    owner: resource::Binding,
}

async fn scenario(case: &str, impersonate: bool, check: impl FnOnce(&Identity)) {
    let db = Db::for_case(case).expect("runtime guard tests require PostgreSQL");
    let pool = AppPool::from_dsn(db.app_dsn(), 4).unwrap();
    let factory = TxFactory::without_listener(pool.clone(), None);
    let conn = db.connect().await.unwrap();
    let account = fixture::account(&conn, "runtime-guard").await.unwrap();
    let mut role = None;
    let outcome = AssertUnwindSafe(async {
        if impersonate {
            let id: i64 = conn.query_one(
                "INSERT INTO admin_role_groups(name, permissions) VALUES ($1, ARRAY['users.impersonate']) RETURNING id",
                &[&format!("runtime-guard-{}", account.user)],
            ).await.unwrap().get(0);
            role = Some(id);
            conn.execute("INSERT INTO admin_role_assignments(user_id, role_group_id) VALUES ($1, $2)",
                &[&account.user, &id]).await.unwrap();
        }
        let rng = SystemRandom::new();
        let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let mut master = [0; 32];
        rng.fill(&mut master).unwrap();
        let sealed = seal_column(der.as_ref(), &master, CryptoProfile::Standard).unwrap();
        let keys = KeySet::from_sealed("runtime-guard", &sealed, &master).unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        let claims = json!({
            "uid": account.user, "email": "member@example.org", "admin": impersonate,
            "iss": ISSUER, "aud": [AUDIENCE], "typ": "access",
            "jti": format!("guard-{}", account.user), "iat": now, "nbf": now, "exp": now + TTL,
            "auth_time": now, "acr": "aal2", "amr": ["pwd", "otp"],
        });
        let token = keys.sign(&claims.to_string()).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
        let auth = admit(&pool, &keys, ISSUER, &headers, "GET", "/api/resource", Scope::Member).await.unwrap();
        let user = factory.mint_user_from_authorized(&auth, IP).await.unwrap();
        let admin = if impersonate {
            Some(factory.mint_admin_from_authorized(&auth, IP).await.unwrap())
        } else {
            None
        };
        let owner = resource::Binding {
            tenant_id: account.domain, user_id: account.user, generation: user.generation(),
        };
        check(&Identity { headers, auth, user, admin, owner });
    }).catch_unwind().await;
    if let Some(id) = role {
        conn.execute(
            "DELETE FROM admin_role_assignments WHERE user_id = $1 AND role_group_id = $2",
            &[&account.user, &id],
        )
        .await
        .unwrap();
        conn.execute("DELETE FROM admin_role_groups WHERE id = $1", &[&id])
            .await
            .unwrap();
    }
    fixture::remove(&conn, &account).await.unwrap();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

type Attempt<'a> = (Target<'a>, fn(&mut Request<'_>));

fn unchanged(_: &mut Request<'_>) {}

impl Identity {
    // Each sequence shares all guard state, including the issuer's replay cache.
    fn run<const N: usize>(&self, attempts: [Attempt<'_>; N]) -> [Result<(), Denial>; N] {
        let resource::Binding {
            tenant_id,
            user_id,
            generation,
        } = self.owner;
        let actor = self.user.user();
        let issued_at = self.auth.issued_at();
        let idle_policy = idle::Policy {
            tenant_id,
            idle_secs: 60,
            absolute_secs: 600,
        };
        let session = || idle::Binding::new(tenant_id, actor, [1; 16], generation).unwrap();
        let pin = policy::Binding {
            tenant_id,
            policy_id: 8,
            generation: Generation(3),
        };
        let policy = policy::Policy {
            min_version: 1,
            max_bundle_age_secs: 30,
        };
        let step_policy = step::Policy {
            floor: step::Assurance::Mfa,
            max_age_secs: 60,
        };
        let step =
            || step::Binding::new(tenant_id, actor, self.auth.token_id(), generation).unwrap();
        let token = bearer::Binding {
            tenant_id,
            user_id,
            generation,
        };
        let bearer_policy = bearer::Policy {
            skew_seconds: 0,
            max_lifetime_seconds: TTL,
        };
        let client = scope::Binding::new(tenant_id, "client-A", generation).unwrap();
        let scopes = scope::Policy {
            max_scopes: 4,
            max_scope_bytes: 40,
        };
        let mut chain = AuthzRuntimeGuardChain {
            session: &mut idle::SessionIdleCapGuard::issue(
                session(),
                &self.user,
                idle_policy,
                issued_at,
            )
            .unwrap(),
            policy: &mut policy::AuthzPolicyVersionPinGuard::new(pin, policy).unwrap(),
            step_up: &mut step::AuthzStepUpAcrFloorGuard::new(step()),
            user_floor: &mut step::UserFloor::new(&step(), step_policy).unwrap(),
            bearer: &mut bearer::BearerTokenAudPinGuard::new(
                token,
                AUDIENCE,
                &[ISSUER],
                2,
                bearer_policy,
            )
            .unwrap(),
            scope: &mut scope::AuthzScopeWildcardBanGuard::new(&client, scopes).unwrap(),
        };
        let session_binding = session();
        let step_binding = step();
        let claims = bearer::Claims {
            binding: token,
            issuer: ISSUER,
            audiences: &[AUDIENCE],
            jti_sha256: Sha256::digest(self.auth.token_id().as_bytes()).into(),
            issued_at,
            not_before: issued_at,
            expires_at: issued_at + TTL,
        };
        let active = step::SessionStatus::ActiveDirectUser;
        attempts.map(|(target, change)| {
            let mut request = Request {
                headers: &self.headers,
                scheme: "https",
                session: Some(Session {
                    binding: &session_binding,
                    status: idle::SessionStatus::Active,
                    policy: idle_policy,
                }),
                policy: policy::Live {
                    binding: pin,
                    policy,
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
                    issued_at,
                    sha256: [2; 32],
                },
                step_up: step::Live {
                    binding: &step_binding,
                    status: active,
                    policy: step_policy,
                },
                proof: step::Proof {
                    user: &self.user,
                    authorized: &self.auth,
                    issued: &step_binding,
                    method: step::VerifiedMethod::Totp,
                },
                bearer: bearer::Live {
                    binding: token,
                    status: active,
                    policy: bearer_policy,
                },
                verified_issuer: ISSUER,
                claims: &claims,
                grant: scope::Live {
                    binding: &client,
                    evidence: scope::Evidence {
                        active: true,
                        ..Default::default()
                    },
                    subject: actor,
                    admin: self.admin.as_ref(),
                    policy: scopes,
                    granted_scopes: &["mail.read"],
                },
                scopes: scope::Request {
                    binding: &client,
                    requested_scopes: &["mail.read"],
                },
            };
            change(&mut request);
            chain.evaluate(request, target, issued_at + 10)
        })
    }

    fn guard(&self) -> resource::AuthzResourceTenantPinGuard {
        resource::AuthzResourceTenantPinGuard::new(self.owner, RESOURCES).unwrap()
    }

    fn row(&self) -> resource::Resource {
        resource::Resource {
            resource_id: 5,
            tenant_id: self.owner.tenant_id,
            owner_id: self.owner.user_id,
        }
    }

    fn owned<'a>(
        &self,
        guard: &'a mut resource::AuthzResourceTenantPinGuard,
        rows: &'a [resource::Resource],
    ) -> Target<'a> {
        Target::Owned {
            guard,
            live: resource::Live {
                binding: self.owner,
                status: resource::Status {
                    eligible: true,
                    ..Default::default()
                },
                policy: RESOURCES,
            },
            request: resource::Request {
                url_tenant_id: Some(self.owner.tenant_id),
                url_owner_id: None,
                resource_ids: &[5],
            },
            rows: Some(rows),
        }
    }
}

#[tokio::test]
async fn policy_and_ownership_must_match_the_sealed_tenant() {
    scenario("guard-tenant", false, |id| {
        let run = |row, change: fn(&mut Request<'_>)| {
            id.run([(id.owned(&mut id.guard(), &[row]), change)])[0]
        };
        assert_eq!(run(id.row(), unchanged), Ok(()));
        assert_eq!(
            run(id.row(), |r| {
                r.policy.binding.tenant_id += 1;
                r.bundle.binding = r.policy.binding;
            }),
            Err(Denial::Policy(policy::Denial::WrongBinding))
        );
        let foreign = resource::Resource {
            tenant_id: id.owner.tenant_id + 1,
            ..id.row()
        };
        assert_eq!(
            run(foreign, unchanged),
            Err(Denial::Resource(resource::Denial::Forbidden))
        );
    })
    .await;
}

#[tokio::test]
async fn scope_denial_spends_the_jti_even_if_the_retry_corrects_the_scope() {
    scenario("guard-spend", false, |id| {
        let rows = [id.row()];
        let results = id.run([
            (id.owned(&mut id.guard(), &rows), |r| {
                r.scopes.requested_scopes = &["*"]
            }),
            (id.owned(&mut id.guard(), &rows), unchanged),
        ]);
        assert_eq!(
            results,
            [
                Err(Denial::Scope(scope::Denial::InvalidScope)),
                Err(Denial::Bearer(bearer::Denial::Replay))
            ]
        );
    })
    .await;
}

#[tokio::test]
async fn generation_rotation_rejects_the_old_bearer_before_spend() {
    scenario("guard-generation", false, |id| {
        let rows = [id.row()];
        let results = id.run([
            (id.owned(&mut id.guard(), &rows), |r| {
                r.bearer.binding.generation.0 += 1;
            }),
            (id.owned(&mut id.guard(), &rows), unchanged),
        ]);
        assert_eq!(
            results,
            [Err(Denial::Bearer(bearer::Denial::WrongBinding)), Ok(())]
        );
    })
    .await;
}

#[tokio::test]
async fn impersonation_is_limited_to_the_granted_member_and_live_ttl() {
    scenario("guard-impersonation", true, |id| {
        let tenant_id = id.owner.tenant_id;
        let binding = impersonation::Binding {
            grant_id: OperationId([3; 16]),
            tenant_id,
            actor: id.user.user(),
            generation: id.user.generation(),
            target: ActorId::new(id.owner.user_id + 1).unwrap(),
        };
        let member = impersonation::Target {
            tenant_id,
            user: binding.target,
            kind: impersonation::TargetKind::ActiveMember,
        };
        let mut grant = impersonation::Grant::issue(
            binding,
            impersonation::Access {
                actor_tenant_id: tenant_id,
                user: &id.user,
                admin: id.admin.as_ref().unwrap(),
                target: member,
            },
            impersonation::Request {
                ttl_secs: 60,
                ticket: "INC-42",
                reason: "Investigate delivery",
            },
            id.auth.issued_at(),
            60,
        )
        .unwrap();
        let mut run = |target, max_ttl_secs, change: fn(&mut Request<'_>)| {
            let operation = Target::Impersonate {
                grant: &mut grant,
                binding,
                status: impersonation::Status::Active,
                actor_tenant_id: tenant_id,
                target,
                max_ttl_secs,
            };
            id.run([(operation, change)])[0]
        };
        let forbidden = Err(Denial::Impersonation(impersonation::Denial::Forbidden));
        assert_eq!(run(member, 60, unchanged), Ok(()));
        assert_eq!(
            run(
                impersonation::Target {
                    user: ActorId::new(id.owner.user_id + 2).unwrap(),
                    ..member
                },
                60,
                unchanged
            ),
            forbidden
        );
        assert_eq!(run(member, 60, |r| r.grant.admin = None), forbidden);
        assert_eq!(
            run(member, 30, unchanged),
            Err(Denial::Impersonation(impersonation::Denial::InvalidTtl))
        );
    })
    .await;
}
