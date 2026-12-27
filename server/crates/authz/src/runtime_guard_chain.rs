//! Admission for sensitive, single-use bearer requests after signature verification.
//! Borrow the host's existing guards at their original lifetimes and scopes. Feed
//! revocations independently of requests, including when an earlier check denies.
//! Checks are not transactional. In particular a consumed JTI stays consumed.
//! Route permissions and transactional ownership checks remain mandatory.
#![forbid(unsafe_code)]

use crate::{
    authz_policy_version_pin_guard as policy, authz_resource_tenant_pin_guard as resource,
    authz_scope_wildcard_ban_guard as scope, authz_stepup_acr_floor_guard as step,
    bearer_token_aud_pin_guard as bearer, csrf, impersonation_grant_guard as impersonation,
    session_idle_cap_guard as idle,
};
use hyper::HeaderMap;
use sha2::{digest::CtOutput, Digest, Sha256};

/// Internal only. Do not expose the failing stage on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Csrf,
    MissingSession,
    Session(idle::Denial),
    Policy(policy::Denial),
    StepUp(step::Denial),
    Bearer(bearer::Denial),
    Scope(scope::Denial),
    Resource(resource::Denial),
    Impersonation(impersonation::Denial),
}

pub struct Session<'a> {
    pub binding: &'a idle::Binding,
    pub status: idle::SessionStatus,
    pub policy: idle::Policy,
}

/// Resolve the proof, verified issuer and complete signed claims from the
/// same admission. The session ID and JTI have distinct issuer lifetimes.
pub struct Request<'a> {
    pub headers: &'a HeaderMap,
    pub scheme: &'a str,
    pub session: Option<Session<'a>>,
    pub policy: policy::Live,
    pub bundle: policy::Bundle,
    pub step_up: step::Live<'a>,
    pub proof: step::Proof<'a>,
    pub bearer: bearer::Live,
    pub verified_issuer: &'a str,
    pub claims: &'a bearer::Claims<'a>,
    pub grant: scope::Live<'a>,
    pub scopes: scope::Request<'a>,
}

/// The route selects one operation. An unavailable lookup or grant cannot
/// downgrade an impersonation operation to ordinary access.
pub enum Target<'a> {
    Owned {
        guard: &'a mut resource::AuthzResourceTenantPinGuard,
        live: resource::Live,
        request: resource::Request<'a>,
        /// Trusted, scoped ownership rows for this batch. None on read failure.
        rows: Option<&'a [resource::Resource]>,
    },
    Impersonate {
        grant: &'a mut impersonation::Grant,
        binding: impersonation::Binding,
        status: impersonation::Status,
        actor_tenant_id: i64,
        target: impersonation::Target,
        max_ttl_secs: i64,
    },
}

pub struct AuthzRuntimeGuardChain<'g, 'config> {
    pub session: &'g mut idle::SessionIdleCapGuard,
    pub policy: &'g mut policy::AuthzPolicyVersionPinGuard,
    pub step_up: &'g mut step::AuthzStepUpAcrFloorGuard,
    pub user_floor: &'g mut step::UserFloor,
    pub bearer: &'g mut bearer::BearerTokenAudPinGuard<'config>,
    pub scope: &'g mut scope::AuthzScopeWildcardBanGuard<'config>,
}

impl AuthzRuntimeGuardChain<'_, '_> {
    /// Use trusted Unix seconds. Admission alone never renews idle time.
    pub fn evaluate(
        &mut self,
        request: Request<'_>,
        target: Target<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if !csrf::allows(request.headers, request.scheme) {
            return Err(Denial::Csrf);
        }
        let user = request.proof.user;
        let session = request.session.ok_or(Denial::MissingSession)?;
        self.session
            .check(
                session.binding,
                session.status,
                user,
                session.policy,
                idle::Activity::Passive,
                now,
            )
            .map_err(Denial::Session)?;

        // Policy generations are independent of user generations, but the
        // policy must belong to this same tenant.
        if user.domain_id() != Some(request.policy.binding.tenant_id) {
            return Err(Denial::Policy(policy::Denial::WrongBinding));
        }
        self.policy
            .check(request.policy, request.bundle, now)
            .map_err(Denial::Policy)?;

        let authorized = request.proof.authorized;
        self.step_up
            .check(request.step_up, request.proof, self.user_floor, now)
            .map_err(Denial::StepUp)?;
        // Do not combine a fresh ceremony with a different token's replay key.
        if request.claims.issued_at != authorized.issued_at()
            || CtOutput::<Sha256>::new(request.claims.jti_sha256.into())
                != CtOutput::new(Sha256::digest(authorized.token_id().as_bytes()))
        {
            return Err(Denial::Bearer(bearer::Denial::WrongBinding));
        }
        self.bearer
            .check(
                request.bearer,
                user,
                request.verified_issuer,
                request.claims,
                now,
            )
            .map_err(Denial::Bearer)?;
        self.scope
            .check(request.grant, user, request.scopes, now)
            .map_err(Denial::Scope)?;

        match target {
            Target::Owned {
                guard,
                live,
                request,
                rows,
            } => guard
                .check(live, user, &request, now, |_, _| rows)
                .map_err(Denial::Resource),
            Target::Impersonate {
                grant,
                binding,
                status,
                actor_tenant_id,
                target,
                max_ttl_secs,
            } => {
                let access = request.grant.admin.map(|admin| impersonation::Access {
                    actor_tenant_id,
                    user,
                    admin,
                    target,
                });
                grant
                    .check(binding, status, access, now, max_ttl_secs)
                    .map_err(Denial::Impersonation)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        gates::SessionState,
        principals::{AuditMeta, UserPrincipal},
        AuthContext, Authorized,
    };
    use setjoin_contracts::ids::{ActorId, Generation};

    const GEN: Generation = Generation(4);
    const ISSUER: &str = "https://issuer.example";
    const AUDIENCE: &str = "https://resource.example/api";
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

    fn run(change: impl FnOnce(&mut Request<'_>, &mut Target<'_>)) -> Result<(), Denial> {
        let actor = ActorId::new(2).unwrap();
        let user = UserPrincipal::new(
            actor,
            false,
            Some(7),
            Default::default(),
            Default::default(),
            GEN,
            None,
            AuditMeta::new("", ""),
        );
        let authorized = Authorized::from_gate(
            AuthContext {
                guest: false,
                user_id: 2,
                email: String::new(),
                mailbox_id: 5,
                domain_scope: None,
                admin: false,
                permissions: vec![],
                roles: vec![],
                auth_time: Some(100),
                actor_id: None,
                mailbox_blocked: false,
            },
            SessionState::default(),
            100,
            "session-A".into(),
            String::new(),
            "aal2".into(),
            vec!["pwd".into(), "otp".into()],
            String::new(),
        );

        let session = || idle::Binding::new(7, actor, [1; 16], GEN).unwrap();
        let pin = policy::Binding {
            tenant_id: 7,
            policy_id: 8,
            generation: Generation(3),
        };
        let step = || step::Binding::new(7, actor, authorized.token_id(), GEN).unwrap();
        let token = bearer::Binding {
            tenant_id: 7,
            user_id: 2,
            generation: GEN,
        };
        let client = scope::Binding::new(7, "client-A", GEN).unwrap();
        let owner = resource::Binding {
            tenant_id: 7,
            user_id: 2,
            generation: GEN,
        };
        let mut chain = AuthzRuntimeGuardChain {
            session: &mut idle::SessionIdleCapGuard::issue(session(), &user, SESSION, 100).unwrap(),
            policy: &mut policy::AuthzPolicyVersionPinGuard::new(pin, POLICY).unwrap(),
            step_up: &mut step::AuthzStepUpAcrFloorGuard::new(step()),
            user_floor: &mut step::UserFloor::new(&step(), STEP).unwrap(),
            bearer: &mut bearer::BearerTokenAudPinGuard::new(token, AUDIENCE, &[ISSUER], 2, BEARER)
                .unwrap(),
            scope: &mut scope::AuthzScopeWildcardBanGuard::new(&client, SCOPES).unwrap(),
        };
        let active = step::SessionStatus::ActiveDirectUser;
        let mut request = Request {
            headers: &HeaderMap::new(),
            scheme: "https",
            session: Some(Session {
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
                issued_at: 100,
                sha256: [2; 32],
            },
            step_up: step::Live {
                binding: &step(),
                status: active,
                policy: STEP,
            },
            proof: step::Proof {
                user: &user,
                authorized: &authorized,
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
                issued_at: 100,
                not_before: 100,
                expires_at: 200,
            },
            grant: scope::Live {
                binding: &client,
                evidence: scope::Evidence {
                    active: true,
                    ..Default::default()
                },
                subject: actor,
                admin: None,
                policy: SCOPES,
                granted_scopes: &["mail.read"],
            },
            scopes: scope::Request {
                binding: &client,
                requested_scopes: &["mail.read"],
            },
        };
        let mut target = Target::Owned {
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
        change(&mut request, &mut target);
        chain.evaluate(request, target, 120)
    }

    #[test]
    fn matching_live_evidence_allows_the_owned_resource() {
        assert_eq!(run(|_, _| {}), Ok(()));
    }

    #[test]
    fn missing_session_or_ownership_rows_fail_closed() {
        assert_eq!(run(|r, _| r.session = None), Err(Denial::MissingSession));
        assert_eq!(
            run(|_, target| {
                if let Target::Owned { rows, .. } = target {
                    *rows = None;
                }
            }),
            Err(Denial::Resource(resource::Denial::Forbidden))
        );
    }

    #[test]
    fn cross_tenant_row_and_stale_bearer_generation_are_denied() {
        assert_eq!(
            run(|_, target| {
                if let Target::Owned { rows, .. } = target {
                    *rows = Some(&[resource::Resource {
                        tenant_id: 8,
                        ..ROW
                    }]);
                }
            }),
            Err(Denial::Resource(resource::Denial::Forbidden))
        );
        assert_eq!(
            run(|r, _| r.bearer.binding.generation = Generation(3)),
            Err(Denial::Bearer(bearer::Denial::WrongBinding))
        );
    }

    #[test]
    fn earlier_denials_win_over_invalid_scope() {
        assert_eq!(
            run(|r, _| {
                r.session.as_mut().unwrap().status = idle::SessionStatus::Revoked;
                r.bundle.issued_at = 90;
                r.scopes.requested_scopes = &["*"];
            }),
            Err(Denial::Session(idle::Denial::Revoked))
        );
        assert_eq!(
            run(|r, _| {
                r.bundle.issued_at = 90;
                r.scopes.requested_scopes = &["*"];
            }),
            Err(Denial::Policy(policy::Denial::Stale))
        );
        assert_eq!(
            run(|r, _| r.scopes.requested_scopes = &["*"]),
            Err(Denial::Scope(scope::Denial::InvalidScope))
        );
    }

    #[test]
    fn compromised_step_up_precedes_bearer_admission() {
        assert_eq!(
            run(|r, _| {
                r.step_up.status = step::SessionStatus::Compromised;
                r.verified_issuer = "";
            }),
            Err(Denial::StepUp(step::Denial::Compromised))
        );
    }
}
