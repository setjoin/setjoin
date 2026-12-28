//! Preflight one tenant-bound admin operation using fresh principals from the same request.
//! The writer must still take `admin_authority_fence()` before row locks and recheck live
//! permission, reach, approval and target ownership in the committing transaction.
#![forbid(unsafe_code)]

use crate::{problems, Body, RequestContext};
use hyper::Response;
use setjoin_admin_identity::roles;
use setjoin_authz::{
    principals::{AdminPrincipal, UserPrincipal},
    AuthContext,
};
use setjoin_contracts::ids::{ActorId, Generation};
use std::{collections::BTreeSet, fmt};

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Target {
    pub tenant_id: i64,
    pub target_id: i64,
    pub owner_id: i64,
    pub generation: Generation,
}

impl fmt::Debug for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Target([redacted])")
    }
}

/// The route selects the exact permission required for the operation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Request<'a> {
    pub target: Target,
    pub capability: &'a str,
}

impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Request([redacted])")
    }
}

/// Independently verified server approval for this actor and this exact operation.
#[derive(Clone, Copy)]
pub struct Approval<'a> {
    pub actor_id: ActorId,
    pub actor_generation: Generation,
    pub request: Request<'a>,
}

impl fmt::Debug for Approval<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Approval([redacted])")
    }
}

/// No distinction between missing, inaccessible and stale authority or targets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

impl Denied {
    /// Use the server request ID. Never reflect a target path or lookup diagnostics.
    pub fn response(self, context: &RequestContext, request_id: &str) -> Response<Body> {
        problems::problem(403, "Forbidden", "/admin", context, request_id)
    }
}

/// Supply the stored target and current approval independently of the request. Use
/// `None` for a failed lookup, incomplete evidence or an expired or revoked approval.
/// Success applies only to this request and grants no reusable worker authority.
pub fn authorize(
    session: &AuthContext,
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    request: Request<'_>,
    stored: Option<Target>,
    approved: Option<Approval<'_>>,
) -> Result<(), Denied> {
    let authority = Authority {
        session_actor: session.user_id(),
        direct_admin: session.signed_admin()
            && !session.is_guest()
            && session.actor_id().is_none()
            && !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        tenant: user.domain_id(),
        enforced_scope: admin.enforced_domain_scope(),
        role_ids: admin.role_group_ids(),
        unconfined: admin.is_unconfined(),
        global_permissions: admin.global_permissions(),
    };
    authority.check(request, stored, approved, |key| {
        admin.require_permission(key).is_ok()
    })
}

// Keep this projection private. Only authz can supply the principals and mint the
// permission proof, including the global-only and separation-of-duties checks.
struct Authority<'a> {
    session_actor: i64,
    direct_admin: bool,
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    tenant: Option<i64>,
    enforced_scope: Option<i64>,
    role_ids: &'a [i64],
    unconfined: bool,
    global_permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn check(
        &self,
        request: Request<'_>,
        stored: Option<Target>,
        approved: Option<Approval<'_>>,
        require_permission: impl FnOnce(&str) -> bool,
    ) -> Result<(), Denied> {
        let target = stored.ok_or(Denied)?;
        let approval = approved.ok_or(Denied)?;
        if !self.direct_admin
            || self.session_actor != self.user.0.get()
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.user != (approval.actor_id, approval.actor_generation)
            || target.tenant_id <= 0
            || self.tenant != Some(target.tenant_id)
            || self.enforced_scope.is_some_and(|id| id != target.tenant_id)
            || target.target_id <= 0
            || target.owner_id <= 0
            || target.generation == Generation(0)
            || target != request.target
            || approval.request != request
        {
            return Err(Denied);
        }

        // The permission union and unconfined flag can come from different roles.
        // Only a single domain role or this exact unrestricted grant proves reach.
        let key = request.capability;
        let single_domain = self.enforced_scope.is_some() && self.role_ids.len() == 1;
        if self.role_ids.is_empty()
            || self.role_ids.iter().any(|&id| id <= 0)
            || !self.unconfined
            || !roles::is_known(key)
            || (!single_domain && !self.global_permissions.contains(key))
            || !require_permission(key)
        {
            return Err(Denied);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::problems::response_projection::{assert_problem, context, REQUEST_ID};

    const TARGET: Target = Target {
        tenant_id: 17,
        target_id: 43,
        owner_id: 29,
        generation: Generation(5),
    };
    const READ: Request<'static> = Request {
        target: TARGET,
        capability: "users.read",
    };

    fn approval() -> Approval<'static> {
        Approval {
            actor_id: ActorId::new(11).unwrap(),
            actor_generation: Generation(3),
            request: READ,
        }
    }

    fn authority(globals: &BTreeSet<String>) -> Authority<'_> {
        let actor = (ActorId::new(11).unwrap(), Generation(3));
        Authority {
            session_actor: 11,
            direct_admin: true,
            user: actor,
            admin: actor,
            tenant: Some(17),
            enforced_scope: Some(17),
            role_ids: &[71],
            unconfined: true,
            global_permissions: globals,
        }
    }

    fn read(auth: &Authority<'_>) -> Result<(), Denied> {
        auth.check(READ, Some(TARGET), Some(approval()), |key| {
            key == "users.read"
        })
    }

    #[test]
    fn direct_single_domain_role_allows_the_exact_approved_operation() {
        let globals = BTreeSet::new();
        let auth = authority(&globals);
        assert_eq!(read(&auth), Ok(()));
        assert_eq!(
            auth.check(READ, None, Some(approval()), |_| true),
            Err(Denied)
        );
        assert_eq!(auth.check(READ, Some(TARGET), None, |_| true), Err(Denied));
        assert_eq!(
            auth.check(READ, Some(TARGET), Some(approval()), |_| false),
            Err(Denied)
        );
    }

    #[test]
    fn missing_indirect_or_mismatched_actors_fail_closed() {
        let globals = BTreeSet::new();
        let mut auth = authority(&globals);
        for id in [i64::MIN, -1, 0, 12] {
            auth.session_actor = id;
            assert_eq!(read(&auth), Err(Denied));
        }
        auth.session_actor = 11;
        auth.direct_admin = false;
        assert_eq!(read(&auth), Err(Denied));
        auth.direct_admin = true;
        auth.admin.0 = ActorId::new(12).unwrap();
        assert_eq!(read(&auth), Err(Denied));
        auth.admin = auth.user;
        auth.admin.1 = Generation(4);
        assert_eq!(read(&auth), Err(Denied));
    }

    #[test]
    fn approval_cannot_move_to_another_actor_or_session_generation() {
        let globals = BTreeSet::new();
        let mut auth = authority(&globals);
        let mut other = approval();
        other.actor_id = ActorId::new(12).unwrap();
        assert_eq!(
            auth.check(READ, Some(TARGET), Some(other), |_| true),
            Err(Denied)
        );
        for generation in [Generation(0), Generation(2), Generation(4)] {
            auth.user.1 = generation;
            auth.admin.1 = generation;
            assert_eq!(read(&auth), Err(Denied));
        }
        let zero = Approval {
            actor_generation: Generation(0),
            ..approval()
        };
        auth.user.1 = Generation(0);
        auth.admin.1 = Generation(0);
        assert_eq!(
            auth.check(READ, Some(TARGET), Some(zero), |_| true),
            Err(Denied)
        );
    }

    #[test]
    fn even_global_permission_cannot_replace_tenant_or_override_enforced_scope() {
        let globals = BTreeSet::from([String::from("users.read")]);
        let mut auth = authority(&globals);
        auth.enforced_scope = None;
        assert_eq!(read(&auth), Ok(()));
        for tenant in [None, Some(-1), Some(0), Some(18)] {
            auth.tenant = tenant;
            assert_eq!(read(&auth), Err(Denied));
        }
        auth.tenant = Some(17);
        for scope in [-1, 0, 18] {
            auth.enforced_scope = Some(scope);
            assert_eq!(read(&auth), Err(Denied));
        }
    }

    #[test]
    fn matching_invalid_ids_fail_and_positive_boundaries_are_lossless() {
        let globals = BTreeSet::new();
        for id in [i64::MIN, -1, 0, 1, i64::MAX] {
            let expected = if id > 0 { Ok(()) } else { Err(Denied) };
            for target in [
                Target {
                    tenant_id: id,
                    ..TARGET
                },
                Target {
                    owner_id: id,
                    ..TARGET
                },
                Target {
                    target_id: id,
                    ..TARGET
                },
            ] {
                let mut auth = authority(&globals);
                auth.tenant = Some(target.tenant_id);
                auth.enforced_scope = auth.tenant;
                let request = Request { target, ..READ };
                let approved = Approval {
                    request,
                    ..approval()
                };
                assert_eq!(
                    auth.check(request, Some(target), Some(approved), |_| true),
                    expected
                );
            }
            let ids = [id];
            let mut auth = authority(&globals);
            auth.role_ids = &ids;
            assert_eq!(read(&auth), expected);
        }
    }

    #[test]
    fn stored_target_and_approval_must_each_match_the_entire_request() {
        let globals = BTreeSet::new();
        let auth = authority(&globals);
        for changed in [
            Target {
                tenant_id: 18,
                ..TARGET
            },
            Target {
                owner_id: 30,
                ..TARGET
            },
            Target {
                target_id: 44,
                ..TARGET
            },
            Target {
                generation: Generation(6),
                ..TARGET
            },
        ] {
            let request = Request {
                target: changed,
                ..READ
            };
            let other = Approval {
                request,
                ..approval()
            };
            assert_eq!(
                auth.check(READ, Some(changed), Some(approval()), |_| true),
                Err(Denied)
            );
            assert_eq!(
                auth.check(READ, Some(TARGET), Some(other), |_| true),
                Err(Denied)
            );
            assert_eq!(
                auth.check(request, Some(TARGET), Some(other), |_| true),
                Err(Denied)
            );
        }
    }

    #[test]
    fn target_generation_is_positive_and_independent_of_session_generation() {
        let globals = BTreeSet::new();
        let auth = authority(&globals);
        for generation in [Generation(0), Generation(1), Generation(u64::MAX)] {
            let target = Target {
                generation,
                ..TARGET
            };
            let request = Request { target, ..READ };
            let approved = Approval {
                request,
                ..approval()
            };
            let result = auth.check(request, Some(target), Some(approved), |_| true);
            assert_eq!(result.is_ok(), generation != Generation(0));
        }
    }

    #[test]
    fn mixed_roles_cannot_borrow_an_unrelated_global_grant() {
        let unrelated = BTreeSet::from([String::from("users.create")]);
        let exact = BTreeSet::from([String::from("users.read")]);
        let mut auth = authority(&unrelated);
        auth.role_ids = &[71, 72];
        assert_eq!(read(&auth), Err(Denied));
        auth.enforced_scope = None;
        assert_eq!(read(&auth), Err(Denied));
        auth.role_ids = &[71];
        assert_eq!(read(&auth), Err(Denied));
        auth.global_permissions = &exact;
        auth.role_ids = &[71, 72];
        assert_eq!(read(&auth), Ok(()));
        auth.enforced_scope = Some(17);
        assert_eq!(read(&auth), Ok(()));
        auth.enforced_scope = Some(18);
        assert_eq!(read(&auth), Err(Denied));
    }

    #[test]
    fn empty_invalid_or_object_confined_grants_fail_closed() {
        let globals = BTreeSet::from([String::from("users.read")]);
        let mut auth = authority(&globals);
        auth.role_ids = &[];
        assert_eq!(read(&auth), Err(Denied));
        auth.role_ids = &[71, 0];
        assert_eq!(read(&auth), Err(Denied));
        auth.role_ids = &[71];
        auth.unconfined = false;
        assert_eq!(read(&auth), Err(Denied));
    }

    #[test]
    fn write_requires_both_exact_approval_and_live_write_permission() {
        let globals = BTreeSet::new();
        let auth = authority(&globals);
        let write = Request {
            capability: "users.delete",
            ..READ
        };
        let approved = Approval {
            request: write,
            ..approval()
        };
        assert_eq!(
            auth.check(write, Some(TARGET), Some(approval()), |_| true),
            Err(Denied)
        );
        let check = |held: &str| auth.check(write, Some(TARGET), Some(approved), |key| key == held);
        assert_eq!(check("users.read"), Err(Denied));
        assert_eq!(check("users.delete"), Ok(()));
    }

    #[test]
    fn unknown_keys_never_grant_even_if_approved_and_held() {
        let globals = BTreeSet::new();
        let auth = authority(&globals);
        for capability in [
            "",
            "*",
            "users.*",
            "Users.read",
            "users.read ",
            "users.unknown",
        ] {
            let request = Request { capability, ..READ };
            let approved = Approval {
                request,
                ..approval()
            };
            assert_eq!(
                auth.check(request, Some(TARGET), Some(approved), |_| true),
                Err(Denied)
            );
        }
    }

    #[tokio::test]
    async fn diagnostics_and_problem_payload_omit_request_and_authority() {
        let globals = BTreeSet::new();
        let auth = authority(&globals);
        let request = Request {
            capability: "sensitive-input",
            ..READ
        };
        let approved = Approval {
            request,
            ..approval()
        };
        assert_eq!(format!("{TARGET:?}"), "Target([redacted])");
        assert_eq!(format!("{request:#?}"), "Request([redacted])");
        assert_eq!(format!("{approved:?}"), "Approval([redacted])");
        let denied = auth
            .check(request, Some(TARGET), Some(approved), |_| true)
            .unwrap_err();
        assert_eq!(format!("{denied:?}"), "Denied");
        assert_problem(
            denied.response(&context(), REQUEST_ID),
            403,
            "Forbidden",
            "/admin",
            Some("en"),
            serde_json::json!({}),
        )
        .await;
    }
}
