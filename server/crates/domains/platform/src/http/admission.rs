//! Platform grants, scope checks and denial audits follow gateway authentication.
use super::{segment_path, Body, RequestContext};
use hyper::{Request, Response};
use setjoin_authz::{
    principals::{AdminPermissionProof, TxFactory, UserPrincipal},
    Authorized,
};
use setjoin_http_wire::response::status_problem;
use setjoin_http_wire::response::{random_operation, request_id};

pub struct AdmittedAdmin {
    pub auth: Authorized,
    pub user: UserPrincipal,
    pub admin: AdminPermissionProof,
    pub domain_scope: i64,
    pub operation: [u8; 16],
    pub id: String,
    pub go_path: String,
}

#[derive(Clone, Copy)]
pub enum AdminScope {
    Global,
    /// The handler filters by a positive domain ID. No ID means an unfiltered request.
    Domain,
    /// Jobs and updates apply their own action-specific restrictions.
    Any,
}

impl AdminScope {
    fn require<T>(
        self,
        domain: Option<i64>,
        global: impl FnOnce() -> Option<T>,
        any: impl FnOnce() -> Option<T>,
    ) -> Option<T> {
        match (self, domain) {
            (Self::Global | Self::Domain, None) => global(),
            (Self::Domain, Some(id)) if id > 0 => any(),
            (Self::Any, _) => any(),
            _ => None,
        }
    }
}

pub async fn admit_admin(
    factory: &TxFactory,
    auth: Authorized,
    r: &Request<Body>,
    c: &RequestContext<'_>,
    required: &[&str],
    scope: AdminScope,
    mint_fail_status: u16,
) -> Result<AdmittedAdmin, Box<Response<Body>>> {
    let Some(operation) = random_operation() else {
        return Err(Box::new(status_problem(
            503,
            "service unavailable",
            c.scheme,
            "",
        )));
    };
    let id = request_id(r.headers().get("x-request-id"), operation);
    let ip = c.client_ip.to_string();
    let Ok(user_principal) = factory.mint_user_from_authorized(&auth, &ip).await else {
        return Err(Box::new(status_problem(
            mint_fail_status,
            if mint_fail_status == 503 {
                "service unavailable"
            } else {
                "database error"
            },
            c.scheme,
            &id,
        )));
    };
    let actor = auth.context();
    let go_path = segment_path(r.uri().path());
    let admin_opt = if actor.signed_admin() {
        factory.mint_admin_from_authorized(&auth, &ip).await.ok()
    } else {
        None
    };
    let Some(admin_principal) = admin_opt.filter(|a| a.allows_any(required)) else {
        let _ = crate::console_denied(
            factory,
            &user_principal,
            &go_path,
            &required.join("|"),
            operation,
        )
        .await;
        return Err(Box::new(status_problem(403, "Forbidden", c.scheme, &id)));
    };
    let domain = admin_principal.enforced_domain_scope();
    let Some(admin_proof) = scope.require(
        domain,
        || admin_principal.require_global_permission(required).ok(),
        || admin_principal.require_any_permission(required).ok(),
    ) else {
        let permissions = required.join("|");
        let detail = match domain {
            Some(domain) => format!(
                "{permissions} (domain-scoped principal; org-wide-only surface, domain={domain})"
            ),
            None if matches!(scope, AdminScope::Any) => permissions,
            None => format!("{permissions} (organization-wide grant required)"),
        };
        let _ = crate::console_denied(factory, &user_principal, &go_path, &detail, operation).await;
        return Err(Box::new(status_problem(403, "Forbidden", c.scheme, &id)));
    };
    Ok(AdmittedAdmin {
        auth,
        user: user_principal,
        admin: admin_proof,
        domain_scope: domain.unwrap_or(0),
        operation,
        id,
        go_path,
    })
}

#[cfg(test)]
mod tests {
    use super::AdminScope;

    #[test]
    fn global_admin_scope_denies_domain_and_object_confined_grants() {
        // Even a second, unrestricted assignment cannot widen an enforced domain.
        let global = AdminScope::Global;
        assert_eq!(global.require(Some(7), || Some(()), || Some(())), None);
        // OU and scope-set grants can satisfy the ordinary permission check
        // without a domain ID or a global proof for the requested permission.
        assert_eq!(global.require(None, || None, || Some(())), None);
        assert_eq!(global.require(None, || Some(()), || None), Some(()));
    }

    #[test]
    fn domain_admin_scope_requires_a_filter_or_global_permission() {
        let scoped = |domain| AdminScope::Domain.require(domain, || None, || Some(()));
        assert_eq!(scoped(Some(7)), Some(()));
        assert_eq!(scoped(None), None);
        assert_eq!(scoped(Some(0)), None);
        assert_eq!(scoped(Some(-1)), None);
        assert_eq!(
            AdminScope::Domain.require(None, || Some(()), || None),
            Some(())
        );
    }
}
