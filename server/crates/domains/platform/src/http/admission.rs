//! Platform grants, scope checks and denial audits follow gateway authentication.
use setjoin_http_wire::response::status_problem;
use super::{segment_path, Body, RequestContext};
use hyper::{Request, Response};
use setjoin_authz::{
    principals::{AdminPermissionProof, TxFactory, UserPrincipal},
    Authorized,
};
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

pub async fn admit_admin(
    factory: &TxFactory,
    auth: Authorized,
    r: &Request<Body>,
    c: &RequestContext<'_>,
    required: &[&str],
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
    let domain_scope = admin_principal.enforced_domain_scope().unwrap_or(0);
    if admin_principal.refused_for_scope(required) {
        let suffix =
            format!("domain-scoped principal; org-wide-only surface, domain={domain_scope}");
        let detail = format!("{} ({suffix})", required.join("|"));
        let _ = crate::console_denied(factory, &user_principal, &go_path, &detail, operation).await;
        return Err(Box::new(status_problem(403, "Forbidden", c.scheme, &id)));
    }
    let Ok(admin_proof) = admin_principal.require_any_permission(required) else {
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
    Ok(AdmittedAdmin {
        auth,
        user: user_principal,
        admin: admin_proof,
        domain_scope,
        operation,
        id,
        go_path,
    })
}
