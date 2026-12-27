//! HTTP checks shared by the mounted JMAP route and resolved single-use operations.
#![forbid(unsafe_code)]

use crate::admission_guard_chain::{observe_terminal, AdmissionGuardChain, Denial};
use hyper::{
    header::{HeaderValue, AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE},
    HeaderMap, Method, Response, StatusCode,
};
use setjoin_authz::{
    authz_policy_version_pin_guard as policy, authz_resource_tenant_pin_guard as resource,
    authz_scope_wildcard_ban_guard as scope, authz_stepup_acr_floor_guard as step,
    bearer_token_aud_pin_guard as bearer, impersonation_grant_guard as impersonation,
    runtime_guard_chain::{self as authz, Target},
    session_idle_cap_guard as idle,
};
use setjoin_http_wire::response::{self, Body};
use setjoin_jmap::{
    blob_upload_rate_guard as upload, email_import_mime_cap_guard as mime,
    email_set_batch_cap_guard as set, jmap_mailbox_set_acl_guard as acl,
    mailbox_import_quota_guard as quota, mailbox_set_acl_guard as folders,
    runtime_guard_chain::{self as jmap, Admission, Operation},
};

/// Pass the mount-relative URI path without the query. The original header map
/// and listener-resolved scheme travel in `request` to both CSRF checks. Its
/// proof and claims must already be verified against this exact bearer.
///
/// Keep delivering revocations independently of HTTP traffic. A refused request
/// must never fall back to another credential or operation. Retain a successful
/// upload permit through completion or cancellation.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_jmap_http_request<'op>(
    chain: &mut AdmissionGuardChain<'_, '_, '_>,
    method: &Method,
    path: &str,
    request: authz::Request<'_>,
    target: Target<'_>,
    current: Option<acl::Binding>,
    operation: Operation<'op>,
    now: i64,
) -> Result<Admission<'op>, Box<Response<Body>>> {
    dispatch_http(
        method,
        path,
        request.headers,
        request.scheme,
        current,
        operation,
        |operation| chain.evaluate(request, target, current, operation, now),
    )
}

fn dispatch_http<'op>(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    scheme: &str,
    current: Option<acl::Binding>,
    mut operation: Operation<'op>,
    evaluate: impl FnOnce(Operation<'op>) -> Result<Admission<'op>, Denial>,
) -> Result<Admission<'op>, Box<Response<Body>>> {
    let upload = match &operation {
        Operation::Upload { request, .. } => Some(request),
        Operation::EmailQuery { .. }
        | Operation::EmailSet { .. }
        | Operation::MailboxSet { .. }
        | Operation::EmailImport { .. } => None,
    };
    if let Err(status) = check_http(method, path, headers, upload) {
        observe_terminal(&mut operation, current);
        return Err(refusal(status, scheme));
    }
    http_decision(evaluate(operation), scheme)
}

fn http_decision<'op>(
    decision: Result<Admission<'op>, Denial>,
    scheme: &str,
) -> Result<Admission<'op>, Box<Response<Body>>> {
    decision.map_err(|denial| refusal(status_for(denial), scheme))
}

// The gateway has already authenticated the session, including cookie sessions.
// Never reinterpret an ambiguous header as a different credential.
pub(super) fn check_session_http(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> Result<(), StatusCode> {
    use setjoin_jmap::http::{discovery, matches_command};
    if !(matches_command(method, path)
        || (path != "/.well-known/jmap" && discovery::matches(method, path)))
        || (path.starts_with("/jmap/upload/")
            && headers.get_all(CONTENT_TYPE).iter().nth(1).is_some())
    {
        return Err(StatusCode::FORBIDDEN);
    }
    check_headers(headers, true)
}

// Reject a mismatched dispatch before consuming a single-use bearer or charging
// an upload. The server-enforced byte bound never comes from Content-Length.
fn check_http(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    upload: Option<&upload::Upload<'_>>,
) -> Result<(), StatusCode> {
    if method != Method::POST {
        return Err(StatusCode::FORBIDDEN);
    }
    if let Some(upload) = upload {
        let account = path
            .strip_prefix("/jmap/upload/")
            .and_then(|raw| setjoin_http_wire::query::path_text(raw).parse::<i64>().ok());
        let mut types = headers.get_all(CONTENT_TYPE).iter();
        if account != Some(upload.account_id.get())
            || types.next().map(HeaderValue::as_bytes) != upload.media_type.map(str::as_bytes)
            || types.next().is_some()
        {
            return Err(StatusCode::FORBIDDEN);
        }
    } else if path != "/jmap" {
        return Err(StatusCode::FORBIDDEN);
    }

    check_headers(headers, false)
}

pub(super) fn check_headers(headers: &HeaderMap, allow_cookie: bool) -> Result<(), StatusCode> {
    // Both CSRF checks read the first value. Refuse conflicting provenance
    // before a proxy and the application can choose different values.
    for name in ["host", "origin", "referer", "sec-fetch-site"] {
        if headers.get_all(name).iter().nth(1).is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    if allow_cookie && !headers.contains_key(AUTHORIZATION) {
        return setjoin_authz::token::extract(headers)
            .map(|_| ())
            .ok_or(StatusCode::UNAUTHORIZED);
    }
    let mut credentials = headers.get_all(AUTHORIZATION).iter();
    let token = credentials
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    if credentials.next().is_some()
        || token.is_none_or(|s| s.is_empty() || s.contains([',', ' ', '\t']))
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

fn status_for(denial: Denial) -> StatusCode {
    use authz::Denial as A;
    use jmap::Denial as J;
    match denial {
        Denial::Authz(A::Session(idle::Denial::InvalidClock | idle::Denial::InvalidPolicy))
        | Denial::Authz(A::Bearer(bearer::Denial::Capacity | bearer::Denial::InvalidPolicy))
        | Denial::Authz(A::StepUp(step::Denial::Capacity | step::Denial::InvalidPolicy))
        | Denial::Authz(A::Scope(
            scope::Denial::Capacity | scope::Denial::InvalidPolicy | scope::Denial::InvalidTime,
        ))
        | Denial::Authz(A::Resource(
            resource::Denial::InvalidPolicy | resource::Denial::InvalidTime,
        ))
        | Denial::Authz(A::Impersonation(impersonation::Denial::InvalidClock))
        | Denial::Authz(A::Policy(
            policy::Denial::Stale
            | policy::Denial::InvalidClock
            | policy::Denial::InvalidPolicy
            | policy::Denial::InvalidBundle,
        ))
        | Denial::Jmap(J::MissingBinding)
        | Denial::Jmap(J::EmailSet(set::Denial::InvalidPolicy))
        | Denial::Jmap(J::MailboxSet(
            acl::Denial::Capacity | acl::Denial::InvalidPolicy | acl::Denial::InvalidClock,
        ))
        | Denial::Jmap(J::Folder(folders::Denial::Capacity | folders::Denial::InvalidPolicy))
        | Denial::Jmap(J::Mime(
            mime::Denial::Capacity | mime::Denial::InvalidPolicy | mime::Denial::InvalidClock,
        ))
        | Denial::Jmap(J::Quota(
            quota::Denial::Capacity | quota::Denial::InvalidPolicy | quota::Denial::InvalidTime,
        ))
        | Denial::Jmap(J::Upload(
            upload::Denial::Capacity | upload::Denial::InvalidPolicy | upload::Denial::InvalidTime,
        )) => StatusCode::SERVICE_UNAVAILABLE,
        Denial::Authz(A::MissingSession | A::Session(_) | A::Bearer(_)) => StatusCode::UNAUTHORIZED,
        Denial::Jmap(J::Upload(upload::Denial::ConcurrentLimit | upload::Denial::ByteLimit))
        | Denial::Jmap(J::Quota(quota::Denial::MailboxQuota | quota::Denial::TenantQuota)) => {
            StatusCode::TOO_MANY_REQUESTS
        }
        // Query Unavailable also covers a foreign selector. Keep it identical
        // to all other authority, protection and argument failures.
        Denial::WrongTarget | Denial::Authz(_) | Denial::Jmap(_) => StatusCode::FORBIDDEN,
    }
}

fn refusal(status: StatusCode, scheme: &str) -> Box<Response<Body>> {
    // Generate the correlation ID locally so even a valid client-supplied ID
    // cannot reflect credentials or diagnostics in the response headers.
    let id = response::request_id(None, response::random_operation().unwrap_or_default());
    let mut reply = response::status_problem(status.as_u16(), "request denied", scheme, &id);
    if status == StatusCode::UNAUTHORIZED {
        reply
            .headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    Box::new(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use authz::Denial as A;
    use http_body_util::BodyExt;
    use jmap::Denial as J;
    use serde_json::json;
    use setjoin_contracts::{
        error::ContractError,
        ids::{ActorId, Generation, MailboxId},
    };
    use setjoin_jmap::email_query_budget_guard as query;

    fn headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer example"));
        headers.insert("host", HeaderValue::from_static("mail.example.com"));
        headers
    }

    #[test]
    fn malformed_http_latches_terminal_status_without_spending_bearer_or_quota() {
        let binding = acl::Binding {
            tenant_id: 7,
            user_id: ActorId::new(2).unwrap(),
            account_id: MailboxId::new(5).unwrap(),
            generation: Generation(4),
        };
        let active = acl::Status {
            writable: true,
            revoked: false,
            legal_hold: false,
        };
        let mut ambiguous = headers();
        ambiguous.append(AUTHORIZATION, HeaderValue::from_static("Bearer other"));
        for (status, denial) in [
            (
                acl::Status {
                    revoked: true,
                    ..active
                },
                acl::Denial::Revoked,
            ),
            (
                acl::Status {
                    legal_hold: true,
                    ..active
                },
                acl::Denial::LegalHold,
            ),
        ] {
            let mut guard = acl::MailboxSetAclGuard::new(binding).unwrap();
            assert_eq!(guard.observe(binding, active), Ok(()));
            let operation = Operation::MailboxSet {
                principals: None,
                guard: &mut guard,
                status,
                snapshot: None,
                request: acl::Request {
                    account_id: binding.account_id,
                    changes: &[],
                },
            };
            let reply = dispatch_http(
                &Method::POST,
                "/jmap",
                &ambiguous,
                "https",
                Some(binding),
                operation,
                |_| panic!("HTTP refusal must precede bearer consumption and quota reservation"),
            )
            .err()
            .unwrap();
            assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(guard.observe(binding, active), Err(denial));
        }
    }

    #[test]
    fn member_preflight_accepts_exact_sibling_routes() {
        let headers = headers();
        for path in [
            "/jmap",
            "/jmap/upload/5",
            "/api/mail/attachment-transfer-token",
            "/api/messages/9/undo",
            "/api/messages/9/recall",
            "/api/messages/9/focus",
            "/api/messages/9/unsubscribe",
        ] {
            assert_eq!(check_session_http(&Method::POST, path, &headers), Ok(()));
            assert!(check_session_http(&Method::GET, path, &headers).is_err());
        }
        for path in [
            "/jmap/download/5/blob/name",
            "/api/messages/9/download",
            "/api/messages/9/attachments.zip",
        ] {
            for method in [Method::GET, Method::HEAD] {
                assert_eq!(check_session_http(&method, path, &headers), Ok(()));
            }
            assert!(check_session_http(&Method::POST, path, &headers).is_err());
        }
    }

    #[test]
    fn command_requires_the_exact_post_route() {
        let headers = headers();
        let check = |method: &Method, path: &str| check_http(method, path, &headers, None);
        assert_eq!(check(&Method::POST, "/jmap"), Ok(()));
        for method in [Method::GET, Method::HEAD, Method::PUT, Method::DELETE] {
            assert_eq!(check(&method, "/jmap"), Err(StatusCode::FORBIDDEN));
        }
        for path in [
            "/jmap/",
            "/jmap?accountId=5",
            "/jmap/ws",
            "/jmap/upload/5",
            "/jmap/download/5/1/name",
            "/.well-known/jmap",
            "/api/jmap",
        ] {
            assert_eq!(check(&Method::POST, path), Err(StatusCode::FORBIDDEN));
        }
    }

    #[test]
    fn duplicate_csrf_inputs_cannot_hide_behind_the_first_value() {
        for (name, first, second) in [
            ("host", "mail.example.com", "other.example.com"),
            (
                "origin",
                "https://mail.example.com",
                "https://other.example.com",
            ),
            (
                "referer",
                "https://mail.example.com",
                "https://other.example.com",
            ),
            ("sec-fetch-site", "same-origin", "cross-site"),
        ] {
            let mut headers = headers();
            headers.insert(name, HeaderValue::from_static(first));
            assert!(check_http(&Method::POST, "/jmap", &headers, None).is_ok());
            headers.append(name, HeaderValue::from_static(second));
            assert_eq!(
                check_http(&Method::POST, "/jmap", &headers, None),
                Err(StatusCode::FORBIDDEN)
            );
        }
    }

    #[test]
    fn no_cookie_fallback_or_ambiguous_bearer() {
        let check = |headers: &HeaderMap| {
            assert_eq!(
                check_http(&Method::POST, "/jmap", headers, None),
                Err(StatusCode::UNAUTHORIZED)
            );
        };
        let mut map = HeaderMap::new();
        check(&map);
        map.insert("cookie", HeaderValue::from_static("session=example"));
        check(&map);
        for value in [
            "Basic example",
            "Bearer ",
            "Bearer  example",
            "Bearer example,other",
            "Bearer example\tother",
        ] {
            map.insert(AUTHORIZATION, HeaderValue::from_static(value));
            check(&map);
        }
        map.insert(
            AUTHORIZATION,
            HeaderValue::from_bytes(b"Bearer \xff").unwrap(),
        );
        check(&map);
        let mut duplicate = headers();
        duplicate.append(AUTHORIZATION, HeaderValue::from_static("Bearer other"));
        check(&duplicate);
    }

    #[test]
    fn upload_binds_the_decoded_account_and_the_original_media_type() {
        let mut headers = headers();
        let mut upload = upload::Upload {
            account_id: MailboxId::new(5).unwrap(),
            bytes: 1024,
            media_type: None,
        };
        let check = |path: &str, headers: &HeaderMap, upload: &upload::Upload<'_>| {
            check_http(&Method::POST, path, headers, Some(upload))
        };
        let path = "/jmap/upload/5";
        assert_eq!(check(path, &headers, &upload), Ok(()));
        assert_eq!(check("/jmap/upload/%35", &headers, &upload), Ok(()));
        for invalid in [
            "/jmap",
            "/jmap/upload/",
            "/jmap/upload/6",
            "/jmap/upload/5/extra",
            "/jmap/upload/5%2F",
            "/jmap/upload/%2535",
            "/jmap/upload/9223372036854775808",
        ] {
            assert_eq!(
                check(invalid, &headers, &upload),
                Err(StatusCode::FORBIDDEN)
            );
        }
        upload.media_type = Some("text/plain");
        assert_eq!(check(path, &headers, &upload), Err(StatusCode::FORBIDDEN));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
        assert_eq!(check(path, &headers, &upload), Err(StatusCode::FORBIDDEN));
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert_eq!(check(path, &headers, &upload), Ok(()));
        headers.append(CONTENT_TYPE, HeaderValue::from_static("text/html"));
        assert_eq!(check(path, &headers, &upload), Err(StatusCode::FORBIDDEN));
    }

    // The host cannot mint sealed principals. Exercise the
    // decision boundary with the domain's query validator and denial types.
    #[test]
    fn allowed_query_preserves_the_guarded_page() {
        let args = json!({"accountId":"5", "limit":7, "position":2});
        let access = query::ReadableAccount {
            tenant_id: 7,
            account_id: 5,
            readable_mailbox_ids: &[11],
        };
        let decision = query::validate(7, Some(access), &args)
            .map(Admission::Query)
            .map_err(|error| Denial::Jmap(J::Query(error)));
        assert!(matches!(
            http_decision(decision, "https"),
            Ok(Admission::Query(query::Page {
                limit: 7,
                position: 2
            }))
        ));
    }

    async fn assert_refusals(status: StatusCode, denials: &[Denial]) {
        let mut expected = HeaderMap::new();
        response::security_headers(&mut expected, "https");
        expected.insert("cache-control", HeaderValue::from_static("no-store"));
        expected.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        if status == StatusCode::UNAUTHORIZED {
            expected.insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        let problem = json!({
            "type": "about:blank",
            "title": status.canonical_reason().unwrap(),
            "status": status.as_u16(),
            "detail": "request denied",
            "instance": ""
        });
        for &denial in denials {
            let reply = http_decision(Err(denial), "https").err().unwrap();
            let (mut parts, body) = reply.into_parts();
            assert_eq!(parts.status, status, "{denial:?}");
            let id = parts.headers.remove("x-request-id").unwrap();
            assert_eq!(id.as_bytes().len(), 36);
            assert_eq!(parts.headers, expected);
            let bytes = body.collect().await.unwrap().to_bytes();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
                problem
            );
        }
    }

    #[tokio::test]
    async fn missing_expired_revoked_and_replayed_credentials_share_one_challenge() {
        assert_refusals(
            StatusCode::UNAUTHORIZED,
            &[
                Denial::Authz(A::MissingSession),
                Denial::Authz(A::Session(idle::Denial::Revoked)),
                Denial::Authz(A::Session(idle::Denial::Expired)),
                Denial::Authz(A::Bearer(bearer::Denial::Expired)),
                Denial::Authz(A::Bearer(bearer::Denial::InvalidToken)),
                Denial::Authz(A::Bearer(bearer::Denial::Replay)),
            ],
        )
        .await;
    }

    #[tokio::test]
    async fn forbidden_hides_authority_target_and_operation_diagnostics() {
        assert_refusals(
            StatusCode::FORBIDDEN,
            &[
                Denial::Authz(A::Csrf),
                Denial::Authz(A::StepUp(step::Denial::InsufficientAssurance)),
                Denial::Authz(A::Policy(policy::Denial::Compromised)),
                Denial::Authz(A::Scope(scope::Denial::ScopeEscalation)),
                Denial::Authz(A::Resource(resource::Denial::Forbidden)),
                Denial::Authz(A::Impersonation(impersonation::Denial::Expired)),
                Denial::WrongTarget,
                Denial::Jmap(J::Csrf),
                Denial::Jmap(J::WrongBinding),
                Denial::Jmap(J::Authority(ContractError::ActorMismatch)),
                Denial::Jmap(J::Query(query::QueryError::Unavailable)),
                Denial::Jmap(J::Query(query::QueryError::InvalidLimit)),
                Denial::Jmap(J::EmailSet(set::Denial::Protected)),
                Denial::Jmap(J::MailboxSet(acl::Denial::Revoked)),
                Denial::Jmap(J::Folder(folders::Denial::ProtectedRole)),
                Denial::Jmap(J::Mime(mime::Denial::LegalHold)),
                Denial::Jmap(J::Quota(quota::Denial::Fenced(quota::Fence::Held))),
                Denial::Jmap(J::Upload(upload::Denial::Suspended)),
            ],
        )
        .await;
    }

    #[tokio::test]
    async fn exhausted_budgets_do_not_disclose_the_limit_or_owner() {
        assert_refusals(
            StatusCode::TOO_MANY_REQUESTS,
            &[
                Denial::Jmap(J::Upload(upload::Denial::ConcurrentLimit)),
                Denial::Jmap(J::Upload(upload::Denial::ByteLimit)),
                Denial::Jmap(J::Quota(quota::Denial::MailboxQuota)),
                Denial::Jmap(J::Quota(quota::Denial::TenantQuota)),
            ],
        )
        .await;
    }

    #[tokio::test]
    async fn missing_state_and_internal_capacity_are_service_failures() {
        assert_refusals(
            StatusCode::SERVICE_UNAVAILABLE,
            &[
                Denial::Authz(A::Policy(policy::Denial::Stale)),
                Denial::Authz(A::Session(idle::Denial::InvalidClock)),
                Denial::Authz(A::Bearer(bearer::Denial::Capacity)),
                Denial::Authz(A::StepUp(step::Denial::Capacity)),
                Denial::Authz(A::Scope(scope::Denial::Capacity)),
                Denial::Authz(A::Resource(resource::Denial::InvalidPolicy)),
                Denial::Authz(A::Impersonation(impersonation::Denial::InvalidClock)),
                Denial::Jmap(J::MissingBinding),
                Denial::Jmap(J::EmailSet(set::Denial::InvalidPolicy)),
                Denial::Jmap(J::MailboxSet(acl::Denial::Capacity)),
                Denial::Jmap(J::Folder(folders::Denial::Capacity)),
                Denial::Jmap(J::Mime(mime::Denial::Capacity)),
                Denial::Jmap(J::Quota(quota::Denial::Capacity)),
                Denial::Jmap(J::Upload(upload::Denial::Capacity)),
                Denial::Jmap(J::Upload(upload::Denial::InvalidTime)),
                Denial::Jmap(J::Quota(quota::Denial::InvalidTime)),
            ],
        )
        .await;
    }
}
