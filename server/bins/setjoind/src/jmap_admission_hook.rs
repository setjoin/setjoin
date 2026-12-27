//! HTTP preflight for one resolved JMAP operation on a verified single-use bearer.
#![forbid(unsafe_code)]

use crate::admission_guard_chain::{AdmissionGuardChain, Denial};
use hyper::{HeaderMap, Response};
use setjoin_authz::runtime_guard_chain::{Request, Target};
use setjoin_jmap::{
    http::{random, reply},
    jmap_mailbox_set_acl_guard::Binding,
    runtime_guard_chain::{Admission, Operation},
    Body,
};

/// Supply live server evidence and the executor's independent binding. Keep the
/// guards across requests and serialize admission and use with revocation.
/// Dispatch only the admitted operation. Keep an upload permit until the body
/// finishes or is cancelled. Return the boxed refusal immediately without
/// retrying, falling back to another route, or restoring a spent bearer.
pub fn preflight<'op>(
    chain: &mut AdmissionGuardChain<'_, '_, '_>,
    request: Request<'_>,
    target: Target<'_>,
    current: Option<Binding>,
    operation: Operation<'op>,
    now: i64,
) -> Result<Admission<'op>, Box<Response<Body>>> {
    let (headers, scheme) = (request.headers, request.scheme);
    let impersonating = matches!(target, Target::Impersonate { .. });
    // Always evaluate, even for missing bindings or disallowed targets. The
    // chain delivers terminal fences before returning an early refusal.
    let decision = chain.evaluate(request, target, current, operation, now);
    wire(headers, scheme, dispatchable(impersonating, decision))
}

// Keep the HTTP dispatch boundary read-only for impersonation even if the
// underlying chain gains additional operation types.
fn dispatchable(
    impersonating: bool,
    decision: Result<Admission<'_>, Denial>,
) -> Result<Admission<'_>, Denial> {
    let admission = decision?;
    if impersonating && !matches!(admission, Admission::Query(_)) {
        return Err(Denial::WrongTarget);
    }
    Ok(admission)
}

fn wire<T>(
    headers: &HeaderMap,
    scheme: &str,
    decision: Result<T, Denial>,
) -> Result<T, Box<Response<Body>>> {
    decision.map_err(|_| {
        let id = reply::request_id(headers.get("x-request-id"), random().unwrap_or_default());
        Box::new(reply::problem_response(403, "forbidden", "", scheme, id))
    })
}

#[cfg(test)]
mod tests {
    mod fixture;

    use super::*;
    use fixture::{session, with_chain};
    use http_body_util::BodyExt;
    use hyper::StatusCode;
    use serde_json::{json, Value};
    use setjoin_authz::runtime_guard_chain as authz;
    use setjoin_contracts::{
        authority::{AuthorityKey, ResourceScope},
        error::ContractError,
        ids::{ActorId, Generation, MailboxId},
    };
    use setjoin_jmap::{
        blob_upload_rate_guard as upload, email_import_mime_cap_guard as mime,
        email_query_budget_guard as query, mailbox_import_quota_guard as quota,
        runtime_guard_chain as jmap,
    };

    fn current() -> Binding {
        Binding {
            tenant_id: 7,
            user_id: ActorId::new(2).unwrap(),
            account_id: MailboxId::new(5).unwrap(),
            generation: Generation(1),
        }
    }

    fn checked_query(args: &Value) -> Operation<'_> {
        Operation::EmailQuery {
            access: Some(query::ReadableAccount {
                tenant_id: 7,
                account_id: 5,
                readable_mailbox_ids: &[11],
            }),
            args,
        }
    }

    #[tokio::test]
    async fn preflight_checks_the_executor_before_dispatching_the_query() {
        let args = json!({"accountId":"5","filter":{"inMailbox":"11"},"position":2,"limit":7});
        for impersonating in [false, true] {
            let context = session(impersonating).await;
            let admitted = with_chain(&context, |chain, request, target, now| {
                preflight(
                    chain,
                    request,
                    target,
                    Some(current()),
                    checked_query(&args),
                    now,
                )
            });
            assert!(matches!(
                admitted,
                Ok(Admission::Query(query::Page {
                    position: 2,
                    limit: 7
                }))
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..current()
            },
            Binding {
                generation: Generation(2),
                ..current()
            },
        ] {
            let context = session(false).await;
            let denied = with_chain(&context, |chain, request, target, now| {
                preflight(
                    chain,
                    request,
                    target,
                    Some(binding),
                    checked_query(&args),
                    now,
                )
            });
            assert_eq!(
                forbidden(denied.err().unwrap()).await,
                refusal(Denial::WrongTarget).await
            );
        }
    }

    fn query(tenant_id: i64) -> Result<Admission<'static>, Denial> {
        let access = query::ReadableAccount {
            tenant_id,
            account_id: 5,
            readable_mailbox_ids: &[11],
        };
        let args = json!({"accountId":"5","filter":{"inMailbox":"11"},"position":2,"limit":7});
        query::validate(7, Some(access), &args)
            .map(Admission::Query)
            .map_err(|e| Denial::Jmap(jmap::Denial::Query(e)))
    }

    #[test]
    fn allowed_query_preserves_the_checked_page() {
        let result = wire(&HeaderMap::new(), "https", dispatchable(false, query(7)));
        assert!(matches!(
            result,
            Ok(Admission::Query(query::Page {
                position: 2,
                limit: 7
            }))
        ));
    }

    async fn refusal(denial: Denial) -> (HeaderMap, hyper::body::Bytes) {
        let mut headers = HeaderMap::new();
        headers.insert("x-request-id", "request-7".parse().unwrap());
        let response = wire::<()>(&headers, "https", Err(denial)).unwrap_err();
        forbidden(response).await
    }

    async fn forbidden(response: Box<Response<Body>>) -> (HeaderMap, hyper::body::Bytes) {
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let (parts, body) = response.into_parts();
        assert_eq!(parts.headers["content-type"], "application/problem+json");
        assert_eq!(parts.headers["cache-control"], "no-store");
        assert_eq!(parts.headers["x-request-id"], "request-7");
        let bytes = body.collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({"type":"urn:ietf:params:jmap:error:forbidden","status":403})
        );
        (parts.headers, bytes)
    }

    #[tokio::test]
    async fn cross_tenant_stale_generation_and_missing_authority_are_indistinguishable() {
        let cross_tenant = query(8).err().unwrap();
        assert_eq!(
            cross_tenant,
            Denial::Jmap(jmap::Denial::Query(query::QueryError::Unavailable))
        );
        let admitted = AuthorityKey {
            actor: ActorId::new(2).unwrap(),
            scope: ResourceScope::Mailbox(MailboxId::new(5).unwrap()),
            generation: Generation(4),
        };
        let stale = admitted
            .check_current(AuthorityKey {
                generation: Generation(5),
                ..admitted
            })
            .unwrap_err();
        assert_eq!(stale, ContractError::StaleAuthority);
        let expected = refusal(cross_tenant).await;
        for denial in [
            Denial::Jmap(jmap::Denial::Authority(stale)),
            Denial::Jmap(jmap::Denial::MissingBinding),
            Denial::Jmap(jmap::Denial::Quota(quota::Denial::Fenced(
                quota::Fence::Held,
            ))),
            Denial::Jmap(jmap::Denial::Upload(upload::Denial::ConcurrentLimit)),
            Denial::WrongTarget,
            Denial::Authz(authz::Denial::MissingSession),
            Denial::Authz(authz::Denial::Csrf),
        ] {
            assert_eq!(refusal(denial).await, expected);
        }
    }

    #[test]
    fn refusal_does_not_echo_invalid_request_ids_or_credentials() {
        let mut headers = HeaderMap::new();
        headers.insert("x-request-id", "invalid id".parse().unwrap());
        headers.insert("authorization", "Bearer opaque".parse().unwrap());
        let response = wire::<()>(&headers, "https", Err(Denial::WrongTarget)).unwrap_err();
        let id = response.headers()["x-request-id"].to_str().unwrap();
        assert_eq!(id.len(), 36);
        assert!(!response.headers().contains_key("authorization"));
        assert!(!response.headers().contains_key("www-authenticate"));
    }

    #[tokio::test]
    async fn preflight_delivers_import_fences_even_on_an_early_denial() {
        let binding = mime::Binding {
            tenant_id: 7,
            owner: ActorId::new(2).unwrap(),
            account_id: MailboxId::new(5).unwrap(),
            generation: current().generation,
        };
        let mut guard = mime::EmailImportMimeCapGuard::new(binding).unwrap();
        let live = mime::Live {
            binding,
            legal_hold: false,
            revoked: false,
            writable: true,
            policy: mime::Policy {
                max_emails: 1,
                max_blob_bytes: 128,
                max_batch_bytes: 128,
                max_received_at_skew_secs: 0,
            },
        };
        let quota = quota::Quota {
            used: quota::Usage::default(),
            reserved: quota::Usage::default(),
            limit: quota::Usage {
                bytes: 128,
                blobs: 1,
            },
        };
        let mut budget = quota::MailboxImportQuotaGuard::new(
            7,
            quota,
            &[quota::Account {
                binding,
                quota,
                fence: None,
            }],
        )
        .unwrap();
        let context = session(false).await;
        let limits = quota::Live {
            binding,
            fence: None,
            writable: true,
            valid_until: context.auth.issued_at() + 60,
            limits: quota::Limits {
                max_blobs: 1,
                max_blob_bytes: 128,
                max_batch_bytes: 128,
            },
        };
        let denied = with_chain(&context, |chain, mut request, target, now| {
            request.session = None;
            preflight(
                chain,
                request,
                target,
                Some(current()),
                Operation::EmailImport {
                    principals: jmap::Principals {
                        user: &context.user,
                        mailbox: &context.mailbox,
                    },
                    mime: &mut guard,
                    live: mime::Live {
                        legal_hold: true,
                        ..live
                    },
                    quota: &mut budget,
                    budget: quota::Live {
                        fence: Some(quota::Fence::Held),
                        ..limits
                    },
                    request: mime::Request {
                        account_id: binding.account_id,
                        emails: &[],
                    },
                },
                now,
            )
        });
        forbidden(denied.err().unwrap()).await;
        assert_eq!(guard.observe(live), Err(mime::Denial::LegalHold));
        assert_eq!(
            budget.reserve(
                &context.user,
                &context.mailbox,
                binding.account_id,
                limits,
                &[],
                context.auth.issued_at()
            ),
            Err(quota::Denial::Fenced(quota::Fence::Held))
        );
    }

    #[tokio::test]
    async fn preflight_refuses_impersonated_upload_and_retains_the_owners_slot() {
        let b = current();
        let binding = upload::Binding {
            tenant_id: 7,
            account_id: b.account_id,
            owner: b.user_id,
            generation: b.generation,
        };
        let guard = upload::BlobUploadRateGuard::new(7, 60, &[binding]).unwrap();
        let owner = session(false).await;
        let admin = session(true).await;
        let live = upload::Live {
            binding,
            quota_locked: false,
            suspended: false,
            revoked: false,
            writable: true,
            valid_until: owner.auth.issued_at() + 100,
            policy: upload::Policy {
                max_upload_bytes: 128,
                max_concurrent_uploads: 1,
                bytes_per_window: 1024,
            },
        };
        let upload = upload::Upload {
            account_id: b.account_id,
            bytes: 12,
            media_type: None,
        };
        // Even valid target-owner proofs cannot authorize a write through an impersonation grant.
        let operation = || Operation::Upload {
            principals: jmap::Principals {
                user: &owner.user,
                mailbox: &owner.mailbox,
            },
            guard: &guard,
            live,
            request: upload,
        };
        let denied = with_chain(&admin, |chain, request, target, now| {
            preflight(chain, request, target, Some(b), operation(), now)
        });
        forbidden(denied.err().unwrap()).await;
        let held = with_chain(&owner, |chain, request, target, now| {
            preflight(chain, request, target, Some(b), operation(), now)
        })
        .unwrap();
        assert!(matches!(held, Admission::Upload(_)));
        let another = || {
            guard.admit(
                &owner.user,
                &owner.mailbox,
                live,
                upload,
                owner.auth.issued_at(),
            )
        };
        assert_eq!(another().err(), Some(upload::Denial::ConcurrentLimit));
        drop(held);
        assert!(another().is_ok());
    }

    #[test]
    fn impersonation_only_dispatches_email_query() {
        assert!(matches!(
            dispatchable(true, query(7)),
            Ok(Admission::Query(_))
        ));
        assert!(dispatchable(true, query(8)).is_err());
        for admission in [
            Admission::EmailSet,
            Admission::MailboxSet,
            Admission::ImportReserved(quota::Usage {
                bytes: 128,
                blobs: 1,
            }),
        ] {
            assert_eq!(
                dispatchable(true, Ok(admission)).err(),
                Some(Denial::WrongTarget)
            );
        }
    }
}
