//! Preflight one resolved JMAP operation on a verified single-use bearer request.
//! Keep guards across calls, serialize with revocation and deliver terminal events
//! independently of requests. Route permissions and writer checks still apply.
#![forbid(unsafe_code)]

use setjoin_authz::{
    authz_resource_tenant_pin_guard as resource, impersonation_grant_guard as impersonation,
    runtime_guard_chain::{self as authz, AuthzRuntimeGuardChain, Target},
};
use setjoin_jmap::{
    blob_upload_rate_guard as upload, email_import_mime_cap_guard as mime,
    jmap_mailbox_set_acl_guard as acl, mailbox_import_quota_guard as quota,
    runtime_guard_chain::{self as jmap, Admission, JmapRuntimeGuardChain, Operation},
};

/// Internal diagnostics only. Use a uniform refusal on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Authz(authz::Denial),
    WrongTarget,
    Jmap(jmap::Denial),
}

pub struct AdmissionGuardChain<'guards, 'config, 'scope> {
    pub authz: AuthzRuntimeGuardChain<'guards, 'config>,
    pub jmap: JmapRuntimeGuardChain<'scope>,
}

impl AdmissionGuardChain<'_, '_, '_> {
    /// Owned resource IDs are physical JMAP accounts. Supply the executor's
    /// current binding independently of both the route and the admitted scope.
    /// Impersonation requires the target's own scope and read capability and
    /// is limited to Email/query. All live status fields must be server-sourced.
    /// A consumed bearer stays spent on a later denial. Keep an admitted upload
    /// permit alive until the stream finishes or is cancelled.
    pub fn evaluate<'op>(
        &mut self,
        request: authz::Request<'_>,
        target: Target<'_>,
        current: Option<acl::Binding>,
        mut operation: Operation<'op>,
        now: i64,
    ) -> Result<Admission<'op>, Denial> {
        let (headers, scheme) = (request.headers, request.scheme);
        let route = match &target {
            Target::Owned { live, request, .. } => Route::Owned(live.binding, request.resource_ids),
            Target::Impersonate { target, .. } => Route::Impersonate(*target),
        };
        let authorized = self.authz.evaluate(request, target, now).map(|()| route);
        let binding = Pending::from(&mut operation).bind(authorized, current)?;
        self.jmap
            .evaluate(headers, scheme, Some(binding), operation, now)
            .map_err(Denial::Jmap)
    }
}

// The authz chain verifies these against the sealed principal and live rows
// or grant. Only use them after that chain succeeds.
enum Route<'a> {
    Owned(resource::Binding, &'a [i64]),
    Impersonate(impersonation::Target),
}

/// Deliver trusted evidence on an HTTP refusal without entering either chain.
pub(super) fn observe_terminal(operation: &mut Operation<'_>, current: Option<acl::Binding>) {
    Pending::from(operation).observe_terminal(current);
}

// Retain only the evidence needed to deliver fences on an early denial.
// These observations can neither reserve quota nor acquire an upload permit.
enum Pending<'a> {
    Query,
    EmailSet,
    MailboxSet(&'a mut acl::MailboxSetAclGuard, acl::Status),
    EmailImport(
        &'a mut mime::EmailImportMimeCapGuard,
        mime::Live,
        &'a mut quota::MailboxImportQuotaGuard,
        quota::Live,
    ),
    Upload(&'a upload::BlobUploadRateGuard, upload::Live),
}

impl<'a> From<&'a mut Operation<'_>> for Pending<'a> {
    fn from(operation: &'a mut Operation<'_>) -> Self {
        match operation {
            Operation::EmailQuery { .. } => Self::Query,
            Operation::EmailSet { .. } => Self::EmailSet,
            Operation::MailboxSet { guard, status, .. } => Self::MailboxSet(guard, *status),
            Operation::EmailImport {
                mime,
                live,
                quota,
                budget,
                ..
            } => Self::EmailImport(mime, *live, quota, *budget),
            Operation::Upload { guard, live, .. } => Self::Upload(guard, *live),
        }
    }
}

impl Pending<'_> {
    fn bind(
        self,
        authorized: Result<Route<'_>, authz::Denial>,
        current: Option<acl::Binding>,
    ) -> Result<acl::Binding, Denial> {
        let query = matches!(self, Self::Query);
        self.observe_terminal(current);
        let route = authorized.map_err(Denial::Authz)?;
        let binding = current.ok_or(Denial::Jmap(jmap::Denial::MissingBinding))?;
        let matches = match route {
            Route::Owned(owner, accounts) => {
                owner.tenant_id == binding.tenant_id
                    && owner.user_id == binding.user_id.get()
                    && owner.generation == binding.generation
                    && accounts.contains(&binding.account_id.get())
            }
            // The grant generation belongs to the administrator. JMAP checks
            // the effective reader's generation against the resolved scope.
            Route::Impersonate(target) => {
                query && target.tenant_id == binding.tenant_id && target.user == binding.user_id
            }
        };
        matches.then_some(binding).ok_or(Denial::WrongTarget)
    }

    // Either chain can deny before JMAP reaches its operation guard. Deliver
    // every terminal fact independently. The chains retain denial precedence
    // and JMAP rechecks these same guards before any charge or reservation.
    fn observe_terminal(self, current: Option<acl::Binding>) {
        match self {
            Self::EmailImport(mime, live, quota, budget) => {
                if live.legal_hold || live.revoked {
                    let _ = mime.observe(live);
                }
                if let Some(fence) = budget.fence {
                    let _ = quota.observe_fence(budget.binding, fence);
                }
            }
            Self::Upload(guard, live) => {
                if live.quota_locked || live.suspended || live.revoked {
                    let _ = guard.observe(live);
                }
            }
            Self::MailboxSet(guard, status) => {
                if let Some(binding) = current {
                    let _ = guard.observe(binding, status);
                }
            }
            Self::Query | Self::EmailSet => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{ActorId, Generation, MailboxId};

    // Principals and JmapScope are sealed by their issuers. Exercise the
    // host's join at the point where authz has returned its decision.
    fn binding() -> acl::Binding {
        acl::Binding {
            tenant_id: 7,
            user_id: ActorId::new(2).unwrap(),
            account_id: MailboxId::new(5).unwrap(),
            generation: Generation(4),
        }
    }

    fn owned() -> Route<'static> {
        Route::Owned(
            resource::Binding {
                tenant_id: 7,
                user_id: 2,
                generation: Generation(4),
            },
            &[5],
        )
    }

    #[test]
    fn matching_owned_query_preserves_the_executor_binding() {
        use setjoin_jmap::email_query_budget_guard as query;
        let args = serde_json::json!({"accountId":"5","limit":3});
        let mut operation = Operation::EmailQuery {
            access: Some(query::ReadableAccount {
                tenant_id: 7,
                account_id: 5,
                readable_mailbox_ids: &[11],
            }),
            args: &args,
        };
        let current = binding();
        let result = Pending::from(&mut operation).bind(Ok(owned()), Some(current));
        assert!(result.unwrap() == current);
    }

    #[test]
    fn cross_tenant_actor_account_and_stale_generation_deny() {
        for current in [
            acl::Binding {
                tenant_id: 8,
                ..binding()
            },
            acl::Binding {
                user_id: ActorId::new(3).unwrap(),
                ..binding()
            },
            acl::Binding {
                account_id: MailboxId::new(6).unwrap(),
                ..binding()
            },
            acl::Binding {
                generation: Generation(3),
                ..binding()
            },
        ] {
            assert_eq!(
                Pending::Query.bind(Ok(owned()), Some(current)).err(),
                Some(Denial::WrongTarget)
            );
        }
    }

    #[test]
    fn authz_denial_precedes_unavailable_executor() {
        assert_eq!(
            Pending::Query
                .bind(Err(authz::Denial::MissingSession), None)
                .err(),
            Some(Denial::Authz(authz::Denial::MissingSession))
        );
        assert_eq!(
            Pending::Query.bind(Ok(owned()), None).err(),
            Some(Denial::Jmap(jmap::Denial::MissingBinding))
        );
    }

    #[test]
    fn impersonate_only_reaches_the_granted_readers_query() {
        let target = impersonation::Target {
            tenant_id: 7,
            user: binding().user_id,
            kind: impersonation::TargetKind::ActiveMember,
        };
        let route = || Ok(Route::Impersonate(target));
        assert!(Pending::Query.bind(route(), Some(binding())).is_ok());
        let other = acl::Binding {
            user_id: ActorId::new(3).unwrap(),
            ..binding()
        };
        assert_eq!(
            Pending::Query.bind(route(), Some(other)).err(),
            Some(Denial::WrongTarget)
        );
        assert_eq!(
            Pending::EmailSet.bind(route(), Some(binding())).err(),
            Some(Denial::WrongTarget)
        );
    }

    #[test]
    fn email_import_latches_terminal_evidence_before_either_chain_can_return() {
        let b = binding();
        let owner = quota::Binding {
            tenant_id: b.tenant_id,
            account_id: b.account_id,
            owner: b.user_id,
            generation: b.generation,
        };
        let live = mime::Live {
            binding: owner,
            legal_hold: true,
            revoked: false,
            writable: true,
            policy: mime::Policy {
                max_emails: 1,
                max_blob_bytes: 128,
                max_batch_bytes: 128,
                max_received_at_skew_secs: 0,
            },
        };
        let limit = quota::Quota {
            used: quota::Usage::default(),
            reserved: quota::Usage::default(),
            limit: quota::Usage {
                bytes: 128,
                blobs: 1,
            },
        };
        let account = quota::Account {
            binding: owner,
            quota: limit,
            fence: None,
        };
        let budget = quota::Live {
            binding: owner,
            fence: Some(quota::Fence::Held),
            writable: true,
            valid_until: 200,
            limits: quota::Limits {
                max_blobs: 1,
                max_blob_bytes: 128,
                max_batch_bytes: 128,
            },
        };
        // Even after successful authz, JMAP can reject a stale scope before
        // reaching its import guard. Both paths must deliver the hold.
        for authorized in [Ok(owned()), Err(authz::Denial::MissingSession)] {
            let mut mime = mime::EmailImportMimeCapGuard::new(owner).unwrap();
            let mut quota =
                quota::MailboxImportQuotaGuard::new(b.tenant_id, limit, &[account]).unwrap();
            let pending = Pending::EmailImport(&mut mime, live, &mut quota, budget);
            let denial = authorized.as_ref().err().copied().map(Denial::Authz);
            assert_eq!(pending.bind(authorized, Some(b)).err(), denial);
            assert_eq!(
                mime.observe(mime::Live {
                    legal_hold: false,
                    ..live
                }),
                Err(mime::Denial::LegalHold)
            );
        }
    }

    #[test]
    fn denied_upload_preserves_revocation_on_the_shared_guard() {
        let b = binding();
        let owner = upload::Binding {
            tenant_id: b.tenant_id,
            account_id: b.account_id,
            owner: b.user_id,
            generation: b.generation,
        };
        let guard = upload::BlobUploadRateGuard::new(b.tenant_id, 60, &[owner]).unwrap();
        let live = upload::Live {
            binding: owner,
            quota_locked: false,
            suspended: false,
            revoked: true,
            writable: true,
            valid_until: 200,
            policy: upload::Policy {
                max_upload_bytes: 128,
                max_concurrent_uploads: 1,
                bytes_per_window: 256,
            },
        };
        assert_eq!(
            Pending::Upload(&guard, live)
                .bind(Err(authz::Denial::Csrf), Some(b))
                .err(),
            Some(Denial::Authz(authz::Denial::Csrf))
        );
        assert_eq!(
            guard.observe(upload::Live {
                revoked: false,
                ..live
            }),
            Err(upload::Denial::Revoked)
        );
    }
}
