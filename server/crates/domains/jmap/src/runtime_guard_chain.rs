//! Preflight one resolved HTTP operation before dispatch. The host supplies
//! current server evidence, serializes it with revocation and retains the
//! original guard instances across calls. A denial never selects another
//! method. The writer still rechecks authority and protections under lock.
#![forbid(unsafe_code)]

use crate::{
    blob_upload_rate_guard as upload, email_import_mime_cap_guard as mime,
    email_query_budget_guard as query, email_set_batch_cap_guard as set,
    jmap_mailbox_set_acl_guard as acl, mailbox_import_quota_guard as quota,
    mailbox_set_acl_guard as folders, ports::JmapScope,
};
use hyper::HeaderMap;
use serde_json::Value;
use setjoin_authz::{
    csrf,
    principals::{MailboxPrincipal, UserPrincipal},
};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    error::ContractError,
    ids::Generation,
};

/// Internal only. Do not return guard diagnostics to the client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Csrf,
    MissingBinding,
    WrongBinding,
    Authority(ContractError),
    Query(query::QueryError),
    EmailSet(set::Denial),
    MailboxSet(acl::Denial),
    Folder(folders::Denial),
    Mime(mime::Denial),
    Quota(quota::Denial),
    Upload(upload::Denial),
}

pub struct Principals<'a> {
    pub user: &'a UserPrincipal,
    pub mailbox: &'a MailboxPrincipal,
}

/// The dispatcher selects the variant, with no optional list of checks.
/// All grants, limits and inventories must come from the live binding.
pub enum Operation<'a> {
    EmailQuery {
        access: Option<query::ReadableAccount<'a>>,
        args: &'a Value,
    },
    EmailSet {
        target: set::Scope,
        access: set::Access,
        limits: set::Limits,
        batch: set::Batch<'a>,
    },
    MailboxSet {
        /// Deliver terminal status even when principal lookup failed.
        principals: Option<Principals<'a>>,
        guard: &'a mut acl::MailboxSetAclGuard,
        status: acl::Status,
        snapshot: Option<&'a folders::Snapshot<'a>>,
        request: acl::Request<'a>,
    },
    EmailImport {
        principals: Principals<'a>,
        mime: &'a mut mime::EmailImportMimeCapGuard,
        live: mime::Live,
        quota: &'a mut quota::MailboxImportQuotaGuard,
        budget: quota::Live,
        request: mime::Request<'a>,
    },
    Upload {
        principals: Principals<'a>,
        guard: &'a upload::BlobUploadRateGuard,
        live: upload::Live,
        request: upload::Upload<'a>,
    },
}

#[must_use]
pub enum Admission<'a> {
    Query(query::Page),
    EmailSet,
    MailboxSet,
    ImportReserved(quota::Usage),
    /// Hold through the entire upload.
    Upload(upload::UploadPermit<'a>),
}

/// From verified admission, independent of account selectors and live rows.
pub struct JmapRuntimeGuardChain<'a> {
    pub tenant_id: i64,
    pub scope: &'a JmapScope,
}

impl JmapRuntimeGuardChain<'_> {
    /// Check the HTTP boundary and executor independently of the credential
    /// lifetime. A reusable session can cover a whole batch of operations.
    pub fn check_binding(
        &self,
        headers: &HeaderMap,
        scheme: &str,
        current: Option<acl::Binding>,
    ) -> Result<acl::Binding, Denial> {
        if !csrf::allows(headers, scheme) {
            return Err(Denial::Csrf);
        }
        self.check_current_binding(current)
    }

    /// The WebSocket gate enforces origin policy at upgrade. Recheck the
    /// executor binding on later frames without retaining HTTP credentials.
    pub fn check_current_binding(
        &self,
        current: Option<acl::Binding>,
    ) -> Result<acl::Binding, Denial> {
        let binding = current.ok_or(Denial::MissingBinding)?;
        if self.tenant_id <= 0
            || binding.tenant_id != self.tenant_id
            || binding.generation == Generation(0)
        {
            return Err(Denial::WrongBinding);
        }
        self.scope
            .authority()
            .check_current(AuthorityKey {
                actor: binding.user_id,
                scope: ResourceScope::Mailbox(binding.account_id),
                generation: binding.generation,
            })
            .map_err(Denial::Authority)?;
        Ok(binding)
    }

    /// Check the HTTP boundary and envelope before any operation can spend
    /// quota or take a concurrency slot.
    pub fn evaluate<'a>(
        &self,
        headers: &HeaderMap,
        scheme: &str,
        current: Option<acl::Binding>,
        operation: Operation<'a>,
        now: i64,
    ) -> Result<Admission<'a>, Denial> {
        let binding = self.check_binding(headers, scheme, current)?;
        match operation {
            Operation::EmailQuery { access, args } => {
                if access
                    .as_ref()
                    .is_some_and(|a| a.account_id != binding.account_id.get())
                {
                    return Err(Denial::WrongBinding);
                }
                query::validate(self.tenant_id, access, args)
                    .map(Admission::Query)
                    .map_err(Denial::Query)
            }
            Operation::EmailSet {
                target,
                access,
                limits,
                batch,
            } => {
                if target.account_id != binding.account_id.get()
                    || access.actor_id != binding.user_id.get()
                    || target.tenant_id != self.tenant_id
                {
                    return Err(Denial::WrongBinding);
                }
                set::admit(target, access, limits, batch).map_err(Denial::EmailSet)?;
                Ok(Admission::EmailSet)
            }
            Operation::MailboxSet {
                principals,
                guard,
                status,
                snapshot,
                request,
            } => {
                guard.observe(binding, status).map_err(Denial::MailboxSet)?;
                let principals = principals.ok_or(Denial::MissingBinding)?;
                let target = folders::Scope {
                    tenant_id: self.tenant_id,
                    account_id: request.account_id,
                };
                if request.account_id != binding.account_id {
                    return Err(Denial::WrongBinding);
                }
                // Check item holds and bound the snapshot before projecting
                // the same tree for the stateful owner-only guard.
                folders::evaluate(
                    principals.user,
                    principals.mailbox,
                    target,
                    snapshot,
                    request.changes,
                    now,
                )
                .map_err(Denial::Folder)?;
                let snapshot = snapshot.ok_or(Denial::MissingBinding)?;
                let mailboxes: Vec<_> = snapshot
                    .folders
                    .iter()
                    .map(|f| acl::Mailbox {
                        scope: f.scope,
                        id: f.id,
                        parent_id: f.parent_id,
                        role: f.role,
                        email_count: f.email_count,
                    })
                    .collect();
                let live = acl::Live {
                    binding,
                    status,
                    mailboxes: &mailboxes,
                    policy: acl::Policy {
                        tenant_id: snapshot.policy.tenant_id,
                        max_mailboxes: snapshot.policy.max_folders,
                        max_depth: snapshot.policy.max_depth,
                    },
                };
                guard
                    .admit(principals.user, principals.mailbox, live, request, now)
                    .map_err(Denial::MailboxSet)?;
                Ok(Admission::MailboxSet)
            }
            Operation::EmailImport {
                principals,
                mime,
                live,
                quota,
                budget,
                request,
            } => {
                let expected = quota::Binding {
                    tenant_id: self.tenant_id,
                    account_id: binding.account_id,
                    owner: binding.user_id,
                    generation: binding.generation,
                };
                if live.binding != expected || budget.binding != expected {
                    return Err(Denial::WrongBinding);
                }
                // Latch terminal fences on both long-lived guards before request validation.
                let mime_obs = mime.observe(live);
                if let Some(fence) = budget.fence {
                    quota
                        .observe_fence(budget.binding, fence)
                        .map_err(Denial::Quota)?;
                }
                mime_obs.map_err(Denial::Mime)?;
                if let Some(fence) = budget.fence {
                    return Err(Denial::Quota(quota::Denial::Fenced(fence)));
                }
                mime.admit(principals.user, principals.mailbox, live, request, now)
                    .map_err(Denial::Mime)?;
                // MIME admission bounds this exact batch. Reserve only after
                // validation, without accepting a second list of blob IDs.
                let imports: Vec<_> = request.emails.iter().map(|email| email.import).collect();
                quota
                    .reserve(
                        principals.user,
                        principals.mailbox,
                        request.account_id,
                        budget,
                        &imports,
                        now,
                    )
                    .map(Admission::ImportReserved)
                    .map_err(Denial::Quota)
            }
            Operation::Upload {
                principals,
                guard,
                live,
                request,
            } => {
                let expected = upload::Binding {
                    tenant_id: self.tenant_id,
                    account_id: binding.account_id,
                    owner: binding.user_id,
                    generation: binding.generation,
                };
                if live.binding != expected {
                    return Err(Denial::WrongBinding);
                }
                guard
                    .admit(principals.user, principals.mailbox, live, request, now)
                    .map(Admission::Upload)
                    .map_err(Denial::Upload)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use setjoin_contracts::ids::{ActorId, MailboxId};

    fn binding() -> acl::Binding {
        acl::Binding {
            tenant_id: 7,
            account_id: MailboxId::new(12).unwrap(),
            user_id: ActorId::new(3).unwrap(),
            generation: Generation(4),
        }
    }

    fn scope() -> JmapScope {
        let b = binding();
        JmapScope::for_mailbox(b.user_id, b.account_id, b.generation)
    }

    fn evaluate<'a>(
        current: Option<acl::Binding>,
        operation: Operation<'a>,
    ) -> Result<Admission<'a>, Denial> {
        JmapRuntimeGuardChain {
            tenant_id: 7,
            scope: &scope(),
        }
        .evaluate(&HeaderMap::new(), "https", current, operation, 100)
    }

    fn query(args: &Value) -> Operation<'_> {
        Operation::EmailQuery {
            access: Some(query::ReadableAccount {
                tenant_id: 7,
                account_id: 12,
                readable_mailbox_ids: &[22],
            }),
            args,
        }
    }

    #[test]
    fn allowed_query_returns_the_guarded_page() {
        let args = json!({"accountId":"12", "filter":{"inMailbox":"22"}, "limit":7});
        assert!(matches!(
            evaluate(Some(binding()), query(&args)),
            Ok(Admission::Query(query::Page {
                position: 0,
                limit: 7
            }))
        ));
    }

    #[test]
    fn tenant_actor_mailbox_and_generation_precede_query_diagnostics() {
        let args = json!({"accountId":"12", "limit":0});
        for (current, denial) in [
            (
                acl::Binding {
                    tenant_id: 8,
                    ..binding()
                },
                Denial::WrongBinding,
            ),
            (
                acl::Binding {
                    user_id: ActorId::new(4).unwrap(),
                    ..binding()
                },
                Denial::Authority(ContractError::ActorMismatch),
            ),
            (
                acl::Binding {
                    account_id: MailboxId::new(13).unwrap(),
                    ..binding()
                },
                Denial::Authority(ContractError::ScopeMismatch),
            ),
            (
                acl::Binding {
                    generation: Generation(5),
                    ..binding()
                },
                Denial::Authority(ContractError::StaleAuthority),
            ),
            (
                acl::Binding {
                    generation: Generation(0),
                    ..binding()
                },
                Denial::WrongBinding,
            ),
        ] {
            assert_eq!(evaluate(Some(current), query(&args)).err(), Some(denial));
        }
        assert_eq!(
            evaluate(Some(binding()), query(&args)).err(),
            Some(Denial::Query(query::QueryError::InvalidLimit))
        );
    }

    #[test]
    fn csrf_precedes_missing_binding_and_unavailable_reads_deny() {
        let args = json!({"accountId":"12"});
        let mut headers = HeaderMap::new();
        headers.insert("sec-fetch-site", "cross-site".parse().unwrap());
        let chain = JmapRuntimeGuardChain {
            tenant_id: 7,
            scope: &scope(),
        };
        assert_eq!(
            chain
                .evaluate(&headers, "https", None, query(&args), 100)
                .err(),
            Some(Denial::Csrf)
        );
        assert_eq!(
            evaluate(None, query(&args)).err(),
            Some(Denial::MissingBinding)
        );
        let unreadable = Operation::EmailQuery {
            access: None,
            args: &args,
        };
        assert_eq!(
            evaluate(Some(binding()), unreadable).err(),
            Some(Denial::Query(query::QueryError::Unavailable))
        );
    }

    #[test]
    fn mailbox_revocation_survives_missing_principals_and_stale_active_status() {
        let mut guard = acl::MailboxSetAclGuard::new(binding()).unwrap();
        let mut check = |revoked| {
            let operation = Operation::MailboxSet {
                principals: None,
                guard: &mut guard,
                status: acl::Status {
                    legal_hold: false,
                    revoked,
                    writable: true,
                },
                snapshot: None,
                request: acl::Request {
                    account_id: binding().account_id,
                    changes: &[],
                },
            };
            evaluate(Some(binding()), operation).err()
        };
        assert_eq!(check(false), Some(Denial::MissingBinding));
        assert_eq!(check(true), Some(Denial::MailboxSet(acl::Denial::Revoked)));
        assert_eq!(check(false), Some(Denial::MailboxSet(acl::Denial::Revoked)));
    }

    #[test]
    fn email_set_requires_a_live_grant_and_preserves_protection() {
        let target = set::Scope {
            tenant_id: 7,
            account_id: 12,
        };
        let grant = set::WriteGrant {
            scope: target,
            actor_id: 3,
            can_write_drafts: false,
        };
        let check = |grant, protection| {
            let destroy = [set::Target {
                message_id: 9,
                current: Some(set::StoredMessage {
                    scope: target,
                    message_id: 9,
                    is_draft: false,
                    protection,
                }),
            }];
            let operation = Operation::EmailSet {
                target,
                access: set::Access {
                    tenant_id: 7,
                    actor_id: 3,
                    guest: false,
                    impersonated: false,
                    agent: false,
                    grant,
                },
                limits: set::Limits {
                    max_create: 1,
                    max_update: 1,
                    max_destroy: 1,
                    max_objects: 1,
                    max_attachments: 1,
                    max_blob_bytes: 1,
                    max_mime_bytes: 1,
                    max_recipients: 1,
                },
                batch: set::Batch {
                    destroy: &destroy,
                    ..Default::default()
                },
            };
            evaluate(Some(binding()), operation).map(|_| ())
        };
        assert_eq!(check(Some(grant), Some(set::Protection::Clear)), Ok(()));
        assert_eq!(
            check(None, None),
            Err(Denial::EmailSet(set::Denial::Forbidden))
        );
        assert_eq!(
            check(Some(grant), Some(set::Protection::LegalHold)),
            Err(Denial::EmailSet(set::Denial::Protected))
        );
    }
}
