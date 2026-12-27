//! Stateless admission for a single role assignment. Supply fresh principals
//! from each signer's own session and the complete, server-resolved grant.
//! The writer must recheck under the authority fence, enforce target protection
//! and class compatibility, consume the request once and audit atomically.
#![forbid(unsafe_code)]

use crate::roles::{is_known, ALL_PERMISSIONS, ROLES_MANAGE};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// One immutable request. Its ID must also bind any assignment options
/// (object restrictions, JIT eligibility and assignment expiration).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Grant<'a> {
    pub request_id: i64,
    pub grantor: ActorId,
    pub recipient: ActorId,
    /// Stored domain of the recipient.
    pub tenant_id: i64,
    pub role_id: i64,
    /// Effective assignment domain after applying the override. None is global.
    pub domain_scope: Option<i64>,
    /// Complete role permissions in stored order.
    pub permissions: &'a [&'a str],
    /// Validity of the approval request, in UTC seconds, end exclusive.
    pub issued_at: i64,
    pub expires_at: i64,
}

/// A verified affirmative decision for the exact request. The grantor's
/// decision is the first vote. A co-signer must independently qualify.
pub struct Approval<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub grant: Grant<'a>,
}

/// A uniform refusal discloses neither identities nor role information.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denied;

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant_id: Option<&str>,
) -> Result<(), Denied> {
    if guest || impersonator.is_some() || agent_grant_id.is_some() || user != admin {
        return Err(Denied);
    }
    Ok(())
}

struct Vote<'a> {
    actor: ActorId,
    tenant: Option<i64>,
    scope: Option<i64>,
    enforced_classes: Option<&'a BTreeSet<String>>,
    held: &'a BTreeSet<String>,
    grant: Grant<'a>,
}

impl<'a> Approval<'a> {
    fn verify(self) -> Result<Vote<'a>, Denied> {
        let Self { user, admin, grant } = self;
        require_direct_user(
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )?;
        // The aggregate permission union loses per-assignment scope. Only a
        // single unrestricted-in-domain assignment proves the entire union.
        // Otherwise count only permissions independently proven global.
        let scope = admin.enforced_domain_scope();
        let single_domain =
            scope.is_some() && admin.is_unconfined() && admin.role_group_ids().len() == 1;
        let held = if single_domain {
            admin.permissions()
        } else {
            admin.global_permissions()
        };
        Ok(Vote {
            actor: user.user(),
            tenant: user.domain_id(),
            scope,
            enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            held,
            grant,
        })
    }
}

impl Grant<'_> {
    fn validate(self, now: i64) -> Result<(), Denied> {
        if self.request_id <= 0
            || self.tenant_id <= 0
            || self.role_id <= 0
            || self.grantor == self.recipient
            || self.domain_scope.is_some_and(|id| id != self.tenant_id)
            || self.issued_at < 0
            || self.expires_at > MAX_UNIX_SECONDS
            || !(self.issued_at..self.expires_at).contains(&now)
            || self.permissions.is_empty()
            || self.permissions.len() > ALL_PERMISSIONS.len()
        {
            return Err(Denied);
        }
        // Catalog membership bounds each key. Reject duplicates before
        // checking authority so malformed role snapshots fail closed.
        let mut remaining = self.permissions;
        while let Some((key, rest)) = remaining.split_first() {
            if !is_known(key)
                || rest.contains(key)
                || (self.domain_scope.is_some() && global_only(key))
            {
                return Err(Denied);
            }
            remaining = rest;
        }
        Ok(())
    }

    fn requires_dual_approval(self) -> bool {
        // V001 Super Admin, Security Admin, and Dengbao security/audit
        // administrators. Custom roles cannot hide behind a display name.
        matches!(self.role_id, 1 | 5 | 10 | 11)
            || self
                .permissions
                .iter()
                .any(|key| matches!(*key, "roles.manage" | "security.write" | "audit.export"))
    }
}

fn global_only(key: &str) -> bool {
    matches!(key, "audit.read" | "audit.export")
}

impl Vote<'_> {
    fn check(&self, grant: Grant<'_>) -> Result<(), Denied> {
        let [manage] = ROLES_MANAGE;
        if self.tenant != Some(grant.tenant_id)
            || self.actor == grant.recipient
            || (self.scope.is_some() && self.scope != grant.domain_scope)
            || self.grant != grant
            || self
                .enforced_classes
                .is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
            || self.held.len() > ALL_PERMISSIONS.len()
            || !self.held.contains(manage)
            || !self.held.iter().all(|key| is_known(key))
            || !grant.permissions.iter().all(|key| self.held.contains(*key))
        {
            return Err(Denied);
        }
        // An unusable global-only permission cannot make the set strictly larger.
        self.held
            .iter()
            .any(|key| {
                (self.scope.is_none() || !global_only(key))
                    && !grant.permissions.contains(&key.as_str())
            })
            .then_some(())
            .ok_or(Denied)
    }
}

/// Compare each decision against the current grant. Every supplied vote is
/// mandatory, even for a role which normally needs only one.
pub fn admit(
    grant: Grant<'_>,
    first: Approval<'_>,
    second: Option<Approval<'_>>,
    now_unix_seconds: i64,
) -> Result<(), Denied> {
    check_grant(
        grant,
        first.verify()?,
        second.map(Approval::verify).transpose()?,
        now_unix_seconds,
    )
}

fn check_grant(
    grant: Grant<'_>,
    first: Vote<'_>,
    second: Option<Vote<'_>>,
    now: i64,
) -> Result<(), Denied> {
    grant.validate(now)?;
    if first.actor != grant.grantor {
        return Err(Denied);
    }
    first.check(grant)?;
    if let Some(other) = second {
        if other.actor == first.actor
            || other.enforced_classes.is_some() != first.enforced_classes.is_some()
        {
            return Err(Denied);
        }
        other.check(grant)?;
    } else if grant.requires_dual_approval() {
        return Err(Denied);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn grant() -> Grant<'static> {
        Grant {
            request_id: 7,
            grantor: actor(1),
            recipient: actor(3),
            tenant_id: 12,
            role_id: 54,
            domain_scope: None,
            permissions: &["users.read"],
            issued_at: 10,
            expires_at: 20,
        }
    }

    fn permissions(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|key| (*key).to_owned()).collect()
    }

    fn vote<'a>(id: i64, grant: Grant<'a>, held: &'a BTreeSet<String>) -> Vote<'a> {
        Vote {
            actor: actor(id),
            tenant: Some(12),
            scope: None,
            enforced_classes: None,
            held,
            grant,
        }
    }

    #[test]
    fn direct_session_must_match_both_actor_and_generation() {
        let user = (actor(1), Generation(4));
        assert_eq!(require_direct_user(user, user, false, None, None), Ok(()));
        for (admin, guest, impersonator, agent) in [
            (user, true, None, None),
            (user, false, Some(actor(2)), None),
            (user, false, None, Some("")),
            ((actor(2), Generation(4)), false, None, None),
            ((actor(1), Generation(3)), false, None, None),
        ] {
            assert_eq!(
                require_direct_user(user, admin, guest, impersonator, agent),
                Err(Denied)
            );
        }
    }

    #[test]
    fn requires_exact_management_permission_and_strict_superset() {
        let base = grant();
        let held = permissions(&["users.read", "roles.manage", "users.create"]);
        assert_eq!(check_grant(base, vote(1, base, &held), None, 10), Ok(()));
        for keys in [
            &["users.read", "approvals.manage"][..],
            &["roles.manage", "domains.read", "users.create"],
            &["roles.manage", "users.read", "*"],
        ] {
            assert_eq!(
                check_grant(base, vote(1, base, &permissions(keys)), None, 10),
                Err(Denied)
            );
        }
        let equal = Grant {
            permissions: &["users.create", "roles.manage", "users.read"],
            ..base
        };
        let larger = permissions(&["users.read", "roles.manage", "users.create", "domains.read"]);
        let check = |first, second| {
            check_grant(
                equal,
                vote(1, equal, first),
                Some(vote(2, equal, second)),
                10,
            )
        };
        assert_eq!(check(&held, &larger), Err(Denied));
        assert_eq!(check(&larger, &held), Err(Denied));
        assert_eq!(check(&larger, &larger), Ok(()));
    }

    #[test]
    fn protected_roles_and_custom_equivalents_always_need_both_votes() {
        let held = permissions(&[
            "roles.manage",
            "users.read",
            "security.write",
            "audit.export",
        ]);
        for (role_id, key) in [
            (1, "users.read"),
            (5, "users.read"),
            (10, "users.read"),
            (11, "users.read"),
            (54, "security.write"),
            (54, "audit.export"),
            (54, "roles.manage"),
        ] {
            let request = Grant {
                role_id,
                permissions: &[key],
                ..grant()
            };
            let first = || vote(1, request, &held);
            assert_eq!(check_grant(request, first(), None, 11), Err(Denied));
            assert_eq!(
                check_grant(request, first(), Some(vote(2, request, &held)), 11),
                Ok(())
            );
        }
    }

    #[test]
    fn enforced_sod_requires_consistent_security_class_for_both_voters() {
        let request = Grant {
            permissions: &["security.write"],
            ..grant()
        };
        let held = permissions(&["roles.manage", "security.write"]);
        let security = permissions(&["security"]);
        let first = || Vote {
            enforced_classes: Some(&security),
            ..vote(1, request, &held)
        };
        let check = |enforced_classes: Option<&BTreeSet<String>>| {
            let other = Vote {
                enforced_classes,
                ..vote(2, request, &held)
            };
            check_grant(request, first(), Some(other), 11)
        };
        assert_eq!(check(Some(&security)), Ok(()));
        assert_eq!(check(None), Err(Denied));
        assert_eq!(check(Some(&permissions(&["audit"]))), Err(Denied));
        assert_eq!(
            check(Some(&permissions(&["security", "audit"]))),
            Err(Denied)
        );
    }

    #[test]
    fn audit_export_cannot_be_replaced_by_compliance_or_read_access() {
        let request = Grant {
            permissions: &["audit.export"],
            ..grant()
        };
        let held = permissions(&["roles.manage", "audit.export"]);
        let weak = permissions(&["roles.manage", "compliance.read", "audit.read"]);
        for (first, second) in [(&weak, &held), (&held, &weak)] {
            assert_eq!(
                check_grant(
                    request,
                    vote(1, request, first),
                    Some(vote(2, request, second)),
                    11
                ),
                Err(Denied)
            );
        }
    }

    #[test]
    fn no_self_assignment_or_interested_reviewer_even_for_optional_votes() {
        let held = permissions(&["roles.manage", "users.read"]);
        let request = grant();
        let self_grant = Grant {
            recipient: request.grantor,
            ..request
        };
        assert_eq!(
            check_grant(
                self_grant,
                vote(1, self_grant, &held),
                Some(vote(2, self_grant, &held)),
                11
            ),
            Err(Denied)
        );
        assert_eq!(
            check_grant(request, vote(2, request, &held), None, 11),
            Err(Denied)
        );
        for id in [1, 3] {
            assert_eq!(
                check_grant(
                    request,
                    vote(1, request, &held),
                    Some(vote(id, request, &held)),
                    11
                ),
                Err(Denied)
            );
        }
    }

    #[test]
    fn both_votes_must_cover_current_request_and_role_snapshot() {
        let held = permissions(&["roles.manage", "users.read", "security.write"]);
        let request = Grant {
            permissions: &["security.write"],
            ..grant()
        };
        for stale in [
            Grant {
                request_id: 8,
                ..request
            },
            Grant {
                grantor: actor(4),
                ..request
            },
            Grant {
                recipient: actor(4),
                ..request
            },
            Grant {
                tenant_id: 15,
                ..request
            },
            Grant {
                role_id: 55,
                ..request
            },
            Grant {
                domain_scope: Some(12),
                ..request
            },
            Grant {
                permissions: &["users.read"],
                ..request
            },
            Grant {
                expires_at: 21,
                ..request
            },
        ] {
            for (a, b) in [(request, stale), (stale, request)] {
                assert_eq!(
                    check_grant(request, vote(1, a, &held), Some(vote(2, b, &held)), 12),
                    Err(Denied)
                );
            }
        }
    }

    #[test]
    fn tenant_and_domain_restrictions_apply_to_each_signer() {
        let held = permissions(&["roles.manage", "users.read", "audit.export"]);
        let request = Grant {
            domain_scope: Some(12),
            ..grant()
        };
        for (tenant, scope, expected) in [
            (Some(12), Some(12), Ok(())),
            (Some(12), None, Ok(())),
            (Some(12), Some(13), Err(Denied)),
            (Some(13), None, Err(Denied)),
            (None, None, Err(Denied)),
        ] {
            let signer = |id| Vote {
                tenant,
                scope,
                ..vote(id, request, &held)
            };
            assert_eq!(check_grant(request, signer(1), None, 11), expected);
            assert_eq!(
                check_grant(request, vote(1, request, &held), Some(signer(2)), 11),
                expected
            );
        }
        let scoped = |grant| Vote {
            scope: Some(12),
            ..vote(1, grant, &held)
        };
        assert_eq!(check_grant(grant(), scoped(grant()), None, 11), Err(Denied));
        let audit = Grant {
            permissions: &["audit.export"],
            ..request
        };
        assert_eq!(
            check_grant(audit, scoped(audit), Some(vote(2, audit, &held)), 11),
            Err(Denied)
        );
        let equal = Grant {
            permissions: &["roles.manage", "users.read"],
            ..request
        };
        assert_eq!(
            check_grant(equal, scoped(equal), Some(vote(2, equal, &held)), 11),
            Err(Denied)
        );
    }

    #[test]
    fn invalid_or_expired_evidence_has_one_opaque_denial() {
        let held = permissions(&["roles.manage", "users.read"]);
        let check = |request, now| check_grant(request, vote(1, request, &held), None, now);
        for now in [i64::MIN, -1, 9, 20, i64::MAX] {
            assert_eq!(check(grant(), now), Err(Denied));
        }
        assert_eq!(check(grant(), 19), Ok(()));
        let oversized = ["users.read"; ALL_PERMISSIONS.len() + 1];
        for request in [
            Grant {
                request_id: 0,
                ..grant()
            },
            Grant {
                role_id: -1,
                ..grant()
            },
            Grant {
                tenant_id: 0,
                ..grant()
            },
            Grant {
                domain_scope: Some(13),
                ..grant()
            },
            Grant {
                issued_at: -1,
                ..grant()
            },
            Grant {
                expires_at: i64::MAX,
                ..grant()
            },
            Grant {
                permissions: &[],
                ..grant()
            },
            Grant {
                permissions: &oversized,
                ..grant()
            },
            Grant {
                permissions: &["users.read", "users.read"],
                ..grant()
            },
            Grant {
                permissions: &["users.read\u{200b}"],
                ..grant()
            },
            Grant {
                permissions: &["USERS.READ"],
                ..grant()
            },
            Grant {
                permissions: &["*"],
                ..grant()
            },
        ] {
            assert_eq!(format!("{:?}", check(request, 11)), "Err(Denied)");
        }
    }
}
