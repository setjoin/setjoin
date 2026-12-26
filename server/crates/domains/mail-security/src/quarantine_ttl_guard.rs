//! In-memory release preflight for one pending quarantine row. Share one guard
//! across all attempts on that row. Supply trusted UTC Unix seconds, the stored
//! classification and owner, live grants and verified audit records. Never
//! derive authority or classification from the release request.
//!
//! Only a fresh admission may initiate a release. The reducer still owns the
//! atomic pending-row check, live scope and expiry checks, audit and delivery
//! effects across processes, restarts and uncertain commit outcomes.
#![forbid(unsafe_code)]

pub const MAX_RETENTION_DAYS: i64 = 30;
const DAY_SECONDS: i64 = 86_400;
// 9999-12-31T23:59:59Z
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Item {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub quarantine_id: i64,
    pub message_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    Spam,
    HighConfidenceMalware,
    HighConfidencePhish,
    /// Missing, unsupported or conflicting scanner evidence.
    Unknown,
}

/// Effective tenant settings, refreshed on every attempt including retries.
#[derive(Clone, Copy)]
pub struct ReleasePolicy {
    pub tenant_id: i64,
    pub allow_user_release: bool,
    pub allow_admin_override: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// From the authenticated mailbox mutation capability.
    MailboxUser,
    /// Requires live security.write permission and reach to this mailbox owner.
    SecurityAdmin,
}

/// Trusted projection of the authenticated principal and its resolved scope.
/// Even an organization-wide grant must resolve to one tenant and mailbox.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Grant {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub actor_id: i64,
    pub role: Role,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReleaseRequest {
    pub item: Item,
    /// Stable server-assigned identity for this operation and its retries.
    pub operation_id: [u8; 16],
}

/// Verified approval of this specific override from the audit store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OverrideAudit {
    pub audit_id: i64,
    pub admin_id: i64,
    pub request: ReleaseRequest,
    pub verdict: Verdict,
    pub approved_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidItem,
    InvalidRetention,
    InvalidTime,
    ClockRegression,
    OutsideScope,
    InvalidOperation,
    UserReleaseForbidden,
    OverrideForbidden,
    InvalidAudit,
    UnknownVerdict,
    Expired,
    AlreadyReleased,
}

#[derive(Debug, Eq, PartialEq)]
#[must_use = "only Admitted may initiate release"]
pub enum Release {
    Admitted,
    /// Identical authorized retry. Never repeat delivery or audit effects.
    Replay,
}

#[derive(Eq, PartialEq)]
struct Admission {
    actor_id: i64,
    operation_id: [u8; 16],
    audit: Option<OverrideAudit>,
}

pub struct QuarantineGuard {
    item: Item,
    owner_id: i64,
    verdict: Verdict,
    quarantined_at: i64,
    expires_at: i64,
    last_seen: i64,
    admission: Option<Admission>,
}

impl QuarantineGuard {
    /// Start once from a verified pending row and its original retention
    /// policy. No lookup, denial or retry can extend the deadline.
    pub fn new(
        item: Item,
        owner_id: i64,
        verdict: Verdict,
        quarantined_at: i64,
        retention_days: i64,
    ) -> Result<Self, Denial> {
        if item.tenant_id <= 0
            || item.mailbox_id <= 0
            || item.quarantine_id <= 0
            || item.message_id <= 0
            || owner_id <= 0
        {
            return Err(Denial::InvalidItem);
        }
        if !(1..=MAX_RETENTION_DAYS).contains(&retention_days) {
            return Err(Denial::InvalidRetention);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&quarantined_at) {
            return Err(Denial::InvalidTime);
        }
        let expires_at = retention_days
            .checked_mul(DAY_SECONDS)
            .and_then(|ttl| quarantined_at.checked_add(ttl))
            .filter(|&at| at <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        Ok(Self {
            item,
            owner_id,
            verdict,
            quarantined_at,
            expires_at,
            last_seen: quarantined_at,
            admission: None,
        })
    }

    /// Exclusive UTC release deadline, in Unix seconds.
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }

    /// A scoped retention sweep can observe expiry even for unknown verdicts.
    /// Once observed, clock rollback cannot reopen the release window.
    pub fn is_expired(&mut self, tenant_id: i64, now: i64) -> Result<bool, Denial> {
        if tenant_id != self.item.tenant_id {
            return Err(Denial::OutsideScope);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if now < self.last_seen {
            return Err(Denial::ClockRegression);
        }
        self.last_seen = now;
        Ok(now >= self.expires_at)
    }

    /// Check live authority before consulting the release fence. A user cannot
    /// switch to the override path by supplying an administrator's audit.
    pub fn release(
        &mut self,
        policy: ReleasePolicy,
        grant: Grant,
        request: ReleaseRequest,
        audit: Option<OverrideAudit>,
        now: i64,
    ) -> Result<Release, Denial> {
        if policy.tenant_id != self.item.tenant_id
            || grant.tenant_id != self.item.tenant_id
            || grant.mailbox_id != self.item.mailbox_id
            || grant.actor_id <= 0
            || (grant.role == Role::MailboxUser && grant.actor_id != self.owner_id)
            || request.item != self.item
        {
            return Err(Denial::OutsideScope);
        }
        // Remember trusted time even on a denied attempt, but disclose no
        // expiry or previous admission until authorization succeeds.
        let expired = self.is_expired(grant.tenant_id, now)?;
        if request.operation_id == [0; 16] {
            return Err(Denial::InvalidOperation);
        }
        match grant.role {
            Role::MailboxUser => {
                if !policy.allow_user_release || audit.is_some() {
                    return Err(Denial::UserReleaseForbidden);
                }
            }
            Role::SecurityAdmin => {
                if !policy.allow_admin_override {
                    return Err(Denial::OverrideForbidden);
                }
                let evidence = audit.ok_or(Denial::InvalidAudit)?;
                if evidence.audit_id <= 0
                    || evidence.admin_id != grant.actor_id
                    || evidence.request != request
                    || evidence.verdict != self.verdict
                    || !(self.quarantined_at..=now).contains(&evidence.approved_at)
                {
                    return Err(Denial::InvalidAudit);
                }
            }
        }
        match self.verdict {
            Verdict::Unknown => return Err(Denial::UnknownVerdict),
            Verdict::HighConfidenceMalware | Verdict::HighConfidencePhish => {
                if grant.role != Role::SecurityAdmin {
                    return Err(Denial::UserReleaseForbidden);
                }
            }
            Verdict::Spam => {}
        }
        if expired {
            return Err(Denial::Expired);
        }

        let candidate = Admission {
            actor_id: grant.actor_id,
            operation_id: request.operation_id,
            audit,
        };
        match &self.admission {
            Some(previous) if previous == &candidate => Ok(Release::Replay),
            Some(_) => Err(Denial::AlreadyReleased),
            None => {
                self.admission = Some(candidate);
                Ok(Release::Admitted)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ITEM: Item = Item {
        tenant_id: 1,
        mailbox_id: 2,
        quarantine_id: 3,
        message_id: 4,
    };
    const POLICY: ReleasePolicy = ReleasePolicy {
        tenant_id: ITEM.tenant_id,
        allow_user_release: true,
        allow_admin_override: true,
    };
    const USER: Grant = Grant {
        tenant_id: ITEM.tenant_id,
        mailbox_id: ITEM.mailbox_id,
        actor_id: 5,
        role: Role::MailboxUser,
    };
    const ADMIN: Grant = Grant {
        actor_id: 6,
        role: Role::SecurityAdmin,
        ..USER
    };
    const REQUEST: ReleaseRequest = ReleaseRequest {
        item: ITEM,
        operation_id: [7; 16],
    };
    const AUDIT: OverrideAudit = OverrideAudit {
        audit_id: 8,
        admin_id: ADMIN.actor_id,
        request: REQUEST,
        verdict: Verdict::HighConfidenceMalware,
        approved_at: 11,
    };

    fn pending(verdict: Verdict) -> QuarantineGuard {
        QuarantineGuard::new(ITEM, USER.actor_id, verdict, 10, 1).unwrap()
    }

    #[test]
    fn rejects_invalid_identity_retention_and_unrepresentable_deadlines() {
        for item in [
            Item {
                tenant_id: 0,
                ..ITEM
            },
            Item {
                mailbox_id: -1,
                ..ITEM
            },
            Item {
                quarantine_id: 0,
                ..ITEM
            },
            Item {
                message_id: -1,
                ..ITEM
            },
        ] {
            assert_eq!(
                QuarantineGuard::new(item, USER.actor_id, Verdict::Spam, 0, 1).err(),
                Some(Denial::InvalidItem)
            );
        }
        assert_eq!(
            QuarantineGuard::new(ITEM, 0, Verdict::Spam, 0, 1).err(),
            Some(Denial::InvalidItem)
        );
        for days in [i64::MIN, -1, 0, MAX_RETENTION_DAYS + 1, i64::MAX] {
            assert_eq!(
                QuarantineGuard::new(ITEM, USER.actor_id, Verdict::Spam, 0, days).err(),
                Some(Denial::InvalidRetention)
            );
        }
        for at in [-1, MAX_UNIX_SECONDS - DAY_SECONDS + 1, i64::MAX] {
            assert_eq!(
                QuarantineGuard::new(ITEM, USER.actor_id, Verdict::Spam, at, 1).err(),
                Some(Denial::InvalidTime)
            );
        }
        let guard = QuarantineGuard::new(ITEM, USER.actor_id, Verdict::Spam, 0, 30).unwrap();
        assert_eq!(guard.expires_at(), 2_592_000);
    }

    #[test]
    fn malware_and_phish_never_have_a_user_release_path() {
        for verdict in [Verdict::HighConfidenceMalware, Verdict::HighConfidencePhish] {
            let mut guard = pending(verdict);
            let audit = OverrideAudit { verdict, ..AUDIT };
            for evidence in [
                None,
                Some(audit),
                Some(OverrideAudit {
                    admin_id: USER.actor_id,
                    ..audit
                }),
            ] {
                assert_eq!(
                    guard.release(POLICY, USER, REQUEST, evidence, 12),
                    Err(Denial::UserReleaseForbidden)
                );
            }
            assert_eq!(
                guard.release(POLICY, ADMIN, REQUEST, Some(audit), 12),
                Ok(Release::Admitted)
            );
        }
    }

    #[test]
    fn unknown_evidence_blocks_both_roles_but_still_expires() {
        let mut guard = pending(Verdict::Unknown);
        let audit = OverrideAudit {
            verdict: Verdict::Unknown,
            ..AUDIT
        };
        for (grant, evidence) in [(USER, None), (ADMIN, Some(audit))] {
            assert_eq!(
                guard.release(POLICY, grant, REQUEST, evidence, 12),
                Err(Denial::UnknownVerdict)
            );
        }
        assert_eq!(guard.is_expired(ITEM.tenant_id, 86_410), Ok(true));
    }

    #[test]
    fn override_requires_exact_audit_binding_and_live_policy() {
        let mut guard = pending(AUDIT.verdict);
        let disabled = ReleasePolicy {
            allow_admin_override: false,
            ..POLICY
        };
        let attempt = |guard: &mut QuarantineGuard, policy, audit| {
            guard.release(policy, ADMIN, REQUEST, audit, 12)
        };
        assert_eq!(
            attempt(&mut guard, disabled, Some(AUDIT)),
            Err(Denial::OverrideForbidden)
        );
        assert_eq!(attempt(&mut guard, POLICY, None), Err(Denial::InvalidAudit));
        for audit in [
            OverrideAudit {
                audit_id: 0,
                ..AUDIT
            },
            OverrideAudit {
                admin_id: USER.actor_id,
                ..AUDIT
            },
            OverrideAudit {
                verdict: Verdict::Spam,
                ..AUDIT
            },
            OverrideAudit {
                approved_at: 9,
                ..AUDIT
            },
            OverrideAudit {
                approved_at: 13,
                ..AUDIT
            },
            OverrideAudit {
                request: ReleaseRequest {
                    operation_id: [9; 16],
                    ..REQUEST
                },
                ..AUDIT
            },
            OverrideAudit {
                request: ReleaseRequest {
                    item: Item {
                        tenant_id: 9,
                        ..ITEM
                    },
                    ..REQUEST
                },
                ..AUDIT
            },
        ] {
            assert_eq!(
                attempt(&mut guard, POLICY, Some(audit)),
                Err(Denial::InvalidAudit)
            );
        }
        assert_eq!(
            attempt(&mut guard, POLICY, Some(AUDIT)),
            Ok(Release::Admitted)
        );
        assert_eq!(
            attempt(&mut guard, POLICY, Some(AUDIT)),
            Ok(Release::Replay)
        );
        assert_eq!(
            attempt(&mut guard, disabled, Some(AUDIT)),
            Err(Denial::OverrideForbidden)
        );
        assert_eq!(attempt(&mut guard, POLICY, None), Err(Denial::InvalidAudit));
        let changed = OverrideAudit {
            audit_id: 9,
            ..AUDIT
        };
        assert_eq!(
            attempt(&mut guard, POLICY, Some(changed)),
            Err(Denial::AlreadyReleased)
        );
    }

    #[test]
    fn once_only_across_roles_operations_and_retries() {
        let mut guard = pending(Verdict::Spam);
        let disabled = ReleasePolicy {
            allow_user_release: false,
            ..POLICY
        };
        let empty = ReleaseRequest {
            operation_id: [0; 16],
            ..REQUEST
        };
        assert_eq!(
            guard.release(POLICY, USER, empty, None, 10),
            Err(Denial::InvalidOperation)
        );
        assert_eq!(
            guard.release(disabled, USER, REQUEST, None, 10),
            Err(Denial::UserReleaseForbidden)
        );
        assert_eq!(
            guard.release(POLICY, USER, REQUEST, None, 10),
            Ok(Release::Admitted)
        );
        assert_eq!(
            guard.release(disabled, USER, REQUEST, None, 11),
            Err(Denial::UserReleaseForbidden)
        );
        let other = ReleaseRequest {
            operation_id: [8; 16],
            ..REQUEST
        };
        assert_eq!(
            guard.release(POLICY, USER, other, None, 12),
            Err(Denial::AlreadyReleased)
        );
        let audit = OverrideAudit {
            verdict: Verdict::Spam,
            ..AUDIT
        };
        assert_eq!(
            guard.release(POLICY, ADMIN, REQUEST, Some(audit), 12),
            Err(Denial::AlreadyReleased)
        );
        assert_eq!(
            guard.release(POLICY, USER, REQUEST, None, 12),
            Ok(Release::Replay)
        );
        assert_eq!(
            guard.release(POLICY, USER, REQUEST, None, 86_410),
            Err(Denial::Expired)
        );
    }

    #[test]
    fn scope_checks_precede_clock_changes_and_replay() {
        let mut guard = pending(Verdict::Spam);
        for expected in [Release::Admitted, Release::Replay] {
            let late = guard.expires_at();
            assert_eq!(guard.is_expired(9, late), Err(Denial::OutsideScope));
            for grant in [
                Grant {
                    actor_id: 9,
                    ..USER
                },
                Grant {
                    tenant_id: 9,
                    ..USER
                },
                Grant {
                    mailbox_id: 9,
                    ..USER
                },
                Grant {
                    actor_id: 0,
                    ..ADMIN
                },
                Grant {
                    tenant_id: 9,
                    ..ADMIN
                },
                Grant {
                    mailbox_id: 9,
                    ..ADMIN
                },
            ] {
                assert_eq!(
                    guard.release(POLICY, grant, REQUEST, None, late),
                    Err(Denial::OutsideScope)
                );
            }
            for item in [
                Item {
                    tenant_id: 9,
                    ..ITEM
                },
                Item {
                    mailbox_id: 9,
                    ..ITEM
                },
                Item {
                    quarantine_id: 9,
                    ..ITEM
                },
                Item {
                    message_id: 9,
                    ..ITEM
                },
            ] {
                let request = ReleaseRequest { item, ..REQUEST };
                assert_eq!(
                    guard.release(POLICY, USER, request, None, late),
                    Err(Denial::OutsideScope)
                );
            }
            let foreign = ReleasePolicy {
                tenant_id: 9,
                ..POLICY
            };
            assert_eq!(
                guard.release(foreign, USER, REQUEST, None, late),
                Err(Denial::OutsideScope)
            );
            assert_eq!(guard.release(POLICY, USER, REQUEST, None, 12), Ok(expected));
        }
    }

    #[test]
    fn policy_denials_hide_expiry_without_resetting_the_clock() {
        let mut guard = pending(Verdict::Spam);
        let disabled = ReleasePolicy {
            allow_user_release: false,
            allow_admin_override: false,
            ..POLICY
        };
        let audit = OverrideAudit {
            verdict: Verdict::Spam,
            ..AUDIT
        };
        assert_eq!(
            guard.release(disabled, USER, REQUEST, None, 86_410),
            Err(Denial::UserReleaseForbidden)
        );
        assert_eq!(
            guard.release(disabled, ADMIN, REQUEST, Some(audit), 86_410),
            Err(Denial::OverrideForbidden)
        );
        assert_eq!(
            guard.release(POLICY, USER, REQUEST, None, 86_409),
            Err(Denial::ClockRegression)
        );
        assert_eq!(
            guard.release(POLICY, USER, REQUEST, None, 86_410),
            Err(Denial::Expired)
        );
    }

    #[test]
    fn expiry_is_exclusive_and_clock_rollback_cannot_revive_an_item() {
        let mut guard = pending(AUDIT.verdict);
        for now in [-1, i64::MAX] {
            assert_eq!(
                guard.is_expired(ITEM.tenant_id, now),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            guard.is_expired(ITEM.tenant_id, 9),
            Err(Denial::ClockRegression)
        );
        assert_eq!(guard.is_expired(ITEM.tenant_id, 86_409), Ok(false));
        assert_eq!(
            guard.release(POLICY, ADMIN, REQUEST, Some(AUDIT), 12),
            Err(Denial::ClockRegression)
        );
        assert_eq!(
            guard.release(POLICY, ADMIN, REQUEST, Some(AUDIT), 86_410),
            Err(Denial::Expired)
        );
        assert_eq!(
            guard.release(POLICY, ADMIN, REQUEST, Some(AUDIT), 86_409),
            Err(Denial::ClockRegression)
        );
        assert_eq!(guard.is_expired(ITEM.tenant_id, 86_411), Ok(true));
        let mut spam = pending(Verdict::Spam);
        assert_eq!(
            spam.release(POLICY, USER, REQUEST, None, 86_409),
            Ok(Release::Admitted)
        );
    }
}
