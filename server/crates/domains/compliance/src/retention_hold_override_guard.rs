//! Resolve protection for one item and preview a change to one policy deadline.
//! Use a complete, verified snapshot and a trusted UTC clock. On error retain
//! the item. Delete means eligible for disposition review only.
//!
//! Dual approval can shorten a locked policy. It cannot release a legal hold,
//! an independent preservation lock or provider WORM retention. The writer
//! must recheck live grants and protection, prevent request replay and commit
//! the change and audit together. This module performs no I/O.
#![forbid(unsafe_code)]

use crate::hold_scope_resolver::{self, Hold, Item, SearchMatches};
use crate::retention_label_cascade::Holds;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::HashSet;

pub const MAX_POLICIES: usize = 4096;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// An applicable policy projected onto this item. Deadlines are exclusive.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub item: Item,
    pub policy_id: i64,
    pub retain_until_unix_seconds: i64,
    pub locked: bool,
}

/// None denotes incomplete inventory. Some(&[]) denotes verified absence.
/// Missing search membership conservatively includes applicable query holds.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub item: Item,
    pub now_unix_seconds: i64,
    pub policies: Option<&'a [Policy]>,
    pub holds: Option<&'a [Hold]>,
    pub matches: Option<SearchMatches<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    LegalHold,
    PreservationLock,
    LongestRetention,
    Delete,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Resolution {
    pub decision: Decision,
    /// Latest active policy deadline, even when a hold takes precedence.
    /// Independent holds may continue indefinitely beyond this instant.
    pub longest_until_unix_seconds: Option<i64>,
}

/// Fixed audit fields only. Denials use the closed Error codes below.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditDescriptor {
    pub before: Decision,
    pub after: Decision,
    pub dual_approval: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    InvalidTime,
    IncompleteInventory,
    TooManyPolicies,
    InvalidPolicy,
    DuplicatePolicy,
    AllocationFailed,
    Hold(hold_scope_resolver::Error),
    InvalidRequest,
    StalePolicy,
    NotShortening,
    SecondApprovalRequired,
    SelfApproval,
    ApprovalMismatch,
    LegalHold,
    PreservationLock,
}

fn valid_time(seconds: i64) -> bool {
    (0..=MAX_UNIX_SECONDS).contains(&seconds)
}

struct Validated<'a> {
    policies: &'a [Policy],
    holds: Holds,
    now: i64,
}

impl<'a> Snapshot<'a> {
    fn validate(self, tenant_id: i64) -> Result<Validated<'a>, Error> {
        if tenant_id <= 0 || self.item.tenant_id != tenant_id {
            return Err(Error::Forbidden);
        }
        if !valid_time(self.now_unix_seconds) {
            return Err(Error::InvalidTime);
        }
        let policies = self.policies.ok_or(Error::IncompleteInventory)?;
        let holds = self.holds.ok_or(Error::IncompleteInventory)?;
        if policies.len() > MAX_POLICIES {
            return Err(Error::TooManyPolicies);
        }
        let mut ids = HashSet::new();
        ids.try_reserve(policies.len())
            .map_err(|_| Error::AllocationFailed)?;
        for policy in policies {
            if policy.item != self.item || policy.policy_id <= 0 {
                return Err(Error::InvalidPolicy);
            }
            if !valid_time(policy.retain_until_unix_seconds) {
                return Err(Error::InvalidTime);
            }
            if !ids.insert(policy.policy_id) {
                return Err(Error::DuplicatePolicy);
            }
        }
        let protection = hold_scope_resolver::resolve(
            tenant_id,
            self.item,
            holds,
            self.matches,
            self.now_unix_seconds,
        )
        .map_err(Error::Hold)?;
        Ok(Validated {
            policies,
            holds: protection.retention_holds(),
            now: self.now_unix_seconds,
        })
    }
}

impl Validated<'_> {
    fn resolve(&self, change: Option<Shortening>) -> Resolution {
        let mut longest = None;
        let mut locked = self.holds.retention_lock;
        for &policy in self.policies {
            let until = match change {
                Some(edit) if edit.current == policy => edit.new_until_unix_seconds,
                _ => policy.retain_until_unix_seconds,
            };
            if self.now < until {
                longest = longest.max(Some(until));
                locked |= policy.locked;
            }
        }
        let decision = if self.holds.litigation || self.holds.in_place {
            Decision::LegalHold
        } else if locked {
            Decision::PreservationLock
        } else if longest.is_some() {
            Decision::LongestRetention
        } else {
            Decision::Delete
        };
        Resolution {
            decision,
            longest_until_unix_seconds: longest,
        }
    }
}

/// Supply the authenticated tenant independently of the item snapshot.
pub fn resolve(tenant_id: i64, snapshot: Snapshot<'_>) -> Result<Resolution, Error> {
    Ok(snapshot.validate(tenant_id)?.resolve(None))
}

/// Both votes cover the same server-issued request and exact policy pre-image.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Shortening {
    pub request_id: i64,
    pub current: Policy,
    /// May expire the policy now, never backdate it.
    pub new_until_unix_seconds: i64,
}

/// A vote uses fresh principals from the actor's own authenticated request.
pub struct Approval<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub change: Shortening,
}

struct Vote {
    actor: ActorId,
    change: Shortening,
}

fn require_direct_user(
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant_id: Option<&str>,
) -> Result<(), Error> {
    if guest || impersonator.is_some() || agent_grant_id.is_some() {
        return Err(Error::Forbidden);
    }
    Ok(())
}

impl Approval<'_> {
    fn verify(self) -> Result<Vote, Error> {
        let Self {
            user,
            admin,
            change,
        } = self;
        require_direct_user(user.is_guest(), user.impersonator(), user.agent_grant_id())?;
        verify_writer(
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            user.domain_id(),
            |required| admin.require_global_permission(required).is_ok(),
            change,
        )
    }
}

fn verify_writer(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    tenant: Option<i64>,
    has_global: impl FnOnce(&[&str]) -> bool,
    change: Shortening,
) -> Result<Vote, Error> {
    let item = change.current.item;
    if user != admin
        || item.tenant_id <= 0
        || tenant != Some(item.tenant_id)
        || !has_global(&["compliance.write"])
    {
        return Err(Error::Forbidden);
    }
    if change.request_id <= 0
        || item.mailbox_id <= 0
        || item.item_id <= 0
        || change.current.policy_id <= 0
    {
        return Err(Error::InvalidRequest);
    }
    if !valid_time(change.current.retain_until_unix_seconds)
        || !valid_time(change.new_until_unix_seconds)
    {
        return Err(Error::InvalidTime);
    }
    Ok(Vote {
        actor: user.0,
        change,
    })
}

/// A single writer may shorten an unlocked policy. Every supplied vote is
/// checked, even if optional. Approval never bypasses independent protection.
pub fn plan_shortening(
    snapshot: Snapshot<'_>,
    first: Approval<'_>,
    second: Option<Approval<'_>>,
) -> Result<AuditDescriptor, Error> {
    plan(
        snapshot,
        first.verify()?,
        second.map(Approval::verify).transpose()?,
    )
}

fn plan(
    snapshot: Snapshot<'_>,
    first: Vote,
    second: Option<Vote>,
) -> Result<AuditDescriptor, Error> {
    let change = first.change;
    let current = change.current;
    let state = snapshot.validate(current.item.tenant_id)?;
    if !state.policies.contains(&current) {
        return Err(Error::StalePolicy);
    }
    if !(state.now..current.retain_until_unix_seconds).contains(&change.new_until_unix_seconds) {
        return Err(Error::NotShortening);
    }
    // A second vote can never remedy an independent veto.
    if state.holds.litigation || state.holds.in_place {
        return Err(Error::LegalHold);
    }
    if state.holds.retention_lock {
        return Err(Error::PreservationLock);
    }
    if let Some(other) = &second {
        if other.actor == first.actor {
            return Err(Error::SelfApproval);
        }
        if other.change != change {
            return Err(Error::ApprovalMismatch);
        }
    } else if current.locked {
        return Err(Error::SecondApprovalRequired);
    }
    Ok(AuditDescriptor {
        before: state.resolve(None).decision,
        after: state.resolve(Some(change)).decision,
        dual_approval: second.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hold_scope_resolver::Scope;

    const ITEM: Item = Item {
        tenant_id: 7,
        mailbox_id: 8,
        item_id: 9,
    };
    const LOCKED: Policy = Policy {
        item: ITEM,
        policy_id: 10,
        retain_until_unix_seconds: 100,
        locked: true,
    };
    const LONG: Policy = Policy {
        policy_id: 11,
        retain_until_unix_seconds: 150,
        locked: false,
        ..LOCKED
    };
    const LEGAL: Hold = Hold {
        tenant_id: ITEM.tenant_id,
        hold_id: 12,
        scope: Scope::Litigation {
            mailbox_id: ITEM.mailbox_id,
        },
        placed_at_unix_seconds: 0,
        expires_at_unix_seconds: Some(70),
        released_at_unix_seconds: None,
    };
    const INDEPENDENT: Hold = Hold {
        hold_id: 13,
        scope: Scope::PreservationLock { mailbox_id: None },
        expires_at_unix_seconds: Some(90),
        ..LEGAL
    };
    const SNAPSHOT: Snapshot<'static> = Snapshot {
        item: ITEM,
        now_unix_seconds: 50,
        policies: Some(&[LOCKED, LONG]),
        holds: Some(&[]),
        matches: None,
    };
    const CHANGE: Shortening = Shortening {
        request_id: 14,
        current: LOCKED,
        new_until_unix_seconds: 50,
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn writer(id: i64, change: Shortening) -> Result<Vote, Error> {
        let principal = (actor(id), Generation(1));
        verify_writer(
            principal,
            principal,
            Some(7),
            |p| p == ["compliance.write"],
            change,
        )
    }

    fn dual(snapshot: Snapshot<'_>, change: Shortening) -> Result<AuditDescriptor, Error> {
        plan(snapshot, writer(1, change)?, Some(writer(2, change)?))
    }

    #[test]
    fn precedence_is_order_independent_and_expiry_is_exclusive() -> Result<(), Error> {
        for policies in [[LOCKED, LONG], [LONG, LOCKED]] {
            for (now, decision, longest) in [
                (0, Decision::LegalHold, Some(150)),
                (69, Decision::LegalHold, Some(150)),
                (70, Decision::PreservationLock, Some(150)),
                (99, Decision::PreservationLock, Some(150)),
                (100, Decision::LongestRetention, Some(150)),
                (149, Decision::LongestRetention, Some(150)),
                (150, Decision::Delete, None),
                (MAX_UNIX_SECONDS, Decision::Delete, None),
            ] {
                let snapshot = Snapshot {
                    policies: Some(&policies),
                    holds: Some(&[INDEPENDENT, LEGAL]),
                    now_unix_seconds: now,
                    ..SNAPSHOT
                };
                assert_eq!(
                    resolve(7, snapshot)?,
                    Resolution {
                        decision,
                        longest_until_unix_seconds: longest,
                    }
                );
            }
        }
        Ok(())
    }

    #[test]
    fn two_votes_cannot_release_independent_protection() -> Result<(), Error> {
        let query = Hold {
            scope: Scope::InPlaceQuery {
                mailbox_id: 8,
                search_id: 3,
            },
            ..LEGAL
        };
        for (hold, decision, error) in [
            (LEGAL, Decision::LegalHold, Error::LegalHold),
            (query, Decision::LegalHold, Error::LegalHold),
            (
                INDEPENDENT,
                Decision::PreservationLock,
                Error::PreservationLock,
            ),
        ] {
            let holds = [hold];
            let held = Snapshot {
                holds: Some(&holds),
                ..SNAPSHOT
            };
            let alone = Snapshot {
                policies: Some(&[]),
                ..held
            };
            assert_eq!(resolve(7, alone)?.decision, decision);
            assert_eq!(plan(held, writer(1, CHANGE)?, None), Err(error));
            assert_eq!(dual(held, CHANGE), Err(error));
        }
        let holds = [query];
        let clear = Snapshot {
            matches: Some(SearchMatches {
                item: ITEM,
                search_ids: &[],
            }),
            holds: Some(&holds),
            ..SNAPSHOT
        };
        assert_eq!(dual(clear, CHANGE)?.after, Decision::LongestRetention);
        Ok(())
    }

    #[test]
    fn shortening_one_policy_never_expires_another() -> Result<(), Error> {
        let same_deadline = Policy {
            policy_id: 15,
            ..LOCKED
        };
        let policies = [LOCKED, same_deadline];
        let overlap = Snapshot {
            policies: Some(&policies),
            ..SNAPSHOT
        };
        assert_eq!(dual(overlap, CHANGE)?.after, Decision::PreservationLock);

        let shorter = Policy {
            locked: false,
            ..LOCKED
        };
        let policies = [LONG, shorter];
        let ordinary = Snapshot {
            policies: Some(&policies),
            ..SNAPSHOT
        };
        assert_eq!(resolve(7, ordinary)?.longest_until_unix_seconds, Some(150));
        let change = Shortening {
            current: LONG,
            ..CHANGE
        };
        let audit = plan(ordinary, writer(1, change)?, None)?;
        assert_eq!(audit.after, Decision::LongestRetention);
        Ok(())
    }

    #[test]
    fn validate_all_evidence_before_selecting_a_winner() {
        let held = Snapshot {
            holds: Some(&[LEGAL]),
            ..SNAPSHOT
        };
        for tenant in [0, -1, 8] {
            assert_eq!(resolve(tenant, held), Err(Error::Forbidden));
        }
        for snapshot in [
            Snapshot {
                policies: None,
                ..held
            },
            Snapshot {
                holds: None,
                ..held
            },
        ] {
            assert_eq!(resolve(7, snapshot), Err(Error::IncompleteInventory));
            assert_eq!(dual(snapshot, CHANGE), Err(Error::IncompleteInventory));
        }
        for item in [
            Item {
                tenant_id: 8,
                ..ITEM
            },
            Item {
                mailbox_id: 9,
                ..ITEM
            },
            Item {
                item_id: 10,
                ..ITEM
            },
        ] {
            let policies = [LOCKED, Policy { item, ..LONG }];
            assert_eq!(
                resolve(
                    7,
                    Snapshot {
                        policies: Some(&policies),
                        ..held
                    }
                ),
                Err(Error::InvalidPolicy)
            );
        }
        let duplicate = Snapshot {
            policies: Some(&[LOCKED, LOCKED]),
            ..held
        };
        assert_eq!(dual(duplicate, CHANGE), Err(Error::DuplicatePolicy));
        let excessive = vec![LONG; MAX_POLICIES + 1];
        assert_eq!(
            resolve(
                7,
                Snapshot {
                    policies: Some(&excessive),
                    ..held
                }
            ),
            Err(Error::TooManyPolicies)
        );
        let foreign = [Hold {
            tenant_id: 8,
            ..LEGAL
        }];
        assert_eq!(
            resolve(
                7,
                Snapshot {
                    holds: Some(&foreign),
                    ..held
                }
            ),
            Err(Error::Hold(hold_scope_resolver::Error::TenantMismatch))
        );
    }

    #[test]
    fn invalid_clocks_deadlines_and_hold_history_fail_closed() {
        for invalid in [i64::MIN, -1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            let clock = Snapshot {
                now_unix_seconds: invalid,
                ..SNAPSHOT
            };
            assert_eq!(resolve(7, clock), Err(Error::InvalidTime));
            assert_eq!(dual(clock, CHANGE), Err(Error::InvalidTime));
            let bad = Policy {
                retain_until_unix_seconds: invalid,
                ..LOCKED
            };
            let policies = [LONG, bad];
            let held = Snapshot {
                policies: Some(&policies),
                holds: Some(&[LEGAL]),
                ..SNAPSHOT
            };
            assert_eq!(resolve(7, held), Err(Error::InvalidTime));
            assert_eq!(
                dual(
                    SNAPSHOT,
                    Shortening {
                        current: bad,
                        ..CHANGE
                    }
                ),
                Err(Error::InvalidTime)
            );
            assert_eq!(
                dual(
                    SNAPSHOT,
                    Shortening {
                        new_until_unix_seconds: invalid,
                        ..CHANGE
                    }
                ),
                Err(Error::InvalidTime)
            );
            let holds = [Hold {
                placed_at_unix_seconds: invalid,
                ..LEGAL
            }];
            assert_eq!(
                dual(
                    Snapshot {
                        holds: Some(&holds),
                        ..SNAPSHOT
                    },
                    CHANGE
                ),
                Err(Error::Hold(hold_scope_resolver::Error::InvalidTime))
            );
        }
    }

    #[test]
    fn each_writer_needs_direct_matching_principals_and_exact_permission() {
        assert_eq!(require_direct_user(false, None, None), Ok(()));
        for (guest, impersonator, grant) in [
            (true, None, None),
            (false, Some(actor(1)), None),
            (false, None, Some("")),
            (false, None, Some("agent")),
        ] {
            assert_eq!(
                require_direct_user(guest, impersonator, grant),
                Err(Error::Forbidden)
            );
        }
        let user = (actor(1), Generation(5));
        let check = |admin, tenant, permission: &str| {
            verify_writer(user, admin, tenant, |p| p == [permission], CHANGE).err()
        };
        for perm in ["compliance.read", "audit.export", "mail.export", ""] {
            assert_eq!(check(user, Some(7), perm), Some(Error::Forbidden));
        }
        for tenant in [None, Some(0), Some(-1), Some(8)] {
            assert_eq!(
                check(user, tenant, "compliance.write"),
                Some(Error::Forbidden)
            );
        }
        for admin in [(actor(2), Generation(5)), (actor(1), Generation(6))] {
            assert_eq!(
                check(admin, Some(7), "compliance.write"),
                Some(Error::Forbidden)
            );
        }
    }

    #[test]
    fn locked_change_requires_distinct_writers_bound_to_identical_terms() -> Result<(), Error> {
        assert_eq!(
            plan(SNAPSHOT, writer(1, CHANGE)?, None),
            Err(Error::SecondApprovalRequired)
        );
        assert_eq!(
            plan(SNAPSHOT, writer(1, CHANGE)?, Some(writer(1, CHANGE)?)),
            Err(Error::SelfApproval)
        );
        for other in [
            Shortening {
                request_id: 99,
                ..CHANGE
            },
            Shortening {
                current: LONG,
                ..CHANGE
            },
            Shortening {
                new_until_unix_seconds: 51,
                ..CHANGE
            },
        ] {
            assert_eq!(
                plan(SNAPSHOT, writer(1, CHANGE)?, Some(writer(2, other)?)),
                Err(Error::ApprovalMismatch)
            );
        }
        let unlocked = Shortening {
            current: Policy {
                locked: false,
                ..LOCKED
            },
            ..CHANGE
        };
        assert_eq!(
            plan(SNAPSHOT, writer(1, unlocked)?, None),
            Err(Error::StalePolicy)
        );
        for end in [49, 100, 101] {
            assert_eq!(
                dual(
                    SNAPSHOT,
                    Shortening {
                        new_until_unix_seconds: end,
                        ..CHANGE
                    }
                ),
                Err(Error::NotShortening)
            );
        }
        Ok(())
    }

    #[test]
    fn preview_preserves_other_policies_and_audits_only_fixed_categories() -> Result<(), Error> {
        let audit = dual(SNAPSHOT, CHANGE)?;
        assert_eq!(
            audit,
            AuditDescriptor {
                before: Decision::PreservationLock,
                after: Decision::LongestRetention,
                dual_approval: true,
            }
        );
        let another = Shortening {
            request_id: 888,
            ..CHANGE
        };
        assert_eq!(
            plan(SNAPSHOT, writer(15, another)?, Some(writer(16, another)?))?,
            audit
        );
        assert_eq!(resolve(7, SNAPSHOT)?.decision, Decision::PreservationLock);
        let later = Shortening {
            new_until_unix_seconds: 51,
            ..CHANGE
        };
        assert_eq!(dual(SNAPSHOT, later)?.after, Decision::PreservationLock);
        let unlocked = Shortening {
            current: LONG,
            ..CHANGE
        };
        let only = Snapshot {
            policies: Some(&[LONG]),
            ..SNAPSHOT
        };
        assert_eq!(
            plan(only, writer(1, unlocked)?, None)?,
            AuditDescriptor {
                before: Decision::LongestRetention,
                after: Decision::Delete,
                dual_approval: false,
            }
        );
        Ok(())
    }
}
