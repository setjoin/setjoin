//! In-memory review of one expired message. Supply fresh, verified controls
//! and canonical identities for every operation. Quorum alone cannot release
//! content. Finalization models a single deletion proposal and performs no I/O.
//! The writer must recheck protection and grants, prevent replay, and commit
//! the disposition and mandatory audit together in the same transaction.
#![forbid(unsafe_code)]

use crate::ediscovery_hold::HoldManager;
use crate::mailbox_audit_log::{self as audit, Action, AuditPolicy, BypassList, MailboxAccess};
use crate::retention_label_cascade::{
    self as cascade, Holds, PolicyTags, RetentionAction, RetentionPolicyTag,
};
use std::collections::BTreeSet;

pub const MAX_REVIEWERS: usize = 256;

/// Operational identities stay out of receipts and diagnostics.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ReviewKey {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub owner_user_id: i64,
    pub message_id: i64,
}

/// Authenticated actor with a live administrative grant for this item.
#[derive(Clone, Copy)]
pub struct Actor {
    pub tenant_id: i64,
    pub user_id: i64,
    pub can_manage_disposition: bool,
}

/// A change to the reviewed terms requires a new review.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    /// At least two distinct reviewers, excluding requester and mailbox owner.
    pub quorum: usize,
    pub tags: PolicyTags,
    pub archive: Option<RetentionPolicyTag>,
    pub start_unix_seconds: i64,
}

/// Bind all snapshots independently to the verified item and tenant.
pub struct Controls<'a> {
    pub key: ReviewKey,
    pub policy: Policy,
    /// Canonical IDs with current, conflict-free reviewer grants for this item.
    pub reviewers: &'a [i64],
    /// Include litigation, in-place holds and preservation locks. Supply
    /// None when coverage is incomplete, even if no hold is known.
    pub item_holds: Option<Holds>,
    pub legal_holds: &'a HoldManager,
    pub audit: &'a AuditPolicy,
    pub bypass: &'a BypassList,
    pub occurred_at_us: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Pending,
    /// Quorum reached. The live controls must still pass at finalization.
    Approved,
    Rejected,
    Finalized,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    Approve,
    Reject,
    Finalize,
}

/// Loggable transition metadata only. A final receipt describes the planned
/// mailbox action and cannot establish that the write committed.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub from: Option<State>,
    pub to: State,
    pub approvals: usize,
    pub quorum: usize,
    pub audit_action: Action,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TenantMismatch,
    ItemMismatch,
    InvalidIdentity,
    Unauthorized,
    InvalidTimestamp,
    InvalidRoster,
    InvalidQuorum,
    PolicyChanged,
    Retention(cascade::Error),
    NotEligibleForDeletion,
    HoldVeto,
    SelfApproval,
    IneligibleReviewer,
    DuplicateVote,
    InvalidTransition,
    Audit(audit::Error),
    AuditRequired,
    AdminBypassWarning,
}

impl Controls<'_> {
    fn check_actor(&self, actor: Actor) -> Result<(), Error> {
        if actor.tenant_id != self.key.tenant_id {
            return Err(Error::TenantMismatch);
        }
        if actor.user_id <= 0 || actor.tenant_id <= 0 {
            return Err(Error::InvalidIdentity);
        }
        if !actor.can_manage_disposition {
            return Err(Error::Unauthorized);
        }
        if self.occurred_at_us < 0 {
            return Err(Error::InvalidTimestamp);
        }
        Ok(())
    }

    fn eligible_reviewers(&self, requester: i64) -> Result<BTreeSet<i64>, Error> {
        if self.reviewers.len() > MAX_REVIEWERS {
            return Err(Error::InvalidRoster);
        }
        let mut eligible = BTreeSet::new();
        for &id in self.reviewers {
            if id <= 0 || !eligible.insert(id) {
                return Err(Error::InvalidRoster);
            }
        }
        eligible.remove(&requester);
        eligible.remove(&self.key.owner_user_id);
        Ok(eligible)
    }

    fn deletion_action(&self, eligible: &BTreeSet<i64>) -> Result<Action, Error> {
        if !(2..=eligible.len()).contains(&self.policy.quorum) {
            return Err(Error::InvalidQuorum);
        }
        // Search membership may be incomplete. Conservatively treat every
        // active mailbox binding, including search holds, as covering the item.
        if self
            .legal_holds
            .unreleased_for_mailbox_at(self.key.mailbox_id, self.occurred_at_us / 1_000_000)
            .next()
            .is_some()
        {
            return Err(Error::HoldVeto);
        }
        let resolution = cascade::resolve(
            self.policy.tags,
            self.policy.archive,
            self.item_holds.ok_or(Error::HoldVeto)?,
            self.policy.start_unix_seconds,
            self.occurred_at_us / 1_000_000,
        )
        .map_err(Error::Retention)?;
        match resolution.decision {
            cascade::Decision::RetainUnderHold => Err(Error::HoldVeto),
            cascade::Decision::RetainExpired => {
                match resolution.inherited.map(|(_, tag)| tag.action) {
                    Some(RetentionAction::DeleteAndAllowRecovery) => Ok(Action::SoftDelete),
                    Some(RetentionAction::PermanentlyDelete) => Ok(Action::HardDelete),
                    _ => Err(Error::NotEligibleForDeletion),
                }
            }
            _ => Err(Error::NotEligibleForDeletion),
        }
    }

    fn require_audit(&self, actor: Actor, action: Action) -> Result<(), Error> {
        let access = MailboxAccess {
            tenant_id: self.key.tenant_id,
            mailbox_id: self.key.mailbox_id,
            owner_user_id: self.key.owner_user_id,
            actor_user_id: actor.user_id,
            admin_access: true,
            action,
            message_id: Some(self.key.message_id),
            occurred_at_us: self.occurred_at_us,
        };
        match self
            .audit
            .evaluate(access, self.bypass)
            .map_err(Error::Audit)?
        {
            audit::Decision::Audit(_) => Ok(()),
            audit::Decision::AdminBypassWarning => Err(Error::AdminBypassWarning),
            _ => Err(Error::AuditRequired),
        }
    }
}

/// One review holds at most MAX_REVIEWERS distinct votes. Terminal states
/// cannot be reopened. The caller owns uniqueness across review instances.
pub struct DispositionReview {
    key: ReviewKey,
    requester: i64,
    policy: Policy,
    approvals: BTreeSet<i64>,
    state: State,
    last_action_us: i64,
}

impl DispositionReview {
    pub fn open(requester: Actor, controls: &Controls<'_>) -> Result<(Self, Receipt), Error> {
        controls.check_actor(requester)?;
        let key = controls.key;
        if key.mailbox_id <= 0 || key.owner_user_id <= 0 || key.message_id <= 0 {
            return Err(Error::InvalidIdentity);
        }
        let eligible = controls.eligible_reviewers(requester.user_id)?;
        controls.deletion_action(&eligible)?;
        controls.require_audit(requester, Action::Update)?;
        let review = Self {
            key,
            requester: requester.user_id,
            policy: controls.policy,
            approvals: BTreeSet::new(),
            state: State::Pending,
            last_action_us: controls.occurred_at_us,
        };
        let receipt = review.receipt(None, Action::Update);
        Ok((review, receipt))
    }

    fn receipt(&self, from: Option<State>, audit_action: Action) -> Receipt {
        Receipt {
            from,
            to: self.state,
            approvals: self.approvals.len(),
            quorum: self.policy.quorum,
            audit_action,
        }
    }

    /// Rejecting preserves the item even if a hold arrived during review.
    /// Approval and finalization both require all prior grants to remain live.
    /// Every failure leaves votes, state and the timestamp unchanged.
    pub fn apply(
        &mut self,
        actor: Actor,
        step: Step,
        controls: &Controls<'_>,
    ) -> Result<Receipt, Error> {
        if controls.key.tenant_id != self.key.tenant_id {
            return Err(Error::TenantMismatch);
        }
        controls.check_actor(actor)?;
        if controls.key != self.key {
            return Err(Error::ItemMismatch);
        }
        if controls.policy != self.policy {
            return Err(Error::PolicyChanged);
        }
        if controls.occurred_at_us < self.last_action_us {
            return Err(Error::InvalidTimestamp);
        }
        let from = self.state;
        match (from, step) {
            (State::Pending, Step::Approve | Step::Reject) | (State::Approved, Step::Finalize) => {}
            _ => return Err(Error::InvalidTransition),
        }
        if actor.user_id == self.requester || actor.user_id == self.key.owner_user_id {
            return Err(Error::SelfApproval);
        }
        let eligible = controls.eligible_reviewers(self.requester)?;
        if !eligible.contains(&actor.user_id) {
            return Err(Error::IneligibleReviewer);
        }
        if step != Step::Finalize && self.approvals.contains(&actor.user_id) {
            return Err(Error::DuplicateVote);
        }
        let action = if step == Step::Reject {
            Action::Update
        } else {
            if !self.approvals.is_subset(&eligible) {
                return Err(Error::IneligibleReviewer);
            }
            let deletion = controls.deletion_action(&eligible)?;
            if step == Step::Finalize {
                deletion
            } else {
                Action::Update
            }
        };
        controls.require_audit(actor, action)?;

        self.state = match step {
            Step::Approve => {
                self.approvals.insert(actor.user_id);
                if self.approvals.len() == self.policy.quorum {
                    State::Approved
                } else {
                    State::Pending
                }
            }
            Step::Reject => State::Rejected,
            Step::Finalize => State::Finalized,
        };
        self.last_action_us = controls.occurred_at_us;
        Ok(self.receipt(Some(from), action))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ediscovery_hold::{HoldBinding, HoldScope, ReleaseApproval};
    use RetentionAction::*;

    const KEY: ReviewKey = ReviewKey {
        tenant_id: 1101,
        mailbox_id: 2202,
        owner_user_id: 3303,
        message_id: 4404,
    };
    const REQUESTER: Actor = actor(5505);
    const FIRST: Actor = actor(6606);
    const SECOND: Actor = actor(7707);
    const THIRD: Actor = actor(8808);
    const CLEAR: Holds = Holds {
        litigation: false,
        in_place: false,
        retention_lock: false,
    };
    const TAG: RetentionPolicyTag = RetentionPolicyTag {
        id: 9909,
        action: PermanentlyDelete,
        retention_days: Some(1),
    };

    const fn actor(user_id: i64) -> Actor {
        Actor {
            tenant_id: KEY.tenant_id,
            user_id,
            can_manage_disposition: true,
        }
    }

    #[derive(Default)]
    struct Fixture {
        holds: HoldManager,
        audit: AuditPolicy,
        bypass: BypassList,
    }

    impl Fixture {
        fn controls(&self) -> Controls<'_> {
            Controls {
                key: KEY,
                policy: Policy {
                    quorum: 2,
                    tags: PolicyTags {
                        personal: Some(TAG),
                        ..PolicyTags::default()
                    },
                    archive: None,
                    start_unix_seconds: 0,
                },
                reviewers: &[3303, 5505, 6606, 7707, 8808],
                item_holds: Some(CLEAR),
                legal_holds: &self.holds,
                audit: &self.audit,
                bypass: &self.bypass,
                occurred_at_us: 86_400_000_000,
            }
        }
    }

    fn pending(c: &Controls<'_>) -> DispositionReview {
        let (review, receipt) = DispositionReview::open(REQUESTER, c).unwrap();
        assert_eq!(
            receipt,
            Receipt {
                from: None,
                to: State::Pending,
                approvals: 0,
                quorum: c.policy.quorum,
                audit_action: Action::Update,
            }
        );
        review
    }

    fn approved(c: &Controls<'_>) -> DispositionReview {
        let mut review = pending(c);
        assert_eq!(
            review.apply(FIRST, Step::Approve, c).unwrap().to,
            State::Pending
        );
        assert_eq!(
            review.apply(SECOND, Step::Approve, c).unwrap().to,
            State::Approved
        );
        review
    }

    #[test]
    fn three_distinct_votes_then_one_finalization_with_redacted_receipts() {
        let fixture = Fixture::default();
        let mut c = fixture.controls();
        c.policy.quorum = 3;
        let mut review = pending(&c);
        for (actor, approvals, to) in [
            (FIRST, 1, State::Pending),
            (SECOND, 2, State::Pending),
            (THIRD, 3, State::Approved),
        ] {
            assert_eq!(
                review.apply(actor, Step::Finalize, &c),
                Err(Error::InvalidTransition)
            );
            let receipt = review.apply(actor, Step::Approve, &c).unwrap();
            assert_eq!(
                receipt,
                Receipt {
                    from: Some(State::Pending),
                    to,
                    approvals,
                    quorum: 3,
                    audit_action: Action::Update,
                }
            );
        }
        assert_eq!(
            review.apply(THIRD, Step::Approve, &c),
            Err(Error::InvalidTransition)
        );
        let receipt = review.apply(FIRST, Step::Finalize, &c).unwrap();
        assert_eq!(
            receipt,
            Receipt {
                from: Some(State::Approved),
                to: State::Finalized,
                approvals: 3,
                quorum: 3,
                audit_action: Action::HardDelete,
            }
        );
        let log = format!("{receipt:?}");
        for id in [
            1101,
            2202,
            3303,
            4404,
            5505,
            6606,
            7707,
            8808,
            9909,
            c.occurred_at_us,
        ] {
            assert!(!log.contains(&id.to_string()));
        }
        for step in [Step::Approve, Step::Reject, Step::Finalize] {
            assert_eq!(review.apply(FIRST, step, &c), Err(Error::InvalidTransition));
        }
    }

    #[test]
    fn requester_owner_and_duplicate_votes_cannot_supply_quorum() {
        let fixture = Fixture::default();
        let c = fixture.controls();
        let mut review = pending(&c);
        for actor in [REQUESTER, actor(KEY.owner_user_id)] {
            assert_eq!(
                review.apply(actor, Step::Approve, &c),
                Err(Error::SelfApproval)
            );
        }
        assert_eq!(
            review.apply(actor(42), Step::Approve, &c),
            Err(Error::IneligibleReviewer)
        );
        assert_eq!(review.apply(FIRST, Step::Approve, &c).unwrap().approvals, 1);
        for step in [Step::Approve, Step::Reject] {
            assert_eq!(review.apply(FIRST, step, &c), Err(Error::DuplicateVote));
        }
        assert_eq!(
            review.apply(SECOND, Step::Approve, &c).unwrap().to,
            State::Approved
        );
        assert_eq!(
            review.apply(REQUESTER, Step::Finalize, &c),
            Err(Error::SelfApproval)
        );
    }

    #[test]
    fn rejection_preserves_held_items_and_is_terminal() {
        let fixture = Fixture::default();
        let mut c = fixture.controls();
        let mut review = pending(&c);
        assert_eq!(review.apply(FIRST, Step::Approve, &c).unwrap().approvals, 1);
        c.item_holds = Some(Holds {
            litigation: true,
            ..CLEAR
        });
        let receipt = review.apply(SECOND, Step::Reject, &c).unwrap();
        assert_eq!(receipt.to, State::Rejected);
        assert_eq!(receipt.approvals, 1);
        assert_eq!(receipt.audit_action, Action::Update);
        for step in [Step::Approve, Step::Reject, Step::Finalize] {
            assert_eq!(
                review.apply(THIRD, step, &fixture.controls()),
                Err(Error::InvalidTransition)
            );
        }
    }

    #[test]
    fn every_item_hold_and_unknown_coverage_veto_both_deletions_at_every_gate() {
        let fixture = Fixture::default();
        for (action, expected) in [
            (PermanentlyDelete, Action::HardDelete),
            (DeleteAndAllowRecovery, Action::SoftDelete),
        ] {
            let mut c = fixture.controls();
            c.policy.tags.personal = Some(RetentionPolicyTag { action, ..TAG });
            let mut review = pending(&c);
            let mut ready = approved(&c);
            for flags in 0..8 {
                c.item_holds = (flags != 0).then_some(Holds {
                    litigation: flags & 1 != 0,
                    in_place: flags & 2 != 0,
                    retention_lock: flags & 4 != 0,
                });
                assert_eq!(
                    DispositionReview::open(REQUESTER, &c).err(),
                    Some(Error::HoldVeto)
                );
                assert_eq!(review.apply(FIRST, Step::Approve, &c), Err(Error::HoldVeto));
                assert_eq!(
                    ready.apply(SECOND, Step::Finalize, &c),
                    Err(Error::HoldVeto)
                );
            }
            c.item_holds = Some(CLEAR);
            assert_eq!(review.apply(FIRST, Step::Approve, &c).unwrap().approvals, 1);
            assert_eq!(
                ready.apply(FIRST, Step::Finalize, &c).unwrap().audit_action,
                expected
            );
        }
    }

    #[test]
    fn late_mailbox_and_search_holds_each_require_release() {
        let mut fixture = Fixture::default();
        let mut review = approved(&fixture.controls());
        for (hold_id, mailbox_id, search_id) in
            [(1, 2202, None), (2, 2202, Some(9)), (3, 999, None)]
        {
            fixture
                .holds
                .place(HoldBinding {
                    hold_id,
                    scope: HoldScope {
                        case_id: 1,
                        custodian_id: KEY.owner_user_id,
                        mailbox_id,
                        search_id,
                    },
                    placed_at_unix_seconds: 0,
                })
                .unwrap();
        }
        for hold_id in [1, 2] {
            assert_eq!(
                review.apply(FIRST, Step::Finalize, &fixture.controls()),
                Err(Error::HoldVeto)
            );
            let approvals = [10, 11].map(|approver_id| ReleaseApproval {
                hold_id,
                approver_id,
                request_id: 12,
                approved_at_unix_seconds: 1,
            });
            fixture.holds.release(hold_id, &approvals, 2).unwrap();
        }
        assert_eq!(
            review
                .apply(FIRST, Step::Finalize, &fixture.controls())
                .unwrap()
                .to,
            State::Finalized
        );
    }

    #[test]
    fn finalization_waits_for_the_recorded_hold_release() {
        let mut fixture = Fixture::default();
        let mut review = approved(&fixture.controls());
        fixture
            .holds
            .place(HoldBinding {
                hold_id: 1,
                scope: HoldScope {
                    case_id: 1,
                    custodian_id: KEY.owner_user_id,
                    mailbox_id: KEY.mailbox_id,
                    search_id: Some(9),
                },
                placed_at_unix_seconds: 86_400,
            })
            .unwrap();
        let approvals = [10, 11].map(|approver_id| ReleaseApproval {
            hold_id: 1,
            approver_id,
            request_id: 12,
            approved_at_unix_seconds: 86_400,
        });
        fixture.holds.release(1, &approvals, 86_401).unwrap();
        let mut controls = fixture.controls();
        controls.occurred_at_us = 86_400_999_999;
        assert_eq!(
            review.apply(FIRST, Step::Finalize, &controls),
            Err(Error::HoldVeto)
        );
        controls.occurred_at_us += 1;
        let receipt = review.apply(FIRST, Step::Finalize, &controls).unwrap();
        assert_eq!(receipt.to, State::Finalized);
        assert_eq!(receipt.audit_action, Action::HardDelete);
    }

    #[test]
    fn tenant_item_and_policy_are_bound_before_voting_or_finalizing() {
        let fixture = Fixture::default();
        let mut c = fixture.controls();
        let foreign = Actor {
            tenant_id: 42,
            ..FIRST
        };
        assert_eq!(
            DispositionReview::open(foreign, &c).err(),
            Some(Error::TenantMismatch)
        );
        let mut review = pending(&c);
        assert_eq!(
            review.apply(foreign, Step::Approve, &c),
            Err(Error::TenantMismatch)
        );
        c.key.tenant_id = foreign.tenant_id;
        assert_eq!(
            review.apply(foreign, Step::Approve, &c),
            Err(Error::TenantMismatch)
        );
        for key in [
            ReviewKey {
                mailbox_id: 42,
                ..KEY
            },
            ReviewKey {
                message_id: 42,
                ..KEY
            },
            ReviewKey {
                owner_user_id: 42,
                ..KEY
            },
        ] {
            c.key = key;
            assert_eq!(
                review.apply(FIRST, Step::Approve, &c),
                Err(Error::ItemMismatch)
            );
        }
        c.key = KEY;
        c.policy.quorum = 1;
        assert_eq!(
            review.apply(FIRST, Step::Approve, &c),
            Err(Error::PolicyChanged)
        );
        c.policy.quorum = 2;
        assert_eq!(review.apply(FIRST, Step::Approve, &c).unwrap().approvals, 1);
        let mut ready = approved(&c);
        c.policy.tags.personal = Some(RetentionPolicyTag {
            action: DeleteAndAllowRecovery,
            ..TAG
        });
        assert_eq!(
            ready.apply(FIRST, Step::Finalize, &c),
            Err(Error::PolicyChanged)
        );
        assert_eq!(
            ready.apply(foreign, Step::Finalize, &fixture.controls()),
            Err(Error::TenantMismatch)
        );
    }

    #[test]
    fn stale_grants_and_backdated_actions_fail_without_advancing_state() {
        let fixture = Fixture::default();
        let mut c = fixture.controls();
        let mut review = pending(&c);
        let revoked = Actor {
            can_manage_disposition: false,
            ..SECOND
        };
        assert_eq!(
            review.apply(revoked, Step::Approve, &c),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            review.apply(actor(0), Step::Approve, &c),
            Err(Error::InvalidIdentity)
        );
        c.occurred_at_us += 1;
        assert_eq!(review.apply(FIRST, Step::Approve, &c).unwrap().approvals, 1);
        assert_eq!(
            review.apply(SECOND, Step::Approve, &fixture.controls()),
            Err(Error::InvalidTimestamp)
        );
        c.reviewers = &[7707, 8808];
        assert_eq!(
            review.apply(SECOND, Step::Approve, &c),
            Err(Error::IneligibleReviewer)
        );
        c.reviewers = &[6606, 7707];
        assert_eq!(
            review.apply(SECOND, Step::Approve, &c).unwrap().to,
            State::Approved
        );
        c.reviewers = &[7707, 8808];
        assert_eq!(
            review.apply(SECOND, Step::Finalize, &c),
            Err(Error::IneligibleReviewer)
        );
        assert_eq!(
            review.apply(revoked, Step::Finalize, &c),
            Err(Error::Unauthorized)
        );
    }

    #[test]
    fn audit_suppression_or_bypass_cannot_consume_a_vote_or_finish() {
        let mut fixture = Fixture::default();
        let mut review = pending(&fixture.controls());
        fixture.audit.enabled = false;
        assert_eq!(
            DispositionReview::open(REQUESTER, &fixture.controls()).err(),
            Some(Error::AuditRequired)
        );
        let mut later = fixture.controls();
        later.occurred_at_us = i64::MAX;
        assert_eq!(
            review.apply(FIRST, Step::Approve, &later),
            Err(Error::AuditRequired)
        );
        fixture.audit.enabled = true;
        fixture.bypass.insert(KEY.tenant_id, FIRST.user_id).unwrap();
        assert_eq!(
            review.apply(FIRST, Step::Approve, &fixture.controls()),
            Err(Error::AdminBypassWarning)
        );
        assert!(fixture.bypass.remove(KEY.tenant_id, FIRST.user_id));
        assert_eq!(
            review
                .apply(FIRST, Step::Approve, &fixture.controls())
                .unwrap()
                .approvals,
            1
        );
        assert_eq!(
            review
                .apply(SECOND, Step::Approve, &fixture.controls())
                .unwrap()
                .to,
            State::Approved
        );
        fixture.audit.admin.remove(&Action::HardDelete);
        assert_eq!(
            review.apply(SECOND, Step::Finalize, &fixture.controls()),
            Err(Error::AuditRequired)
        );
        fixture.audit.admin.insert(Action::HardDelete);
        assert_eq!(
            review
                .apply(SECOND, Step::Finalize, &fixture.controls())
                .unwrap()
                .to,
            State::Finalized
        );
    }

    #[test]
    fn invalid_admission_and_roster_limits_fail_closed() {
        let fixture = Fixture::default();
        let mut c = fixture.controls();
        for quorum in [0, 1, 4, usize::MAX] {
            c.policy.quorum = quorum;
            assert_eq!(
                DispositionReview::open(REQUESTER, &c).err(),
                Some(Error::InvalidQuorum)
            );
        }
        c.policy.quorum = 2;
        for ids in [&[1, 1], &[0, 1], &[1, -1]] {
            c.reviewers = ids;
            assert_eq!(
                DispositionReview::open(REQUESTER, &c).err(),
                Some(Error::InvalidRoster)
            );
        }
        let mut c = fixture.controls();
        c.key.message_id = 0;
        assert_eq!(
            DispositionReview::open(REQUESTER, &c).err(),
            Some(Error::InvalidIdentity)
        );
        c.key = KEY;
        c.occurred_at_us = -1;
        assert_eq!(
            DispositionReview::open(REQUESTER, &c).err(),
            Some(Error::InvalidTimestamp)
        );
    }

    #[test]
    fn roster_limit_is_inclusive_and_a_shrinking_roster_cannot_lower_quorum() {
        let fixture = Fixture::default();
        let mut c = fixture.controls();
        let ids: Vec<i64> = (1..).take(MAX_REVIEWERS + 1).collect();
        c.policy.quorum = MAX_REVIEWERS;
        c.reviewers = &ids;
        assert_eq!(
            DispositionReview::open(REQUESTER, &c).err(),
            Some(Error::InvalidRoster)
        );
        let (_, full) = ids.split_last().unwrap();
        c.reviewers = full;
        let mut review = pending(&c);
        c.reviewers = &[1, 2];
        assert_eq!(
            review.apply(actor(1), Step::Approve, &c),
            Err(Error::InvalidQuorum)
        );
        c.reviewers = full;
        for &id in full {
            let receipt = review.apply(actor(id), Step::Approve, &c).unwrap();
            assert_eq!(receipt.approvals, usize::try_from(id).unwrap());
        }
        assert_eq!(
            review.apply(actor(1), Step::Finalize, &c).unwrap().to,
            State::Finalized
        );
    }

    #[test]
    fn only_expired_deletion_tags_after_the_longest_preservation_period_qualify() {
        let fixture = Fixture::default();
        let mut c = fixture.controls();
        for tag in [
            None,
            Some(RetentionPolicyTag {
                retention_days: None,
                ..TAG
            }),
            Some(RetentionPolicyTag {
                action: MoveToArchive,
                ..TAG
            }),
            Some(RetentionPolicyTag {
                action: MarkAsPastRetentionLimit,
                ..TAG
            }),
        ] {
            c.policy.tags.personal = tag;
            assert_eq!(
                DispositionReview::open(REQUESTER, &c).err(),
                Some(Error::NotEligibleForDeletion)
            );
        }
        c.policy.tags.personal = Some(TAG);
        c.policy.tags.folder = Some(RetentionPolicyTag {
            id: 2,
            retention_days: Some(2),
            ..TAG
        });
        c.occurred_at_us = 172_799_999_999;
        assert_eq!(
            DispositionReview::open(REQUESTER, &c).err(),
            Some(Error::NotEligibleForDeletion)
        );
        c.occurred_at_us = 172_800_000_000;
        assert!(DispositionReview::open(REQUESTER, &c).is_ok());
        c.policy.start_unix_seconds = i64::MIN;
        assert_eq!(
            DispositionReview::open(REQUESTER, &c).err(),
            Some(Error::Retention(cascade::Error::AgeOverflow))
        );
    }
}
