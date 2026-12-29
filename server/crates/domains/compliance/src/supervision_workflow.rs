//! Bounded, in-memory supervision for one tenant. The caller supplies verified
//! transport identities, tenant-local policy and roster, live reviewer grants
//! and the complete current hold and audit controls. No operation grants access,
//! changes a hold or deletes evidence. Durable state and audit commits belong
//! to the caller, which must recheck the controls in the same transaction.
#![forbid(unsafe_code)]

use crate::ediscovery_hold::HoldManager;
use crate::mailbox_audit_log::{self as audit, Action, AuditPolicy, BypassList, MailboxAccess};
use crate::supervision_policy::{self as policy, Assignment, Message, Reviewer, SupervisionPolicy};

pub const MAX_REVIEWS: usize = 1024;
pub const MAX_RECIPIENTS: usize = 1024;
pub const MAX_REVIEWERS: usize = 256;

/// Operational routing data. Keep this separate from loggable receipts.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ReviewKey {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub policy_id: i64,
    pub message_id: i64,
}

#[derive(Clone, Copy)]
pub struct Submission<'a> {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub owner_user_id: i64,
    pub policy: SupervisionPolicy<'a>,
    pub message: Message<'a>,
}

impl Submission<'_> {
    pub fn key(&self) -> ReviewKey {
        ReviewKey {
            tenant_id: self.tenant_id,
            mailbox_id: self.mailbox_id,
            policy_id: self.policy.policy_id,
            message_id: self.message.message_id,
        }
    }
}

/// Authorized reviewers in policy priority order.
#[derive(Clone, Copy)]
pub struct Roster<'a> {
    pub tenant_id: i64,
    pub reviewers: &'a [Reviewer],
}

/// Verified for this message at the time of the operation.
#[derive(Clone, Copy)]
pub struct Actor {
    pub tenant_id: i64,
    pub reviewer: Reviewer,
    pub can_review_escalations: bool,
}

/// The hold manager and audit policy are single-organization snapshots.
/// Bind them to their verified tenant independently of the requested key.
pub struct Controls<'a> {
    pub tenant_id: i64,
    pub holds: &'a HoldManager,
    pub audit: &'a AuditPolicy,
    pub bypass: &'a BypassList,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    Compliant,
    Violation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Assigned,
    InReview,
    /// Waiting for a different, escalation-authorized reviewer.
    Escalated,
    InEscalatedReview,
    Dispositioned(Disposition),
    Closed(Disposition),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// Begin assigned work or claim an escalation with a live elevated grant.
    Start,
    /// Relinquish assigned work to the escalation pool.
    Escalate,
    Dispose(Disposition),
    Close,
}

/// Only fixed codes and trigger flags. Admission has no previous state or
/// mailbox access. Never log the underlying audit event or the routing key.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub sampled: bool,
    pub lexicon_hit: bool,
    pub from: Option<State>,
    pub to: State,
    pub audit_action: Option<Action>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TenantMismatch,
    InvalidIdentity,
    InputTooLarge,
    Policy(policy::EvaluationError),
    DuplicateReview,
    QueueFull,
    UnknownReview,
    IneligibleReviewer,
    InvalidTransition,
    InvalidTimestamp,
    LegalHold,
    Audit(audit::Error),
    AuditRequired,
    AdminBypassWarning,
}

struct Entry {
    key: ReviewKey,
    owner_user_id: i64,
    sender_user_id: i64,
    recipients: Box<[i64]>,
    // While escalated this identifies the reviewer who must step aside.
    reviewer_id: Option<i64>,
    // The elevated grant remains mandatory through disposition and close.
    escalated: bool,
    sampled: bool,
    lexicon_hit: bool,
    state: State,
    last_action_us: Option<i64>,
}

impl Entry {
    fn check_reviewer(&self, actor: Actor) -> Result<(), Error> {
        let reviewer = actor.reviewer;
        if reviewer.user_id <= 0
            || !reviewer.active
            || reviewer.conflict_of_interest
            || (self.escalated && !actor.can_review_escalations)
            || reviewer.user_id == self.owner_user_id
            || reviewer.user_id == self.sender_user_id
            || self.recipients.contains(&reviewer.user_id)
        {
            return Err(Error::IneligibleReviewer);
        }
        Ok(())
    }

    fn next(&self, actor: Actor, step: Step) -> Result<State, Error> {
        self.check_reviewer(actor)?;
        let assigned = self.reviewer_id == Some(actor.reviewer.user_id);
        if self.state == State::Escalated {
            if assigned {
                return Err(Error::IneligibleReviewer);
            }
        } else if !assigned {
            return Err(Error::IneligibleReviewer);
        }
        match (self.state, step) {
            (State::Assigned, Step::Start) => Ok(State::InReview),
            (State::Assigned | State::InReview, Step::Escalate) => Ok(State::Escalated),
            (State::Escalated, Step::Start) => Ok(State::InEscalatedReview),
            (State::InReview | State::InEscalatedReview, Step::Dispose(result)) => {
                Ok(State::Dispositioned(result))
            }
            (State::Dispositioned(result), Step::Close) => Ok(State::Closed(result)),
            _ => Err(Error::InvalidTransition),
        }
    }
}

/// A bounded batch. Closed entries reserve their keys against replay for the
/// lifetime of the batch. Only the tenant dispatcher should enumerate it.
pub struct ReviewQueue {
    tenant_id: i64,
    entries: Vec<Entry>,
}

impl ReviewQueue {
    pub fn new(tenant_id: i64) -> Result<Self, Error> {
        if tenant_id <= 0 {
            return Err(Error::InvalidIdentity);
        }
        Ok(Self {
            tenant_id,
            entries: Vec::new(),
        })
    }

    /// Open work in admission order, with no assignee while awaiting escalation.
    pub fn pending(
        &self,
        tenant_id: i64,
    ) -> Result<impl Iterator<Item = (ReviewKey, State, Option<i64>)> + '_, Error> {
        if tenant_id != self.tenant_id {
            return Err(Error::TenantMismatch);
        }
        Ok(self.entries.iter().filter_map(|entry| match entry.state {
            State::Closed(_) => None,
            State::Escalated => Some((entry.key, entry.state, None)),
            _ => Some((entry.key, entry.state, entry.reviewer_id)),
        }))
    }

    /// None means the message was neither sampled nor matched. A selected
    /// message without an eligible reviewer always enters the escalation pool.
    pub fn enqueue(
        &mut self,
        input: Submission<'_>,
        roster: Roster<'_>,
    ) -> Result<Option<Receipt>, Error> {
        if input.tenant_id != self.tenant_id || roster.tenant_id != self.tenant_id {
            return Err(Error::TenantMismatch);
        }
        if input.mailbox_id <= 0 || input.owner_user_id <= 0 {
            return Err(Error::InvalidIdentity);
        }
        let message = input.message;
        if message.recipient_user_ids.len() > MAX_RECIPIENTS
            || roster.reviewers.len() > MAX_REVIEWERS
            || message
                .subject
                .len()
                .checked_add(message.body.len())
                .is_none_or(|n| n > policy::MAX_TEXT_BYTES)
        {
            return Err(Error::InputTooLarge);
        }
        let key = input.key();
        if self.entries.iter().any(|entry| entry.key == key) {
            return Err(Error::DuplicateReview);
        }
        let mut reviewers = roster.reviewers.to_vec();
        for reviewer in &mut reviewers {
            reviewer.conflict_of_interest |= reviewer.user_id == input.owner_user_id;
        }
        let decision =
            policy::evaluate(&input.policy, &message, &reviewers).map_err(Error::Policy)?;
        let (state, reviewer_id) = match decision.assignment {
            Assignment::NotSelected => return Ok(None),
            Assignment::NoEligibleReviewer => (State::Escalated, None),
            Assignment::Assigned { reviewer_index } => {
                let reviewer = reviewers
                    .get(reviewer_index)
                    .ok_or(Error::IneligibleReviewer)?;
                (State::Assigned, Some(reviewer.user_id))
            }
        };
        if self.entries.len() >= MAX_REVIEWS {
            return Err(Error::QueueFull);
        }
        self.entries.push(Entry {
            key,
            owner_user_id: input.owner_user_id,
            sender_user_id: message.sender_user_id,
            recipients: message.recipient_user_ids.into(),
            reviewer_id,
            escalated: state == State::Escalated,
            sampled: decision.sampled,
            lexicon_hit: decision.lexicon_hit,
            state,
            last_action_us: None,
        });
        Ok(Some(Receipt {
            sampled: decision.sampled,
            lexicon_hit: decision.lexicon_hit,
            from: None,
            to: state,
            audit_action: None,
        }))
    }

    fn entry_mut(
        &mut self,
        key: ReviewKey,
        actor: Actor,
        controls: &Controls<'_>,
    ) -> Result<&mut Entry, Error> {
        if key.tenant_id != self.tenant_id
            || actor.tenant_id != self.tenant_id
            || controls.tenant_id != self.tenant_id
        {
            return Err(Error::TenantMismatch);
        }
        self.entries
            .iter_mut()
            .find(|e| e.key == key)
            .ok_or(Error::UnknownReview)
    }

    /// Review uses administrative mailbox access. Start reads the item and
    /// subsequent steps update review metadata. Refuse unaudited actions.
    pub fn apply(
        &mut self,
        key: ReviewKey,
        actor: Actor,
        step: Step,
        occurred_at_us: i64,
        controls: &Controls<'_>,
    ) -> Result<Receipt, Error> {
        let entry = self.entry_mut(key, actor, controls)?;
        let to = entry.next(actor, step)?;
        entry.commit(actor, to, occurred_at_us, controls)
    }

    /// Return stale work to the escalation pool. Supply an independently
    /// verified, current snapshot of the assignee for this message. The
    /// supervisor does not claim the item or change an existing disposition.
    pub fn reassign_stale(
        &mut self,
        key: ReviewKey,
        supervisor: Actor,
        assignee: Actor,
        occurred_at_us: i64,
        controls: &Controls<'_>,
    ) -> Result<Receipt, Error> {
        if assignee.tenant_id != self.tenant_id {
            return Err(Error::TenantMismatch);
        }
        let entry = self.entry_mut(key, supervisor, controls)?;
        entry.check_reviewer(supervisor)?;
        let current = assignee.reviewer;
        if !supervisor.can_review_escalations
            || supervisor.reviewer.user_id == current.user_id
            || entry.reviewer_id != Some(current.user_id)
            || entry.check_reviewer(assignee).is_ok()
        {
            return Err(Error::IneligibleReviewer);
        }
        if !matches!(
            entry.state,
            State::Assigned | State::InReview | State::InEscalatedReview
        ) {
            return Err(Error::InvalidTransition);
        }
        entry.commit(supervisor, State::Escalated, occurred_at_us, controls)
    }
}

impl Entry {
    fn commit(
        &mut self,
        actor: Actor,
        to: State,
        occurred_at_us: i64,
        controls: &Controls<'_>,
    ) -> Result<Receipt, Error> {
        if occurred_at_us < 0
            || self
                .last_action_us
                .is_some_and(|last| occurred_at_us < last)
        {
            return Err(Error::InvalidTimestamp);
        }
        // Without authoritative search membership, even a search-specific
        // hold can cover this message. Recheck independently at both gates.
        if matches!(to, State::Dispositioned(_) | State::Closed(_))
            && controls
                .holds
                .unreleased_for_mailbox_at(self.key.mailbox_id, occurred_at_us / 1_000_000)
                .next()
                .is_some()
        {
            return Err(Error::LegalHold);
        }
        let access = MailboxAccess {
            tenant_id: self.key.tenant_id,
            mailbox_id: self.key.mailbox_id,
            owner_user_id: self.owner_user_id,
            actor_user_id: actor.reviewer.user_id,
            admin_access: true,
            action: match to {
                State::InReview | State::InEscalatedReview => Action::MailItemsAccessed,
                State::Assigned | State::Escalated | State::Dispositioned(_) | State::Closed(_) => {
                    Action::Update
                }
            },
            message_id: Some(self.key.message_id),
            occurred_at_us,
        };
        let action = match controls
            .audit
            .evaluate(access, controls.bypass)
            .map_err(Error::Audit)?
        {
            audit::Decision::Audit(event) => event.action,
            audit::Decision::AdminBypassWarning => return Err(Error::AdminBypassWarning),
            _ => return Err(Error::AuditRequired),
        };
        let receipt = Receipt {
            sampled: self.sampled,
            lexicon_hit: self.lexicon_hit,
            from: Some(self.state),
            to,
            audit_action: Some(action),
        };
        // Escalation excludes the former assignee, even when a supervisor
        // acted on their behalf. Only an audited start changes the assignee.
        if matches!(to, State::InReview | State::InEscalatedReview) {
            self.reviewer_id = Some(actor.reviewer.user_id);
        }
        self.escalated |= to == State::Escalated;
        self.state = to;
        self.last_action_us = Some(occurred_at_us);
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ediscovery_hold::{HoldBinding, HoldScope, ReleaseApproval};
    use policy::Term;

    const INPUT: Submission<'static> = Submission {
        tenant_id: 1101,
        mailbox_id: 2202,
        owner_user_id: 3303,
        policy: SupervisionPolicy {
            policy_id: 4404,
            sample_percent: 0,
            lexicon: &[Term::Keyword("restricted")],
        },
        message: Message {
            message_id: 5505,
            sender_user_id: 6606,
            recipient_user_ids: &[3303, 7707],
            subject: "Private subject",
            body: "RESTRICTED material",
        },
    };

    const fn reviewer(user_id: i64) -> Reviewer {
        Reviewer {
            user_id,
            active: true,
            conflict_of_interest: false,
        }
    }

    const ROSTER: Roster<'static> = Roster {
        tenant_id: INPUT.tenant_id,
        reviewers: &[
            reviewer(6606),
            reviewer(7707),
            reviewer(8808),
            reviewer(9909),
        ],
    };
    const PRIMARY: Actor = Actor {
        tenant_id: INPUT.tenant_id,
        reviewer: reviewer(8808),
        can_review_escalations: false,
    };
    const SENIOR: Actor = Actor {
        reviewer: reviewer(9909),
        can_review_escalations: true,
        ..PRIMARY
    };
    const DISPOSE: Step = Step::Dispose(Disposition::Violation);

    #[derive(Default)]
    struct Fixture {
        holds: HoldManager,
        audit: AuditPolicy,
        bypass: BypassList,
    }

    impl Fixture {
        fn controls(&self) -> Controls<'_> {
            Controls {
                tenant_id: INPUT.tenant_id,
                holds: &self.holds,
                audit: &self.audit,
                bypass: &self.bypass,
            }
        }

        fn place(&mut self, hold_id: i64, mailbox_id: i64, search_id: Option<i64>) {
            self.holds
                .place(HoldBinding {
                    hold_id,
                    scope: HoldScope {
                        case_id: hold_id,
                        custodian_id: INPUT.owner_user_id,
                        mailbox_id,
                        search_id,
                    },
                    placed_at_unix_seconds: 0,
                })
                .unwrap();
        }

        fn release(&mut self, hold_id: i64) {
            let approvals = [10, 11].map(|approver_id| ReleaseApproval {
                hold_id,
                request_id: 12,
                approver_id,
                approved_at_unix_seconds: 0,
            });
            self.holds.release(hold_id, &approvals, 0).unwrap();
        }
    }

    fn assigned() -> ReviewQueue {
        let mut queue = ReviewQueue::new(INPUT.tenant_id).unwrap();
        assert_eq!(
            queue.enqueue(INPUT, ROSTER),
            Ok(Some(Receipt {
                sampled: false,
                lexicon_hit: true,
                from: None,
                to: State::Assigned,
                audit_action: None,
            }))
        );
        queue
    }

    #[test]
    fn escalation_changes_reviewer_once_and_preserves_redacted_outcome() {
        let fixture = Fixture::default();
        let controls = fixture.controls();
        let mut queue = assigned();
        let key = INPUT.key();
        assert!(
            queue.pending(INPUT.tenant_id).unwrap().next()
                == Some((key, State::Assigned, Some(8808)))
        );
        assert_eq!(
            queue.apply(key, SENIOR, Step::Start, 1, &controls),
            Err(Error::IneligibleReviewer)
        );
        let mut previous = State::Assigned;
        for (time, actor, step, state, action) in [
            (
                1,
                PRIMARY,
                Step::Start,
                State::InReview,
                Action::MailItemsAccessed,
            ),
            (2, PRIMARY, Step::Escalate, State::Escalated, Action::Update),
            (
                3,
                SENIOR,
                Step::Start,
                State::InEscalatedReview,
                Action::MailItemsAccessed,
            ),
            (
                4,
                SENIOR,
                DISPOSE,
                State::Dispositioned(Disposition::Violation),
                Action::Update,
            ),
            (
                5,
                SENIOR,
                Step::Close,
                State::Closed(Disposition::Violation),
                Action::Update,
            ),
        ] {
            let receipt = queue.apply(key, actor, step, time, &controls).unwrap();
            assert_eq!(
                receipt,
                Receipt {
                    sampled: false,
                    lexicon_hit: true,
                    from: Some(previous),
                    to: state,
                    audit_action: Some(action),
                }
            );
            let log = format!("{receipt:?}");
            assert!(!log.contains("Private") && !log.to_lowercase().contains("restricted"));
            assert!(!log.contains(|ch: char| ch.is_ascii_digit()));
            previous = state;
        }
        assert_eq!(queue.pending(INPUT.tenant_id).unwrap().count(), 0);
        for step in [Step::Start, Step::Escalate, DISPOSE, Step::Close] {
            assert_eq!(
                queue.apply(key, SENIOR, step, 6, &controls),
                Err(Error::InvalidTransition)
            );
        }
        assert_eq!(queue.enqueue(INPUT, ROSTER), Err(Error::DuplicateReview));
    }

    #[test]
    fn stale_assignee_is_excluded_from_an_audited_escalation_even_after_reactivation() {
        let mut fixture = Fixture::default();
        let mut queue = assigned();
        let key = INPUT.key();
        let mut inactive = PRIMARY;
        inactive.reviewer.active = false;
        assert_eq!(
            queue.reassign_stale(key, SENIOR, inactive, 1, &fixture.controls()),
            Ok(Receipt {
                sampled: false,
                lexicon_hit: true,
                from: Some(State::Assigned),
                to: State::Escalated,
                audit_action: Some(Action::Update),
            })
        );
        assert!(
            queue.pending(INPUT.tenant_id).unwrap().next() == Some((key, State::Escalated, None))
        );
        let elevated = Actor {
            can_review_escalations: true,
            ..PRIMARY
        };
        assert_eq!(
            queue.apply(key, elevated, Step::Start, 2, &fixture.controls()),
            Err(Error::IneligibleReviewer)
        );
        assert_eq!(
            queue
                .apply(key, SENIOR, Step::Start, 2, &fixture.controls())
                .unwrap()
                .to,
            State::InEscalatedReview
        );
        fixture.place(1, INPUT.mailbox_id, Some(123));
        assert_eq!(
            queue.apply(key, SENIOR, DISPOSE, 3, &fixture.controls()),
            Err(Error::LegalHold)
        );
        fixture.release(1);
        let disposed = queue
            .apply(key, SENIOR, DISPOSE, 3, &fixture.controls())
            .unwrap();
        assert_eq!(disposed.to, State::Dispositioned(Disposition::Violation));
        let mut stale_senior = SENIOR;
        stale_senior.reviewer.active = false;
        assert_eq!(
            queue.reassign_stale(key, elevated, stale_senior, 4, &fixture.controls()),
            Err(Error::InvalidTransition)
        );
    }

    #[test]
    fn losing_escalation_permission_makes_an_active_assignee_stale() {
        let fixture = Fixture::default();
        let controls = fixture.controls();
        let mut queue = assigned();
        let key = INPUT.key();
        let escalated = queue
            .apply(key, PRIMARY, Step::Escalate, 1, &controls)
            .unwrap();
        assert_eq!(escalated.to, State::Escalated);
        let started = queue.apply(key, SENIOR, Step::Start, 2, &controls).unwrap();
        assert_eq!(started.to, State::InEscalatedReview);
        let supervisor = Actor {
            reviewer: reviewer(1010),
            ..SENIOR
        };
        assert_eq!(
            queue.reassign_stale(key, supervisor, SENIOR, 3, &controls),
            Err(Error::IneligibleReviewer)
        );
        let demoted = Actor {
            can_review_escalations: false,
            ..SENIOR
        };
        assert_eq!(
            queue.reassign_stale(key, supervisor, demoted, 3, &controls),
            Ok(Receipt {
                sampled: false,
                lexicon_hit: true,
                from: Some(State::InEscalatedReview),
                to: State::Escalated,
                audit_action: Some(Action::Update),
            })
        );
    }

    #[test]
    fn forced_escalation_requires_verified_conflict_and_eligible_audited_supervisor() {
        let mut fixture = Fixture::default();
        let key = INPUT.key();
        let mut queue = assigned();
        let started = queue
            .apply(key, PRIMARY, Step::Start, 2, &fixture.controls())
            .unwrap();
        assert_eq!(started.to, State::InReview);
        let mut conflicted = PRIMARY;
        conflicted.reviewer.conflict_of_interest = true;
        let mut foreign = conflicted;
        foreign.tenant_id = 1111;
        assert_eq!(
            queue.reassign_stale(key, SENIOR, foreign, 3, &fixture.controls()),
            Err(Error::TenantMismatch)
        );
        let mut wrong = conflicted;
        wrong.reviewer.user_id = 1010;
        for assignee in [PRIMARY, wrong] {
            assert_eq!(
                queue.reassign_stale(key, SENIOR, assignee, 3, &fixture.controls()),
                Err(Error::IneligibleReviewer)
            );
        }
        for supervisor in [
            Actor {
                can_review_escalations: false,
                ..SENIOR
            },
            Actor {
                reviewer: PRIMARY.reviewer,
                ..SENIOR
            },
            Actor {
                reviewer: reviewer(INPUT.message.sender_user_id),
                ..SENIOR
            },
            Actor {
                reviewer: Reviewer {
                    conflict_of_interest: true,
                    ..SENIOR.reviewer
                },
                ..SENIOR
            },
        ] {
            assert_eq!(
                queue.reassign_stale(key, supervisor, conflicted, 3, &fixture.controls()),
                Err(Error::IneligibleReviewer)
            );
        }
        assert_eq!(
            queue.reassign_stale(key, SENIOR, conflicted, 1, &fixture.controls()),
            Err(Error::InvalidTimestamp)
        );
        fixture.audit.admin.remove(&Action::Update);
        assert_eq!(
            queue.reassign_stale(key, SENIOR, conflicted, 5, &fixture.controls()),
            Err(Error::AuditRequired)
        );
        fixture.audit.admin.insert(Action::Update);
        fixture
            .bypass
            .insert(INPUT.tenant_id, SENIOR.reviewer.user_id)
            .unwrap();
        assert_eq!(
            queue.reassign_stale(key, SENIOR, conflicted, 5, &fixture.controls()),
            Err(Error::AdminBypassWarning)
        );
        assert!(fixture
            .bypass
            .remove(INPUT.tenant_id, SENIOR.reviewer.user_id));
        let receipt = queue
            .reassign_stale(key, SENIOR, conflicted, 3, &fixture.controls())
            .unwrap();
        assert_eq!(receipt.from, Some(State::InReview));
        assert_eq!(receipt.to, State::Escalated);
    }

    #[test]
    fn assignment_skips_the_mailbox_owner_and_existing_conflicts() {
        let input = Submission {
            owner_user_id: PRIMARY.reviewer.user_id,
            ..INPUT
        };
        let conflicted = Reviewer {
            conflict_of_interest: true,
            ..reviewer(1010)
        };
        let roster = Roster {
            reviewers: &[PRIMARY.reviewer, conflicted, SENIOR.reviewer],
            ..ROSTER
        };
        let mut queue = ReviewQueue::new(input.tenant_id).unwrap();
        assert_eq!(
            queue.enqueue(input, roster).unwrap().unwrap().to,
            State::Assigned
        );
        assert!(
            queue.pending(input.tenant_id).unwrap().next()
                == Some((input.key(), State::Assigned, Some(SENIOR.reviewer.user_id)))
        );
    }

    #[test]
    fn no_roster_match_escalates_without_relaxing_any_exclusion() {
        let fixture = Fixture::default();
        let controls = fixture.controls();
        let mut input = INPUT;
        input.message.recipient_user_ids = &[7707];
        let owner = reviewer(input.owner_user_id);
        let mut queue = ReviewQueue::new(input.tenant_id).unwrap();
        let roster = Roster {
            reviewers: &[owner, reviewer(6606)],
            ..ROSTER
        };
        assert_eq!(
            queue.enqueue(input, roster).unwrap().unwrap().to,
            State::Escalated
        );
        let key = input.key();
        assert!(
            queue.pending(input.tenant_id).unwrap().next() == Some((key, State::Escalated, None))
        );
        for candidate in [
            reviewer(6606),
            owner,
            reviewer(7707),
            Reviewer {
                active: false,
                ..reviewer(9909)
            },
            Reviewer {
                conflict_of_interest: true,
                ..reviewer(9909)
            },
        ] {
            let actor = Actor {
                reviewer: candidate,
                ..SENIOR
            };
            assert_eq!(
                queue.apply(key, actor, Step::Start, 1, &controls),
                Err(Error::IneligibleReviewer)
            );
        }
        assert_eq!(
            queue.apply(key, PRIMARY, Step::Start, 1, &controls),
            Err(Error::IneligibleReviewer)
        );
        assert_eq!(
            queue
                .apply(key, SENIOR, Step::Start, 1, &controls)
                .unwrap()
                .to,
            State::InEscalatedReview
        );
        let revoked = Actor {
            can_review_escalations: false,
            ..SENIOR
        };
        assert_eq!(
            queue.apply(key, revoked, DISPOSE, 2, &controls),
            Err(Error::IneligibleReviewer)
        );
        assert_eq!(
            queue.apply(key, SENIOR, Step::Escalate, 2, &controls),
            Err(Error::InvalidTransition)
        );
    }

    #[test]
    fn rechecks_live_conflicts_and_keeps_the_original_disposition() {
        let fixture = Fixture::default();
        let controls = fixture.controls();
        let mut queue = assigned();
        let key = INPUT.key();
        let compliant = Step::Dispose(Disposition::Compliant);
        let mut conflicted = PRIMARY;
        conflicted.reviewer.conflict_of_interest = true;

        assert!(queue.apply(key, PRIMARY, Step::Start, 1, &controls).is_ok());
        for step in [compliant, Step::Escalate] {
            assert_eq!(
                queue.apply(key, conflicted, step, 2, &controls),
                Err(Error::IneligibleReviewer)
            );
        }
        assert!(queue.apply(key, PRIMARY, compliant, 2, &controls).is_ok());
        for step in [DISPOSE, Step::Escalate, Step::Start] {
            assert_eq!(
                queue.apply(key, PRIMARY, step, 3, &controls),
                Err(Error::InvalidTransition)
            );
        }
        for actor in [conflicted, SENIOR] {
            assert_eq!(
                queue.apply(key, actor, Step::Close, 3, &controls),
                Err(Error::IneligibleReviewer)
            );
        }
        let closed = queue
            .apply(key, PRIMARY, Step::Close, 3, &controls)
            .unwrap();
        assert_eq!(closed.to, State::Closed(Disposition::Compliant));
    }

    #[test]
    fn tenant_checks_precede_lookup_and_foreign_controls_cannot_clear_a_hold() {
        let mut fixture = Fixture::default();
        fixture.place(1, INPUT.mailbox_id, None);
        let other = Fixture::default();
        let foreign = 1111;
        let mut queue = ReviewQueue::new(INPUT.tenant_id).unwrap();
        assert!(matches!(ReviewQueue::new(0), Err(Error::InvalidIdentity)));
        assert_eq!(
            queue.enqueue(
                Submission {
                    tenant_id: foreign,
                    ..INPUT
                },
                ROSTER
            ),
            Err(Error::TenantMismatch)
        );
        assert_eq!(
            queue.enqueue(
                INPUT,
                Roster {
                    tenant_id: foreign,
                    ..ROSTER
                }
            ),
            Err(Error::TenantMismatch)
        );
        assert!(matches!(queue.pending(foreign), Err(Error::TenantMismatch)));
        assert!(queue.enqueue(INPUT, ROSTER).unwrap().is_some());
        let key = INPUT.key();
        let controls = fixture.controls();
        let other_key = ReviewKey {
            tenant_id: foreign,
            ..key
        };
        let other_actor = Actor {
            tenant_id: foreign,
            ..PRIMARY
        };
        let foreign_controls = Controls {
            tenant_id: foreign,
            ..other.controls()
        };
        assert_eq!(
            queue.apply(other_key, PRIMARY, Step::Start, 1, &controls),
            Err(Error::TenantMismatch)
        );
        assert_eq!(
            queue.apply(key, other_actor, Step::Start, 1, &controls),
            Err(Error::TenantMismatch)
        );
        let wrong_mailbox = ReviewKey {
            mailbox_id: 99,
            ..key
        };
        assert_eq!(
            queue.apply(wrong_mailbox, PRIMARY, Step::Start, 1, &controls),
            Err(Error::UnknownReview)
        );
        assert!(queue.apply(key, PRIMARY, Step::Start, 1, &controls).is_ok());
        assert_eq!(
            queue.apply(key, PRIMARY, DISPOSE, 2, &foreign_controls),
            Err(Error::TenantMismatch)
        );
        assert_eq!(
            queue.apply(key, PRIMARY, DISPOSE, 2, &controls),
            Err(Error::LegalHold)
        );
    }

    #[test]
    fn overlapping_holds_and_a_new_hold_before_close_require_independent_releases() {
        let mut fixture = Fixture::default();
        let mut queue = assigned();
        let key = INPUT.key();
        assert!(queue
            .apply(key, PRIMARY, Step::Start, 1, &fixture.controls())
            .is_ok());
        fixture.place(1, INPUT.mailbox_id, None);
        fixture.place(2, INPUT.mailbox_id, Some(123));
        fixture.place(3, 99, None);
        for id in [1, 2] {
            for step in [DISPOSE, Step::Dispose(Disposition::Compliant)] {
                assert_eq!(
                    queue.apply(key, PRIMARY, step, 9, &fixture.controls()),
                    Err(Error::LegalHold)
                );
            }
            assert!(fixture.holds.get(id).unwrap().release.is_none());
            fixture.release(id);
        }
        assert!(queue
            .apply(key, PRIMARY, DISPOSE, 2, &fixture.controls())
            .is_ok());
        fixture.place(4, INPUT.mailbox_id, None);
        assert_eq!(
            queue.apply(key, PRIMARY, Step::Close, 3, &fixture.controls()),
            Err(Error::LegalHold)
        );
        assert!(fixture.holds.get(4).unwrap().release.is_none());
        fixture.release(4);
        assert_eq!(
            queue
                .apply(key, PRIMARY, Step::Close, 3, &fixture.controls())
                .unwrap()
                .to,
            State::Closed(Disposition::Violation)
        );
        assert_eq!(fixture.holds.active_for_mailbox(99).count(), 1);
    }

    #[test]
    fn disposition_and_close_wait_for_the_recorded_hold_release() {
        let mut fixture = Fixture::default();
        let mut queue = assigned();
        let key = INPUT.key();
        assert!(queue
            .apply(key, PRIMARY, Step::Start, 0, &fixture.controls())
            .is_ok());
        for (hold_id, step) in [(1, DISPOSE), (2, Step::Close)] {
            fixture.place(hold_id, INPUT.mailbox_id, None);
            let approvals = [10, 11].map(|approver_id| ReleaseApproval {
                hold_id,
                request_id: 12,
                approver_id,
                approved_at_unix_seconds: 0,
            });
            fixture.holds.release(hold_id, &approvals, hold_id).unwrap();
            let release_us = hold_id * 1_000_000;
            assert_eq!(
                queue.apply(key, PRIMARY, step, release_us - 1, &fixture.controls()),
                Err(Error::LegalHold)
            );
            assert!(queue
                .apply(key, PRIMARY, step, release_us, &fixture.controls())
                .is_ok());
        }
    }

    #[test]
    fn audit_suppression_and_stale_or_out_of_order_steps_leave_assignment_intact() {
        let mut fixture = Fixture::default();
        let mut queue = assigned();
        let key = INPUT.key();
        for step in [DISPOSE, Step::Close] {
            assert_eq!(
                queue.apply(key, PRIMARY, step, 1, &fixture.controls()),
                Err(Error::InvalidTransition)
            );
        }
        assert_eq!(
            queue.apply(key, PRIMARY, Step::Start, -1, &fixture.controls()),
            Err(Error::InvalidTimestamp)
        );
        fixture.audit.enabled = false;
        assert_eq!(
            queue.apply(key, PRIMARY, Step::Start, 6, &fixture.controls()),
            Err(Error::AuditRequired)
        );
        fixture.audit.enabled = true;
        fixture
            .bypass
            .insert(INPUT.tenant_id, PRIMARY.reviewer.user_id)
            .unwrap();
        assert_eq!(
            queue.apply(key, PRIMARY, Step::Start, 6, &fixture.controls()),
            Err(Error::AdminBypassWarning)
        );
        assert!(fixture
            .bypass
            .remove(INPUT.tenant_id, PRIMARY.reviewer.user_id));
        assert!(queue
            .apply(key, PRIMARY, Step::Start, 3, &fixture.controls())
            .is_ok());
        assert_eq!(
            queue.apply(key, PRIMARY, DISPOSE, 2, &fixture.controls()),
            Err(Error::InvalidTimestamp)
        );
        fixture.audit.admin.remove(&Action::Update);
        assert_eq!(
            queue.apply(key, PRIMARY, DISPOSE, 4, &fixture.controls()),
            Err(Error::AuditRequired)
        );
        fixture.audit.admin.insert(Action::Update);
        assert!(queue
            .apply(key, PRIMARY, Step::Escalate, 4, &fixture.controls())
            .is_ok());
        let same = Actor {
            can_review_escalations: true,
            ..PRIMARY
        };
        assert_eq!(
            queue.apply(key, same, Step::Start, 5, &fixture.controls()),
            Err(Error::IneligibleReviewer)
        );
    }

    #[test]
    fn selection_bounds_and_fifo_order_are_deterministic() {
        let mut queue = ReviewQueue::new(INPUT.tenant_id).unwrap();
        let mut input = INPUT;
        input.policy.lexicon = &[];
        assert_eq!(queue.enqueue(input, ROSTER), Ok(None));
        input.policy.sample_percent = 100;
        let invalid = Roster {
            reviewers: &[reviewer(1), reviewer(1)],
            ..ROSTER
        };
        assert_eq!(
            queue.enqueue(input, invalid),
            Err(Error::Policy(policy::EvaluationError::DuplicateReviewer))
        );
        let large = Roster {
            reviewers: &[reviewer(1); MAX_REVIEWERS + 1],
            ..ROSTER
        };
        assert_eq!(queue.enqueue(input, large), Err(Error::InputTooLarge));
        let mut oversized = input;
        oversized.message.recipient_user_ids = &[1; MAX_RECIPIENTS + 1];
        assert_eq!(queue.enqueue(oversized, ROSTER), Err(Error::InputTooLarge));
        let body = "x".repeat(policy::MAX_TEXT_BYTES);
        oversized = input;
        oversized.message.body = &body;
        assert_eq!(queue.enqueue(oversized, ROSTER), Err(Error::InputTooLarge));
        for id in (1..=i64::try_from(MAX_REVIEWS).unwrap()).rev() {
            input.message.message_id = id;
            let receipt = queue.enqueue(input, ROSTER).unwrap().unwrap();
            assert!(receipt.sampled && !receipt.lexicon_hit);
        }
        assert_eq!(queue.enqueue(INPUT, ROSTER), Err(Error::QueueFull));
        assert!(queue
            .pending(INPUT.tenant_id)
            .unwrap()
            .map(|(key, _, _)| key.message_id)
            .eq((1..=i64::try_from(MAX_REVIEWS).unwrap()).rev()));
    }
}
