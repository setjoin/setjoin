//! Admission for sampling-only policies on a tenant's shared review queue.
//! Supply the live policy, canonical transport identities (including expanded
//! and blind recipients) and a reviewer authorized for this policy. Retry
//! rejected work with corrected inputs or available capacity. Only a genuine
//! sampling miss can be skipped. Durable admission and audit must be atomic.
#![forbid(unsafe_code)]

use crate::supervision_policy::{self, Message, SupervisionPolicy};
use crate::supervision_workflow::{
    self as workflow, Actor, ReviewKey, ReviewQueue, Roster, Submission, MAX_RECIPIENTS,
    MAX_REVIEWS,
};

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub policy_id: i64,
    /// Clamp before narrowing to the workflow's percentage type.
    pub sample_percent: i64,
    /// Open reviews across all mailboxes, including escalations.
    pub max_queued: usize,
}

#[derive(Clone, Copy)]
pub struct Candidate<'a> {
    pub key: ReviewKey,
    pub owner_user_id: i64,
    pub author_user_id: i64,
    pub recipient_user_ids: &'a [i64],
}

/// Only fixed outcomes and the effective rate are safe to log. Keep routing
/// keys, identities, sample buckets and message content out of the audit.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditDescriptor {
    NotSampled { sample_percent: u8 },
    Queued { sample_percent: u8 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    ScopeMismatch,
    IneligibleReviewer,
    PolicyFull,
    Workflow(workflow::Error),
}

/// Check the proposed assignee even at zero percent. A conflict must never
/// turn into an unassigned escalation or consume a slot. The exclusive borrow
/// covers both the live backlog check and insertion.
pub fn enqueue(
    queue: &mut ReviewQueue,
    policy: Policy,
    candidate: Candidate<'_>,
    actor: Actor,
) -> Result<AuditDescriptor, Error> {
    if policy.tenant_id <= 0
        || policy.policy_id <= 0
        || !(1..=MAX_REVIEWS).contains(&policy.max_queued)
    {
        return Err(Error::InvalidPolicy);
    }
    let key = candidate.key;
    if key.tenant_id != policy.tenant_id
        || key.policy_id != policy.policy_id
        || actor.tenant_id != policy.tenant_id
    {
        return Err(Error::ScopeMismatch);
    }
    let pending = queue.pending(policy.tenant_id).map_err(Error::Workflow)?;
    if key.mailbox_id <= 0 || candidate.owner_user_id <= 0 {
        return Err(Error::Workflow(workflow::Error::InvalidIdentity));
    }
    if candidate.recipient_user_ids.len() > MAX_RECIPIENTS {
        return Err(Error::Workflow(workflow::Error::InputTooLarge));
    }
    let reviewer = actor.reviewer;
    if reviewer.user_id <= 0
        || !reviewer.active
        || reviewer.conflict_of_interest
        || reviewer.user_id == candidate.owner_user_id
        || reviewer.user_id == candidate.author_user_id
        || candidate.recipient_user_ids.contains(&reviewer.user_id)
    {
        return Err(Error::IneligibleReviewer);
    }

    // Match the workflow's retry result even when the cap or sample rate changed.
    let mut queued = 0usize;
    for (pending_key, _, _) in pending {
        if pending_key == key {
            return Err(Error::Workflow(workflow::Error::DuplicateReview));
        }
        if pending_key.policy_id == policy.policy_id {
            queued = queued.checked_add(1).ok_or(Error::PolicyFull)?;
        }
    }

    let sample_percent =
        u8::try_from(policy.sample_percent.clamp(0, 100)).map_err(|_| Error::InvalidPolicy)?;
    let input = Submission {
        tenant_id: key.tenant_id,
        mailbox_id: key.mailbox_id,
        owner_user_id: candidate.owner_user_id,
        policy: SupervisionPolicy {
            policy_id: key.policy_id,
            sample_percent,
            lexicon: &[],
        },
        message: Message {
            message_id: key.message_id,
            sender_user_id: candidate.author_user_id,
            recipient_user_ids: candidate.recipient_user_ids,
            subject: "",
            body: "",
        },
    };
    let roster = Roster {
        tenant_id: actor.tenant_id,
        reviewers: &[reviewer],
    };
    // At capacity, validate the entire envelope and use the same deterministic
    // sampler without allowing the workflow to insert a selected message.
    if queued >= policy.max_queued {
        let decision =
            supervision_policy::evaluate(&input.policy, &input.message, roster.reviewers)
                .map_err(|error| Error::Workflow(workflow::Error::Policy(error)))?;
        if decision.sampled {
            return Err(Error::PolicyFull);
        }
        return Ok(AuditDescriptor::NotSampled { sample_percent });
    }
    match queue.enqueue(input, roster).map_err(Error::Workflow)? {
        Some(_) => Ok(AuditDescriptor::Queued { sample_percent }),
        None => Ok(AuditDescriptor::NotSampled { sample_percent }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ediscovery_hold::HoldManager;
    use crate::mailbox_audit_log::{AuditPolicy, BypassList};
    use crate::supervision_policy::{EvaluationError, Reviewer};
    use workflow::{Controls, Disposition, State, Step};

    const POLICY: Policy = Policy {
        tenant_id: 1101,
        policy_id: 7,
        sample_percent: 100,
        max_queued: 1,
    };
    const ITEM: Candidate<'static> = Candidate {
        key: ReviewKey {
            tenant_id: POLICY.tenant_id,
            mailbox_id: 2202,
            policy_id: POLICY.policy_id,
            message_id: 42,
        },
        owner_user_id: 3303,
        author_user_id: 4404,
        recipient_user_ids: &[5505, 6606],
    };
    const ACTOR: Actor = Actor {
        tenant_id: POLICY.tenant_id,
        reviewer: Reviewer {
            user_id: 7707,
            active: true,
            conflict_of_interest: false,
        },
        can_review_escalations: true,
    };
    const QUEUED: AuditDescriptor = AuditDescriptor::Queued {
        sample_percent: 100,
    };

    #[test]
    fn clamps_signed_extremes_and_preserves_the_workflow_cutoff() {
        // The supervision v1 bucket for policy 7 and message 42 is 85.
        for (rate, effective, selected) in [
            (i64::MIN, 0, false),
            (0, 0, false),
            (85, 85, false),
            (86, 86, true),
            (100, 100, true),
            (i64::MAX, 100, true),
        ] {
            let mut queue = ReviewQueue::new(POLICY.tenant_id).unwrap();
            let policy = Policy {
                sample_percent: rate,
                ..POLICY
            };
            let expected = if selected {
                AuditDescriptor::Queued {
                    sample_percent: effective,
                }
            } else {
                AuditDescriptor::NotSampled {
                    sample_percent: effective,
                }
            };
            assert_eq!(enqueue(&mut queue, policy, ITEM, ACTOR), Ok(expected));
            let mut pending = queue.pending(POLICY.tenant_id).unwrap();
            if selected {
                assert!(pending.next() == Some((ITEM.key, State::Assigned, Some(7707))));
            }
            assert!(pending.next().is_none());
        }
    }

    #[test]
    fn rejects_conflicts_even_with_escalation_privileges_or_zero_sampling() {
        let mut queue = ReviewQueue::new(POLICY.tenant_id).unwrap();
        let reviewer = ACTOR.reviewer;
        for blocked in [
            Reviewer {
                user_id: 0,
                ..reviewer
            },
            Reviewer {
                user_id: ITEM.author_user_id,
                ..reviewer
            },
            Reviewer {
                user_id: ITEM.owner_user_id,
                ..reviewer
            },
            Reviewer {
                user_id: 5505,
                ..reviewer
            },
            Reviewer {
                user_id: 6606,
                ..reviewer
            },
            Reviewer {
                active: false,
                ..reviewer
            },
            Reviewer {
                conflict_of_interest: true,
                ..reviewer
            },
        ] {
            let actor = Actor {
                reviewer: blocked,
                ..ACTOR
            };
            for sample_percent in [0, 100] {
                let policy = Policy {
                    sample_percent,
                    ..POLICY
                };
                assert_eq!(
                    enqueue(&mut queue, policy, ITEM, actor),
                    Err(Error::IneligibleReviewer)
                );
            }
        }
        assert_eq!(enqueue(&mut queue, POLICY, ITEM, ACTOR), Ok(QUEUED));
    }

    #[test]
    fn validates_policy_and_each_scope_before_sampling() {
        let mut queue = ReviewQueue::new(POLICY.tenant_id).unwrap();
        let off = Policy {
            sample_percent: 0,
            ..POLICY
        };
        for invalid in [
            Policy {
                tenant_id: 0,
                ..off
            },
            Policy {
                policy_id: -1,
                ..off
            },
            Policy {
                max_queued: 0,
                ..off
            },
            Policy {
                max_queued: MAX_REVIEWS + 1,
                ..off
            },
        ] {
            assert_eq!(
                enqueue(&mut queue, invalid, ITEM, ACTOR),
                Err(Error::InvalidPolicy)
            );
        }
        let mut foreign = ReviewQueue::new(99).unwrap();
        assert_eq!(
            enqueue(&mut foreign, off, ITEM, ACTOR),
            Err(Error::Workflow(workflow::Error::TenantMismatch))
        );
        let mut item = ITEM;
        item.key.tenant_id = 99;
        for (policy, candidate, actor) in [
            (off, item, ACTOR),
            (
                off,
                ITEM,
                Actor {
                    tenant_id: 99,
                    ..ACTOR
                },
            ),
            (
                Policy {
                    tenant_id: 99,
                    ..off
                },
                ITEM,
                ACTOR,
            ),
            (
                Policy {
                    policy_id: 8,
                    ..off
                },
                ITEM,
                ACTOR,
            ),
        ] {
            assert_eq!(
                enqueue(&mut queue, policy, candidate, actor),
                Err(Error::ScopeMismatch)
            );
        }
        assert!(foreign.pending(99).unwrap().next().is_none());
        assert!(queue.pending(POLICY.tenant_id).unwrap().next().is_none());
    }

    #[test]
    fn full_and_empty_queues_validate_complete_recipient_lists() {
        let mut queue = ReviewQueue::new(POLICY.tenant_id).unwrap();
        let off = Policy {
            sample_percent: -1,
            ..POLICY
        };
        let mut next = ITEM;
        next.key.message_id = 43;
        for full in [false, true] {
            if full {
                let at_limit = Candidate {
                    recipient_user_ids: &[5505; MAX_RECIPIENTS],
                    ..ITEM
                };
                assert_eq!(enqueue(&mut queue, POLICY, at_limit, ACTOR), Ok(QUEUED));
            }
            for (ids, error) in [
                (
                    [].as_slice(),
                    workflow::Error::Policy(EvaluationError::MissingRecipients),
                ),
                (
                    &[5505, -1],
                    workflow::Error::Policy(EvaluationError::InvalidIdentity),
                ),
                (&[5505; MAX_RECIPIENTS + 1], workflow::Error::InputTooLarge),
            ] {
                let item = Candidate {
                    recipient_user_ids: ids,
                    ..next
                };
                assert_eq!(
                    enqueue(&mut queue, off, item, ACTOR),
                    Err(Error::Workflow(error))
                );
            }
            assert_eq!(
                enqueue(&mut queue, off, next, ACTOR),
                Ok(AuditDescriptor::NotSampled { sample_percent: 0 })
            );
        }
    }

    #[test]
    fn pending_retry_precedes_capacity_and_resampling() {
        let mut queue = ReviewQueue::new(POLICY.tenant_id).unwrap();
        assert_eq!(enqueue(&mut queue, POLICY, ITEM, ACTOR), Ok(QUEUED));
        for sample_percent in [0, 100] {
            let policy = Policy {
                sample_percent,
                ..POLICY
            };
            assert_eq!(
                enqueue(&mut queue, policy, ITEM, ACTOR),
                Err(Error::Workflow(workflow::Error::DuplicateReview))
            );
        }
        assert_eq!(queue.pending(POLICY.tenant_id).unwrap().count(), 1);
    }

    #[test]
    fn cap_spans_mailboxes_but_keeps_policies_and_tenants_independent() {
        let mut queue = ReviewQueue::new(POLICY.tenant_id).unwrap();
        assert_eq!(enqueue(&mut queue, POLICY, ITEM, ACTOR), Ok(QUEUED));
        let mut next = ITEM;
        next.key.mailbox_id = 9911;
        assert_eq!(
            enqueue(&mut queue, POLICY, next, ACTOR),
            Err(Error::PolicyFull)
        );
        next.key.policy_id = 8;
        let other = Policy {
            policy_id: 8,
            ..POLICY
        };
        assert_eq!(enqueue(&mut queue, other, next, ACTOR), Ok(QUEUED));
        assert_eq!(queue.pending(POLICY.tenant_id).unwrap().count(), 2);

        let mut foreign = ReviewQueue::new(99).unwrap();
        let mut item = ITEM;
        item.key.tenant_id = 99;
        let policy = Policy {
            tenant_id: 99,
            ..POLICY
        };
        let actor = Actor {
            tenant_id: 99,
            ..ACTOR
        };
        assert_eq!(enqueue(&mut foreign, policy, item, actor), Ok(QUEUED));
    }

    #[test]
    fn a_lowered_cap_blocks_new_work_without_evicting_pending_reviews() {
        let mut queue = ReviewQueue::new(POLICY.tenant_id).unwrap();
        let two = Policy {
            max_queued: 2,
            ..POLICY
        };
        let mut item = ITEM;
        for id in [42, 43] {
            item.key.message_id = id;
            assert_eq!(enqueue(&mut queue, two, item, ACTOR), Ok(QUEUED));
        }
        item.key.message_id = 44;
        for policy in [two, POLICY] {
            assert_eq!(
                enqueue(&mut queue, policy, item, ACTOR),
                Err(Error::PolicyFull)
            );
        }
        assert!(queue
            .pending(POLICY.tenant_id)
            .unwrap()
            .map(|(key, _, _)| key.message_id)
            .eq([42, 43]));
        let raised = Policy {
            max_queued: MAX_REVIEWS,
            ..POLICY
        };
        assert_eq!(enqueue(&mut queue, raised, item, ACTOR), Ok(QUEUED));
    }

    #[test]
    fn only_close_releases_capacity_and_original_keys_stay_reserved() {
        let mut queue = ReviewQueue::new(POLICY.tenant_id).unwrap();
        let controls = Controls {
            tenant_id: POLICY.tenant_id,
            holds: &HoldManager::default(),
            audit: &AuditPolicy::default(),
            bypass: &BypassList::default(),
        };
        let mut next = ITEM;
        next.key.message_id = 43;
        let senior = Actor {
            reviewer: Reviewer {
                user_id: 8808,
                ..ACTOR.reviewer
            },
            ..ACTOR
        };
        assert_eq!(enqueue(&mut queue, POLICY, ITEM, ACTOR), Ok(QUEUED));
        for (time, actor, step) in [
            (1, ACTOR, Step::Escalate),
            (2, senior, Step::Start),
            (3, senior, Step::Dispose(Disposition::Compliant)),
        ] {
            let _ = queue.apply(ITEM.key, actor, step, time, &controls).unwrap();
            assert_eq!(
                enqueue(&mut queue, POLICY, next, ACTOR),
                Err(Error::PolicyFull)
            );
        }
        let _ = queue
            .apply(ITEM.key, senior, Step::Close, 4, &controls)
            .unwrap();
        assert_eq!(
            enqueue(&mut queue, POLICY, ITEM, ACTOR),
            Err(Error::Workflow(workflow::Error::DuplicateReview))
        );
        assert_eq!(enqueue(&mut queue, POLICY, next, ACTOR), Ok(QUEUED));
    }

    #[test]
    fn audit_contains_only_a_fixed_outcome_and_clamped_percentage() {
        let mut queue = ReviewQueue::new(POLICY.tenant_id).unwrap();
        let policy = Policy {
            sample_percent: i64::MAX,
            ..POLICY
        };
        let receipt = enqueue(&mut queue, policy, ITEM, ACTOR).unwrap();
        assert_eq!(format!("{receipt:?}"), "Queued { sample_percent: 100 }");
        let refusal = enqueue(&mut queue, policy, ITEM, ACTOR).unwrap_err();
        assert_eq!(format!("{refusal:?}"), "Workflow(DuplicateReview)");
    }
}
