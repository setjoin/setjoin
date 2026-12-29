//! In-memory Exchange decisions for a single tenant snapshot. Supply verified
//! access, directory, classifier and hold data for the same item. Audit records
//! describe attempts, including denials. Only the audit projection is loggable.
//!
//! Callers own authorization and atomic persistence. Recheck holds at write
//! time, mark outgoing journal reports as already journaled in trusted transport
//! metadata and enforce the journal copy key across retries.
#![forbid(unsafe_code)]

use crate::{
    auto_expand_archive as archive, dlp_exchange_policy as dlp, ediscovery_hold::HoldManager,
    hold_scope_resolver::MAX_SEARCH_IDS, journal_rule as journal, mailbox_audit_log as audit,
    mrm_retention_tags as mrm,
};
use std::collections::BTreeSet;

/// All policies and planners must belong to this tenant.
pub struct GovernanceEngine<'a> {
    pub tenant_id: i64,
    pub holds: &'a HoldManager,
    pub audit_policy: &'a audit::AuditPolicy,
    pub bypass: &'a audit::BypassList,
    pub dlp_rules: &'a [dlp::DlpRule<'a>],
    pub journal_rules: &'a [journal::JournalRule],
    pub archive: &'a archive::ArchivePlanner,
}

#[derive(Clone, Copy)]
pub struct Protection<'a> {
    /// Item-level flags are additive to the live hold manager.
    pub holds: mrm::Holds,
    /// Complete, verified search membership for this item. Use None for
    /// missing or partial results, which cannot rule out a search hold.
    pub matched_search_ids: Option<&'a [i64]>,
}

pub enum Request<'a> {
    Send {
        envelope: journal::Message<'a>,
        findings: &'a [dlp::SitMatch<'a>],
        policy_override: Option<dlp::PolicyTipOverride<'a>>,
    },
    Delete(Protection<'a>),
    /// The requested mailbox action must match any due MRM action.
    /// Evaluation time is the access timestamp, truncated to seconds.
    Retention {
        protection: Protection<'a>,
        tags: mrm::PolicyTags,
        start_unix_seconds: i64,
    },
}

impl Request<'_> {
    fn validate(&self, access: audit::MailboxAccess) -> Result<(), Error> {
        use audit::Action::*;

        match (self, access.action) {
            (Self::Send { envelope, .. }, Send | SendAs | SendOnBehalf) => {
                if envelope.message_id.is_empty() {
                    return Err(Error::MissingMessageId);
                }
            }
            (Self::Delete(_), HardDelete | SoftDelete | MoveToDeletedItems)
            | (Self::Retention { .. }, HardDelete | SoftDelete | Move | Update) => {
                if access.message_id.is_none() {
                    return Err(Error::MissingMessageId);
                }
            }
            _ => return Err(Error::InvalidAction),
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TenantMismatch,
    InvalidAction,
    MissingMessageId,
    Audit(audit::Error),
    Dlp(dlp::EvaluationError),
    Retention(mrm::EvaluationError),
    Archive(archive::Error),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    AllowSend,
    BlockSend,
    AllowDelete,
    RetainUnderHold,
    Retention(mrm::Decision),
}

/// Fixed metadata only. The mailbox policy still controls event selection
/// and administrative bypass warnings. No envelope IDs or classifier text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Audit {
    pub mailbox: audit::Decision,
    pub decision: Decision,
    pub dlp_action: Option<dlp::Action>,
    pub override_status: Option<dlp::OverrideStatus>,
    pub journal_count: usize,
}

/// The copy keys are transport data and deliberately excluded from Debug.
#[must_use = "honor the decision and handle audit events and bypass warnings"]
pub struct Plan<'a> {
    pub audit: Audit,
    pub incident: Option<dlp::IncidentReport>,
    pub journal_copies: BTreeSet<journal::JournalCopy<'a>>,
    /// An expansion hint only. The archive writer still checks capacity.
    pub provision: Option<archive::ProvisionRequest>,
}

impl Plan<'_> {
    /// A successful evaluation can still deny the requested action.
    #[must_use]
    pub fn allows_action(&self) -> bool {
        matches!(
            self.audit.decision,
            Decision::AllowSend
                | Decision::AllowDelete
                | Decision::Retention(mrm::Decision::Apply(_))
        )
    }
}

impl GovernanceEngine<'_> {
    fn protected(&self, access: audit::MailboxAccess, protection: Protection<'_>) -> bool {
        let flags = protection.holds;
        // Invalid membership cannot rule out a search hold on this mailbox.
        let searches = protection
            .matched_search_ids
            .filter(|ids| ids.len() <= MAX_SEARCH_IDS && ids.iter().all(|id| *id > 0));
        flags.litigation
            || flags.in_place
            || flags.retention_lock
            || self
                .holds
                .unreleased_for_mailbox_at(access.mailbox_id, access.occurred_at_us / 1_000_000)
                .any(|hold| {
                    hold.binding
                        .scope
                        .search_id
                        .is_none_or(|search| searches.is_none_or(|ids| ids.contains(&search)))
                })
    }

    /// Errors produce no actionable plan. A hold also vetoes non-deleting
    /// MRM actions, including moves, before archive planning can run.
    pub fn evaluate<'a>(
        &self,
        access: audit::MailboxAccess,
        request: Request<'a>,
    ) -> Result<Plan<'a>, Error> {
        if access.tenant_id != self.tenant_id {
            return Err(Error::TenantMismatch);
        }
        let mailbox = self
            .audit_policy
            .evaluate(access, self.bypass)
            .map_err(Error::Audit)?;
        request.validate(access)?;

        let mut incident = None;
        let mut journal_copies = BTreeSet::new();
        let mut provision = None;
        let decision = match request {
            Request::Delete(protection) | Request::Retention { protection, .. }
                if self.protected(access, protection) =>
            {
                Decision::RetainUnderHold
            }
            Request::Delete(_) => Decision::AllowDelete,
            Request::Send {
                envelope,
                findings,
                policy_override,
            } => {
                incident =
                    dlp::evaluate(self.dlp_rules, findings, policy_override).map_err(Error::Dlp)?;
                if incident
                    .as_ref()
                    .is_none_or(dlp::IncidentReport::allows_send)
                {
                    journal_copies = journal::evaluate(self.journal_rules, &[envelope]);
                    journal_copies.retain(|copy| copy.journal_mailbox_id != access.mailbox_id);
                    Decision::AllowSend
                } else {
                    Decision::BlockSend
                }
            }
            Request::Retention {
                protection,
                tags,
                start_unix_seconds,
            } => {
                let report = mrm::evaluate(
                    tags,
                    protection.holds,
                    start_unix_seconds,
                    access.occurred_at_us / 1_000_000,
                )
                .map_err(Error::Retention)?;
                if let mrm::Decision::Apply(action) = report.decision {
                    if access.action != mailbox_action(action) {
                        return Err(Error::InvalidAction);
                    }
                    if action == mrm::RetentionAction::MoveToArchive {
                        if self.archive.tenant_id() != self.tenant_id {
                            return Err(Error::TenantMismatch);
                        }
                        provision = self.archive.plan_provision().map_err(Error::Archive)?;
                    }
                }
                Decision::Retention(report.decision)
            }
        };
        Ok(Plan {
            audit: Audit {
                mailbox,
                decision,
                dlp_action: incident.as_ref().map(|report| report.action),
                override_status: incident.as_ref().map(|report| report.override_status),
                journal_count: journal_copies.len(),
            },
            incident,
            journal_copies,
            provision,
        })
    }
}

fn mailbox_action(action: mrm::RetentionAction) -> audit::Action {
    use mrm::RetentionAction::*;
    match action {
        PermanentlyDelete => audit::Action::HardDelete,
        DeleteAndAllowRecovery => audit::Action::SoftDelete,
        MoveToArchive => audit::Action::Move,
        MarkAsPastRetentionLimit => audit::Action::Update,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ediscovery_hold::{HoldBinding, HoldScope, ReleaseApproval};
    use audit::Action;
    use mrm::RetentionAction::*;

    const CLEAR: Protection<'static> = Protection {
        holds: mrm::Holds {
            litigation: false,
            in_place: false,
            retention_lock: false,
        },
        matched_search_ids: Some(&[]),
    };
    const ACCESS: audit::MailboxAccess = audit::MailboxAccess {
        tenant_id: 1,
        mailbox_id: 2,
        owner_user_id: 3,
        actor_user_id: 3,
        admin_access: false,
        action: Action::Send,
        message_id: Some(4),
        occurred_at_us: 86_400_000_000,
    };
    const RULE: journal::JournalRule = journal::JournalRule {
        enabled: true,
        scope: journal::Scope::Global,
        recipient_group_id: None,
        journal_mailbox_id: 5,
    };
    const PARTY: journal::Participant<'static> = journal::Participant {
        internal: true,
        group_ids: &[],
    };
    const ENVELOPE: journal::Message<'static> = journal::Message {
        message_id: "transport@example.invalid",
        sender: PARTY,
        recipients: &[PARTY, PARTY],
        already_journaled: false,
    };
    const FINDING: dlp::SitMatch<'static> = dlp::SitMatch {
        sit_id: "private-classifier",
        confidence: 95,
        count: 1,
    };
    const DLP: dlp::DlpRule<'static> = dlp::DlpRule {
        sit_id: FINDING.sit_id,
        min_confidence: 90,
        min_count: 1,
        action: dlp::Action::OverrideWithJustification,
    };

    struct Fixture {
        holds: HoldManager,
        audit: audit::AuditPolicy,
        bypass: audit::BypassList,
        archive: archive::ArchivePlanner,
    }

    impl Fixture {
        fn new() -> Result<Self, Error> {
            let quota = archive::ShardQuota {
                warning_bytes: 5,
                auto_expand_bytes: 8,
                prohibit_bytes: 10,
            };
            let policy = archive::ArchivePolicy {
                primary: quota,
                auxiliary: quota,
                max_shards: 2,
                max_tenant_bytes: 20,
            };
            Ok(Self {
                holds: HoldManager::default(),
                audit: audit::AuditPolicy::default(),
                bypass: audit::BypassList::default(),
                archive: archive::ArchivePlanner::new(1, policy, archive::Access::Active)
                    .map_err(Error::Archive)?,
            })
        }

        fn engine(&self) -> GovernanceEngine<'_> {
            GovernanceEngine {
                tenant_id: 1,
                holds: &self.holds,
                audit_policy: &self.audit,
                bypass: &self.bypass,
                dlp_rules: &[DLP],
                journal_rules: &[
                    RULE,
                    RULE,
                    journal::JournalRule {
                        journal_mailbox_id: 2,
                        ..RULE
                    },
                ],
                archive: &self.archive,
            }
        }

        fn place(&mut self, hold_id: i64, search_id: Option<i64>) {
            assert_eq!(
                self.holds.place(HoldBinding {
                    hold_id,
                    scope: HoldScope {
                        case_id: hold_id,
                        custodian_id: 3,
                        mailbox_id: 2,
                        search_id
                    },
                    placed_at_unix_seconds: 1,
                }),
                Ok(())
            );
        }

        fn release(&mut self, hold_id: i64) {
            let approval = |approver_id| ReleaseApproval {
                hold_id,
                approver_id,
                request_id: 9,
                approved_at_unix_seconds: 2,
            };
            assert_eq!(
                self.holds
                    .release(hold_id, &[approval(11), approval(12)], 3),
                Ok(())
            );
        }
    }

    fn retention(action: mrm::RetentionAction, protection: Protection<'_>) -> Request<'_> {
        Request::Retention {
            protection,
            tags: mrm::PolicyTags {
                default: Some(mrm::RetentionPolicyTag {
                    id: 7,
                    action,
                    retention_days: Some(1),
                }),
                ..mrm::PolicyTags::default()
            },
            start_unix_seconds: 0,
        }
    }

    #[test]
    fn override_controls_delivery_and_only_originals_generate_unique_copies() -> Result<(), Error> {
        let fixture = Fixture::new()?;
        let engine = fixture.engine();
        let send = |envelope, policy_override| Request::Send {
            envelope,
            findings: &[FINDING],
            policy_override,
        };
        let blocked = engine.evaluate(ACCESS, send(ENVELOPE, None))?;
        assert!(!blocked.allows_action());
        assert_eq!(blocked.audit.decision, Decision::BlockSend);
        assert!(blocked.journal_copies.is_empty());
        assert!(matches!(blocked.audit.mailbox, audit::Decision::Audit(_)));

        let reason = dlp::PolicyTipOverride {
            justification: "sensitive justification",
            false_positive: false,
        };
        let allowed = engine.evaluate(ACCESS, send(ENVELOPE, Some(reason)))?;
        assert!(allowed.allows_action());
        assert_eq!(
            allowed.audit.override_status,
            Some(dlp::OverrideStatus::Accepted {
                false_positive: false
            })
        );
        assert_eq!(allowed.audit.decision, Decision::AllowSend);
        assert_eq!(allowed.audit.dlp_action, Some(DLP.action));
        assert_eq!(allowed.audit.journal_count, 1);
        assert_eq!(
            allowed.journal_copies,
            BTreeSet::from([journal::JournalCopy {
                message_id: ENVELOPE.message_id,
                journal_mailbox_id: 5,
            }])
        );
        let audit_text = format!("{:?}", allowed.audit);
        for private in [ENVELOPE.message_id, FINDING.sit_id, reason.justification] {
            assert!(!audit_text.contains(private));
        }
        let audit::Decision::Audit(event) = allowed.audit.mailbox else {
            return Err(Error::InvalidAction);
        };
        assert_eq!(event.into_row(1).map_err(Error::Audit)?.details, None);

        let report = journal::Message {
            already_journaled: true,
            ..ENVELOPE
        };
        let replay = engine.evaluate(ACCESS, send(report, Some(reason)))?;
        assert_eq!(replay.audit.decision, Decision::AllowSend);
        assert!(replay.journal_copies.is_empty());

        let strict = GovernanceEngine {
            dlp_rules: &[
                DLP,
                dlp::DlpRule {
                    action: dlp::Action::Block,
                    ..DLP
                },
            ],
            ..engine
        };
        let denied = strict.evaluate(ACCESS, send(ENVELOPE, Some(reason)))?;
        assert_eq!(denied.audit.decision, Decision::BlockSend);
        assert!(denied.journal_copies.is_empty());
        Ok(())
    }

    #[test]
    fn every_protection_vetoes_direct_deletion_and_all_retention_actions() -> Result<(), Error> {
        let mut fixture = Fixture::new()?;
        fixture
            .archive
            .set_access(archive::Access::Revoked)
            .map_err(Error::Archive)?;
        for flags in [
            mrm::Holds {
                litigation: true,
                ..CLEAR.holds
            },
            mrm::Holds {
                in_place: true,
                ..CLEAR.holds
            },
            mrm::Holds {
                retention_lock: true,
                ..CLEAR.holds
            },
            CLEAR.holds,
        ] {
            if flags == CLEAR.holds {
                fixture.place(1, None);
            }
            let protection = Protection {
                holds: flags,
                ..CLEAR
            };
            let engine = fixture.engine();
            for action in [
                Action::HardDelete,
                Action::SoftDelete,
                Action::MoveToDeletedItems,
            ] {
                let plan = engine.evaluate(
                    audit::MailboxAccess { action, ..ACCESS },
                    Request::Delete(protection),
                )?;
                assert_eq!(plan.audit.decision, Decision::RetainUnderHold);
            }
            for action in [
                PermanentlyDelete,
                DeleteAndAllowRecovery,
                MoveToArchive,
                MarkAsPastRetentionLimit,
            ] {
                let access = audit::MailboxAccess {
                    action: mailbox_action(action),
                    ..ACCESS
                };
                let plan = engine.evaluate(access, retention(action, protection))?;
                assert!(!plan.allows_action());
                assert_eq!(plan.audit.decision, Decision::RetainUnderHold);
                assert!(plan.provision.is_none());
                assert!(plan.journal_copies.is_empty());
            }
        }
        Ok(())
    }

    #[test]
    fn overlapping_holds_require_last_release_and_known_search_exclusion() -> Result<(), Error> {
        let mut fixture = Fixture::new()?;
        fixture.place(1, None);
        fixture.place(2, Some(42));
        let access = audit::MailboxAccess {
            action: Action::HardDelete,
            ..ACCESS
        };
        let matched = Protection {
            matched_search_ids: Some(&[42]),
            ..CLEAR
        };
        let unknown = Protection {
            matched_search_ids: None,
            ..CLEAR
        };
        let delete = |fixture: &Fixture, access, protection| {
            fixture
                .engine()
                .evaluate(access, Request::Delete(protection))
                .map(|plan| plan.audit.decision)
        };
        assert_eq!(delete(&fixture, access, CLEAR)?, Decision::RetainUnderHold);
        let other = audit::MailboxAccess {
            mailbox_id: 99,
            ..access
        };
        assert_eq!(delete(&fixture, other, matched)?, Decision::AllowDelete);
        fixture.release(1);
        assert_eq!(delete(&fixture, access, CLEAR)?, Decision::AllowDelete);
        for protection in [matched, unknown] {
            assert_eq!(
                delete(&fixture, access, protection)?,
                Decision::RetainUnderHold
            );
            let plan = fixture
                .engine()
                .evaluate(access, retention(PermanentlyDelete, protection))?;
            assert_eq!(plan.audit.decision, Decision::RetainUnderHold);
        }
        fixture.release(2);
        assert_eq!(delete(&fixture, access, matched)?, Decision::AllowDelete);
        let plan = fixture
            .engine()
            .evaluate(access, retention(PermanentlyDelete, matched))?;
        assert_eq!(
            plan.audit.decision,
            Decision::Retention(mrm::Decision::Apply(PermanentlyDelete))
        );
        Ok(())
    }

    #[test]
    fn release_cannot_clear_a_hold_before_its_recorded_time() -> Result<(), Error> {
        let mut fixture = Fixture::new()?;
        fixture.place(1, None);
        let approvals = [11, 12].map(|approver_id| ReleaseApproval {
            hold_id: 1,
            request_id: 9,
            approver_id,
            approved_at_unix_seconds: 86_400,
        });
        fixture.holds.release(1, &approvals, 86_401).unwrap();
        let engine = fixture.engine();
        let at_release = audit::MailboxAccess {
            action: Action::HardDelete,
            occurred_at_us: 86_401_000_000,
            ..ACCESS
        };
        let before = audit::MailboxAccess {
            occurred_at_us: at_release.occurred_at_us - 1,
            ..at_release
        };
        for request in [Request::Delete(CLEAR), retention(PermanentlyDelete, CLEAR)] {
            let plan = engine.evaluate(before, request)?;
            assert_eq!(plan.audit.decision, Decision::RetainUnderHold);
            assert!(!plan.allows_action());
        }
        let plan = engine.evaluate(at_release, retention(PermanentlyDelete, CLEAR))?;
        assert!(plan.allows_action());
        Ok(())
    }

    #[test]
    fn malformed_membership_cannot_clear_a_search_hold() -> Result<(), Error> {
        let mut fixture = Fixture::new()?;
        fixture.place(1, Some(42));
        let engine = fixture.engine();
        let access = audit::MailboxAccess {
            action: Action::HardDelete,
            ..ACCESS
        };
        let ids: Vec<_> = (43_i64..).take(MAX_SEARCH_IDS + 1).collect();
        for matches in [&[7, 0][..], &[7, -1], ids.as_slice()] {
            let protection = Protection {
                matched_search_ids: Some(matches),
                ..CLEAR
            };
            for request in [
                Request::Delete(protection),
                retention(PermanentlyDelete, protection),
            ] {
                let plan = engine.evaluate(access, request)?;
                assert_eq!(plan.audit.decision, Decision::RetainUnderHold);
                assert!(!plan.allows_action());
            }
        }
        let excluded = Protection {
            matched_search_ids: Some(&ids[..MAX_SEARCH_IDS]),
            ..CLEAR
        };
        let plan = engine.evaluate(access, Request::Delete(excluded))?;
        assert_eq!(plan.audit.decision, Decision::AllowDelete);
        Ok(())
    }

    #[test]
    fn due_move_rejects_foreign_archive_without_expansion() -> Result<(), Error> {
        let fixture = Fixture::new()?;
        let access = audit::MailboxAccess {
            tenant_id: 2,
            action: Action::Move,
            ..ACCESS
        };
        let engine = GovernanceEngine {
            tenant_id: access.tenant_id,
            ..fixture.engine()
        };
        assert!(matches!(
            engine.evaluate(access, retention(MoveToArchive, CLEAR)),
            Err(Error::TenantMismatch)
        ));
        Ok(())
    }

    #[test]
    fn due_moves_plan_expansion_without_charging_on_replay() -> Result<(), Error> {
        let mut fixture = Fixture::new()?;
        fixture.archive.append(8).map_err(Error::Archive)?;
        let access = audit::MailboxAccess {
            action: Action::Move,
            ..ACCESS
        };
        let early = audit::MailboxAccess {
            occurred_at_us: 86_399_999_999,
            ..access
        };
        let plan = fixture
            .engine()
            .evaluate(early, retention(MoveToArchive, CLEAR))?;
        assert_eq!(
            plan.audit.decision,
            Decision::Retention(mrm::Decision::NotDue)
        );
        assert!(plan.provision.is_none());
        assert!(!plan.allows_action());
        for _ in 0..2 {
            let plan = fixture
                .engine()
                .evaluate(access, retention(MoveToArchive, CLEAR))?;
            assert!(plan.allows_action());
            assert_eq!(
                plan.audit.decision,
                Decision::Retention(mrm::Decision::Apply(MoveToArchive))
            );
            assert_eq!(
                plan.provision,
                Some(archive::ProvisionRequest {
                    tenant_id: 1,
                    shard_id: 2
                })
            );
        }
        assert_eq!(fixture.archive.used_bytes(), 8);
        assert_eq!(fixture.archive.shards().len(), 1);
        fixture
            .archive
            .set_access(archive::Access::Suspended)
            .map_err(Error::Archive)?;
        assert!(matches!(
            fixture
                .engine()
                .evaluate(access, retention(MoveToArchive, CLEAR)),
            Err(Error::Archive(archive::Error::Suspended))
        ));
        Ok(())
    }

    #[test]
    fn audit_bypass_preserves_holds_and_input_validation() -> Result<(), Error> {
        let mut fixture = Fixture::new()?;
        fixture.place(1, None);
        fixture.bypass.insert(1, 3).map_err(Error::Audit)?;
        let engine = fixture.engine();
        let admin = audit::MailboxAccess {
            action: Action::SoftDelete,
            admin_access: true,
            ..ACCESS
        };
        let plan = engine.evaluate(admin, Request::Delete(CLEAR))?;
        assert_eq!(plan.audit.mailbox, audit::Decision::AdminBypassWarning);
        assert_eq!(plan.audit.decision, Decision::RetainUnderHold);
        assert!(!plan.allows_action());
        let foreign = audit::MailboxAccess {
            tenant_id: 10,
            ..admin
        };
        assert!(matches!(
            engine.evaluate(foreign, Request::Delete(CLEAR)),
            Err(Error::TenantMismatch)
        ));
        let invalid = audit::MailboxAccess {
            actor_user_id: 0,
            ..admin
        };
        assert!(matches!(
            engine.evaluate(invalid, Request::Delete(CLEAR)),
            Err(Error::Audit(audit::Error::InvalidIdentity))
        ));
        assert!(matches!(
            engine.evaluate(ACCESS, Request::Delete(CLEAR)),
            Err(Error::InvalidAction)
        ));
        let send = Request::Send {
            envelope: ENVELOPE,
            findings: &[dlp::SitMatch {
                confidence: 101,
                ..FINDING
            }],
            policy_override: None,
        };
        assert!(matches!(
            engine.evaluate(ACCESS, send),
            Err(Error::Dlp(dlp::EvaluationError::InvalidMatch))
        ));
        Ok(())
    }

    #[test]
    fn retention_requires_an_identified_item_and_matching_audit_action() -> Result<(), Error> {
        let fixture = Fixture::new()?;
        let engine = fixture.engine();
        let access = audit::MailboxAccess {
            action: Action::SoftDelete,
            ..ACCESS
        };
        let missing = audit::MailboxAccess {
            message_id: None,
            ..access
        };
        assert!(matches!(
            engine.evaluate(missing, retention(DeleteAndAllowRecovery, CLEAR)),
            Err(Error::MissingMessageId)
        ));
        assert!(matches!(
            engine.evaluate(access, retention(PermanentlyDelete, CLEAR)),
            Err(Error::InvalidAction)
        ));
        let early = audit::MailboxAccess {
            occurred_at_us: 0,
            ..access
        };
        let invalid = Request::Retention {
            protection: CLEAR,
            tags: mrm::PolicyTags::default(),
            start_unix_seconds: 1,
        };
        assert!(matches!(
            engine.evaluate(early, invalid),
            Err(Error::Retention(mrm::EvaluationError::FutureStart))
        ));
        let plan = engine.evaluate(access, retention(DeleteAndAllowRecovery, CLEAR))?;
        assert!(plan.allows_action());
        assert!(matches!(
            plan.audit.mailbox,
            audit::Decision::Audit(audit::AuditEvent {
                action: Action::SoftDelete,
                ..
            })
        ));
        Ok(())
    }
}
