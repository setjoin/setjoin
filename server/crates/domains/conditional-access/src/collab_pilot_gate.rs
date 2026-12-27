//! G02 (#1043), Stage A. Check one operation against one organizational decision.
//! The host authenticates the live scope, account and role, supplies the current
//! record and verifies its manifest and signatures. Never trust client claims,
//! desktop capabilities or menu visibility. This check grants no runtime rights.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Digest};
use std::collections::BTreeSet;

pub const MAX_LABEL_BYTES: usize = 128;
pub const MAX_GRANTS: usize = 256;
pub const MAX_FORBIDDEN: usize = 10;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    Sp0,
    SpA,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pilot {
    pub tenant_id: i64,
    pub pilot_id: i64,
    pub stage: Stage,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope<'a> {
    pub pilot: Pilot,
    pub site: &'a str,
    pub version: &'a str,
    pub flag_snapshot: Digest,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Operation {
    WriteEvidence,
    ReviewEvidence,
    WithdrawEvidence,
    ExpireEvidence,
    ReadText,
    PostText,
    ShareFile,
    SendAttachment,
    UseRealPhoneNumber,
    TakeOverEmergencyRouting,
}

impl Operation {
    fn stage(self) -> Option<Stage> {
        match self {
            Self::WriteEvidence
            | Self::ReviewEvidence
            | Self::WithdrawEvidence
            | Self::ExpireEvidence => Some(Stage::Sp0),
            Self::ReadText | Self::PostText => Some(Stage::SpA),
            Self::ShareFile
            | Self::SendAttachment
            | Self::UseRealPhoneNumber
            | Self::TakeOverEmergencyRouting => None,
        }
    }
}

/// Keep the tuple intact. An account cannot borrow another role's operations.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Grant<'a> {
    pub tenant_id: i64,
    pub account: ActorId,
    pub role: &'a str,
    pub operation: Operation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Approve,
    Deny,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Responsibility {
    Organization,
    DataHandling,
    Retention,
    Licensing,
    IndependentReview,
}

const REQUIRED: [Responsibility; 5] = [
    Responsibility::Organization,
    Responsibility::DataHandling,
    Responsibility::Retention,
    Responsibility::Licensing,
    Responsibility::IndependentReview,
];

/// A current, host-verified decision for one responsibility and manifest.
#[derive(Clone, Copy)]
pub struct SignOff {
    pub pilot: Pilot,
    pub responsibility: Responsibility,
    pub signer: ActorId,
    pub decision: Decision,
    pub manifest: Digest,
}

pub struct PilotRecord<'a> {
    pub scope: Scope<'a>,
    pub allowed: &'a [Grant<'a>],
    pub forbidden: &'a [Operation],
    pub retention_days: Option<u16>,
    /// Host-computed digest covering the entire scope, grants, prohibitions,
    /// data handling plan, retention window and licensing inventory.
    pub manifest: Digest,
    pub sign_offs: &'a [SignOff],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Surface {
    EvidenceService,
    SyntheticInternalWeb,
    Desktop,
}

pub struct Access<'a> {
    pub scope: Scope<'a>,
    pub requested: Grant<'a>,
    pub surface: Surface,
    /// The server can enforce the approved isolation and access limits.
    pub server_enforced: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum Verdict {
    WithinApprovedScope,
    RetainExistingSystem,
}

fn valid_label(label: &str) -> bool {
    (1..=MAX_LABEL_BYTES).contains(&label.len())
        && label.starts_with(|c: char| c.is_ascii_alphanumeric())
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

impl Scope<'_> {
    fn valid(&self) -> bool {
        self.pilot.tenant_id > 0
            && self.pilot.pilot_id > 0
            && valid_label(self.site)
            && valid_label(self.version)
            && self.flag_snapshot.0 != [0; 32]
    }
}

impl PilotRecord<'_> {
    fn signed(&self) -> bool {
        // Exact cardinality plus coverage excludes duplicate or conflicting decisions.
        if self.sign_offs.len() != REQUIRED.len()
            || self.manifest.0 == [0; 32]
            || !matches!(self.retention_days, Some(1..))
        {
            return false;
        }
        let approval = |purpose| {
            self.sign_offs
                .iter()
                .find(|item| item.responsibility == purpose)
        };
        let Some(review) = approval(Responsibility::IndependentReview) else {
            return false;
        };
        REQUIRED.into_iter().all(|purpose| {
            approval(purpose).is_some_and(|item| {
                item.pilot == self.scope.pilot
                    && item.manifest == self.manifest
                    && item.decision == Decision::Approve
                    && (purpose == Responsibility::IndependentReview
                        || item.signer != review.signer)
            })
        }) && self
            .allowed
            .iter()
            .all(|grant| grant.account != review.signer)
    }

    fn valid_operations(&self) -> bool {
        let mut denied = BTreeSet::new();
        if !self.forbidden.iter().all(|op| denied.insert(*op))
            || !denied.contains(&Operation::UseRealPhoneNumber)
            || !denied.contains(&Operation::TakeOverEmergencyRouting)
        {
            return false;
        }
        let mut grants = BTreeSet::new();
        let pilot = self.scope.pilot;
        self.allowed.iter().all(|grant| {
            grant.tenant_id == pilot.tenant_id
                && valid_label(grant.role)
                && grant.operation.stage() == Some(pilot.stage)
                && !denied.contains(&grant.operation)
                && grants.insert(*grant)
        })
    }

    fn covers(&self, access: &Access<'_>) -> bool {
        access.server_enforced
            && matches!(
                (self.scope.pilot.stage, access.surface),
                (Stage::Sp0, Surface::EvidenceService)
                    | (Stage::SpA, Surface::SyntheticInternalWeb)
            )
            && self.scope.valid()
            && access.scope.valid()
            && self.scope == access.scope
            && valid_label(access.requested.role)
            && (1..=MAX_GRANTS).contains(&self.allowed.len())
            && (1..=MAX_FORBIDDEN).contains(&self.forbidden.len())
            && self.signed()
            && self.valid_operations()
            && self.allowed.contains(&access.requested)
    }
}

/// Supply only the latest decision for this pilot and stage. Missing, stale
/// or unverifiable evidence must be supplied as absent. Never fall back to
/// a previously approved record after a denial.
pub fn verify(record: Option<&PilotRecord<'_>>, access: &Access<'_>) -> Verdict {
    if record.is_some_and(|record| record.covers(access)) {
        Verdict::WithinApprovedScope
    } else {
        Verdict::RetainExistingSystem
    }
}

#[cfg(test)]
mod tests {
    use super::Operation::*;
    use super::Verdict::*;
    use super::*;

    const FORBIDDEN: &[Operation] = &[UseRealPhoneNumber, TakeOverEmergencyRouting];

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn grant(operation: Operation) -> Grant<'static> {
        Grant {
            tenant_id: 1,
            account: actor(7),
            role: "member",
            operation,
        }
    }

    fn pilot(stage: Stage) -> Pilot {
        Pilot {
            tenant_id: 1,
            pilot_id: 2,
            stage,
        }
    }

    fn approvals(stage: Stage) -> [SignOff; 5] {
        use Responsibility::*;
        let signed = |responsibility, id| SignOff {
            pilot: pilot(stage),
            responsibility,
            signer: actor(id),
            decision: Decision::Approve,
            manifest: Digest([2; 32]),
        };
        [
            signed(Organization, 10),
            signed(DataHandling, 11),
            signed(Retention, 12),
            signed(Licensing, 13),
            signed(IndependentReview, 14),
        ]
    }

    fn fixture<'a>(
        stage: Stage,
        allowed: &'a [Grant<'a>],
        sign_offs: &'a [SignOff],
    ) -> (PilotRecord<'a>, Access<'a>) {
        let pilot = pilot(stage);
        let scope = Scope {
            pilot,
            site: "lab",
            version: "1.2.3+test",
            flag_snapshot: Digest([1; 32]),
        };
        let record = PilotRecord {
            scope,
            allowed,
            forbidden: FORBIDDEN,
            retention_days: Some(30),
            manifest: Digest([2; 32]),
            sign_offs,
        };
        let access = Access {
            scope,
            requested: *allowed.first().unwrap(),
            surface: match stage {
                Stage::Sp0 => Surface::EvidenceService,
                Stage::SpA => Surface::SyntheticInternalWeb,
            },
            server_enforced: true,
        };
        (record, access)
    }

    #[test]
    fn each_stage_requires_its_own_decision_and_operations() {
        let evidence = [
            grant(WriteEvidence),
            grant(ReviewEvidence),
            grant(WithdrawEvidence),
            grant(ExpireEvidence),
        ];
        let text = [grant(ReadText), grant(PostText)];
        let governance = approvals(Stage::Sp0);
        let collaboration = approvals(Stage::SpA);
        let (sp0, mut service) = fixture(Stage::Sp0, &evidence, &governance);
        let (spa, mut web) = fixture(Stage::SpA, &text, &collaboration);
        for requested in evidence {
            service.requested = requested;
            assert_eq!(verify(Some(&sp0), &service), WithinApprovedScope);
            assert_eq!(verify(Some(&spa), &service), RetainExistingSystem);
        }
        for requested in text {
            web.requested = requested;
            assert_eq!(verify(Some(&spa), &web), WithinApprovedScope);
            assert_eq!(verify(Some(&sp0), &web), RetainExistingSystem);
        }
        let borrowed = PilotRecord {
            sign_offs: sp0.sign_offs,
            ..spa
        };
        assert_eq!(verify(Some(&borrowed), &web), RetainExistingSystem);
        let borrowed = PilotRecord {
            sign_offs: spa.sign_offs,
            ..sp0
        };
        assert_eq!(verify(Some(&borrowed), &service), RetainExistingSystem);
        let mixed = [grant(ReadText), grant(WriteEvidence)];
        for stage in [Stage::Sp0, Stage::SpA] {
            let signatures = approvals(stage);
            let (record, access) = fixture(stage, &mixed, &signatures);
            assert_eq!(verify(Some(&record), &access), RetainExistingSystem);
        }
    }

    #[test]
    fn server_enforcement_and_the_correct_surface_are_required() {
        for (stage, op, wrong_surface) in [
            (Stage::Sp0, WriteEvidence, Surface::SyntheticInternalWeb),
            (Stage::SpA, PostText, Surface::EvidenceService),
        ] {
            let grants = [grant(op)];
            let signatures = approvals(stage);
            let (record, mut access) = fixture(stage, &grants, &signatures);
            assert_eq!(verify(None, &access), RetainExistingSystem);
            access.server_enforced = false;
            assert_eq!(verify(Some(&record), &access), RetainExistingSystem);
            access.server_enforced = true;
            for surface in [wrong_surface, Surface::Desktop] {
                access.surface = surface;
                assert_eq!(verify(None, &access), RetainExistingSystem);
                assert_eq!(verify(Some(&record), &access), RetainExistingSystem);
            }
        }
    }

    #[test]
    fn every_responsibility_needs_explicit_approval_of_this_manifest() {
        let grants = [grant(ReadText)];
        let signatures = approvals(Stage::SpA);
        let (record, access) = fixture(Stage::SpA, &grants, &signatures);
        for purpose in REQUIRED {
            let mut subset = signatures.to_vec();
            subset.retain(|s| s.responsibility != purpose);
            let missing = PilotRecord {
                sign_offs: &subset,
                ..record
            };
            assert_eq!(verify(Some(&missing), &access), RetainExistingSystem);

            let signed = *signatures
                .iter()
                .find(|s| s.responsibility == purpose)
                .unwrap();
            let duplicate = *subset.first().unwrap();
            for item in [
                duplicate,
                SignOff {
                    decision: Decision::Deny,
                    ..signed
                },
                SignOff {
                    manifest: Digest([3; 32]),
                    ..signed
                },
                SignOff {
                    pilot: Pilot {
                        tenant_id: 2,
                        ..signed.pilot
                    },
                    ..signed
                },
                SignOff {
                    pilot: Pilot {
                        pilot_id: 3,
                        ..signed.pilot
                    },
                    ..signed
                },
                SignOff {
                    pilot: pilot(Stage::Sp0),
                    ..signed
                },
            ] {
                subset.push(item);
                let invalid = PilotRecord {
                    sign_offs: &subset,
                    ..record
                };
                assert_eq!(verify(Some(&invalid), &access), RetainExistingSystem);
                let _ = subset.pop();
            }
        }
        let mut extra = signatures.to_vec();
        extra.push(*signatures.first().unwrap());
        let invalid = PilotRecord {
            sign_offs: &extra,
            ..record
        };
        assert_eq!(verify(Some(&invalid), &access), RetainExistingSystem);
    }

    #[test]
    fn absent_manifest_and_missing_or_zero_retention_fail_closed() {
        let grants = [grant(ReadText)];
        let signatures = approvals(Stage::SpA);
        let (record, access) = fixture(Stage::SpA, &grants, &signatures);
        let blank = Digest([0; 32]);
        let unsigned = signatures.map(|item| SignOff {
            manifest: blank,
            ..item
        });
        let invalid = PilotRecord {
            manifest: blank,
            sign_offs: &unsigned,
            ..record
        };
        assert_eq!(verify(Some(&invalid), &access), RetainExistingSystem);
        for retention_days in [None, Some(0)] {
            let invalid = PilotRecord {
                retention_days,
                ..record
            };
            assert_eq!(verify(Some(&invalid), &access), RetainExistingSystem);
        }
    }

    #[test]
    fn reviewer_cannot_be_a_signer_or_pilot_beneficiary() {
        let grants = [
            grant(ReadText),
            Grant {
                account: actor(8),
                ..grant(PostText)
            },
        ];
        for id in [7, 8, 10, 11, 12, 13] {
            let mut signatures = approvals(Stage::SpA);
            signatures
                .iter_mut()
                .find(|s| s.responsibility == Responsibility::IndependentReview)
                .unwrap()
                .signer = actor(id);
            let (record, access) = fixture(Stage::SpA, &grants, &signatures);
            assert_eq!(verify(Some(&record), &access), RetainExistingSystem);
        }
    }

    #[test]
    fn scope_is_positive_exact_and_configuration_bound() {
        let grants = [grant(ReadText)];
        let signatures = approvals(Stage::SpA);
        let (record, access) = fixture(Stage::SpA, &grants, &signatures);
        let scope = access.scope;
        let pilot = scope.pilot;
        let tenant = Pilot {
            tenant_id: 2,
            ..pilot
        };
        let other = Pilot {
            pilot_id: 3,
            ..pilot
        };
        let stage = Pilot {
            stage: Stage::Sp0,
            ..pilot
        };
        for changed in [
            Scope {
                pilot: tenant,
                ..scope
            },
            Scope {
                pilot: other,
                ..scope
            },
            Scope {
                pilot: stage,
                ..scope
            },
            Scope {
                site: "Lab",
                ..scope
            },
            Scope {
                version: "1.2.3",
                ..scope
            },
            Scope {
                flag_snapshot: Digest([4; 32]),
                ..scope
            },
        ] {
            let request = Access {
                scope: changed,
                ..access
            };
            assert_eq!(verify(Some(&record), &request), RetainExistingSystem);
        }
        let mut invalid = scope;
        for id in [-1, 0] {
            invalid.pilot = Pilot {
                tenant_id: id,
                ..pilot
            };
            assert!(!invalid.valid());
            invalid.pilot = Pilot {
                pilot_id: id,
                ..pilot
            };
            assert!(!invalid.valid());
        }
        invalid.pilot = pilot;
        invalid.flag_snapshot = Digest([0; 32]);
        assert!(!invalid.valid());
    }

    #[test]
    fn no_cross_product_of_accounts_roles_or_operations() {
        let reader = grant(ReadText);
        let writer = Grant {
            account: actor(8),
            role: "writer",
            ..grant(PostText)
        };
        let grants = [reader, writer];
        let signatures = approvals(Stage::SpA);
        let (record, mut access) = fixture(Stage::SpA, &grants, &signatures);
        for requested in [
            Grant {
                tenant_id: 2,
                ..reader
            },
            Grant {
                account: writer.account,
                ..reader
            },
            Grant {
                role: writer.role,
                ..reader
            },
            Grant {
                operation: PostText,
                ..reader
            },
            Grant {
                operation: TakeOverEmergencyRouting,
                ..reader
            },
            Grant {
                operation: UseRealPhoneNumber,
                ..reader
            },
        ] {
            access.requested = requested;
            assert_eq!(verify(Some(&record), &access), RetainExistingSystem);
        }
        access.requested = writer;
        assert_eq!(verify(Some(&record), &access), WithinApprovedScope);
    }

    #[test]
    fn a_single_invalid_grant_blocks_the_whole_record() {
        for other in [
            grant(ReadText),
            Grant {
                tenant_id: 2,
                ..grant(PostText)
            },
            Grant {
                role: "",
                ..grant(PostText)
            },
            grant(ShareFile),
            grant(SendAttachment),
            grant(UseRealPhoneNumber),
            grant(TakeOverEmergencyRouting),
        ] {
            let grants = [grant(ReadText), other];
            let signatures = approvals(Stage::SpA);
            let (record, access) = fixture(Stage::SpA, &grants, &signatures);
            assert_eq!(verify(Some(&record), &access), RetainExistingSystem);
        }
        for op in [
            UseRealPhoneNumber,
            TakeOverEmergencyRouting,
            ShareFile,
            SendAttachment,
        ] {
            assert_eq!(op.stage(), None);
        }
    }

    #[test]
    fn prohibitions_are_mandatory_unique_and_cannot_conflict() {
        let grants = [grant(ReadText), grant(PostText)];
        let signatures = approvals(Stage::SpA);
        let (mut record, access) = fixture(Stage::SpA, &grants, &signatures);
        for forbidden in [
            &[][..],
            &[UseRealPhoneNumber],
            &[TakeOverEmergencyRouting],
            &[
                UseRealPhoneNumber,
                TakeOverEmergencyRouting,
                UseRealPhoneNumber,
            ],
            &[UseRealPhoneNumber, TakeOverEmergencyRouting, PostText],
            &[UseRealPhoneNumber; MAX_FORBIDDEN + 1],
        ] {
            record.forbidden = forbidden;
            assert_eq!(verify(Some(&record), &access), RetainExistingSystem);
        }
    }

    #[test]
    fn labels_are_bounded_and_never_normalized() {
        let limit = "a".repeat(MAX_LABEL_BYTES);
        let long = "a".repeat(MAX_LABEL_BYTES + 1);
        for label in ["", "*", "a.*", " a", "a ", "a\n", "é", &long, &limit] {
            let signatures = approvals(Stage::SpA);
            let expected = if label == limit {
                WithinApprovedScope
            } else {
                RetainExistingSystem
            };
            let grants = [Grant {
                role: label,
                ..grant(ReadText)
            }];
            let (record, access) = fixture(Stage::SpA, &grants, &signatures);
            assert_eq!(verify(Some(&record), &access), expected);

            let grants = [grant(ReadText)];
            let (record, access) = fixture(Stage::SpA, &grants, &signatures);
            for scope in [
                Scope {
                    site: label,
                    ..record.scope
                },
                Scope {
                    version: label,
                    ..record.scope
                },
            ] {
                let target = PilotRecord { scope, ..record };
                let request = Access { scope, ..access };
                assert_eq!(verify(Some(&target), &request), expected);
            }
        }
    }

    #[test]
    fn grant_limit_is_inclusive_and_empty_or_oversize_lists_fail() {
        let grants: Vec<_> = (100..)
            .take(MAX_GRANTS + 1)
            .map(|id| Grant {
                account: actor(id),
                ..grant(ReadText)
            })
            .collect();
        let signatures = approvals(Stage::SpA);
        let (mut record, access) = fixture(Stage::SpA, &grants, &signatures);
        assert_eq!(verify(Some(&record), &access), RetainExistingSystem);
        record.allowed = &[];
        assert_eq!(verify(Some(&record), &access), RetainExistingSystem);
        record.allowed = grants.get(..MAX_GRANTS).unwrap();
        assert_eq!(verify(Some(&record), &access), WithinApprovedScope);
    }
}
