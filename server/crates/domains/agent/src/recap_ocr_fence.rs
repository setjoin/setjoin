//! Agent preflights for controlled recaps (#1194) and DriveSet vouchers (#1978).
//! Resolve live authority independently of generated content. Hold it through
//! delivery or posting and recheck on retry. All times are UTC Unix seconds.
//! These checks perform no I/O and confer no underlying resource permissions.

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Digest, MeetingId, NodeId, RecordingId, VersionId};
use std::collections::BTreeMap;

/// Bound the entire manifest before allocating the source index.
pub const MAX_RECAP_SOURCES: usize = 256;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RecapScope {
    pub tenant_id: i64,
    pub meeting: MeetingId,
    pub viewer: ActorId,
    /// Advance on removal, re-entry or permission changes.
    pub generation: i64,
}

/// One current, unambiguous membership and grant lookup for the viewer.
/// An invitation alone does not establish attendance.
pub struct RecapAccess {
    pub scope: RecapScope,
    pub attended: bool,
    pub revoked: bool,
    /// Includes live recap permission, consent and retention checks.
    pub recap_allowed: bool,
    pub valid_from_utc_secs: i64,
    pub expires_at_utc_secs: i64,
}

/// A recording and its transcript have independent read grants.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum Source {
    Recording(RecordingId),
    Transcript(RecordingId),
}

/// One entry per distinct source used to produce the recap.
#[derive(Clone, Copy)]
pub struct Citation {
    pub tenant_id: i64,
    pub meeting: MeetingId,
    pub source: Source,
    pub revision: i64,
}

/// Current source inventory and read permission for this exact viewer.
#[derive(Clone, Copy)]
pub struct SourceGrant {
    pub scope: RecapScope,
    pub source: Source,
    pub revision: i64,
    pub readable: bool,
}

/// Withhold even the existence of a missing or inaccessible source.
#[derive(Debug, Eq, PartialEq)]
pub struct RecapDenied;

/// Check the complete source manifest before disclosing any part of a recap.
/// Supply exactly one live grant per cited source, in any order. Resolve the
/// requested scope from the authenticated viewer and target meeting.
pub fn authorize_recap(
    requested: RecapScope,
    access: &RecapAccess,
    citations: &[Citation],
    grants: &[SourceGrant],
    now_utc_secs: i64,
) -> Result<(), RecapDenied> {
    if requested.tenant_id <= 0
        || requested.generation <= 0
        || access.scope != requested
        || !access.attended
        || access.revoked
        || !access.recap_allowed
        || access.valid_from_utc_secs <= 0
        || !(access.valid_from_utc_secs..access.expires_at_utc_secs).contains(&now_utc_secs)
        || !(1..=MAX_RECAP_SOURCES).contains(&citations.len())
        || citations.len() != grants.len()
    {
        return Err(RecapDenied);
    }

    let mut remaining = BTreeMap::new();
    for grant in grants {
        if grant.scope != requested
            || !grant.readable
            || grant.revision <= 0
            || remaining.insert(grant.source, grant.revision).is_some()
        {
            return Err(RecapDenied);
        }
    }
    for citation in citations {
        if citation.tenant_id != requested.tenant_id
            || citation.meeting != requested.meeting
            || remaining.remove(&citation.source) != Some(citation.revision)
        {
            return Err(RecapDenied);
        }
    }
    Ok(())
}

/// Trusted ledger destination and inclusive confidence floor in basis points.
#[derive(Clone, Copy)]
pub struct VoucherPolicy {
    pub tenant_id: i64,
    pub company_id: i64,
    pub min_confidence_bps: i64,
}

/// Immutable extraction from an authorized DriveSet version. Compute the digest
/// over the complete canonical voucher, including ledger accounts and amounts.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct VoucherExtraction {
    pub tenant_id: i64,
    pub company_id: i64,
    pub node: NodeId,
    pub version: VersionId,
    pub payload_digest: Digest,
    /// Lowest confidence across required fields. Missing evidence must fail closed.
    pub confidence_bps: i64,
    pub extracted_at_utc_secs: i64,
}

#[derive(Debug, Eq, PartialEq)]
pub enum VoucherDenial {
    InvalidPolicy,
    InvalidExtraction,
    LowConfidence,
    HumanReviewRequired,
}

/// Move-only evidence of approval of the exact extraction.
pub struct HumanApproval {
    reviewed: VoucherExtraction,
    reviewer: ActorId,
    reviewed_at_utc_secs: i64,
}

// Only a sealed principal supplies these facts outside tests.
#[derive(Clone, Copy)]
struct Reviewer {
    actor: ActorId,
    tenant_id: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent_backed: bool,
}

impl VoucherPolicy {
    /// Call only after claiming a single-use approval from an authorized human
    /// reviewer on the interactive HTTP surface. Pending or rejected reviews
    /// supply no approval. The caller owns live company ACL and claim checks.
    pub fn approval_from_claim(
        &self,
        user: &UserPrincipal,
        reviewed: VoucherExtraction,
        reviewed_at_utc_secs: i64,
    ) -> Result<HumanApproval, VoucherDenial> {
        self.verify_review(
            Reviewer {
                actor: user.user(),
                tenant_id: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent_backed: user.agent_grant_id().is_some(),
            },
            reviewed,
            reviewed_at_utc_secs,
        )
    }

    fn verify_review(
        &self,
        reviewer: Reviewer,
        reviewed: VoucherExtraction,
        reviewed_at_utc_secs: i64,
    ) -> Result<HumanApproval, VoucherDenial> {
        if reviewer.tenant_id != Some(self.tenant_id)
            || reviewer.guest
            || reviewer.impersonated
            || reviewer.agent_backed
        {
            return Err(VoucherDenial::HumanReviewRequired);
        }
        self.check_extraction(&reviewed, reviewed_at_utc_secs)?;
        Ok(HumanApproval {
            reviewed,
            reviewer: reviewer.actor,
            reviewed_at_utc_secs,
        })
    }

    /// Passing this check only admits a draft to human review.
    pub fn check_extraction(
        &self,
        draft: &VoucherExtraction,
        now_utc_secs: i64,
    ) -> Result<(), VoucherDenial> {
        if self.tenant_id <= 0
            || self.company_id <= 0
            || !(1..=10_000).contains(&self.min_confidence_bps)
        {
            return Err(VoucherDenial::InvalidPolicy);
        }
        if draft.tenant_id != self.tenant_id
            || draft.company_id != self.company_id
            || draft.payload_digest == Digest([0; 32])
            || !(0..=10_000).contains(&draft.confidence_bps)
            || !(1..=now_utc_secs).contains(&draft.extracted_at_utc_secs)
        {
            return Err(VoucherDenial::InvalidExtraction);
        }
        if draft.confidence_bps < self.min_confidence_bps {
            return Err(VoucherDenial::LowConfidence);
        }
        Ok(())
    }

    /// Recheck current policy before posting and return the reviewer for audit.
    pub fn authorize_ledger_post(
        &self,
        draft: &VoucherExtraction,
        approval: Option<HumanApproval>,
        now_utc_secs: i64,
    ) -> Result<ActorId, VoucherDenial> {
        self.check_extraction(draft, now_utc_secs)?;
        let approval = approval.ok_or(VoucherDenial::HumanReviewRequired)?;
        if approval.reviewed != *draft
            || !(draft.extracted_at_utc_secs..=now_utc_secs)
                .contains(&approval.reviewed_at_utc_secs)
        {
            return Err(VoucherDenial::HumanReviewRequired);
        }
        Ok(approval.reviewer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::InvalidId;
    use VoucherDenial::*;

    fn recap() -> Result<(RecapAccess, Citation, SourceGrant), InvalidId> {
        let scope = RecapScope {
            tenant_id: 1,
            meeting: MeetingId::new(2)?,
            viewer: ActorId::new(3)?,
            generation: 4,
        };
        let access = RecapAccess {
            scope,
            attended: true,
            revoked: false,
            recap_allowed: true,
            valid_from_utc_secs: 100,
            expires_at_utc_secs: 200,
        };
        let citation = Citation {
            tenant_id: 1,
            meeting: scope.meeting,
            source: Source::Recording(RecordingId::new(5)?),
            revision: 6,
        };
        let grant = SourceGrant {
            scope,
            source: citation.source,
            revision: 6,
            readable: true,
        };
        Ok((access, citation, grant))
    }

    #[test]
    fn attendance_revocation_and_recap_permission_are_independent() -> Result<(), InvalidId> {
        let (mut access, citation, grant) = recap()?;
        let check =
            |access: &RecapAccess| authorize_recap(grant.scope, access, &[citation], &[grant], 100);
        assert_eq!(check(&access), Ok(()));
        access.revoked = true;
        assert_eq!(check(&access), Err(RecapDenied));
        access.revoked = false;
        access.attended = false;
        assert_eq!(check(&access), Err(RecapDenied));
        access.attended = true;
        access.recap_allowed = false;
        assert_eq!(check(&access), Err(RecapDenied));
        Ok(())
    }

    #[test]
    fn grant_window_is_half_open_and_never_wraps() -> Result<(), InvalidId> {
        let (mut access, citation, grant) = recap()?;
        let check = |access: &RecapAccess, now| {
            authorize_recap(grant.scope, access, &[citation], &[grant], now)
        };
        for now in [i64::MIN, 99, 200, i64::MAX] {
            assert_eq!(check(&access, now), Err(RecapDenied));
        }
        for now in [100, 199] {
            assert_eq!(check(&access, now), Ok(()));
        }
        for start in [0, 200, 201] {
            access.valid_from_utc_secs = start;
            assert_eq!(check(&access, 150), Err(RecapDenied));
        }
        Ok(())
    }

    #[test]
    fn membership_and_source_grants_must_match_the_live_scope() -> Result<(), InvalidId> {
        let (mut access, citation, grant) = recap()?;
        let scope = access.scope;
        for other in [
            RecapScope {
                tenant_id: 2,
                ..scope
            },
            RecapScope {
                meeting: MeetingId::new(8)?,
                ..scope
            },
            RecapScope {
                viewer: ActorId::new(9)?,
                ..scope
            },
            RecapScope {
                generation: 3,
                ..scope
            },
        ] {
            let foreign = SourceGrant {
                scope: other,
                ..grant
            };
            assert_eq!(
                authorize_recap(scope, &access, &[citation], &[foreign], 100),
                Err(RecapDenied)
            );
            access.scope = other;
            assert_eq!(
                authorize_recap(scope, &access, &[citation], &[grant], 100),
                Err(RecapDenied)
            );
            access.scope = scope;
        }
        for invalid in [
            RecapScope {
                tenant_id: 0,
                ..scope
            },
            RecapScope {
                generation: -1,
                ..scope
            },
        ] {
            access.scope = invalid;
            let grant = SourceGrant {
                scope: invalid,
                ..grant
            };
            let citation = Citation {
                tenant_id: invalid.tenant_id,
                ..citation
            };
            assert_eq!(
                authorize_recap(invalid, &access, &[citation], &[grant], 100),
                Err(RecapDenied)
            );
        }
        Ok(())
    }

    #[test]
    fn every_citation_requires_its_exact_source_kind_and_revision() -> Result<(), InvalidId> {
        let (access, citation, grant) = recap()?;
        let check = |citations: &[Citation], grants: &[SourceGrant]| {
            authorize_recap(access.scope, &access, citations, grants, 100)
        };
        let transcript = Source::Transcript(RecordingId::new(5)?);
        let second = Citation {
            source: transcript,
            ..citation
        };
        let other = SourceGrant {
            source: transcript,
            ..grant
        };
        let both = [citation, second];
        for grants in [[grant, other], [other, grant]] {
            assert_eq!(check(&both, &grants), Ok(()));
            assert_eq!(check(&[second, citation], &grants), Ok(()));
        }
        for wrong in [
            Citation {
                tenant_id: 9,
                ..second
            },
            Citation {
                meeting: MeetingId::new(9)?,
                ..second
            },
            Citation {
                source: Source::Transcript(RecordingId::new(9)?),
                ..second
            },
            Citation {
                revision: 7,
                ..second
            },
            citation,
        ] {
            assert_eq!(check(&[citation, wrong], &[grant, other]), Err(RecapDenied));
        }
        assert_eq!(check(&[second], &[grant]), Err(RecapDenied));
        let denied = SourceGrant {
            readable: false,
            ..other
        };
        assert_eq!(check(&both, &[grant, denied]), Err(RecapDenied));
        assert_eq!(check(&both, &[grant, grant]), Err(RecapDenied));
        assert_eq!(check(&both, &[grant]), Err(RecapDenied));
        assert_eq!(check(&[], &[]), Err(RecapDenied));
        let invalid = Citation {
            revision: 0,
            ..citation
        };
        let missing = SourceGrant {
            revision: 0,
            ..grant
        };
        assert_eq!(check(&[invalid], &[missing]), Err(RecapDenied));
        Ok(())
    }

    #[test]
    fn manifest_limit_refuses_the_whole_recap_without_truncation() -> Result<(), InvalidId> {
        let (access, citation, grant) = recap()?;
        let mut citations = Vec::new();
        let mut grants = Vec::new();
        for id in 1..=257 {
            let source = Source::Recording(RecordingId::new(id)?);
            citations.push(Citation { source, ..citation });
            grants.push(SourceGrant { source, ..grant });
        }
        let check = |len: usize| {
            authorize_recap(
                access.scope,
                &access,
                &citations[..len],
                &grants[..len],
                100,
            )
        };
        assert_eq!(check(256), Ok(()));
        assert_eq!(check(257), Err(RecapDenied));
        Ok(())
    }

    const POLICY: VoucherPolicy = VoucherPolicy {
        tenant_id: 1,
        company_id: 2,
        min_confidence_bps: 9_500,
    };

    fn voucher() -> Result<(VoucherExtraction, Reviewer), InvalidId> {
        let draft = VoucherExtraction {
            tenant_id: 1,
            company_id: 2,
            node: NodeId::new(3)?,
            version: VersionId::new(4)?,
            payload_digest: Digest([5; 32]),
            confidence_bps: 9_500,
            extracted_at_utc_secs: 100,
        };
        let reviewer = Reviewer {
            actor: ActorId::new(6)?,
            tenant_id: Some(1),
            guest: false,
            impersonated: false,
            agent_backed: false,
        };
        Ok((draft, reviewer))
    }

    #[test]
    fn inclusive_floor_and_perfect_scores_still_require_review() -> Result<(), InvalidId> {
        let (mut draft, reviewer) = voucher()?;
        for score in [9_500, 10_000] {
            draft.confidence_bps = score;
            assert_eq!(POLICY.check_extraction(&draft, 100), Ok(()));
            assert_eq!(
                POLICY.authorize_ledger_post(&draft, None, 100),
                Err(HumanReviewRequired)
            );
            let post = || {
                POLICY
                    .verify_review(reviewer, draft, 100)
                    .and_then(|approval| POLICY.authorize_ledger_post(&draft, Some(approval), 100))
            };
            assert_eq!(post(), Ok(reviewer.actor));
            assert_eq!(post(), Ok(reviewer.actor));
        }
        Ok(())
    }

    #[test]
    fn malformed_scores_and_invalid_policy_never_relax_the_floor() -> Result<(), InvalidId> {
        let (draft, reviewer) = voucher()?;
        for score in [0, 9_499] {
            let low = VoucherExtraction {
                confidence_bps: score,
                ..draft
            };
            assert_eq!(
                POLICY.verify_review(reviewer, low, 100).err(),
                Some(LowConfidence)
            );
        }
        for score in [i64::MIN, -1, 10_001, i64::MAX] {
            let invalid = VoucherExtraction {
                confidence_bps: score,
                ..draft
            };
            assert_eq!(
                POLICY.check_extraction(&invalid, 100),
                Err(InvalidExtraction)
            );
        }
        for min_confidence_bps in [-1, 0, 10_001, i64::MAX] {
            let policy = VoucherPolicy {
                min_confidence_bps,
                ..POLICY
            };
            assert_eq!(policy.check_extraction(&draft, 100), Err(InvalidPolicy));
        }
        for policy in [
            VoucherPolicy {
                tenant_id: 0,
                ..POLICY
            },
            VoucherPolicy {
                company_id: -1,
                ..POLICY
            },
        ] {
            assert_eq!(policy.check_extraction(&draft, 100), Err(InvalidPolicy));
        }
        let stricter = VoucherPolicy {
            min_confidence_bps: 10_000,
            ..POLICY
        };
        let result = POLICY
            .verify_review(reviewer, draft, 100)
            .and_then(|approval| stricter.authorize_ledger_post(&draft, Some(approval), 101));
        assert_eq!(result, Err(LowConfidence));
        Ok(())
    }

    #[test]
    fn only_a_direct_human_in_the_same_tenant_can_approve() -> Result<(), InvalidId> {
        let (draft, reviewer) = voucher()?;
        for invalid in [
            Reviewer {
                tenant_id: None,
                ..reviewer
            },
            Reviewer {
                tenant_id: Some(2),
                ..reviewer
            },
            Reviewer {
                guest: true,
                ..reviewer
            },
            Reviewer {
                impersonated: true,
                ..reviewer
            },
            Reviewer {
                agent_backed: true,
                ..reviewer
            },
        ] {
            assert_eq!(
                POLICY.verify_review(invalid, draft, 100).err(),
                Some(HumanReviewRequired)
            );
        }
        Ok(())
    }

    #[test]
    fn approval_cannot_follow_a_changed_voucher_or_source() -> Result<(), InvalidId> {
        let (draft, reviewer) = voucher()?;
        for changed in [
            VoucherExtraction {
                node: NodeId::new(7)?,
                ..draft
            },
            VoucherExtraction {
                version: VersionId::new(7)?,
                ..draft
            },
            VoucherExtraction {
                payload_digest: Digest([7; 32]),
                ..draft
            },
            VoucherExtraction {
                confidence_bps: 9_501,
                ..draft
            },
            VoucherExtraction {
                extracted_at_utc_secs: 101,
                ..draft
            },
        ] {
            let result = POLICY
                .verify_review(reviewer, draft, 102)
                .and_then(|approval| POLICY.authorize_ledger_post(&changed, Some(approval), 103));
            assert_eq!(result, Err(HumanReviewRequired));
        }
        Ok(())
    }

    #[test]
    fn destination_digest_and_review_chronology_fail_closed() -> Result<(), InvalidId> {
        let (draft, reviewer) = voucher()?;
        for invalid in [
            VoucherExtraction {
                tenant_id: 2,
                ..draft
            },
            VoucherExtraction {
                company_id: 1,
                ..draft
            },
            VoucherExtraction {
                payload_digest: Digest([0; 32]),
                ..draft
            },
            VoucherExtraction {
                extracted_at_utc_secs: 0,
                ..draft
            },
            VoucherExtraction {
                extracted_at_utc_secs: i64::MAX,
                ..draft
            },
        ] {
            assert_eq!(
                POLICY.check_extraction(&invalid, 100),
                Err(InvalidExtraction)
            );
        }
        assert_eq!(
            POLICY.verify_review(reviewer, draft, 99).err(),
            Some(InvalidExtraction)
        );
        let result = POLICY
            .verify_review(reviewer, draft, 102)
            .and_then(|approval| POLICY.authorize_ledger_post(&draft, Some(approval), 101));
        assert_eq!(result, Err(HumanReviewRequired));
        Ok(())
    }
}
