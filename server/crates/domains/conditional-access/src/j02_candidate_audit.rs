//! J02 (#1011), rounds 1–12. The host supplies trusted source extracts,
//! authenticated tenant and owner IDs, and verified owner receipts separately.
//! This offline audit neither enables delivery nor certifies a product.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

pub const CANDIDATES: usize = 65;
pub const DOWNGRADES: usize = 17;
pub const MAX_CHECKLIST: usize = 4096;
pub const MAX_ID_BYTES: usize = 128;
pub const MAX_TEXT_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Key<'a> {
    pub tenant_id: i64,
    pub original_id: &'a str,
}

/// A single tenant's original numbers, which may include other families.
#[derive(Clone, Copy)]
pub struct Checklist<'a> {
    pub tenant_id: i64,
    pub source_ref: &'a str,
    pub ids: &'a [&'a str],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind<'a> {
    Feature,
    VersionFootnote,
    LicenseFootnote,
    Duplicate { of: &'a str },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate<'a> {
    pub key: Key<'a>,
    pub round: u8,
    pub title: &'a str,
    pub source_ref: &'a str,
    pub kind: Kind<'a>,
    pub hardware_pending: bool,
}

impl Candidate<'_> {
    fn standalone(&self, in_first_round: bool) -> bool {
        self.kind == Kind::Feature && !in_first_round
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Impact {
    ReduceScope,
    Defer,
    Exclude,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Downgrade<'a> {
    pub key: Key<'a>,
    pub source_ref: &'a str,
    pub impact: Impact,
    pub proposal: &'a str,
    pub rationale: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Evidence {
    SourceComparison,
    Installation,
    Screenshot,
    Mock,
    Unverified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recommendation {
    Adopt,
    AcceptDowngrade,
    Decline,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Disagreement<'a> {
    pub statement: &'a str,
    pub resolution_ref: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Review<'a> {
    pub key: Key<'a>,
    pub scope: &'a str,
    pub evidence: Evidence,
    pub evidence_ref: &'a str,
    pub expected: &'a str,
    pub actual: &'a str,
    pub difference: &'a str,
    pub rationale: &'a str,
    pub disagreement: Option<Disagreement<'a>>,
    pub recommendation: Recommendation,
}

#[derive(Clone, Copy)]
pub struct Dossier<'a> {
    pub baseline: Checklist<'a>,
    pub first_round: Checklist<'a>,
    pub still_pending: Checklist<'a>,
    pub candidates: &'a [Candidate<'a>],
    pub downgrades: &'a [Downgrade<'a>],
    pub reviews: &'a [Review<'a>],
}

/// Issued only for a fully evidenced, eligible feature. Equality binds the
/// receipt to the verbatim record, including resolved objections and advice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApprovalTarget<'a> {
    owner_id: i64,
    baseline_ref: &'a str,
    first_round_ref: &'a str,
    pending_ref: &'a str,
    candidate: &'a Candidate<'a>,
    downgrade: Option<&'a Downgrade<'a>>,
    review: &'a Review<'a>,
}

pub struct Approval<'a> {
    pub owner_id: i64,
    pub receipt_ref: &'a str,
    pub target: ApprovalTarget<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status<'a> {
    PendingVerification,
    ReferenceOnly,
    Adopted { scope: &'a str },
    Reduced { scope: &'a str },
    Deferred,
    Excluded,
    Declined,
}

#[derive(Debug)]
pub struct Finding<'a> {
    pub candidate: &'a Candidate<'a>,
    pub in_baseline: bool,
    pub in_first_round: bool,
    pub still_pending: bool,
    pub downgrade: Option<&'a Downgrade<'a>>,
    pub review: Option<&'a Review<'a>>,
    pub approval_target: Option<ApprovalTarget<'a>>,
    pub status: Status<'a>,
}

#[derive(Debug)]
pub struct Audit<'a> {
    rows: Vec<Finding<'a>>,
}

impl<'a> Audit<'a> {
    pub fn rows(&self) -> &[Finding<'a>] {
        &self.rows
    }

    /// Coverage only. Round-1 overlap cannot add another feature.
    pub fn standalone_features(&self) -> usize {
        self.rows
            .iter()
            .filter(|row| row.candidate.standalone(row.in_first_round))
            .count()
    }

    /// Exact intersection with the supplied pending checklist, independent
    /// of additional holds discovered during review.
    pub fn pending_downgrades(&self) -> impl Iterator<Item = &'a Downgrade<'a>> + '_ {
        self.rows
            .iter()
            .filter(|row| row.still_pending)
            .filter_map(|row| row.downgrade)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditError {
    InvalidScope,
    CandidateCount,
    DowngradeCount,
    TooManyRecords,
    InvalidChecklist,
    InvalidId,
    DuplicateId,
    Orphan,
    InvalidDuplicate,
    InvalidRound,
    InvalidText,
    MissingDowngrade,
    InvalidApproval,
}

fn check_id(id: &str) -> Result<(), AuditError> {
    if id.is_empty() || id.len() > MAX_ID_BYTES || id.trim() != id || id.contains(char::is_control)
    {
        return Err(AuditError::InvalidId);
    }
    Ok(())
}

fn present(text: &str) -> Result<bool, AuditError> {
    if text.len() > MAX_TEXT_BYTES || text.contains('\0') {
        return Err(AuditError::InvalidText);
    }
    Ok(!text.trim().is_empty())
}

fn check_text(text: &str) -> Result<(), AuditError> {
    if !present(text)? {
        return Err(AuditError::InvalidText);
    }
    Ok(())
}

fn checklist(tenant: i64, list: Checklist<'_>) -> Result<BTreeSet<&str>, AuditError> {
    if list.tenant_id != tenant {
        return Err(AuditError::InvalidScope);
    }
    if list.ids.len() > MAX_CHECKLIST {
        return Err(AuditError::InvalidChecklist);
    }
    check_text(list.source_ref)?;
    let mut ids = BTreeSet::new();
    for &id in list.ids {
        check_id(id)?;
        if !ids.insert(id) {
            return Err(AuditError::DuplicateId);
        }
    }
    Ok(ids)
}

fn index<'a, T>(
    tenant: i64,
    rows: &'a [T],
    key: impl Fn(&T) -> Key<'a>,
) -> Result<BTreeMap<&'a str, &'a T>, AuditError> {
    let mut by_id = BTreeMap::new();
    for row in rows {
        let key = key(row);
        if key.tenant_id != tenant {
            return Err(AuditError::InvalidScope);
        }
        check_id(key.original_id)?;
        if by_id.insert(key.original_id, row).is_some() {
            return Err(AuditError::DuplicateId);
        }
    }
    Ok(by_id)
}

impl Review<'_> {
    fn verified(&self) -> Result<bool, AuditError> {
        let mut complete = self.evidence == Evidence::SourceComparison;
        for text in [
            self.scope,
            self.evidence_ref,
            self.expected,
            self.actual,
            self.difference,
            self.rationale,
        ] {
            complete &= present(text)?;
        }
        if let Some(disagreement) = self.disagreement {
            check_text(disagreement.statement)?;
            if let Some(resolution) = disagreement.resolution_ref {
                check_text(resolution)?;
            } else {
                complete = false;
            }
        }
        Ok(complete)
    }
}

impl<'a> ApprovalTarget<'a> {
    fn decision(&self, approval: Option<&Approval<'_>>) -> Status<'a> {
        if !approval.is_some_and(|a| a.owner_id == self.owner_id && a.target == *self) {
            return Status::PendingVerification;
        }
        match (self.review.recommendation, self.downgrade) {
            (Recommendation::Adopt, _) => Status::Adopted {
                scope: self.review.scope,
            },
            (Recommendation::Decline, _) => Status::Declined,
            (Recommendation::AcceptDowngrade, Some(advice)) => match advice.impact {
                Impact::ReduceScope => Status::Reduced {
                    scope: advice.proposal,
                },
                Impact::Defer => Status::Deferred,
                Impact::Exclude => Status::Excluded,
            },
            (Recommendation::AcceptDowngrade, None) => Status::PendingVerification,
        }
    }
}

/// Verify the complete batch before returning any findings. The baseline
/// and Round-1 lists may overlap. Each candidate must occur in their union.
pub fn verify<'a>(
    tenant_id: i64,
    owner_id: i64,
    input: &Dossier<'a>,
    approvals: &[Approval<'_>],
) -> Result<Audit<'a>, AuditError> {
    if tenant_id <= 0 || owner_id <= 0 {
        return Err(AuditError::InvalidScope);
    }
    if input.candidates.len() != CANDIDATES {
        return Err(AuditError::CandidateCount);
    }
    if input.downgrades.len() != DOWNGRADES {
        return Err(AuditError::DowngradeCount);
    }
    if input.reviews.len() > CANDIDATES || approvals.len() > CANDIDATES {
        return Err(AuditError::TooManyRecords);
    }
    let baseline = checklist(tenant_id, input.baseline)?;
    let first = checklist(tenant_id, input.first_round)?;
    let pending = checklist(tenant_id, input.still_pending)?;
    if baseline.is_empty() || first.is_empty() {
        return Err(AuditError::InvalidChecklist);
    }
    let known = |id: &str| baseline.contains(id) || first.contains(id);
    let candidates = index(tenant_id, input.candidates, |row| row.key)?;
    let advice = index(tenant_id, input.downgrades, |row| row.key)?;
    let reviews = index(tenant_id, input.reviews, |row| row.key)?;
    let receipts = index(tenant_id, approvals, |row| row.target.candidate.key)?;
    if pending.iter().any(|id| !known(id))
        || advice
            .keys()
            .chain(reviews.keys())
            .any(|id| !candidates.contains_key(id))
    {
        return Err(AuditError::Orphan);
    }
    let mut seen_receipts = BTreeSet::new();
    for receipt in approvals {
        if !candidates.contains_key(receipt.target.candidate.key.original_id) {
            return Err(AuditError::Orphan);
        }
        check_text(receipt.receipt_ref)?;
        if receipt.owner_id <= 0 || !seen_receipts.insert(receipt.receipt_ref) {
            return Err(AuditError::InvalidApproval);
        }
    }

    let mut rows = Vec::with_capacity(CANDIDATES);
    for candidate in input.candidates {
        let id = candidate.key.original_id;
        if !known(id) {
            return Err(AuditError::Orphan);
        }
        if !(1..=12).contains(&candidate.round) {
            return Err(AuditError::InvalidRound);
        }
        check_text(candidate.title)?;
        check_text(candidate.source_ref)?;
        if let Kind::Duplicate { of } = candidate.kind {
            check_id(of)?;
            // A local classification takes precedence over checklist membership.
            if !known(of)
                || candidates
                    .get(of)
                    .is_some_and(|row| row.kind != Kind::Feature)
            {
                return Err(AuditError::InvalidDuplicate);
            }
        }
        let downgrade = advice.get(id).copied();
        if let Some(proposal) = downgrade {
            check_text(proposal.source_ref)?;
            check_text(proposal.proposal)?;
            check_text(proposal.rationale)?;
        }
        let review = reviews.get(id).copied();
        if downgrade.is_none()
            && review.is_some_and(|r| r.recommendation == Recommendation::AcceptDowngrade)
        {
            return Err(AuditError::MissingDowngrade);
        }
        let in_first_round = first.contains(id);
        let still_pending = pending.contains(id);
        let verified = review.map(Review::verified).transpose()?;
        let mut approval_target = None;
        let status = if still_pending || candidate.hardware_pending || verified == Some(false) {
            Status::PendingVerification
        } else if !candidate.standalone(in_first_round) {
            Status::ReferenceOnly
        } else if let Some(review) = review {
            let target = ApprovalTarget {
                owner_id,
                baseline_ref: input.baseline.source_ref,
                first_round_ref: input.first_round.source_ref,
                pending_ref: input.still_pending.source_ref,
                candidate,
                downgrade,
                review,
            };
            approval_target = Some(target);
            target.decision(receipts.get(id).copied())
        } else {
            Status::PendingVerification
        };
        rows.push(Finding {
            candidate,
            in_baseline: baseline.contains(id),
            in_first_round,
            still_pending,
            downgrade,
            review,
            approval_target,
            status,
        });
    }
    Ok(Audit { rows })
}

#[cfg(test)]
mod tests;
