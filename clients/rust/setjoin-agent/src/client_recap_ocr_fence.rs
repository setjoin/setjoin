//! Client preflights for meeting recaps (#1194) and OCR vouchers (#1978).
//! The trusted host supplies current authority independently of generated content
//! and holds it through display or submission. Recheck on every delivery and
//! discard cached results on revocation. All times are UTC Unix seconds.
//! Server authorization and durable single-use claims remain authoritative.

use crate::agent_bounds_guard::MAX_PAYLOAD_BYTES;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const MAX_RECAP_SOURCES: usize = 256;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RecapScope {
    pub tenant_id: i64,
    pub meeting_id: i64,
    pub viewer_id: i64,
    /// Rotate on removal, re-entry or a change to permission.
    pub generation: i64,
}

#[derive(Clone, Copy)]
pub struct RecapAccess {
    pub scope: RecapScope,
    /// Actual attendance, independent of invitations and ownership.
    pub attended: bool,
    pub revoked: bool,
    /// Effective grant including consent, processing, holds and retention.
    pub recap_allowed: bool,
    pub valid_from_utc_secs: i64,
    pub expires_at_utc_secs: i64,
}

/// Playback and transcript grants are independent even for the same recording.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum Source {
    Recording(i64),
    Transcript(i64),
}

#[derive(Clone, Copy)]
pub struct Citation {
    pub tenant_id: i64,
    pub meeting_id: i64,
    pub source: Source,
    pub revision: i64,
}

#[derive(Clone, Copy)]
pub struct SourceGrant {
    pub scope: RecapScope,
    pub source: Source,
    pub revision: i64,
    pub readable: bool,
}

/// Keep the rendering and its manifest together until the final display check.
pub struct Recap<'a> {
    scope: RecapScope,
    text: &'a str,
    citations: &'a [Citation],
}

impl<'a> Recap<'a> {
    /// Supply the complete manifest of distinct sources for this rendering.
    pub const fn new(scope: RecapScope, text: &'a str, citations: &'a [Citation]) -> Self {
        Self {
            scope,
            text,
            citations,
        }
    }

    /// Project only the text. Missing, ambiguous and forbidden evidence all
    /// suppress the entire recap without identifying an inaccessible source.
    pub fn visible_to(
        &self,
        viewer: RecapScope,
        access: &[RecapAccess],
        grants: &[SourceGrant],
        now_utc_secs: i64,
    ) -> Option<&'a str> {
        let [access] = access else { return None };
        if viewer.tenant_id <= 0
            || viewer.meeting_id <= 0
            || viewer.viewer_id <= 0
            || viewer.generation <= 0
            || self.scope != viewer
            || access.scope != viewer
            || !access.attended
            || access.revoked
            || !access.recap_allowed
            || access.valid_from_utc_secs <= 0
            || !(access.valid_from_utc_secs..access.expires_at_utc_secs).contains(&now_utc_secs)
            || !(1..=MAX_RECAP_SOURCES).contains(&self.citations.len())
            || self.citations.len() != grants.len()
        {
            return None;
        }

        let mut remaining = BTreeMap::new();
        for grant in grants {
            let (Source::Recording(id) | Source::Transcript(id)) = grant.source;
            if grant.scope != viewer
                || !grant.readable
                || id <= 0
                || grant.revision <= 0
                || remaining.insert(grant.source, grant.revision).is_some()
            {
                return None;
            }
        }
        for citation in self.citations {
            if citation.tenant_id != viewer.tenant_id
                || citation.meeting_id != viewer.meeting_id
                || remaining.remove(&citation.source) != Some(citation.revision)
            {
                return None;
            }
        }
        (!self.text.trim().is_empty()).then_some(self.text)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct VoucherPolicy {
    pub tenant_id: i64,
    pub company_id: i64,
    pub min_confidence_bps: i64,
}

/// Metadata for an authorized Drive version and its complete canonical posting.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct VoucherExtraction {
    pub tenant_id: i64,
    pub company_id: i64,
    pub node_id: i64,
    pub version_id: i64,
    pub payload_sha256: [u8; 32],
    /// Lowest score across all required fields, in basis points.
    pub confidence_bps: i64,
    pub extracted_at_utc_secs: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ReviewerKind {
    DirectHuman,
    Agent,
    Guest,
    Impersonated,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ReviewDecision {
    Pending,
    Rejected,
    Revoked,
    Approved,
}

/// Supply only from a verified, unique interactive review on the server.
/// A missing or ambiguous claim supplies no approval.
pub struct ReviewClaim {
    pub reviewer_id: i64,
    pub reviewer_kind: ReviewerKind,
    pub tenant_id: i64,
    pub company_id: i64,
    pub decision: ReviewDecision,
    pub reviewed: VoucherExtraction,
    pub reviewed_at_utc_secs: i64,
    pub expires_at_utc_secs: i64,
}

/// Immutable, move-only evidence. Keep it out of agent-controlled input.
pub struct HumanApproval {
    claim: ReviewClaim,
    policy: VoucherPolicy,
}

#[derive(Debug, Eq, PartialEq)]
pub enum VoucherDenial {
    InvalidPolicy,
    InvalidExtraction,
    LowConfidence,
    HumanReviewRequired,
}

impl VoucherPolicy {
    /// Passing this check only qualifies the draft for review.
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
            || draft.node_id <= 0
            || draft.version_id <= 0
            || draft.payload_sha256 == [0; 32]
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

    /// Call only after the host has verified and claimed the server review.
    /// OCR output and agent arguments are never sources of review evidence.
    pub fn approval_from_claim(&self, claim: ReviewClaim) -> Result<HumanApproval, VoucherDenial> {
        if claim.decision != ReviewDecision::Approved
            || claim.reviewer_kind != ReviewerKind::DirectHuman
            || claim.reviewer_id <= 0
            || claim.tenant_id != self.tenant_id
            || claim.company_id != self.company_id
            || claim.reviewed_at_utc_secs >= claim.expires_at_utc_secs
        {
            return Err(VoucherDenial::HumanReviewRequired);
        }
        self.check_extraction(&claim.reviewed, claim.reviewed_at_utc_secs)?;
        Ok(HumanApproval {
            claim,
            policy: *self,
        })
    }

    /// Consume approval even on failure. The host must hold current Drive,
    /// company and review authority through the callback. Pass the verified
    /// canonical UTF-8 payload unchanged and the reviewer ID for audit.
    pub fn submit_to_ledger<T>(
        &self,
        draft: &VoucherExtraction,
        payload: &str,
        approval: Option<HumanApproval>,
        now_utc_secs: i64,
        submit: impl FnOnce(&VoucherExtraction, &str, i64) -> T,
    ) -> Result<T, VoucherDenial> {
        self.check_extraction(draft, now_utc_secs)?;
        let approval = approval.ok_or(VoucherDenial::HumanReviewRequired)?;
        let claim = approval.claim;
        if approval.policy != *self
            || claim.reviewed != *draft
            || !(claim.reviewed_at_utc_secs..claim.expires_at_utc_secs).contains(&now_utc_secs)
        {
            return Err(VoucherDenial::HumanReviewRequired);
        }
        if payload.len() > MAX_PAYLOAD_BYTES || payload.trim().is_empty() {
            return Err(VoucherDenial::InvalidExtraction);
        }
        let digest: [u8; 32] = Sha256::digest(payload.as_bytes()).into();
        if digest != draft.payload_sha256 {
            return Err(VoucherDenial::InvalidExtraction);
        }
        Ok(submit(draft, payload, claim.reviewer_id))
    }
}

#[cfg(test)]
mod tests;
