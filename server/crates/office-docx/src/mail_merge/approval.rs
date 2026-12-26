//! B11 (#1160). One in-memory decision history for a specific B10 batch.
//! Only the caller knows current identities, grants and upstream revisions.
//! A snapshot identifies content and cannot be imported as authorization.

use std::collections::BTreeSet;

use super::generate::{
    compute_batch_state_sha256, compute_item_artifact_digest, item_byte_size, push_lp_str,
    validate_attachment_list, validate_sha256_hex, validate_subject_line, MAX_CONTENT_TYPE_BYTES,
    MAX_FILENAME_BYTES,
};
use super::preview::is_valid_email_address;
use super::{sha256_hex, BatchOutputLimits, BatchRowStatus, MailMergeBatchResult};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalPolicy {
    #[default]
    Unknown,
    SelfConfirm,
    DualReview,
}

/// Current trusted facts. IDs are stable, nonzero principals or object IDs.
/// Advance batch_version on every upstream edit (including a revert), and
/// permissions_version on any grant change, even if access is restored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalContext {
    pub batch_id: u128,
    pub batch_version: u64,
    pub initiator_id: u128,
    pub sender_id: u128,
    pub sender_email: String,
    pub can_send: bool,
    /// Currently authorized second reviewer, required for dual review.
    pub reviewer_id: Option<u128>,
    pub permissions_version: u64,
    pub policy: ApprovalPolicy,
    pub policy_version: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalStatus {
    AwaitingConfirmation,
    AwaitingReview,
    Approved,
    Rejected,
    Revoked,
    Invalidated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    Confirm,
    Approve,
    Reject,
    Revoke,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalError {
    UnknownPolicy,
    InvalidIdentity,
    PermissionDenied,
    InvalidBatch,
    LimitExceeded,
    WrongActor,
    InvalidTransition,
    Blocked(ApprovalStatus),
}

/// Read-only through [`BatchApproval::snapshot`]. The digest covers the
/// ordered B10 generation seal and all independently editable drafts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalSnapshot {
    pub context: ApprovalContext,
    pub sha256: String,
}

/// Keep one gate per batch. Discarding the gate loses all decisions.
#[derive(Debug)]
pub struct BatchApproval {
    snapshot: ApprovalSnapshot,
    status: ApprovalStatus,
}

impl BatchApproval {
    pub fn new(
        context: &ApprovalContext,
        batch: &MailMergeBatchResult,
    ) -> Result<Self, ApprovalError> {
        let sha256 = snapshot_digest(context, batch)?;
        Ok(Self {
            snapshot: ApprovalSnapshot {
                context: context.clone(),
                sha256,
            },
            status: ApprovalStatus::AwaitingConfirmation,
        })
    }

    pub fn snapshot(&self) -> &ApprovalSnapshot {
        &self.snapshot
    }

    /// Last observed state. Always call [`Self::check_release`] with fresh
    /// inputs before using approval.
    pub fn status(&self) -> ApprovalStatus {
        self.status
    }

    /// Verify the exact batch being presented for review. Any observed
    /// mismatch consumes prior consent, even if the old inputs later return.
    pub fn check_current(
        &mut self,
        context: &ApprovalContext,
        batch: &MailMergeBatchResult,
    ) -> Result<(), ApprovalError> {
        use ApprovalStatus::*;
        if matches!(self.status, Rejected | Revoked | Invalidated) {
            return Err(ApprovalError::Blocked(self.status));
        }
        let error = match snapshot_digest(context, batch) {
            Ok(digest) if digest == self.snapshot.sha256 => return Ok(()),
            Ok(_) => ApprovalError::Blocked(Invalidated),
            Err(error) => error,
        };
        self.status = Invalidated;
        Err(error)
    }

    /// The actor is the current authenticated principal supplied by the caller.
    pub fn decide(
        &mut self,
        actor_id: u128,
        decision: ApprovalDecision,
        context: &ApprovalContext,
        batch: &MailMergeBatchResult,
    ) -> Result<(), ApprovalError> {
        use ApprovalDecision::*;
        use ApprovalStatus::*;
        self.check_current(context, batch)?;
        let initiator = actor_id == context.initiator_id;
        let reviewer = !initiator && context.reviewer_id == Some(actor_id);
        let dual = context.policy == ApprovalPolicy::DualReview;
        let (authorized, next) = match (self.status, decision) {
            (AwaitingConfirmation, Confirm) => {
                (initiator, if dual { AwaitingReview } else { Approved })
            }
            (AwaitingConfirmation, Reject) => (initiator, Rejected),
            (AwaitingReview, Approve) => (reviewer, Approved),
            (AwaitingReview, Reject) => (reviewer, Rejected),
            (AwaitingReview | Approved, Revoke) => (initiator || (dual && reviewer), Revoked),
            _ => return Err(ApprovalError::InvalidTransition),
        };
        if !authorized {
            return Err(ApprovalError::WrongActor);
        }
        self.status = next;
        Ok(())
    }

    /// Synthetic release predicate only. No delivery or other side effects.
    pub fn check_release(
        &mut self,
        context: &ApprovalContext,
        batch: &MailMergeBatchResult,
    ) -> Result<(), ApprovalError> {
        self.check_current(context, batch)?;
        if self.status != ApprovalStatus::Approved {
            return Err(ApprovalError::Blocked(self.status));
        }
        Ok(())
    }
}

fn snapshot_digest(
    context: &ApprovalContext,
    batch: &MailMergeBatchResult,
) -> Result<String, ApprovalError> {
    let mode = match context.policy {
        ApprovalPolicy::Unknown => return Err(ApprovalError::UnknownPolicy),
        ApprovalPolicy::SelfConfirm => 1,
        ApprovalPolicy::DualReview => 2,
    };
    if context.policy_version == 0 {
        return Err(ApprovalError::UnknownPolicy);
    }
    if context.batch_id == 0 || context.batch_version == 0 {
        return Err(ApprovalError::InvalidBatch);
    }
    if context.initiator_id == 0
        || context.sender_id == 0
        || context.reviewer_id == Some(0)
        || !is_valid_email_address(&context.sender_email)
    {
        return Err(ApprovalError::InvalidIdentity);
    }
    if !context.can_send
        || context.permissions_version == 0
        || (context.policy == ApprovalPolicy::DualReview
            && context
                .reviewer_id
                .is_none_or(|id| id == context.initiator_id))
    {
        return Err(ApprovalError::PermissionDenied);
    }

    verify_batch(batch)?;
    // Fixed-width big-endian numbers, length-prefixed strings. Zero is
    // reserved for no reviewer. A change to either seal format requires v2.
    let mut bytes = b"setjoin/mail-merge/approval/v1\0".to_vec();
    bytes.extend_from_slice(&context.batch_id.to_be_bytes());
    bytes.extend_from_slice(&context.batch_version.to_be_bytes());
    bytes.extend_from_slice(&context.initiator_id.to_be_bytes());
    bytes.extend_from_slice(&context.sender_id.to_be_bytes());
    push_lp_str(&mut bytes, &context.sender_email);
    bytes.push(u8::from(context.can_send));
    bytes.extend_from_slice(&context.reviewer_id.unwrap_or_default().to_be_bytes());
    bytes.extend_from_slice(&context.permissions_version.to_be_bytes());
    bytes.push(mode);
    bytes.extend_from_slice(&context.policy_version.to_be_bytes());
    push_lp_str(&mut bytes, &batch.batch_state_sha256);
    bytes.extend_from_slice(&(batch.rows.len() as u64).to_be_bytes());
    for row in &batch.rows {
        let item = row.item.as_ref().ok_or(ApprovalError::InvalidBatch)?;
        push_lp_str(&mut bytes, &item.draft.content_sha256);
    }
    Ok(sha256_hex(&bytes))
}

fn verify_batch(batch: &MailMergeBatchResult) -> Result<(), ApprovalError> {
    use ApprovalError::{InvalidBatch, LimitExceeded};
    let limits = BatchOutputLimits::default();
    if batch.rows.len() > limits.max_rows {
        return Err(LimitExceeded);
    }
    if batch.rows.is_empty() || batch.rows.len() != batch.artifact_digests.len() {
        return Err(InvalidBatch);
    }
    for digest in [
        &batch.template_sha256,
        &batch.data_source_sha256,
        &batch.source_content_sha256,
        &batch.config_sha256,
    ] {
        if digest.len() != 64 || validate_sha256_hex(digest, "batch").is_err() {
            return Err(InvalidBatch);
        }
    }

    let mut recipients = BTreeSet::new();
    let mut indices = BTreeSet::new();
    let mut remaining = limits.max_total_batch_bytes;
    for row in &batch.rows {
        let item = row.item.as_ref().ok_or(InvalidBatch)?;
        let draft = &item.draft;
        if row.status == BatchRowStatus::Failed
            || (row.status == BatchRowStatus::SkippedUserModified && !draft.user_modified)
            || !row.errors.is_empty()
            || row.attempt == 0
            || row.row_index == 0
            || !indices.insert(row.row_index)
            || item.row_index != row.row_index
            || draft.row_index != row.row_index
            || !is_valid_email_address(&item.recipient_email)
            || !recipients.insert(item.recipient_email.to_ascii_lowercase())
            || draft.recipient_email != item.recipient_email
            || item.template_sha256 != batch.template_sha256
            || item.data_source_sha256 != batch.data_source_sha256
            || draft.template_sha256 != batch.template_sha256
            || draft.data_source_sha256 != batch.data_source_sha256
            || draft.source_content_sha256 != batch.source_content_sha256
            || draft.config_sha256 != batch.config_sha256
            || draft.draft_version == 0
            || draft.user_modified != (draft.draft_version > 1)
        {
            return Err(InvalidBatch);
        }

        // B10's total_output_bytes predates edits. Bound actual bytes before
        // allocating hash buffers or formatting validation diagnostics.
        if draft.attachments.len() > limits.max_attachments_per_row
            || draft.attachments.iter().any(|a| {
                a.filename.len() > MAX_FILENAME_BYTES
                    || a.content_type.len() > MAX_CONTENT_TYPE_BYTES
                    || a.sha256.len() > 64
            })
        {
            return Err(LimitExceeded);
        }
        let size = item_byte_size(item);
        if size > limits.max_artifact_bytes_per_row {
            return Err(LimitExceeded);
        }
        remaining = remaining.checked_sub(size).ok_or(LimitExceeded)?;
        if validate_subject_line(&draft.subject).is_err()
            || validate_attachment_list(&draft.attachments).is_err()
            || draft.compute_content_sha256() != draft.content_sha256
            || item.docx.bytes.is_empty()
            || item.pdf.bytes.is_empty()
            || sha256_hex(&item.docx.bytes) != item.docx.sha256
            || sha256_hex(&item.pdf.bytes) != item.pdf.sha256
            || batch.artifact_digests.get(&row.row_index)
                != Some(&compute_item_artifact_digest(item))
        {
            return Err(InvalidBatch);
        }
    }
    // The generation seal binds template, source bytes, parsed data, config,
    // ordered row indices, statuses, attempts, recipients and DOCX/PDF hashes.
    if compute_batch_state_sha256(
        &batch.template_sha256,
        &batch.data_source_sha256,
        &batch.source_content_sha256,
        &batch.config_sha256,
        &batch.rows,
    ) != batch.batch_state_sha256
    {
        return Err(InvalidBatch);
    }
    Ok(())
}
