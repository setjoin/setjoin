//! Stage B (#1026, #1131, #1160, #1172). One in-memory guard per merge generation.
//! Reconcile outstanding drafts independently if the guard is lost. No writes or delivery.
#![forbid(unsafe_code)]

use std::fmt;
use std::num::NonZeroU64;

use setjoin_contracts::ids::ActorId;
use setjoin_office_docx::mail_merge::{
    ApprovalContext, ApprovalDecision, ApprovalError, ApprovalPolicy, ApprovalStatus,
    BatchApproval, BatchOutputLimits, MailMergeBatchResult, MailMergeDraft,
};
use sha2::{Digest as _, Sha256};

use crate::docx_mail_merge_preview::{Access as PreviewAccess, PreviewGrant, PreviewPlan, Record};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Output {
    Disabled,
    DraftOnly,
    Send,
}

/// Trusted tenant policy and generation pins. Advance the preview revision and B11
/// batch version together on every edit, including reversions. B11 requires real sender
/// permission even for review. Only an explicit draft grant can expose a draft here.
#[derive(Clone, PartialEq, Eq)]
pub struct Grant {
    pub preview: PreviewGrant,
    pub approval: ApprovalContext,
    pub batch_state_sha256: String,
    pub recipient_cap: usize,
    pub output: Output,
}

impl fmt::Debug for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Grant")
            .field("output", &self.output)
            .finish_non_exhaustive()
    }
}

/// Authenticated tenant and principal. Resolve the batch grant afresh on every call.
/// Supply None if the tenant policy or the owner's authority is missing or revoked.
#[derive(Clone, Copy)]
pub struct Access<'a> {
    pub tenant: NonZeroU64,
    pub actor: ActorId,
    pub grant: Option<&'a Grant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    DraftOnlyRequired,
    RecipientLimit,
    PreviewMismatch,
    Approval(ApprovalError),
    WrongCursor,
    InvalidTransition,
    Halted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    AwaitingConfirmation,
    AwaitingReview,
    Ready,
    Paused,
    Complete,
    Halted,
}

/// Idempotency key for a single ordered draft. Keep the whole key across retries.
/// The position alone neither identifies a batch nor grants access.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cursor {
    snapshot: [u8; 32],
    position: usize,
}

impl Cursor {
    pub fn acknowledged(self) -> usize {
        self.position
    }
}

impl fmt::Debug for Cursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cursor")
            .field("position", &self.position)
            .finish_non_exhaustive()
    }
}

/// The only permitted output. Deduplicate a draft by its cursor before acknowledging it.
#[derive(PartialEq, Eq)]
pub struct Draft<'a> {
    pub cursor: Cursor,
    pub draft: &'a MailMergeDraft,
}

impl fmt::Debug for Draft<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Draft")
            .field("cursor", &self.cursor)
            .finish_non_exhaustive()
    }
}

pub struct BatchGuard<'a> {
    grant: &'a Grant,
    batch: &'a MailMergeBatchResult,
    approval: BatchApproval,
    cursor: Cursor,
    issued: bool,
    paused: bool,
    halted: bool,
}

impl fmt::Debug for BatchGuard<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchGuard")
            .field("stage", &self.stage())
            .field("cursor", &self.cursor)
            .finish_non_exhaustive()
    }
}

impl Grant {
    fn permits_count(&self, count: usize) -> bool {
        (1..=BatchOutputLimits::default().max_rows).contains(&self.recipient_cap)
            && (1..=self.recipient_cap).contains(&count)
    }

    fn validate(&self, batch: &MailMergeBatchResult) -> Result<(), Error> {
        if self.output != Output::DraftOnly {
            return Err(Error::DraftOnlyRequired);
        }
        if !self.permits_count(batch.rows.len()) {
            return Err(Error::RecipientLimit);
        }
        let scope = self.preview.scope;
        let ctx = &self.approval;
        if ctx.initiator_id != scope.actor.get() as u128
            || ctx.sender_id != u128::from(scope.sender.get())
            || ctx.batch_id != u128::from(scope.merge_id.get())
            || ctx.batch_version != self.preview.revision.get()
            || ctx.policy != self.preview.policy.policy
            || ctx.policy_version != self.preview.policy.version
            || ctx.reviewer_id.is_some_and(|id| id > i64::MAX as u128)
            || self.batch_state_sha256 != batch.batch_state_sha256
        {
            return Err(Error::Denied);
        }
        Ok(())
    }

    fn check_preview(&self, plan: &PreviewPlan, batch: &MailMergeBatchResult) -> Result<(), Error> {
        let access = PreviewAccess {
            active: self.preview.scope,
            grant: Some(&self.preview),
        };
        let mut rows = plan
            .row_numbers(access)
            .map_err(|_| Error::PreviewMismatch)?;
        for row in &batch.rows {
            if rows.next() != Some(row.row_index) {
                return Err(Error::PreviewMismatch);
            }
            let Ok(Record::Ready {
                preview,
                source_content_sha256,
                ..
            }) = plan.select(access, row.row_index)
            else {
                return Err(Error::PreviewMismatch);
            };
            let item = row.item.as_ref().ok_or(Error::PreviewMismatch)?;
            if batch.data_source_sha256 != preview.data_version.as_str()
                || batch.source_content_sha256 != source_content_sha256
                || item.draft.recipient_email != preview.recipient
                || item.draft.body_text != preview.rendered
            {
                return Err(Error::PreviewMismatch);
            }
        }
        if rows.next().is_some() {
            return Err(Error::PreviewMismatch);
        }
        Ok(())
    }
}

impl<'a> BatchGuard<'a> {
    /// Validate the entire ordered preview and generated batch before accepting a decision.
    /// Immutable borrows keep the B11-verified artifacts fixed between recipient checks.
    pub fn new(
        access: Access<'a>,
        plan: &PreviewPlan,
        batch: &'a MailMergeBatchResult,
    ) -> Result<Self, Error> {
        let grant = access.grant.ok_or(Error::Denied)?;
        let scope = grant.preview.scope;
        if access.tenant != scope.tenant || access.actor != scope.actor {
            return Err(Error::Denied);
        }
        grant.validate(batch)?;
        let approval = BatchApproval::new(&grant.approval, batch).map_err(Error::Approval)?;
        grant.check_preview(plan, batch)?;

        // B11 already seals the owner, sender, merge, generation, policy and ordered drafts.
        // Add the Office scope and preview pins using fixed-width values and hex digests.
        let mut hash = Sha256::new();
        hash.update(b"setjoin/office/mail-merge/draft/v1\0");
        hash.update(scope.tenant.get().to_be_bytes());
        hash.update(scope.mailbox.get().to_be_bytes());
        hash.update((grant.recipient_cap as u64).to_be_bytes());
        hash.update(grant.preview.template_version.as_str());
        hash.update(grant.preview.attachment_version.as_str());
        hash.update(approval.snapshot().sha256.as_bytes());
        Ok(Self {
            grant,
            batch,
            approval,
            cursor: Cursor {
                snapshot: hash.finalize().into(),
                position: 0,
            },
            issued: false,
            paused: false,
            halted: false,
        })
    }

    /// Last observed state only.
    pub fn stage(&self) -> Stage {
        if self.halted {
            return Stage::Halted;
        }
        match self.approval.status() {
            ApprovalStatus::AwaitingConfirmation => Stage::AwaitingConfirmation,
            ApprovalStatus::AwaitingReview => Stage::AwaitingReview,
            ApprovalStatus::Approved if self.cursor.position == self.batch.rows.len() => {
                Stage::Complete
            }
            ApprovalStatus::Approved if self.paused => Stage::Paused,
            ApprovalStatus::Approved => Stage::Ready,
            _ => Stage::Halted,
        }
    }

    pub fn cursor(&self) -> Cursor {
        self.cursor
    }

    /// Check the caller before consuming policy evidence. A foreign caller cannot halt
    /// another owner's batch. Observed revocation survives restoration of the old grant.
    pub fn recheck(&mut self, access: Access<'_>) -> Result<(), Error> {
        let scope = self.grant.preview.scope;
        let ctx = &self.grant.approval;
        let reviewer = ctx.policy == ApprovalPolicy::DualReview
            && ctx.reviewer_id == Some(access.actor.get() as u128);
        if access.tenant != scope.tenant || (access.actor != scope.actor && !reviewer) {
            return Err(Error::Denied);
        }
        if self.stage() == Stage::Halted || access.grant != Some(self.grant) {
            self.halted = true;
            return Err(Error::Halted);
        }
        Ok(())
    }

    /// Bind the decision to the cursor shown with the reviewed batch.
    pub fn decide(
        &mut self,
        access: Access<'_>,
        displayed: Cursor,
        decision: ApprovalDecision,
    ) -> Result<(), Error> {
        self.recheck(access)?;
        if self.stage() == Stage::Complete {
            return Err(Error::InvalidTransition);
        }
        if displayed != self.cursor {
            return Err(Error::WrongCursor);
        }
        self.approval
            .decide(
                access.actor.get() as u128,
                decision,
                &self.grant.approval,
                self.batch,
            )
            .map_err(Error::Approval)
    }

    fn owner(&mut self, access: Access<'_>) -> Result<(), Error> {
        self.recheck(access)?;
        if access.actor != self.grant.preview.scope.actor {
            return Err(Error::Denied);
        }
        Ok(())
    }

    fn current(&mut self, access: Access<'_>, cursor: Cursor) -> Result<(), Error> {
        self.owner(access)?;
        if cursor != self.cursor {
            return Err(Error::WrongCursor);
        }
        Ok(())
    }

    /// Pause and resume preserve any outstanding draft and its key.
    pub fn set_paused(
        &mut self,
        access: Access<'_>,
        cursor: Cursor,
        paused: bool,
    ) -> Result<(), Error> {
        self.current(access, cursor)?;
        if !matches!(self.stage(), Stage::Ready | Stage::Paused) {
            return Err(Error::InvalidTransition);
        }
        self.paused = paused;
        Ok(())
    }

    /// Repeated reads of an outstanding key return the same draft. The borrow ends
    /// before the next mutation. No operation in this guard can submit mail.
    pub fn draft(&mut self, access: Access<'_>, cursor: Cursor) -> Result<Draft<'_>, Error> {
        self.current(access, cursor)?;
        if self.stage() != Stage::Ready {
            return Err(Error::InvalidTransition);
        }
        let item = self
            .batch
            .rows
            .get(cursor.position)
            .and_then(|row| row.item.as_ref())
            .ok_or(Error::InvalidTransition)?;
        self.issued = true;
        Ok(Draft {
            cursor,
            draft: &item.draft,
        })
    }

    /// Advance once for a confirmed draft. Duplicate acknowledgements are no-ops.
    pub fn acknowledge(&mut self, access: Access<'_>, cursor: Cursor) -> Result<bool, Error> {
        self.owner(access)?;
        if cursor.snapshot != self.cursor.snapshot || cursor.position > self.cursor.position {
            return Err(Error::WrongCursor);
        }
        if cursor.position < self.cursor.position {
            return Ok(false);
        }
        if !self.issued || self.stage() != Stage::Ready {
            return Err(Error::InvalidTransition);
        }
        self.cursor.position += 1;
        self.issued = false;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::docx_mail_merge_plan::MergePolicy;
    use crate::docx_mail_merge_preview::{Scope, Source};
    use setjoin_contracts::ids::MailboxId;
    use setjoin_office_docx::mail_merge::{
        apply_user_draft_edit, compute_data_table_content_sha256, generate_batch, parse_csv,
        ApprovalDecision::*, ApprovalPolicy::*, BatchGenerationConfig, CsvOptions, DataVersion,
        DraftUserEdit, FieldMapping, MailMergeTemplate, MergeMapping, SourceEncoding,
    };
    use setjoin_office_docx::review::ReviewDocument;

    const CSV: &[u8] = b"email,name\na@example.test,Ada\nb@example.test,Bo\n";
    const BODY: &str = "Hello {{name}}";
    const OWNER: i64 = 11;
    const REVIEWER: i64 = 22;

    struct Fixture {
        grant: Grant,
        plan: PreviewPlan,
        batch: MailMergeBatchResult,
    }

    fn access(grant: &Grant, actor: i64) -> Access<'_> {
        Access {
            tenant: grant.preview.scope.tenant,
            actor: ActorId::new(actor).unwrap(),
            grant: Some(grant),
        }
    }

    impl Fixture {
        fn new(policy: ApprovalPolicy) -> Self {
            let preview = PreviewGrant {
                scope: Scope {
                    tenant: NonZeroU64::MIN,
                    actor: ActorId::new(OWNER).unwrap(),
                    mailbox: MailboxId::new(33).unwrap(),
                    sender: NonZeroU64::new(44).unwrap(),
                    merge_id: NonZeroU64::new(55).unwrap(),
                },
                revision: NonZeroU64::new(6).unwrap(),
                policy: MergePolicy { policy, version: 7 },
                attachment_version: DataVersion::from_bytes(b"[]"),
                template_version: DataVersion::from_bytes(BODY.as_bytes()),
                data_version: DataVersion::from_bytes(CSV),
                source: Source::Csv {
                    encoding: SourceEncoding::Utf8,
                    delimiter: b',',
                },
                headers: vec!["email".into(), "name".into()],
                recipient_column: "email".into(),
                fields: vec![FieldMapping::new("name", "name", true)],
            };
            let plan = PreviewPlan::open(
                PreviewAccess {
                    active: preview.scope,
                    grant: Some(&preview),
                },
                BODY,
                CSV,
            )
            .unwrap();
            let table = parse_csv(CSV, &CsvOptions::default()).unwrap();
            let review = ReviewDocument::from_paragraphs(["Dear {{name}}"]).unwrap();
            let template = MailMergeTemplate::from_review_document(&review).unwrap();
            let mapping = MergeMapping::new(BODY, "email", preview.fields.clone()).unwrap();
            let mut config = BatchGenerationConfig::new("Notice for {{name}}", mapping);
            config.expected_source_content_sha256 = compute_data_table_content_sha256(&table);
            let batch = generate_batch(&template, &table, &config, &Default::default()).unwrap();
            let grant = Grant {
                preview,
                approval: ApprovalContext {
                    batch_id: 55,
                    batch_version: 6,
                    initiator_id: OWNER as u128,
                    sender_id: 44,
                    sender_email: "sender@example.test".into(),
                    can_send: true,
                    reviewer_id: (policy == DualReview).then_some(REVIEWER as u128),
                    permissions_version: 8,
                    policy,
                    policy_version: 7,
                },
                batch_state_sha256: batch.batch_state_sha256.clone(),
                recipient_cap: 2,
                output: Output::DraftOnly,
            };
            Self { grant, plan, batch }
        }

        fn open(&self) -> Result<BatchGuard<'_>, Error> {
            BatchGuard::new(access(&self.grant, OWNER), &self.plan, &self.batch)
        }

        fn approved(&self) -> BatchGuard<'_> {
            let mut guard = self.open().unwrap();
            guard
                .decide(access(&self.grant, OWNER), guard.cursor(), Confirm)
                .unwrap();
            if self.grant.approval.policy == DualReview {
                guard
                    .decide(access(&self.grant, REVIEWER), guard.cursor(), Approve)
                    .unwrap();
            }
            assert_eq!(guard.stage(), Stage::Ready);
            guard
        }
    }

    #[test]
    fn requires_owner_then_designated_reviewer_and_reserves_drafts_for_owner() {
        let f = Fixture::new(DualReview);
        let owner = access(&f.grant, OWNER);
        let reviewer = access(&f.grant, REVIEWER);
        let mut guard = f.open().unwrap();
        let key = guard.cursor();
        assert_eq!(guard.stage(), Stage::AwaitingConfirmation);
        assert_eq!(
            guard.draft(owner, key).unwrap_err(),
            Error::InvalidTransition
        );
        assert_eq!(
            guard.set_paused(owner, key, false),
            Err(Error::InvalidTransition)
        );
        assert_eq!(
            guard.decide(reviewer, key, Approve),
            Err(Error::Approval(ApprovalError::InvalidTransition))
        );
        let wrong_actor = Err(Error::Approval(ApprovalError::WrongActor));
        assert_eq!(guard.decide(reviewer, key, Confirm), wrong_actor);
        guard.decide(owner, key, Confirm).unwrap();
        assert_eq!(guard.stage(), Stage::AwaitingReview);
        assert_eq!(guard.decide(owner, key, Approve), wrong_actor);
        assert_eq!(
            guard.draft(owner, key).unwrap_err(),
            Error::InvalidTransition
        );
        guard.decide(reviewer, key, Approve).unwrap();
        assert_eq!(guard.draft(reviewer, key).unwrap_err(), Error::Denied);
        assert_eq!(guard.set_paused(reviewer, key, true), Err(Error::Denied));
        assert_eq!(
            guard.draft(owner, key).unwrap().draft.body_text,
            "Hello Ada"
        );
        assert_eq!(guard.acknowledge(reviewer, key), Err(Error::Denied));
        guard.decide(reviewer, key, Revoke).unwrap();
        assert_eq!(guard.acknowledge(owner, key), Err(Error::Halted));
        assert_eq!(guard.cursor(), key);
    }

    #[test]
    fn retry_pause_resume_and_late_receipts_never_skip_or_repeat_a_position() {
        let f = Fixture::new(SelfConfirm);
        let owner = access(&f.grant, OWNER);
        let mut guard = f.approved();
        let first = guard.cursor();
        let future = Cursor {
            position: 1,
            ..first
        };
        assert_eq!(
            guard.acknowledge(owner, first),
            Err(Error::InvalidTransition)
        );
        assert_eq!(guard.draft(owner, future).unwrap_err(), Error::WrongCursor);
        assert_eq!(guard.draft(owner, first).unwrap().draft.row_index, 2);
        assert_eq!(guard.acknowledge(owner, future), Err(Error::WrongCursor));
        for _ in 0..2 {
            guard.set_paused(owner, first, true).unwrap();
        }
        assert_eq!(guard.stage(), Stage::Paused);
        assert_eq!(
            guard.draft(owner, first).unwrap_err(),
            Error::InvalidTransition
        );
        assert_eq!(
            guard.acknowledge(owner, first),
            Err(Error::InvalidTransition)
        );
        assert_eq!(guard.cursor(), first);
        for _ in 0..2 {
            guard.set_paused(owner, first, false).unwrap();
        }
        let retry = guard.draft(owner, first).unwrap();
        assert_eq!(retry.cursor, first);
        assert_eq!(retry.draft.recipient_email, "a@example.test");
        assert_eq!(guard.acknowledge(owner, first), Ok(true));
        let second = guard.cursor();
        assert_eq!(second.acknowledged(), 1);
        assert_eq!(
            guard.set_paused(owner, first, true),
            Err(Error::WrongCursor)
        );
        assert_eq!(guard.draft(owner, first).unwrap_err(), Error::WrongCursor);
        assert_eq!(
            guard.acknowledge(owner, second),
            Err(Error::InvalidTransition)
        );
        assert_eq!(
            guard.draft(owner, second).unwrap().draft.body_text,
            "Hello Bo"
        );
        assert_eq!(guard.acknowledge(owner, first), Ok(false));
        assert_eq!(guard.cursor(), second);
        assert_eq!(guard.acknowledge(owner, second), Ok(true));
        assert_eq!(guard.acknowledge(owner, second), Ok(false));
        assert_eq!(guard.stage(), Stage::Complete);
        let end = guard.cursor();
        assert_eq!(end.acknowledged(), 2);
        assert_eq!(
            guard.draft(owner, end).unwrap_err(),
            Error::InvalidTransition
        );
        assert_eq!(
            guard.set_paused(owner, end, false),
            Err(Error::InvalidTransition)
        );
    }

    #[test]
    fn dual_review_resume_keeps_the_outstanding_cursor_until_owner_acknowledges() {
        let f = Fixture::new(DualReview);
        let owner = access(&f.grant, OWNER);
        let reviewer = access(&f.grant, REVIEWER);
        let mut guard = f.approved();
        let first = guard.cursor();
        assert_eq!(guard.draft(owner, first).unwrap().draft.row_index, 2);
        assert_eq!(guard.acknowledge(owner, first), Ok(true));

        let pending = guard.cursor();
        assert_eq!(guard.draft(owner, pending).unwrap().draft.row_index, 3);
        guard.set_paused(owner, pending, true).unwrap();
        assert_eq!(
            guard.set_paused(reviewer, pending, false),
            Err(Error::Denied)
        );
        assert_eq!(
            guard.set_paused(owner, first, false),
            Err(Error::WrongCursor)
        );
        assert_eq!(guard.stage(), Stage::Paused);
        for _ in 0..2 {
            guard.set_paused(owner, pending, false).unwrap();
            assert_eq!(guard.cursor(), pending);
            assert_eq!(guard.acknowledge(owner, first), Ok(false));
        }
        // A receipt from before the pause is sufficient without reissuing the draft.
        assert_eq!(guard.acknowledge(owner, pending), Ok(true));
        assert_eq!(guard.acknowledge(owner, pending), Ok(false));
        assert_eq!(guard.cursor().acknowledged(), 2);
        assert_eq!(guard.stage(), Stage::Complete);
    }

    #[test]
    fn cap_counts_the_entire_batch_and_never_truncates() {
        let mut f = Fixture::new(SelfConfirm);
        for cap in [0, 1, 1_001, usize::MAX] {
            f.grant.recipient_cap = cap;
            assert_eq!(f.open().unwrap_err(), Error::RecipientLimit);
        }
        for cap in [2, 1_000] {
            f.grant.recipient_cap = cap;
            assert!(f.open().is_ok());
        }
        assert!(f.grant.permits_count(1));
        assert!(f.grant.permits_count(1_000));
        assert!(!f.grant.permits_count(1_001));
        assert!(!f.grant.permits_count(usize::MAX));
        f.batch.rows.clear();
        assert_eq!(f.open().unwrap_err(), Error::RecipientLimit);
    }

    #[test]
    fn refuses_unsafe_modes_and_invalid_approval_facts_at_admission() {
        let mut f = Fixture::new(DualReview);
        for output in [Output::Disabled, Output::Send] {
            f.grant.output = output;
            assert_eq!(f.open().unwrap_err(), Error::DraftOnlyRequired);
        }
        f.grant.output = Output::DraftOnly;
        let edits: &[fn(&mut ApprovalContext)] = &[
            |c| c.batch_id = 0,
            |c| c.batch_version = 0,
            |c| c.initiator_id = 0,
            |c| c.sender_id = 0,
            |c| c.permissions_version = 0,
            |c| c.policy_version = 0,
            |c| c.policy = Unknown,
            |c| c.can_send = false,
            |c| c.reviewer_id = None,
            |c| c.reviewer_id = Some(0),
            |c| c.reviewer_id = Some(u128::MAX),
            |c| c.reviewer_id = Some(c.initiator_id),
            |c| c.initiator_id += 1,
            |c| c.sender_id += 1,
            |c| c.batch_id += 1,
            |c| c.batch_version += 1,
            |c| c.policy = SelfConfirm,
        ];
        let original = f.grant.approval.clone();
        for edit in edits {
            f.grant.approval = original.clone();
            edit(&mut f.grant.approval);
            assert!(f.open().is_err());
        }
    }

    #[test]
    fn refuses_changed_preview_or_tampered_last_row_before_any_approval() {
        let mut f = Fixture::new(SelfConfirm);
        f.grant.preview.scope.mailbox = MailboxId::new(34).unwrap();
        assert_eq!(f.open().unwrap_err(), Error::PreviewMismatch);
        f.grant.preview.scope.mailbox = MailboxId::new(33).unwrap();
        let seal = std::mem::take(&mut f.grant.batch_state_sha256);
        assert_eq!(f.open().unwrap_err(), Error::Denied);
        f.grant.batch_state_sha256 = seal;
        apply_user_draft_edit(
            &mut f.batch.rows[1].item.as_mut().unwrap().draft,
            DraftUserEdit {
                body_text: Some("Different".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(f.open().unwrap_err(), Error::PreviewMismatch);
        f.batch.rows[1].item.as_mut().unwrap().pdf.bytes.clear();
        assert_eq!(
            f.open().unwrap_err(),
            Error::Approval(ApprovalError::InvalidBatch)
        );
    }

    #[test]
    fn foreign_callers_cannot_open_read_or_halt_another_batch() {
        let f = Fixture::new(SelfConfirm);
        let owner = access(&f.grant, OWNER);
        let mut guard = f.approved();
        let key = guard.cursor();
        for foreign in [
            Access {
                tenant: NonZeroU64::new(2).unwrap(),
                ..owner
            },
            access(&f.grant, REVIEWER),
        ] {
            assert_eq!(
                BatchGuard::new(foreign, &f.plan, &f.batch).unwrap_err(),
                Error::Denied
            );
            assert_eq!(guard.draft(foreign, key).unwrap_err(), Error::Denied);
            assert_eq!(
                guard.recheck(Access {
                    grant: None,
                    ..foreign
                }),
                Err(Error::Denied)
            );
        }
        let revoked = Access {
            grant: None,
            ..owner
        };
        assert_eq!(
            BatchGuard::new(revoked, &f.plan, &f.batch).unwrap_err(),
            Error::Denied
        );
        assert!(guard.draft(owner, key).is_ok());
        assert_eq!(guard.acknowledge(revoked, key), Err(Error::Halted));
        assert_eq!(guard.draft(owner, key).unwrap_err(), Error::Halted);
        assert_eq!(guard.cursor(), key);
    }

    #[test]
    fn live_grant_drift_halts_even_at_resume_and_cannot_be_undone() {
        let f = Fixture::new(SelfConfirm);
        let owner = access(&f.grant, OWNER);
        let changes: &[fn(&mut Grant)] = &[
            |g| g.output = Output::Disabled,
            |g| g.output = Output::Send,
            |g| g.recipient_cap = 1,
            |g| g.approval.can_send = false,
            |g| g.approval.permissions_version += 1,
            |g| g.approval.policy_version += 1,
            |g| g.approval.policy = DualReview,
            |g| g.preview.revision = NonZeroU64::new(7).unwrap(),
            |g| g.preview.scope.actor = ActorId::new(12).unwrap(),
            |g| g.preview.scope.tenant = NonZeroU64::new(2).unwrap(),
            |g| g.preview.scope.sender = NonZeroU64::new(45).unwrap(),
            |g| g.preview.scope.merge_id = NonZeroU64::new(56).unwrap(),
            |g| g.preview.attachment_version = DataVersion::from_bytes(b"changed"),
            |g| g.batch_state_sha256.clear(),
        ];
        for change in changes {
            let mut guard = f.approved();
            let first = guard.cursor();
            guard.draft(owner, first).unwrap();
            guard.acknowledge(owner, first).unwrap();
            let second = guard.cursor();
            guard.set_paused(owner, second, true).unwrap();
            let mut changed = f.grant.clone();
            change(&mut changed);
            let live = Access {
                grant: Some(&changed),
                ..owner
            };
            assert_eq!(guard.set_paused(live, second, false), Err(Error::Halted));
            assert_eq!(guard.stage(), Stage::Halted);
            assert_eq!(guard.set_paused(owner, second, false), Err(Error::Halted));
            assert_eq!(guard.draft(owner, second).unwrap_err(), Error::Halted);
            assert_eq!(guard.acknowledge(owner, first), Err(Error::Halted));
            assert_eq!(guard.cursor(), second);
        }
    }

    #[test]
    fn rejection_and_policy_loss_during_review_are_terminal() {
        let f = Fixture::new(DualReview);
        let reviewer = access(&f.grant, REVIEWER);
        let owner = access(&f.grant, OWNER);
        for reject in [true, false] {
            let mut guard = f.open().unwrap();
            let key = guard.cursor();
            guard.decide(owner, key, Confirm).unwrap();
            if reject {
                guard.decide(reviewer, key, Reject).unwrap();
            } else {
                let missing = Access {
                    grant: None,
                    ..reviewer
                };
                assert_eq!(guard.decide(missing, key, Approve), Err(Error::Halted));
            }
            assert_eq!(guard.decide(reviewer, key, Approve), Err(Error::Halted));
            assert_eq!(guard.draft(owner, key).unwrap_err(), Error::Halted);
        }
    }

    #[test]
    fn cursor_cannot_cross_tenant_generation_or_draft_revision() {
        let f = Fixture::new(SelfConfirm);
        let owner = access(&f.grant, OWNER);
        let mut guard = f.open().unwrap();
        let key = guard.cursor();
        assert_eq!(f.open().unwrap().cursor(), key);
        let changes: &[fn(&mut Grant)] = &[
            |g| g.preview.scope.tenant = NonZeroU64::new(2).unwrap(),
            |g| g.preview.scope.mailbox = MailboxId::new(34).unwrap(),
            |g| {
                g.preview.revision = NonZeroU64::new(7).unwrap();
                g.approval.batch_version = 7;
            },
        ];
        for change in changes {
            let mut other = f.grant.clone();
            change(&mut other);
            let preview = &other.preview;
            let plan = PreviewPlan::open(
                PreviewAccess {
                    active: preview.scope,
                    grant: Some(preview),
                },
                BODY,
                CSV,
            )
            .unwrap();
            let foreign = BatchGuard::new(access(&other, OWNER), &plan, &f.batch)
                .unwrap()
                .cursor();
            assert_eq!(
                guard.decide(owner, foreign, Confirm),
                Err(Error::WrongCursor)
            );
        }
        let mut edited = f.batch.clone();
        apply_user_draft_edit(
            &mut edited.rows[1].item.as_mut().unwrap().draft,
            DraftUserEdit {
                subject: Some("Edited".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let foreign = BatchGuard::new(owner, &f.plan, &edited).unwrap().cursor();
        guard.decide(owner, key, Confirm).unwrap();
        assert_eq!(guard.draft(owner, foreign).unwrap_err(), Error::WrongCursor);
        guard.draft(owner, key).unwrap();
        assert_eq!(guard.acknowledge(owner, foreign), Err(Error::WrongCursor));
        assert_eq!(guard.cursor(), key);
    }

    #[test]
    fn debug_omits_identifiers_addresses_body_and_hashes() {
        let f = Fixture::new(SelfConfirm);
        let mut guard = f.approved();
        let key = guard.cursor();
        let mut log = format!("{:?} {guard:?} {key:?}", f.grant);
        log.push_str(&format!(
            "{:?}",
            guard.draft(access(&f.grant, OWNER), key).unwrap()
        ));
        for value in [
            "@example.test",
            "Ada",
            "Notice",
            "sender",
            "snapshot",
            "55",
            f.grant.batch_state_sha256.as_str(),
        ] {
            assert!(!log.contains(value));
        }
    }
}
