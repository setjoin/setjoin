//! B10 (#1131) in-memory generation guard. The caller supplies trusted preview
//! bindings and fresh policy and draft state. No persistence or delivery.
#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use setjoin_office_docx::mail_merge::{
    generate_batch, retry_failed_rows, ApprovalPolicy, BatchError, BatchGenerationConfig,
    BatchOutputLimits, BatchRowError, BatchRowStatus, DataTable, GeneratedRecipientItem,
    MailMergeAttachment, MailMergeBatchResult, MailMergeDraft, MailMergeTemplate,
};

/// The policy in force at preview time. This confers no approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergePolicy {
    pub policy: ApprovalPolicy,
    pub version: u64,
}

/// Expected draft contents from the preview, keyed by the source row number.
/// Attachments include ordered names, media types, lengths and SHA-256 digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientBinding {
    pub recipient_email: String,
    pub body_sha256: String,
    pub attachments: Vec<MailMergeAttachment>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PlanError {
    UnpinnedSource,
    InvalidPolicy,
    PolicyChanged,
    RowSetMismatch,
    DuplicateRecipient { row_index: usize },
    BindingMismatch { row_index: usize },
    DraftConflict { row_index: usize },
    Generation(BatchError),
}

/// Only a newly generated row exposes a DOCX, clean PDF and editable draft.
/// Preserved items stay inside the plan even when the engine retains their bytes.
pub struct PlannedRow<'a> {
    pub row_index: usize,
    pub policy: MergePolicy,
    pub attempt: u32,
    pub status: BatchRowStatus,
    pub errors: &'a [BatchRowError],
    pub item: Option<&'a GeneratedRecipientItem>,
}

/// Keep one plan for the lifetime of a merge. Its configuration pins the
/// template, source bytes and parsed snapshot for every recipient.
pub struct MailMergePlan {
    config: BatchGenerationConfig,
    policy: MergePolicy,
    recipients: BTreeMap<usize, RecipientBinding>,
    previous: Option<MailMergeBatchResult>,
}

impl MailMergePlan {
    pub fn new(
        config: BatchGenerationConfig,
        policy: MergePolicy,
        recipients: BTreeMap<usize, RecipientBinding>,
    ) -> Result<Self, PlanError> {
        if policy.policy == ApprovalPolicy::Unknown || policy.version == 0 {
            return Err(PlanError::InvalidPolicy);
        }
        if config.expected_template_sha256.is_none()
            || config.expected_data_source_sha256.is_none()
            || config.expected_source_content_sha256.is_empty()
        {
            return Err(PlanError::UnpinnedSource);
        }
        let mut seen = BTreeSet::new();
        for (&row_index, binding) in &recipients {
            if !seen.insert(binding.recipient_email.to_ascii_lowercase()) {
                return Err(PlanError::DuplicateRecipient { row_index });
            }
        }
        Ok(Self {
            config,
            policy,
            recipients,
            previous: None,
        })
    }

    /// A retry may adjust resource limits without changing the merge inputs.
    pub fn set_output_limits(&mut self, limits: BatchOutputLimits) {
        self.config.limits = limits;
    }

    /// Generate once, then retry only failed rows. A rejected attempt leaves
    /// the last accepted batch intact. Supply current drafts on every attempt.
    pub fn generate(
        &mut self,
        template: &MailMergeTemplate,
        table: &DataTable,
        current_policy: MergePolicy,
        drafts: &BTreeMap<usize, MailMergeDraft>,
    ) -> Result<Vec<PlannedRow<'_>>, PlanError> {
        if self.policy != current_policy {
            return Err(PlanError::PolicyChanged);
        }
        let mut seen = BTreeSet::new();
        if table.rows.len() != self.recipients.len()
            || table.rows.iter().any(|row| {
                !self.recipients.contains_key(&row.row_index) || !seen.insert(row.row_index)
            })
            || drafts.keys().any(|key| !self.recipients.contains_key(key))
        {
            return Err(PlanError::RowSetMismatch);
        }

        let batch = match &self.previous {
            None => generate_batch(template, table, &self.config, drafts),
            Some(previous) => {
                // Retry verifies and budgets the drafts inside the batch. Stage
                // newer edits there without changing the last accepted attempt.
                let mut candidate = Cow::Borrowed(previous);
                for (index, row) in previous.rows.iter().enumerate() {
                    let row_index = row.row_index;
                    let Some(current) = drafts.get(&row_index) else {
                        continue;
                    };
                    if row.status == BatchRowStatus::Failed {
                        return Err(PlanError::DraftConflict { row_index });
                    }
                    let Some(item) = &row.item else {
                        // An external protected draft never had generated artifacts.
                        continue;
                    };
                    if current == &item.draft {
                        continue;
                    }
                    if !current.user_modified
                        || current.draft_version <= item.draft.draft_version
                        || current.compute_content_sha256() != current.content_sha256
                    {
                        return Err(PlanError::DraftConflict { row_index });
                    }
                    let preserved = candidate.to_mut().rows[index]
                        .item
                        .as_mut()
                        .ok_or(PlanError::DraftConflict { row_index })?;
                    preserved.draft.clone_from(current);
                }
                retry_failed_rows(&candidate, template, table, &self.config)
            }
        }
        .map_err(PlanError::Generation)?;

        // Validate the entire attempt before exposing a single artifact or
        // advancing retry state. The engine already verified source pins,
        // artifact provenance and attachment bytes against the configuration.
        for row in &batch.rows {
            if row.status != BatchRowStatus::Generated {
                continue;
            }
            let row_index = row.row_index;
            let expected = self
                .recipients
                .get(&row_index)
                .ok_or(PlanError::RowSetMismatch)?;
            let item = row
                .item
                .as_ref()
                .ok_or(PlanError::BindingMismatch { row_index })?;
            let draft = &item.draft;
            if item.row_index != row_index
                || item.recipient_email != expected.recipient_email
                || draft.recipient_email != expected.recipient_email
                || crate::token_hash(&draft.body_text) != expected.body_sha256
                || draft.attachments != expected.attachments
            {
                return Err(PlanError::BindingMismatch { row_index });
            }
            // Even a self-consistent draft hash cannot authorize replacing a
            // different draft whose edit flag and version have been reset.
            if drafts
                .get(&row_index)
                .is_some_and(|existing| existing != draft)
            {
                return Err(PlanError::DraftConflict { row_index });
            }
        }

        let accepted = self.previous.insert(batch);
        Ok(accepted
            .rows
            .iter()
            .map(|row| PlannedRow {
                row_index: row.row_index,
                policy: current_policy,
                attempt: row.attempt,
                status: row.status,
                errors: &row.errors,
                item: match row.status {
                    BatchRowStatus::Generated => row.item.as_ref(),
                    _ => None,
                },
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_office_docx::mail_merge::{
        apply_user_draft_edit, compute_data_table_content_sha256, parse_csv, Cell, CsvOptions,
        DataVersion, DraftUserEdit, FieldMapping, MailMergeAttachmentSpec, MergeMapping,
    };
    use setjoin_office_docx::review::ReviewDocument;

    const POLICY: MergePolicy = MergePolicy {
        policy: ApprovalPolicy::DualReview,
        version: 7,
    };

    fn template(text: &str) -> MailMergeTemplate {
        let review = ReviewDocument::from_paragraphs([text]).expect("review");
        MailMergeTemplate::from_review_document(&review).expect("template")
    }

    fn fixture() -> (
        MailMergeTemplate,
        DataTable,
        BatchGenerationConfig,
        BTreeMap<usize, RecipientBinding>,
    ) {
        let template = template("Dear {{name}}");
        let table = parse_csv(
            b"email,name,files\nalice@example.com,Alice,a\nbob@example.com,Bob,\"b,terms\"\n",
            &CsvOptions::default(),
        )
        .expect("csv");
        let mapping = MergeMapping::new(
            "Hello {{name}}",
            "email",
            vec![FieldMapping::new("name", "name", true)],
        )
        .expect("mapping");
        let mut config = BatchGenerationConfig::new("For {{name}}", mapping);
        config.expected_template_sha256 = Some(template.template_sha256().into());
        config.expected_data_source_sha256 = Some(table.version.as_str().into());
        config.expected_source_content_sha256 = compute_data_table_content_sha256(&table);
        config.attachment_column = Some("files".into());
        for key in ["a", "b", "terms"] {
            config.attachment_catalog.insert(
                key.into(),
                MailMergeAttachmentSpec::from_bytes(
                    format!("{key}.txt"),
                    "text/plain",
                    key.as_bytes().to_vec(),
                ),
            );
        }
        let binding = |email: &str, body: &str, files: &[&str]| RecipientBinding {
            recipient_email: email.into(),
            body_sha256: crate::token_hash(body),
            attachments: files
                .iter()
                .map(|key| {
                    MailMergeAttachment::from_bytes(
                        format!("{key}.txt"),
                        "text/plain",
                        key.as_bytes(),
                    )
                    .expect("attachment")
                })
                .collect(),
        };
        let recipients = BTreeMap::from([
            (2, binding("alice@example.com", "Hello Alice", &["a"])),
            (3, binding("bob@example.com", "Hello Bob", &["b", "terms"])),
        ]);
        (template, table, config, recipients)
    }

    #[test]
    fn independent_documents_pdfs_and_drafts_in_source_order() {
        let (template, table, config, recipients) = fixture();
        let mut plan = MailMergePlan::new(config, POLICY, recipients).expect("plan");
        let rows = plan
            .generate(&template, &table, POLICY, &BTreeMap::new())
            .expect("generate");
        assert_eq!(rows.len(), 2);
        let alice = rows[0].item.expect("Alice");
        let bob = rows[1].item.expect("Bob");
        assert_ne!(alice.docx.sha256, bob.docx.sha256);
        assert_ne!(alice.pdf.sha256, bob.pdf.sha256);
        for (row, index, name) in [(&rows[0], 2, "Alice"), (&rows[1], 3, "Bob")] {
            let item = row.item.expect("new item");
            assert_eq!(row.policy, POLICY);
            assert_eq!(row.row_index, index);
            assert_eq!(item.draft.row_index, index);
            assert_eq!(item.draft.template_sha256, template.template_sha256());
            assert_eq!(
                item.draft.source_content_sha256,
                compute_data_table_content_sha256(&table)
            );
            assert_eq!(item.draft.body_text, format!("Hello {name}"));
            assert!(item.pdf.bytes.starts_with(b"%PDF-"));
            let doc = setjoin_office_docx::Document::open(&item.docx.bytes).expect("docx");
            assert_eq!(
                doc.paragraphs().expect("paragraphs")[0].text(),
                format!("Dear {name}")
            );
        }
        assert_eq!(alice.draft.attachments[0].filename, "a.txt");
        assert_eq!(bob.draft.attachments[0].filename, "b.txt");
    }

    #[test]
    fn rejects_missing_pins_unknown_policy_duplicate_recipients_and_orphan_rows() {
        let (template, table, mut config, mut recipients) = fixture();
        for policy in [
            MergePolicy {
                version: 0,
                ..POLICY
            },
            MergePolicy {
                policy: ApprovalPolicy::Unknown,
                ..POLICY
            },
        ] {
            assert!(matches!(
                MailMergePlan::new(config.clone(), policy, recipients.clone()),
                Err(PlanError::InvalidPolicy)
            ));
        }
        let bob = recipients.remove(&3).expect("Bob");
        let mut plan =
            MailMergePlan::new(config.clone(), POLICY, recipients.clone()).expect("plan");
        assert!(matches!(
            plan.generate(&template, &table, POLICY, &BTreeMap::new()),
            Err(PlanError::RowSetMismatch)
        ));
        recipients.insert(
            3,
            RecipientBinding {
                recipient_email: "ALICE@example.com".into(),
                ..bob
            },
        );
        assert!(matches!(
            MailMergePlan::new(config.clone(), POLICY, recipients.clone()),
            Err(PlanError::DuplicateRecipient { row_index: 3 })
        ));
        config.expected_template_sha256 = None;
        assert!(matches!(
            MailMergePlan::new(config, POLICY, recipients),
            Err(PlanError::UnpinnedSource)
        ));
    }

    #[test]
    fn duplicate_row_cannot_stand_in_for_a_missing_recipient() {
        let (template, table, config, recipients) = fixture();
        let mut plan = MailMergePlan::new(config, POLICY, recipients).unwrap();
        let mut duplicate = table.clone();
        duplicate.rows[1].row_index = duplicate.rows[0].row_index;
        let drafts = BTreeMap::new();
        assert!(matches!(
            plan.generate(&template, &duplicate, POLICY, &drafts),
            Err(PlanError::RowSetMismatch)
        ));
        assert!(plan.previous.is_none());
        let rows = plan.generate(&template, &table, POLICY, &drafts).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows
            .iter()
            .all(|row| row.attempt == 1 && row.item.is_some()));
    }

    #[test]
    fn mismatched_second_row_cannot_release_the_first_or_advance_state() {
        let (template, table, config, recipients) = fixture();
        for mismatch in ["recipient", "body", "attachment", "order"] {
            let mut bindings = recipients.clone();
            let bob = bindings.get_mut(&3).expect("Bob");
            match mismatch {
                "recipient" => bob.recipient_email = "other@example.com".into(),
                "body" => bob.body_sha256.clone_from(&recipients[&2].body_sha256),
                "attachment" => bob.attachments[0]
                    .sha256
                    .clone_from(&recipients[&2].attachments[0].sha256),
                _ => bob.attachments.reverse(),
            }
            let mut plan = MailMergePlan::new(config.clone(), POLICY, bindings).expect("plan");
            assert!(
                matches!(
                    plan.generate(&template, &table, POLICY, &BTreeMap::new()),
                    Err(PlanError::BindingMismatch { row_index: 3 })
                ),
                "{mismatch}"
            );
            assert!(plan.previous.is_none());
        }
    }

    #[test]
    fn rejects_policy_template_source_and_parsed_snapshot_drift() {
        let (original, table, config, recipients) = fixture();
        let mut plan = MailMergePlan::new(config, POLICY, recipients).expect("plan");
        let drafts = BTreeMap::new();
        for policy in [
            MergePolicy {
                version: 8,
                ..POLICY
            },
            MergePolicy {
                policy: ApprovalPolicy::SelfConfirm,
                ..POLICY
            },
        ] {
            assert!(matches!(
                plan.generate(&original, &table, policy, &drafts),
                Err(PlanError::PolicyChanged)
            ));
        }
        assert!(matches!(
            plan.generate(&template("Other {{name}}"), &table, POLICY, &drafts),
            Err(PlanError::Generation(
                BatchError::TemplateVersionDrift { .. }
            ))
        ));
        let mut changed = table.clone();
        changed.version = DataVersion::from_bytes(b"other csv");
        assert!(matches!(
            plan.generate(&original, &changed, POLICY, &drafts),
            Err(PlanError::Generation(
                BatchError::DataSourceVersionDrift { .. }
            ))
        ));
        changed = table;
        changed.rows[1].cells[1] = Cell::literal_text("Alice");
        assert!(matches!(
            plan.generate(&original, &changed, POLICY, &drafts),
            Err(PlanError::Generation(
                BatchError::DataSourceVersionDrift { .. }
            ))
        ));
        assert!(plan.previous.is_none());
    }

    #[test]
    fn retries_only_failed_rows_and_checks_for_new_drafts_before_retry() {
        let (template, table, mut config, recipients) = fixture();
        let drafts = BTreeMap::new();
        let full = generate_batch(&template, &table, &config, &drafts).expect("independent merge");
        let mut bob = full.rows[1].item.as_ref().expect("Bob").draft.clone();
        apply_user_draft_edit(
            &mut bob,
            DraftUserEdit {
                subject: Some("Personal subject".into()),
                ..Default::default()
            },
        )
        .expect("edit");
        config.limits.max_attachments_per_row = 1;
        let mut plan = MailMergePlan::new(config, POLICY, recipients).expect("plan");
        let first = plan
            .generate(&template, &table, POLICY, &drafts)
            .expect("first");
        let alice = first[0].item.expect("Alice").draft.clone();
        assert_eq!(first[1].status, BatchRowStatus::Failed);
        assert!(first[1].item.is_none());
        assert!(!first[1].errors.is_empty());
        let mut current = BTreeMap::from([(2, alice), (3, bob)]);
        plan.set_output_limits(BatchOutputLimits::default());
        assert!(matches!(
            plan.generate(&template, &table, POLICY, &current),
            Err(PlanError::DraftConflict { row_index: 3 })
        ));
        current.remove(&3);
        let retry = plan
            .generate(&template, &table, POLICY, &current)
            .expect("retry");
        assert_eq!(retry[0].status, BatchRowStatus::SkippedAlreadySucceeded);
        assert_eq!(retry[0].attempt, 1);
        assert!(retry[0].item.is_none());
        assert_eq!(retry[1].attempt, 2);
        let generated = retry[1].item.expect("new Bob");
        assert_eq!(generated.recipient_email, "bob@example.com");
        current.insert(3, generated.draft.clone());
        let again = plan
            .generate(&template, &table, POLICY, &current)
            .expect("replay");
        assert!(again.iter().all(|row| row.item.is_none()));
        assert_eq!(again[1].attempt, 2);
    }

    #[test]
    fn retry_preserves_live_edits_and_rejects_conflicts_without_consuming_attempts() {
        let (template, table, mut config, recipients) = fixture();
        config.limits.max_attachments_per_row = 1;
        let mut plan = MailMergePlan::new(config, POLICY, recipients).unwrap();
        let initial = plan
            .generate(&template, &table, POLICY, &BTreeMap::new())
            .unwrap();
        let mut alice = initial[0].item.unwrap().clone();
        assert_eq!(initial[1].status, BatchRowStatus::Failed);
        let original = alice.draft.clone();
        apply_user_draft_edit(
            &mut alice.draft,
            DraftUserEdit {
                body_text: Some("Personal message".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let mut corrupt = alice.draft.clone();
        corrupt.body_text.clear();
        assert!(matches!(
            plan.generate(&template, &table, POLICY, &BTreeMap::from([(2, corrupt)])),
            Err(PlanError::DraftConflict { row_index: 2 })
        ));

        let current = BTreeMap::from([(2, alice.draft.clone())]);
        // The longer edit alone exceeds the original successful row's budget.
        let original_bytes = plan.previous.as_ref().unwrap().total_output_bytes;
        plan.set_output_limits(BatchOutputLimits {
            max_total_batch_bytes: original_bytes,
            ..Default::default()
        });
        assert!(matches!(
            plan.generate(&template, &table, POLICY, &current),
            Err(PlanError::Generation(
                BatchError::OutputBudgetExceeded { .. }
            ))
        ));
        let previous = plan.previous.as_ref().unwrap();
        assert_eq!(previous.rows[0].item.as_ref().unwrap().draft, original);
        assert_eq!(previous.rows[1].attempt, 1);

        plan.set_output_limits(BatchOutputLimits::default());
        let retry = plan.generate(&template, &table, POLICY, &current).unwrap();
        assert_eq!(retry[0].status, BatchRowStatus::SkippedUserModified);
        assert_eq!(retry[0].attempt, 1);
        assert!(retry[0].item.is_none());
        assert_eq!(retry[1].status, BatchRowStatus::Generated);
        assert_eq!(retry[1].attempt, 2);
        assert_eq!(retry[1].item.unwrap().row_index, 3);
        let preserved = &plan.previous.as_ref().unwrap().rows[0];
        assert_eq!(preserved.item.as_ref(), Some(&alice));

        let stale = BTreeMap::from([(2, original)]);
        assert!(matches!(
            plan.generate(&template, &table, POLICY, &stale),
            Err(PlanError::DraftConflict { row_index: 2 })
        ));
        let replay = plan.generate(&template, &table, POLICY, &current).unwrap();
        assert_eq!(replay[0].status, BatchRowStatus::SkippedUserModified);
        assert_eq!(replay[1].status, BatchRowStatus::SkippedAlreadySucceeded);
        assert_eq!(replay[1].attempt, 2);
        assert!(replay.iter().all(|row| row.item.is_none()));
    }

    #[test]
    fn edited_or_tampered_drafts_are_never_overwritten() {
        let (template, table, config, recipients) = fixture();
        let mut first =
            MailMergePlan::new(config.clone(), POLICY, recipients.clone()).expect("plan");
        let rows = first
            .generate(&template, &table, POLICY, &BTreeMap::new())
            .expect("initial");
        let mut edited = rows[0].item.expect("Alice").draft.clone();
        apply_user_draft_edit(
            &mut edited,
            DraftUserEdit {
                body_text: Some("Personal".into()),
                ..Default::default()
            },
        )
        .expect("edit");
        let mut tampered = rows[1].item.expect("Bob").draft.clone();
        tampered.body_text = "Changed".into();
        let drafts = BTreeMap::from([(2, edited), (3, tampered.clone())]);
        let mut plan =
            MailMergePlan::new(config.clone(), POLICY, recipients.clone()).expect("plan");
        for _ in 0..2 {
            let result = plan
                .generate(&template, &table, POLICY, &drafts)
                .expect("protected");
            assert!(
                result
                    .iter()
                    .all(|row| row.status == BatchRowStatus::SkippedUserModified
                        && row.item.is_none())
            );
        }
        tampered.content_sha256 = tampered.compute_content_sha256();
        let mut plan = MailMergePlan::new(config, POLICY, recipients).expect("plan");
        assert!(matches!(
            plan.generate(&template, &table, POLICY, &BTreeMap::from([(3, tampered)])),
            Err(PlanError::DraftConflict { row_index: 3 })
        ));
    }
}
