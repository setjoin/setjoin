//! B17 Stage A. Compare two independent tracked DOCX reviews in memory.
//! The host binds immutable B04 snapshots to their Drive identities. The
//! result is a point-in-time review plan with no authority to publish it.
#![forbid(unsafe_code)]

use std::num::NonZeroU64;

use setjoin_contracts::ids::{NodeId, SpaceId, VersionId};
use setjoin_office_docx::branch_merge::{BranchMerge, BranchReadAuthority, Versions};
pub use setjoin_office_docx::branch_merge::{MergeError, MergedParagraph, Paragraph, Source};
pub use setjoin_office_docx::review::ReviewDocument;

/// Taken from the trusted base projection, independently of either reviewer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReviewScope {
    pub tenant_id: NonZeroU64,
    pub space_id: SpaceId,
    pub document_id: NodeId,
    pub base_revision: VersionId,
}

#[derive(Clone, Copy)]
pub struct ReviewBranch<'a> {
    pub scope: ReviewScope,
    pub revision: VersionId,
    pub document: &'a ReviewDocument,
}

/// Revision and comment IDs inside a paragraph are local to their source.
/// Keep this mapping with the plan even when the branches reuse the same ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MergeInputs {
    pub scope: ReviewScope,
    pub left_revision: VersionId,
    pub right_revision: VersionId,
}

impl MergeInputs {
    fn versions(self) -> Versions {
        // VersionId admits only positive i64 values.
        Versions {
            base: self.scope.base_revision.get() as u64,
            left: self.left_revision.get() as u64,
            right: self.right_revision.get() as u64,
        }
    }
}

struct ScopedRead<F> {
    inputs: MergeInputs,
    can_read: F,
}

impl<F: Fn(MergeInputs) -> bool> BranchReadAuthority for ScopedRead<F> {
    fn can_read_all(&self, versions: Versions) -> bool {
        versions == self.inputs.versions() && (self.can_read)(self.inputs)
    }
}

/// Both reviewers changed this paragraph. Keep all three full snapshots,
/// including raw deleted text, formatting, revision spans and comment threads.
#[derive(PartialEq, Eq)]
pub struct ConflictHunk {
    pub base_index: usize,
    pub base: Paragraph,
    pub left: Paragraph,
    pub right: Paragraph,
}

#[must_use]
#[derive(PartialEq, Eq)]
pub struct MergePlan {
    inputs: MergeInputs,
    automatic: Vec<MergedParagraph>,
    conflicts: Vec<ConflictHunk>,
}

impl MergePlan {
    pub fn inputs(&self) -> MergeInputs {
        self.inputs
    }

    /// Unchanged and one-sided paragraphs in base order. Gaps correspond
    /// exactly to unresolved hunks, even when a deletion leaves blank text.
    pub fn automatic(&self) -> &[MergedParagraph] {
        &self.automatic
    }

    pub fn conflicts(&self) -> &[ConflictHunk] {
        &self.conflicts
    }

    /// Never return a partial document as a completed merge.
    pub fn merged(&self) -> Result<&[MergedParagraph], MergeError> {
        if self.conflicts.is_empty() {
            Ok(&self.automatic)
        } else {
            Err(MergeError::UnresolvedConflicts)
        }
    }
}

/// Supply a live read check for the current principal and all three scoped
/// revisions. Return false on missing or indeterminate grants. B17 invokes
/// the check before and after both comparison and snapshot release.
///
/// Paragraphs are the B17 unit of review. Even equal accepted text can hide
/// independent revisions, so a two-sided change always needs a decision.
pub fn plan_merge(
    scope: ReviewScope,
    base: &ReviewDocument,
    left: ReviewBranch<'_>,
    right: ReviewBranch<'_>,
    can_read: impl Fn(MergeInputs) -> bool,
) -> Result<MergePlan, MergeError> {
    if left.scope != scope || right.scope != scope {
        return Err(MergeError::AccessDenied);
    }
    let inputs = MergeInputs {
        scope,
        left_revision: left.revision,
        right_revision: right.revision,
    };
    let authority = ScopedRead { inputs, can_read };
    let rows = BranchMerge::compare(
        &authority,
        inputs.versions(),
        base,
        left.document,
        right.document,
    )?
    .read()?;
    let mut automatic = Vec::new();
    let mut conflicts = Vec::new();
    for (base_index, row) in rows.into_iter().enumerate() {
        match row.automatic {
            Some(source) => automatic.push(MergedParagraph {
                base_index,
                source: Some(source),
                content: match source {
                    Source::Base => row.base,
                    Source::Left => row.left,
                    Source::Right => row.right,
                },
            }),
            None => conflicts.push(ConflictHunk {
                base_index,
                base: row.base,
                left: row.left,
                right: row.right,
            }),
        }
    }
    Ok(MergePlan {
        inputs,
        automatic,
        conflicts,
    })
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use setjoin_office_docx::review::{Attribution, RevisionKind};

    use super::*;

    fn scope() -> ReviewScope {
        ReviewScope {
            tenant_id: NonZeroU64::new(7).unwrap(),
            space_id: SpaceId::new(8).unwrap(),
            document_id: NodeId::new(9).unwrap(),
            base_revision: VersionId::new(10).unwrap(),
        }
    }

    fn branch(revision: i64, document: &ReviewDocument) -> ReviewBranch<'_> {
        ReviewBranch {
            scope: scope(),
            revision: VersionId::new(revision).unwrap(),
            document,
        }
    }

    fn allowed(inputs: MergeInputs) -> bool {
        inputs.scope == scope()
            && inputs.left_revision.get() == 11
            && inputs.right_revision.get() == 12
    }

    fn by(id: u32, author: &str) -> Attribution {
        Attribution::parse(id, author, "2026-12-01T15:00:00Z").unwrap()
    }

    fn compare(base: &ReviewDocument, left: &ReviewDocument, right: &ReviewDocument) -> MergePlan {
        plan_merge(scope(), base, branch(11, left), branch(12, right), allowed).unwrap()
    }

    #[test]
    fn independent_edits_keep_inherited_history_and_branch_local_ids() {
        let mut base = ReviewDocument::from_paragraphs(["期限", "Net 30", "Terms"]).unwrap();
        base.track_insertion(0, 2, "。", by(8, "Owner")).unwrap();
        let mut left = base.clone();
        let mut right = base.clone();
        left.track_insertion(0, 0, "新", by(1, "Li")).unwrap();
        right.track_deletion(1, 4, 6, by(1, "Sam")).unwrap();
        right.track_insertion(1, 6, "45", by(2, "Sam")).unwrap();
        right
            .add_comment(by(3, "Sam"), "Extended", 1, 6, 8)
            .unwrap();
        let originals = (base.clone(), left.clone(), right.clone());

        let plan = compare(&base, &left, &right);
        assert!(allowed(plan.inputs()));
        assert!(plan.conflicts().is_empty());
        let rows = plan.merged().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].source, Some(Source::Left));
        let first = &rows[0].content;
        assert_eq!(first.accepted_text, "新期限。");
        assert_eq!(first.revisions.len(), 2);
        assert_eq!(first.revisions[0].source, Source::Left);
        assert_eq!(first.revisions[0].value.attribution(), &by(1, "Li"));
        assert_eq!(first.revisions[1].source, Source::Base);
        assert_eq!(first.revisions[1].value.attribution(), &by(8, "Owner"));
        assert_eq!(first.revisions[1].range, 3..4);
        assert_eq!(rows[1].source, Some(Source::Right));
        let second = &rows[1].content;
        assert_eq!(second.raw_text, "Net 3045");
        assert_eq!(second.accepted_text, "Net 45");
        assert_eq!(second.revisions.len(), 2);
        assert_eq!(second.revisions[0].source, Source::Right);
        assert_eq!(second.revisions[0].value.attribution(), &by(1, "Sam"));
        assert_eq!(second.revisions[0].value.kind(), RevisionKind::Delete);
        assert_eq!(second.revisions[1].value.attribution(), &by(2, "Sam"));
        assert_eq!(second.comments[0].value.body(), "Extended");
        assert_eq!(rows[2].source, Some(Source::Base));
        assert_eq!(rows[2].content.accepted_text, "Terms");
        assert_eq!((base, left, right), originals);
    }

    #[test]
    fn conflicting_deletions_and_equal_insertions_keep_both_reviews() {
        let base = ReviewDocument::from_paragraphs(["abc", "ok", "end"]).unwrap();
        let mut left = base.clone();
        let mut right = base.clone();
        left.track_deletion(0, 0, 2, by(1, "Li")).unwrap();
        right.track_deletion(0, 1, 3, by(1, "Sam")).unwrap();
        right.track_insertion(1, 2, "!", by(2, "Sam")).unwrap();
        left.track_insertion(2, 3, ".", by(3, "Li")).unwrap();
        right.track_insertion(2, 3, ".", by(3, "Sam")).unwrap();

        let plan = compare(&base, &left, &right);
        assert!(plan == compare(&base, &left, &right));
        assert_eq!(plan.merged(), Err(MergeError::UnresolvedConflicts));
        assert_eq!(plan.automatic().len(), 1);
        assert_eq!(plan.automatic()[0].base_index, 1);
        assert_eq!(plan.automatic()[0].content.accepted_text, "ok!");
        let conflicts = plan.conflicts();
        assert_eq!(conflicts.len(), 2);
        let deletion = &conflicts[0];
        assert_eq!(deletion.base_index, 0);
        assert_eq!(deletion.base.raw_text, "abc");
        assert_eq!(deletion.left.accepted_text, "c");
        assert_eq!(deletion.right.accepted_text, "a");
        assert_eq!(deletion.left.revisions[0].range, 0..2);
        assert_eq!(deletion.right.revisions[0].range, 1..3);
        let insertion = &conflicts[1];
        assert_eq!(insertion.base_index, 2);
        assert_eq!(insertion.left.accepted_text, "end.");
        assert_eq!(insertion.right.accepted_text, "end.");
        assert_eq!(
            insertion.left.revisions[0].value.attribution(),
            &by(3, "Li")
        );
        assert_eq!(
            insertion.right.revisions[0].value.attribution(),
            &by(3, "Sam")
        );
    }

    #[test]
    fn comment_only_reviews_cannot_disappear_in_a_text_comparison() {
        let mut base = ReviewDocument::from_text("Due Friday").unwrap();
        base.add_comment(by(1, "Owner"), "Agreed?", 0, 4, 10)
            .unwrap();
        let mut left = base.clone();
        let mut right = base.clone();
        left.resolve_comment(1).unwrap();
        right
            .reply_to_comment(1, by(2, "Sam"), "Need Monday")
            .unwrap();

        let plan = compare(&base, &left, &right);
        assert!(plan.automatic().is_empty());
        assert_eq!(plan.conflicts().len(), 1);
        let hunk = &plan.conflicts()[0];
        assert!(!hunk.base.comments[0].value.is_resolved());
        assert!(hunk.left.comments[0].value.is_resolved());
        let reply = &hunk.right.comments[1];
        assert_eq!(reply.source, Source::Right);
        assert_eq!(reply.value.attribution(), &by(2, "Sam"));
        assert_eq!(reply.value.body(), "Need Monday");
        assert_eq!(reply.value.parent_id(), Some(1));
        assert_eq!(reply.range, 4..10);
    }

    #[test]
    fn either_branch_outside_the_trusted_scope_is_rejected_before_lookup() {
        let base = ReviewDocument::from_text("same").unwrap();
        let left = branch(11, &base);
        let right = branch(12, &base);
        for foreign in [
            ReviewScope {
                tenant_id: NonZeroU64::new(42).unwrap(),
                ..scope()
            },
            ReviewScope {
                space_id: SpaceId::new(42).unwrap(),
                ..scope()
            },
            ReviewScope {
                document_id: NodeId::new(42).unwrap(),
                ..scope()
            },
            ReviewScope {
                base_revision: VersionId::new(42).unwrap(),
                ..scope()
            },
        ] {
            let other_left = ReviewBranch {
                scope: foreign,
                ..left
            };
            let other_right = ReviewBranch {
                scope: foreign,
                ..right
            };
            for (a, b) in [
                (other_left, right),
                (left, other_right),
                (other_left, other_right),
            ] {
                assert!(matches!(
                    plan_merge(scope(), &base, a, b, |_| unreachable!()),
                    Err(MergeError::AccessDenied)
                ));
            }
        }
    }

    #[test]
    fn distinct_versions_and_actual_common_ancestry_are_required() {
        let base = ReviewDocument::from_text("original").unwrap();
        for (left, right) in [(10, 12), (11, 10), (11, 11)] {
            assert!(matches!(
                plan_merge(
                    scope(),
                    &base,
                    branch(left, &base),
                    branch(right, &base),
                    |_| true
                ),
                Err(MergeError::VersionCollision)
            ));
        }
        let unrelated = ReviewDocument::from_text("untracked rewrite").unwrap();
        assert!(matches!(
            plan_merge(
                scope(),
                &base,
                branch(11, &base),
                branch(12, &unrelated),
                allowed
            ),
            Err(MergeError::DifferentBase)
        ));
    }

    #[test]
    fn revocation_during_comparison_or_snapshot_release_withholds_the_plan() {
        let base = ReviewDocument::from_text("private").unwrap();
        for allowed_checks in 0..4 {
            let checks = Cell::new(0);
            let result = plan_merge(
                scope(),
                &base,
                branch(11, &base),
                branch(12, &base),
                |ids| {
                    checks.set(checks.get() + 1);
                    allowed(ids) && checks.get() <= allowed_checks
                },
            );
            assert!(matches!(result, Err(MergeError::AccessDenied)));
        }
    }
}
