//! Three-way planning over decoded DOCX paragraphs. No package I/O or writes.
//!
//! Callers supply stable IDs across snapshots, unique among siblings of the
//! same kind. Retained paragraphs and runs must keep their relative order.
//! New siblings are anchored before the next surviving base ID, or at the end.
//! Different insertions in the same gap need a choice. Comments are attached
//! to a whole paragraph and matched by attribution ID, independent of position.
//! Style references are opaque and merge separately from text.
//!
//! A text edit spans the difference after removing a common prefix and suffix
//! at Unicode scalar boundaries. Multiple edits in one run on one side thus
//! form one conservative span. Touching spans compose, except two insertions
//! at the same offset. No whitespace or Unicode normalization is performed.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::review::Attribution;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paragraph {
    pub id: u32,
    pub style_id: Option<String>,
    pub runs: Vec<Run>,
    pub comments: Vec<Comment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub id: u32,
    pub style_id: Option<String>,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comment {
    pub attribution: Attribution,
    pub body: String,
    pub resolved: bool,
}

/// Shared across base, left and right. Callers can tighten the hard defaults.
/// Each paragraph, run and comment is one node. Bytes count all UTF-8 strings,
/// including style IDs, authors and timestamps. Conflict alternatives borrow
/// the inputs, and each output field draws from the admitted inputs at most once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergeLimits {
    pub max_nodes: usize,
    pub max_bytes: usize,
}

impl Default for MergeLimits {
    fn default() -> Self {
        Self {
            max_nodes: 65_536,
            max_bytes: 12 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeError {
    NodeLimitExceeded,
    ByteLimitExceeded,
    DuplicateId,
    /// A retained sibling moved, or the same new ID has two different anchors.
    InconsistentOrder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictKind {
    ConcurrentInsertion,
    DeleteModify,
    Style,
    Text,
    CommentBody,
    Attribution,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Versions<T> {
    pub base: T,
    pub left: T,
    pub right: T,
}

/// Indices refer to the base sequence. Empty slices denote absence. An
/// insertion has an empty base and can be anchored at the sequence length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictTarget<'a> {
    Paragraphs {
        base_index: usize,
        versions: Versions<&'a [Paragraph]>,
    },
    Runs {
        paragraph_id: u32,
        base_index: usize,
        versions: Versions<&'a [Run]>,
    },
    Comment {
        paragraph_id: u32,
        comment_id: u32,
        versions: Versions<Option<&'a Comment>>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConflictHunk<'a> {
    pub kind: ConflictKind,
    pub target: ConflictTarget<'a>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MergePlan<'a> {
    preview: Vec<Paragraph>,
    conflicts: Vec<ConflictHunk<'a>>,
}

impl<'a> MergePlan<'a> {
    /// Disputed fields retain their base values, including absence for inserts.
    pub fn preview(&self) -> &[Paragraph] {
        &self.preview
    }

    pub fn conflicts(&self) -> &[ConflictHunk<'a>] {
        &self.conflicts
    }

    pub fn into_merged(self) -> Result<Vec<Paragraph>, Vec<ConflictHunk<'a>>> {
        if self.conflicts.is_empty() {
            Ok(self.preview)
        } else {
            Err(self.conflicts)
        }
    }
}

impl MergeLimits {
    fn nodes(&mut self, count: usize) -> Result<(), MergeError> {
        self.max_nodes = self
            .max_nodes
            .checked_sub(count)
            .ok_or(MergeError::NodeLimitExceeded)?;
        Ok(())
    }

    fn bytes(&mut self, value: &str) -> Result<(), MergeError> {
        self.max_bytes = self
            .max_bytes
            .checked_sub(value.len())
            .ok_or(MergeError::ByteLimitExceeded)?;
        Ok(())
    }

    fn admit(&mut self, paragraphs: &[Paragraph]) -> Result<(), MergeError> {
        self.nodes(paragraphs.len())?;
        for p in paragraphs {
            self.nodes(p.runs.len())?;
            self.nodes(p.comments.len())?;
            if let Some(style) = &p.style_id {
                self.bytes(style)?;
            }
            for run in &p.runs {
                self.bytes(&run.text)?;
                if let Some(style) = &run.style_id {
                    self.bytes(style)?;
                }
            }
            for comment in &p.comments {
                self.bytes(&comment.body)?;
                self.bytes(comment.attribution.author().as_str())?;
                self.bytes(comment.attribution.timestamp_utc().as_str())?;
            }
        }
        Ok(())
    }
}

fn unique(ids: impl Iterator<Item = u32>) -> Result<(), MergeError> {
    let mut seen = BTreeSet::new();
    for id in ids {
        if !seen.insert(id) {
            return Err(MergeError::DuplicateId);
        }
    }
    Ok(())
}

impl<T: Copy + Eq> Versions<T> {
    fn automatic(self) -> Option<T> {
        if self.left == self.right || self.right == self.base {
            Some(self.left)
        } else if self.left == self.base {
            Some(self.right)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Position {
    Before,
    Existing,
}

type Alignment<'a, T> = BTreeMap<(usize, Position), Versions<&'a [T]>>;

/// Align both branches against the same base coordinates in O(n log n) time
/// and O(n) space. A gap is represented by one contiguous borrowed slice.
fn align<'a, T>(
    base: &'a [T],
    left: &'a [T],
    right: &'a [T],
    id: fn(&T) -> u32,
) -> Result<Alignment<'a, T>, MergeError> {
    let mut positions = BTreeMap::new();
    let mut rows = BTreeMap::new();
    for (index, node) in base.iter().enumerate() {
        positions.insert(id(node), index);
        let versions = Versions {
            base: std::slice::from_ref(node),
            ..Versions::default()
        };
        rows.insert((index, Position::Existing), versions);
    }

    let mut anchors = BTreeMap::new();
    for (branch, is_left) in [(left, true), (right, false)] {
        let mut previous = None;
        for group in branch.split_inclusive(|node| positions.contains_key(&id(node))) {
            let Some((last, prefix)) = group.split_last() else {
                continue;
            };
            let (index, added) = match positions.get(&id(last)) {
                Some(&index) => {
                    if previous.is_some_and(|prior| prior >= index) {
                        return Err(MergeError::InconsistentOrder);
                    }
                    previous = Some(index);
                    let row = rows.entry((index, Position::Existing)).or_default();
                    if is_left {
                        row.left = std::slice::from_ref(last);
                    } else {
                        row.right = std::slice::from_ref(last);
                    }
                    (index, prefix)
                }
                None => (base.len(), group),
            };
            if !added.is_empty() {
                for node in added {
                    if anchors
                        .insert(id(node), index)
                        .is_some_and(|prior| prior != index)
                    {
                        return Err(MergeError::InconsistentOrder);
                    }
                }
                let row = rows.entry((index, Position::Before)).or_default();
                if is_left {
                    row.left = added;
                } else {
                    row.right = added;
                }
            }
        }
    }
    Ok(rows)
}

/// Only called when at least one version is absent.
fn structural<'a, T: Eq>(
    versions: Versions<&'a [T]>,
    target: ConflictTarget<'a>,
    conflicts: &mut Vec<ConflictHunk<'a>>,
) -> &'a [T] {
    if let Some(chosen) = versions.automatic() {
        return chosen;
    }
    let kind = if versions.base.is_empty() {
        ConflictKind::ConcurrentInsertion
    } else {
        ConflictKind::DeleteModify
    };
    conflicts.push(ConflictHunk { kind, target });
    versions.base
}

/// Plan an independent preview and report conflicts in base order, with
/// paragraph style first, then runs, then comments. Existing comments keep
/// base order and new comments follow them in ascending ID order.
pub fn plan_merge<'a>(
    base: &'a [Paragraph],
    left: &'a [Paragraph],
    right: &'a [Paragraph],
    limits: MergeLimits,
) -> Result<MergePlan<'a>, MergeError> {
    let hard = MergeLimits::default();
    let mut budget = MergeLimits {
        max_nodes: limits.max_nodes.min(hard.max_nodes),
        max_bytes: limits.max_bytes.min(hard.max_bytes),
    };
    for paragraphs in [base, left, right] {
        budget.admit(paragraphs)?;
    }
    // Check descendants even in subtrees that will be taken whole.
    for paragraphs in [base, left, right] {
        unique(paragraphs.iter().map(|p| p.id))?;
        for p in paragraphs {
            unique(p.runs.iter().map(|r| r.id))?;
            unique(p.comments.iter().map(|c| c.attribution.id()))?;
        }
    }

    let mut preview = Vec::new();
    let mut conflicts = Vec::new();
    for ((base_index, _), versions) in align(base, left, right, |p| p.id)? {
        let target = ConflictTarget::Paragraphs {
            base_index,
            versions,
        };
        let ([b], [l], [r]) = (versions.base, versions.left, versions.right) else {
            preview.extend_from_slice(structural(versions, target, &mut conflicts));
            continue;
        };
        let style_id = merge_style(
            &b.style_id,
            &l.style_id,
            &r.style_id,
            target,
            &mut conflicts,
        );
        let runs = merge_runs(b.id, &b.runs, &l.runs, &r.runs, &mut conflicts)?;
        let comments = merge_comments(b, l, r, &mut conflicts);
        preview.push(Paragraph {
            id: b.id,
            style_id,
            runs,
            comments,
        });
    }
    Ok(MergePlan { preview, conflicts })
}

fn merge_style<'a>(
    base: &Option<String>,
    left: &Option<String>,
    right: &Option<String>,
    target: ConflictTarget<'a>,
    conflicts: &mut Vec<ConflictHunk<'a>>,
) -> Option<String> {
    let styles = Versions { base, left, right };
    if let Some(style) = styles.automatic() {
        return style.clone();
    }
    conflicts.push(ConflictHunk {
        kind: ConflictKind::Style,
        target,
    });
    base.clone()
}

fn merge_runs<'a>(
    paragraph_id: u32,
    base: &'a [Run],
    left: &'a [Run],
    right: &'a [Run],
    conflicts: &mut Vec<ConflictHunk<'a>>,
) -> Result<Vec<Run>, MergeError> {
    let mut runs = Vec::new();
    for ((base_index, _), versions) in align(base, left, right, |r| r.id)? {
        let target = ConflictTarget::Runs {
            paragraph_id,
            base_index,
            versions,
        };
        let ([b], [l], [r]) = (versions.base, versions.left, versions.right) else {
            runs.extend_from_slice(structural(versions, target, conflicts));
            continue;
        };
        let style_id = merge_style(&b.style_id, &l.style_id, &r.style_id, target, conflicts);
        let text = match merge_text(&b.text, &l.text, &r.text) {
            Some(text) => text,
            None => {
                conflicts.push(ConflictHunk {
                    kind: ConflictKind::Text,
                    target,
                });
                b.text.clone()
            }
        };
        runs.push(Run {
            id: b.id,
            style_id,
            text,
        });
    }
    Ok(runs)
}

struct Edit<'a> {
    start: usize,
    end: usize,
    replacement: &'a str,
}

fn edit<'a>(base: &str, changed: &'a str) -> Option<Edit<'a>> {
    let start = base
        .chars()
        .zip(changed.chars())
        .take_while(|(a, b)| a == b)
        .map(|(c, _)| c.len_utf8())
        .sum();
    let suffix: usize = base
        .get(start..)?
        .chars()
        .rev()
        .zip(changed.get(start..)?.chars().rev())
        .take_while(|(a, b)| a == b)
        .map(|(c, _)| c.len_utf8())
        .sum();
    Some(Edit {
        start,
        end: base.len().checked_sub(suffix)?,
        replacement: changed.get(start..changed.len().checked_sub(suffix)?)?,
    })
}

fn merge_text(base: &str, left: &str, right: &str) -> Option<String> {
    if let Some(text) = (Versions { base, left, right }).automatic() {
        return Some(text.to_owned());
    }
    let mut first = edit(base, left)?;
    let mut second = edit(base, right)?;
    if (first.start, first.end) > (second.start, second.end) {
        std::mem::swap(&mut first, &mut second);
    }
    if first.end > second.start || (first.start == second.start && first.end == second.end) {
        return None;
    }
    Some(
        [
            base.get(..first.start)?,
            first.replacement,
            base.get(first.end..second.start)?,
            second.replacement,
            base.get(second.end..)?,
        ]
        .concat(),
    )
}

fn merge_comments<'a>(
    base: &'a Paragraph,
    left: &'a Paragraph,
    right: &'a Paragraph,
    conflicts: &mut Vec<ConflictHunk<'a>>,
) -> Vec<Comment> {
    let mut rows: BTreeMap<u32, Versions<Option<&Comment>>> = BTreeMap::new();
    for c in &base.comments {
        rows.entry(c.attribution.id()).or_default().base = Some(c);
    }
    for c in &left.comments {
        rows.entry(c.attribution.id()).or_default().left = Some(c);
    }
    for c in &right.comments {
        rows.entry(c.attribution.id()).or_default().right = Some(c);
    }

    let existing = base
        .comments
        .iter()
        .filter_map(|c| rows.get_key_value(&c.attribution.id()));
    let added = rows.iter().filter(|(_, row)| row.base.is_none());
    let mut comments = Vec::new();
    for (&comment_id, &versions) in existing.chain(added) {
        let target = ConflictTarget::Comment {
            paragraph_id: base.id,
            comment_id,
            versions,
        };
        if let (Some(b), Some(l), Some(r)) = (versions.base, versions.left, versions.right) {
            if b.attribution != l.attribution || b.attribution != r.attribution {
                conflicts.push(ConflictHunk {
                    kind: ConflictKind::Attribution,
                    target,
                });
                comments.push(b.clone());
                continue;
            }
            let body = merge_text(&b.body, &l.body, &r.body).unwrap_or_else(|| {
                conflicts.push(ConflictHunk {
                    kind: ConflictKind::CommentBody,
                    target,
                });
                b.body.clone()
            });
            let resolved = if l.resolved != b.resolved {
                l.resolved
            } else {
                r.resolved
            };
            comments.push(Comment {
                attribution: b.attribution.clone(),
                body,
                resolved,
            });
        } else if let Some(chosen) = versions.automatic() {
            comments.extend(chosen.cloned());
        } else {
            let kind = if versions.base.is_none() {
                ConflictKind::ConcurrentInsertion
            } else {
                ConflictKind::DeleteModify
            };
            conflicts.push(ConflictHunk { kind, target });
            comments.extend(versions.base.cloned());
        }
    }
    comments
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(id: u32, text: &str) -> Run {
        Run {
            id,
            text: text.into(),
            style_id: None,
        }
    }

    fn paragraph(id: u32, text: &str) -> Paragraph {
        Paragraph {
            id,
            style_id: None,
            runs: vec![run(1, text)],
            comments: vec![],
        }
    }

    fn comment(id: u32, author: &str, body: &str) -> Comment {
        Comment {
            attribution: Attribution::parse(id, author, "2026-01-02T03:04:05Z").unwrap(),
            body: body.into(),
            resolved: false,
        }
    }

    fn plan<'a>(b: &'a [Paragraph], l: &'a [Paragraph], r: &'a [Paragraph]) -> MergePlan<'a> {
        plan_merge(b, l, r, MergeLimits::default()).unwrap()
    }

    #[test]
    fn independent_edits_follow_ids_across_inserts_and_deletes() {
        let mut base = vec![paragraph(7, "a"), paragraph(3, "b"), paragraph(5, "c")];
        base[1].runs.extend([run(4, "d"), run(2, "e")]);
        let mut left = base.clone();
        left.remove(0);
        left[0].runs.remove(0);
        left[0].runs[0].text = "D".into();
        left[0].runs[1].style_id = Some("Strong".into());
        left.push(paragraph(8, "after"));
        let mut right = base.clone();
        right[1].style_id = Some("Title".into());
        right[1].runs[2].text = "E".into();
        right[1].runs.insert(2, run(6, " "));
        right[2].runs[0].text = "C".into();
        right.insert(0, paragraph(9, "before"));

        let expected = vec![
            paragraph(9, "before"),
            Paragraph {
                id: 3,
                style_id: Some("Title".into()),
                runs: vec![
                    run(4, "D"),
                    run(6, " "),
                    Run {
                        style_id: Some("Strong".into()),
                        ..run(2, "E")
                    },
                ],
                comments: vec![],
            },
            paragraph(5, "C"),
            paragraph(8, "after"),
        ];
        assert_eq!(
            plan(&base, &left, &right).into_merged(),
            Ok(expected.clone())
        );
        assert_eq!(plan(&base, &right, &left).into_merged(), Ok(expected));
    }

    #[test]
    fn unicode_edits_compose_at_scalar_boundaries() {
        for (base, left, right, expected) in [
            ("猫狗", "犬狗", "猫🐈", Some("犬🐈")),
            (" abc\t", " bc\t", " abc\t\n", Some(" bc\t\n")),
            ("abc", "aXbc", "aBc", Some("aXBc")),
            ("abc", "ac", "ab!c", Some("a!c")),
            ("abc", "aXbc", "aYbc", None),
            ("abc", "ac", "aBc", None),
            ("猫狗", "", "猫", None),
            ("", "one", "two", None),
        ] {
            assert_eq!(merge_text(base, left, right).as_deref(), expected);
            assert_eq!(merge_text(base, right, left).as_deref(), expected);
        }
    }

    #[test]
    fn overlap_reports_fields_without_losing_unrelated_edits() {
        let base = [paragraph(7, "old")];
        let mut left = [paragraph(7, "ABC")];
        let mut right = [paragraph(7, "XYZ")];
        left[0].style_id = Some("Heading".into());
        right[0].style_id = Some("Title".into());
        left[0].runs[0].style_id = Some("Strong".into());
        right[0].runs[0].style_id = Some("Emphasis".into());
        right[0].runs.push(run(3, "!"));
        let result = plan(&base, &left, &right);
        assert_eq!(result, plan(&base, &left, &right));
        assert_eq!(result.preview()[0].runs, [run(1, "old"), run(3, "!")]);
        assert_eq!(result.preview()[0].style_id, None);
        let conflicts = result.into_merged().unwrap_err();
        assert_eq!(
            conflicts.iter().map(|h| h.kind).collect::<Vec<_>>(),
            [ConflictKind::Style, ConflictKind::Style, ConflictKind::Text]
        );
        assert_eq!(
            conflicts[2].target,
            ConflictTarget::Runs {
                paragraph_id: 7,
                base_index: 0,
                versions: Versions {
                    base: &base[0].runs,
                    left: &left[0].runs,
                    right: &right[0].runs[..1]
                },
            }
        );
    }

    #[test]
    fn concurrent_gap_keeps_both_alternatives_and_identical_inserts_coalesce() {
        let base = [paragraph(9, "kept")];
        let left = [paragraph(1, "a"), paragraph(2, "b"), base[0].clone()];
        let right = [paragraph(3, "c"), base[0].clone()];
        let result = plan(&base, &left, &right);
        assert_eq!(result.preview(), base);
        assert_eq!(
            result.conflicts(),
            &[ConflictHunk {
                kind: ConflictKind::ConcurrentInsertion,
                target: ConflictTarget::Paragraphs {
                    base_index: 0,
                    versions: Versions {
                        base: &[],
                        left: &left[..2],
                        right: &right[..1]
                    }
                },
            }]
        );
        assert_eq!(plan(&base, &left, &left).into_merged().unwrap(), left);
        assert!(plan(&base, &[], &[]).into_merged().unwrap().is_empty());
        assert!(plan(&[], &[], &[]).into_merged().unwrap().is_empty());
    }

    #[test]
    fn delete_modify_at_each_depth_preserves_original_and_direction() {
        let mut base = vec![paragraph(1, "a"), paragraph(2, "b"), paragraph(3, "c")];
        base[2].comments.push(comment(0, "A", "note"));
        let mut left = base.clone();
        let mut right = base.clone();
        left.remove(0);
        right[0].runs[0].text = "A".into();
        right[1].runs.clear();
        left[0].runs[0].style_id = Some("Strong".into());
        left[1].comments.clear();
        right[2].comments[0].resolved = true;
        let result = plan(&base, &left, &right);
        assert_eq!(result.preview(), base);
        assert_eq!(result.conflicts().len(), 3);
        assert!(result
            .conflicts()
            .iter()
            .all(|h| h.kind == ConflictKind::DeleteModify));
        assert!(matches!(
            result.conflicts()[0].target,
            ConflictTarget::Paragraphs {
                base_index: 0,
                versions: Versions { left: [], .. }
            }
        ));
        assert!(matches!(
            result.conflicts()[1].target,
            ConflictTarget::Runs {
                paragraph_id: 2,
                versions: Versions { right: [], .. },
                ..
            }
        ));
        assert!(matches!(
            result.conflicts()[2].target,
            ConflictTarget::Comment {
                paragraph_id: 3,
                comment_id: 0,
                versions: Versions { left: None, .. }
            }
        ));
    }

    #[test]
    fn comments_keep_authors_and_merge_body_resolution_and_additions() {
        let mut base = [paragraph(2, "a")];
        base[0].comments = vec![comment(7, "A", "one"), comment(1, "B", "two")];
        assert_eq!(plan(&base, &base, &base).into_merged().unwrap(), base);
        let mut left = base.clone();
        let mut right = base.clone();
        left[0].comments[0].body = "edited".into();
        right[0].comments[0].resolved = true;
        right[0].comments.remove(1);
        left[0].comments.push(comment(6, "C", "six"));
        right[0].comments.push(comment(3, "D", "three"));
        let mut first = comment(7, "A", "edited");
        first.resolved = true;
        let merged = plan(&base, &left, &right).into_merged().unwrap();
        assert_eq!(
            merged[0].comments,
            [first, comment(3, "D", "three"), comment(6, "C", "six")]
        );
    }

    #[test]
    fn comment_identity_collision_and_overlapping_edits_are_explicit() {
        let mut base = [paragraph(2, "a")];
        base[0].comments = vec![comment(4, "A", "hi"), comment(2, "B", "old")];
        let mut left = base.clone();
        let mut right = base.clone();
        left[0].comments[0] = comment(4, "C", "hi");
        left[0].comments[1].body = "ABC".into();
        right[0].comments[1].body = "XYZ".into();
        left[0].comments.push(comment(8, "A", "same"));
        right[0].comments.push(comment(8, "B", "same"));
        let result = plan(&base, &left, &right);
        assert_eq!(result.preview(), base);
        assert_eq!(
            result
                .conflicts()
                .iter()
                .map(|h| h.kind)
                .collect::<Vec<_>>(),
            [
                ConflictKind::Attribution,
                ConflictKind::CommentBody,
                ConflictKind::ConcurrentInsertion
            ]
        );
        assert_eq!(
            result.conflicts()[2].target,
            ConflictTarget::Comment {
                paragraph_id: 2,
                comment_id: 8,
                versions: Versions {
                    base: None,
                    left: left[0].comments.last(),
                    right: right[0].comments.last()
                }
            }
        );
    }

    #[test]
    fn caps_charge_all_nodes_and_utf8_metadata_across_inputs() {
        let mut input = [paragraph(1, "猫")];
        input[0].style_id = Some("P".into());
        input[0].runs[0].style_id = Some("R".into());
        input[0].comments.push(comment(1, "李", "🌍"));
        let limits = MergeLimits {
            max_nodes: 9,
            max_bytes: 3 * (3 + 1 + 1 + 3 + 4 + 20),
        };
        assert!(plan_merge(&input, &input, &input, limits).is_ok());
        assert_eq!(
            plan_merge(
                &input,
                &input,
                &input,
                MergeLimits {
                    max_nodes: limits.max_nodes - 1,
                    ..limits
                }
            ),
            Err(MergeError::NodeLimitExceeded)
        );
        assert_eq!(
            plan_merge(
                &input,
                &input,
                &input,
                MergeLimits {
                    max_bytes: limits.max_bytes - 1,
                    ..limits
                }
            ),
            Err(MergeError::ByteLimitExceeded)
        );
    }

    #[test]
    fn hard_caps_apply_even_if_the_caller_requests_unbounded_input() {
        let unbounded = MergeLimits {
            max_nodes: usize::MAX,
            max_bytes: usize::MAX,
        };
        let mut p = paragraph(1, "");
        p.runs[0].text = "a".repeat(MergeLimits::default().max_bytes + 1);
        assert_eq!(
            plan_merge(&[], &[], &[p], unbounded),
            Err(MergeError::ByteLimitExceeded)
        );

        // The paragraph itself consumes one node too. Size rejection precedes
        // duplicate ID checks, even for a subtree added on only one branch.
        let mut p = paragraph(1, "");
        p.runs = vec![run(1, ""); MergeLimits::default().max_nodes];
        assert_eq!(
            plan_merge(&[], &[p], &[], unbounded),
            Err(MergeError::NodeLimitExceeded)
        );
    }

    #[test]
    fn run_gap_conflict_preserves_an_identical_edit_after_the_gap() {
        let base = [paragraph(9, "old")];
        let mut left = [paragraph(9, "new")];
        let mut right = left.clone();
        left[0].runs.insert(0, run(3, "left"));
        right[0].runs.insert(0, run(3, "right"));
        let result = plan(&base, &left, &right);
        assert_eq!(result.preview(), [paragraph(9, "new")]);
        assert_eq!(
            result.conflicts(),
            &[ConflictHunk {
                kind: ConflictKind::ConcurrentInsertion,
                target: ConflictTarget::Runs {
                    paragraph_id: 9,
                    base_index: 0,
                    versions: Versions {
                        base: &[],
                        left: &left[0].runs[..1],
                        right: &right[0].runs[..1],
                    },
                },
            }]
        );
    }

    #[test]
    fn duplicate_ids_and_ambiguous_positions_fail_closed() {
        let p = paragraph(1, "a");
        let mut bad_run = p.clone();
        bad_run.runs.push(run(1, "duplicate"));
        let mut bad_comment = p.clone();
        bad_comment.comments = vec![comment(1, "A", "a"), comment(1, "B", "b")];
        for invalid in [vec![p.clone(), p.clone()], vec![bad_run], vec![bad_comment]] {
            assert_eq!(
                plan_merge(&[], &invalid, &[], MergeLimits::default()),
                Err(MergeError::DuplicateId)
            );
        }
        let a = [p.clone(), paragraph(2, "b")];
        let b = [paragraph(2, "b"), p.clone()];
        assert_eq!(
            plan_merge(&a, &b, &a, MergeLimits::default()),
            Err(MergeError::InconsistentOrder)
        );
        assert_eq!(
            plan_merge(&[p], &b, &a, MergeLimits::default()),
            Err(MergeError::InconsistentOrder)
        );
    }
}
