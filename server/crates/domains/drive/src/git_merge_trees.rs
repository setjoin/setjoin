//! Three-way merge of Git SHA-256 snapshots. Paths are relative, case-sensitive
//! UTF-8. Directories are implicit unless represented by an opaque tree OID.
//! Expand a subtree consistently across snapshots to merge its children.
//! No object reads, content merges, rename detection or ref updates.
#![forbid(unsafe_code)]

pub use crate::git_version_graph::Oid;
use crate::git_version_graph::{MAX_PATH_BYTES, MAX_PATH_DEPTH, MAX_TREE_NODES};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum number of distinct paths across all three snapshots, including
/// deletions and conflicts.
pub const MAX_ENTRIES: usize = MAX_TREE_NODES;

/// Git modes encode the object type and the executable bit together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum EntryMode {
    Blob = 0o100644,
    Executable = 0o100755,
    Tree = 0o040000,
    Symlink = 0o120000,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeEntry {
    pub path: String,
    pub mode: EntryMode,
    pub oid: Oid,
}

impl TreeEntry {
    // Git compares a directory name as if it ended with a slash.
    fn sort_key(&self) -> impl Iterator<Item = u8> + '_ {
        self.path
            .bytes()
            .chain((self.mode == EntryMode::Tree).then_some(b'/'))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeError {
    InvalidPath,
    DuplicatePath,
    PathDirectoryCollision,
    EntryLimit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictKind {
    BothModified,
    /// Ours modified the entry and theirs deleted it.
    ModifyDelete,
    /// Ours deleted the entry and theirs modified it.
    DeleteModify,
    AddAdd,
    ModeMismatch,
    TypeMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub path: String,
    pub kind: ConflictKind,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MergePlan {
    /// Resolved entries in Git order. A deletion leaves no entry.
    pub merged: Vec<TreeEntry>,
    /// Sorted by path bytes. A conflict excludes its entire subtree from merged.
    pub conflicts: Vec<Conflict>,
}

impl MergePlan {
    pub fn is_clean(&self) -> bool {
        self.conflicts.is_empty()
    }
}

fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(path), |p| p.rsplit_once('/').map(|(dir, _)| dir)).skip(1)
}

fn index_tree<'a>(
    entries: &'a [TreeEntry],
    paths: &mut BTreeSet<&'a str>,
) -> Result<BTreeMap<&'a str, &'a TreeEntry>, MergeError> {
    if entries.len() > MAX_ENTRIES {
        return Err(MergeError::EntryLimit);
    }
    let mut tree = BTreeMap::new();
    for entry in entries {
        let path = entry.path.as_str();
        if path.len() > MAX_PATH_BYTES
            || path.contains('\\')
            || path.chars().any(char::is_control)
            || path.split('/').enumerate().any(|(depth, part)| {
                depth >= MAX_PATH_DEPTH
                    || matches!(part, "" | "." | "..")
                    || part.eq_ignore_ascii_case(".git")
            })
        {
            return Err(MergeError::InvalidPath);
        }
        if tree.insert(path, entry).is_some() {
            return Err(MergeError::DuplicatePath);
        }
        paths.insert(path);
        if paths.len() > MAX_ENTRIES {
            return Err(MergeError::EntryLimit);
        }
    }
    for path in tree.keys() {
        if ancestors(path).any(|parent| tree.contains_key(parent)) {
            return Err(MergeError::PathDirectoryCollision);
        }
    }
    Ok(tree)
}

fn resolve<'a>(
    base: Option<&TreeEntry>,
    ours: Option<&'a TreeEntry>,
    theirs: Option<&'a TreeEntry>,
) -> Result<Option<&'a TreeEntry>, ConflictKind> {
    use ConflictKind::*;
    use EntryMode::{Blob, Executable};

    if ours == theirs || theirs == base {
        return Ok(ours);
    }
    if ours == base {
        return Ok(theirs);
    }
    // Only divergent edits remain. A type or permission mismatch is more
    // specific than a content conflict, even for two independent additions.
    match (ours, theirs) {
        (Some(left), Some(right)) if left.mode != right.mode => match (left.mode, right.mode) {
            (Blob, Executable) | (Executable, Blob) => Err(ModeMismatch),
            _ => Err(TypeMismatch),
        },
        (Some(_), Some(_)) if base.is_none() => Err(AddAdd),
        (Some(_), Some(_)) => Err(BothModified),
        (Some(_), None) => Err(ModifyDelete),
        (None, Some(_)) => Err(DeleteModify),
        (None, None) => Ok(None),
    }
}

/// Validate and canonicalize all inputs before resolving changes by path.
/// An entry's mode and OID are compared as one value.
pub fn merge_trees(
    base: &[TreeEntry],
    ours: &[TreeEntry],
    theirs: &[TreeEntry],
) -> Result<MergePlan, MergeError> {
    let mut paths = BTreeSet::new();
    let base = index_tree(base, &mut paths)?;
    let ours = index_tree(ours, &mut paths)?;
    let theirs = index_tree(theirs, &mut paths)?;
    let mut decisions = BTreeMap::new();
    for path in paths {
        let Some(decision) = resolve(
            base.get(path).copied(),
            ours.get(path).copied(),
            theirs.get(path).copied(),
        )
        .transpose() else {
            continue;
        };

        // Prefixes precede descendants. If both survive, the parent must be
        // both an entry and a directory. Collapse the conflict at that root.
        if let Some(parent) = ancestors(path).find(|p| decisions.contains_key(*p)) {
            decisions.insert(parent, Err(ConflictKind::TypeMismatch));
        } else {
            decisions.insert(path, decision);
        }
    }

    let mut plan = MergePlan::default();
    for (path, decision) in decisions {
        match decision {
            Ok(entry) => plan.merged.push(entry.clone()),
            Err(kind) => plan.conflicts.push(Conflict {
                path: path.to_owned(),
                kind,
            }),
        }
    }
    plan.merged
        .sort_unstable_by(|a, b| a.sort_key().cmp(b.sort_key()));
    Ok(plan)
}

/// Replay one commit's change from its original parent onto the current tip.
/// In Git rebase terminology the tip is ours and the replayed commit is theirs.
/// Advance to the next commit only after resolving any conflicts.
pub fn rebase_trees(
    parent: &[TreeEntry],
    commit: &[TreeEntry],
    onto: &[TreeEntry],
) -> Result<MergePlan, MergeError> {
    merge_trees(parent, onto, commit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ConflictKind::*;
    use EntryMode::*;

    fn entry(path: &str, mode: EntryMode, id: u8) -> TreeEntry {
        TreeEntry {
            path: path.into(),
            mode,
            oid: Oid([id; 32]),
        }
    }

    #[test]
    fn merges_disjoint_edits_identical_changes_and_deletions() -> Result<(), MergeError> {
        let base = [
            entry("a", Blob, 1),
            entry("b", Blob, 2),
            entry("drop", Tree, 3),
            entry("gone", Blob, 4),
            entry("same", Symlink, 5),
        ];
        let ours = [
            entry("a", Executable, 1),
            entry("b", Blob, 2),
            entry("nested/x", Blob, 6),
            entry("same", Symlink, 7),
        ];
        let theirs = [
            entry("a", Blob, 1),
            entry("b", Tree, 8),
            entry("drop", Tree, 3),
            entry("nested/y", Blob, 9),
            entry("same", Symlink, 7),
        ];
        let plan = merge_trees(&base, &ours, &theirs)?;
        assert!(plan.is_clean());
        assert_eq!(plan, merge_trees(&base, &theirs, &ours)?);
        assert_eq!(
            plan.merged,
            [
                entry("a", Executable, 1),
                entry("b", Tree, 8),
                entry("nested/x", Blob, 6),
                entry("nested/y", Blob, 9),
                entry("same", Symlink, 7),
            ]
        );
        Ok(())
    }

    #[test]
    fn reports_exact_conflicts_in_path_order_and_keeps_clean_entries() -> Result<(), MergeError> {
        let base = [
            entry("edit", Blob, 1),
            entry("left", Blob, 1),
            entry("mode", Blob, 1),
            entry("right", Blob, 1),
            entry("type", Blob, 1),
        ];
        let mut ours = [
            entry("type", Symlink, 2),
            entry("mode", Executable, 2),
            entry("left", Blob, 2),
            entry("edit", Blob, 2),
            entry("add", Tree, 2),
        ];
        let theirs = [
            entry("add", Tree, 3),
            entry("clean", Blob, 3),
            entry("edit", Blob, 3),
            entry("mode", Blob, 2),
            entry("right", Blob, 3),
            entry("type", Blob, 2),
        ];
        let plan = merge_trees(&base, &ours, &theirs)?;
        assert!(!plan.is_clean());
        assert_eq!(plan.merged, [entry("clean", Blob, 3)]);
        assert_eq!(
            plan.conflicts,
            [
                ("add", AddAdd),
                ("edit", BothModified),
                ("left", ModifyDelete),
                ("mode", ModeMismatch),
                ("right", DeleteModify),
                ("type", TypeMismatch),
            ]
            .map(|(path, kind)| Conflict {
                path: path.into(),
                kind
            })
        );
        ours.reverse();
        assert_eq!(merge_trees(&base, &ours, &theirs)?, plan);
        Ok(())
    }

    #[test]
    fn canonical_git_order_and_concurrent_additions() -> Result<(), MergeError> {
        let ours = [
            entry("d0", Blob, 1),
            entry("d", Tree, 2),
            entry("d.txt", Symlink, 3),
            entry("mode", Blob, 4),
            entry("type", Symlink, 5),
        ];
        let theirs = [
            entry("d", Tree, 2),
            entry("mode", Executable, 4),
            entry("type", Tree, 5),
        ];
        let plan = merge_trees(&[], &ours, &theirs)?;
        assert_eq!(
            plan.merged,
            [
                entry("d.txt", Symlink, 3),
                entry("d", Tree, 2),
                entry("d0", Blob, 1)
            ]
        );
        assert_eq!(
            plan.conflicts,
            [
                Conflict {
                    path: "mode".into(),
                    kind: ModeMismatch
                },
                Conflict {
                    path: "type".into(),
                    kind: TypeMismatch
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn collapses_directory_conflicts_but_allows_clean_replacements() -> Result<(), MergeError> {
        let base = [entry("dir/x", Blob, 1), entry("file", Blob, 1)];
        let ours = [entry("dir", Symlink, 2), entry("file/x", Blob, 2)];
        assert_eq!(merge_trees(&base, &ours, &base)?.merged, ours);
        let theirs = [
            entry("dir/x", Blob, 3),
            entry("dir/y", Blob, 3),
            entry("dir.txt", Blob, 3),
            entry("file", Blob, 3),
        ];
        let plan = merge_trees(&base, &ours, &theirs)?;
        assert_eq!(plan.merged, [entry("dir.txt", Blob, 3)]);
        assert_eq!(
            plan.conflicts,
            ["dir", "file"].map(|path| Conflict {
                path: path.into(),
                kind: TypeMismatch
            })
        );
        Ok(())
    }

    #[test]
    fn replay_preserves_upstream_and_uses_git_side_labels() -> Result<(), MergeError> {
        let parent = [entry("a", Blob, 1)];
        let commit = [entry("a", Blob, 2)];
        let onto = [entry("a", Blob, 1), entry("upstream", Tree, 3)];
        let first = rebase_trees(&parent, &commit, &onto)?;
        assert!(first.is_clean());
        assert_eq!(
            first.merged,
            [entry("a", Blob, 2), entry("upstream", Tree, 3)]
        );
        let next = rebase_trees(&commit, &[], &first.merged)?;
        assert!(next.is_clean());
        assert_eq!(next.merged, [entry("upstream", Tree, 3)]);
        assert_eq!(
            rebase_trees(&parent, &commit, &[])?.conflicts,
            [Conflict {
                path: "a".into(),
                kind: DeleteModify
            }]
        );
        Ok(())
    }

    #[test]
    fn rejects_noncanonical_paths_even_in_identical_inputs() {
        for path in [
            "",
            ".",
            "..",
            "/a",
            "a/",
            "a//b",
            "a/./b",
            "a/../b",
            "a/.GiT/x",
            "a\\b",
            "a\0b",
            "a\nb",
            "a\rb",
            "a\tb",
            "a\u{7f}",
            "a\u{85}",
            &"a".repeat(MAX_PATH_BYTES + 1),
            &vec!["a"; MAX_PATH_DEPTH + 1].join("/"),
        ] {
            let bad = [entry(path, Blob, 1)];
            assert_eq!(merge_trees(&bad, &bad, &bad), Err(MergeError::InvalidPath));
        }
    }

    #[test]
    fn rejects_duplicate_and_overlapping_paths_in_one_snapshot() {
        let duplicate = [entry("p", Blob, 1), entry("p", Symlink, 2)];
        assert_eq!(
            merge_trees(&[], &duplicate, &[]),
            Err(MergeError::DuplicatePath)
        );
        for mode in [Blob, Tree, Symlink] {
            let nested = [entry("p/q/r", Blob, 1), entry("p", mode, 2)];
            assert_eq!(
                merge_trees(&[], &[], &nested),
                Err(MergeError::PathDirectoryCollision)
            );
        }
    }

    #[test]
    fn caps_each_input_and_the_union_including_deleted_paths() -> Result<(), MergeError> {
        let mut full: Vec<_> = (0..MAX_ENTRIES)
            .map(|n| entry(&n.to_string(), Blob, 1))
            .collect();
        let extra = [entry("extra", Blob, 2)];
        assert_eq!(merge_trees(&full, &[], &[])?, MergePlan::default());
        assert_eq!(merge_trees(&full, &[], &extra), Err(MergeError::EntryLimit));
        full.extend(extra);
        assert_eq!(merge_trees(&[], &full, &[]), Err(MergeError::EntryLimit));
        Ok(())
    }
}
