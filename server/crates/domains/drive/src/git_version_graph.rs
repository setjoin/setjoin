//! In-memory planning for Git SHA-256 histories. Blob contents and persistence
//! stay with the caller. A ref update only compares and swaps this graph's tip.
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const MAX_COMMITS: usize = 65_536;
pub const MAX_BRANCHES: usize = 65_536;
pub const MAX_DEPTH: usize = 4_096;
pub const MAX_PARENTS: usize = 64;
pub const MAX_TREE_NODES: usize = 65_536;
pub const MAX_PATH_DEPTH: usize = 64;
pub const MAX_PATH_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphError {
    InvalidPath,
    DuplicatePath,
    PathDirectoryCollision,
    InvalidCommit,
    DuplicateParent,
    MissingCommit(Oid),
    Cycle(Oid),
    OidMismatch(Oid),
    InvalidBranch,
    RefMismatch { actual: Option<Oid> },
    NodeLimit,
    DepthLimit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Oid(pub [u8; 32]);

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

fn object_oid(kind: &str, data: &[u8]) -> Oid {
    let mut hash = Sha256::new();
    hash.update(format!("{kind} {}\0", data.len()));
    hash.update(data);
    Oid(hash.finalize().into())
}

pub fn blob_oid(content: &[u8]) -> Oid {
    object_oid("blob", content)
}

/// Regular files only. Directories are implicit and path components are
/// case-sensitive UTF-8. Every entry, including each directory, costs a node.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FileTree(BTreeMap<String, Entry>);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Entry {
    File(Oid),
    Directory(FileTree),
}

impl FileTree {
    pub fn from_files<S: AsRef<str>>(
        files: impl IntoIterator<Item = (S, Oid)>,
    ) -> Result<Self, GraphError> {
        let mut root = Self::default();
        let mut nodes = 0;
        for (path, blob) in files {
            let path = path.as_ref();
            if path.len() > MAX_PATH_BYTES || path.contains(['\0', '\\']) {
                return Err(GraphError::InvalidPath);
            }
            let mut dir = &mut root;
            let mut parts = path.split('/').enumerate().peekable();
            while let Some((level, name)) = parts.next() {
                if level >= MAX_PATH_DEPTH {
                    return Err(GraphError::DepthLimit);
                }
                if matches!(name, "" | "." | "..") || name.eq_ignore_ascii_case(".git") {
                    return Err(GraphError::InvalidPath);
                }
                if parts.peek().is_none() {
                    match dir.0.insert(name.to_owned(), Entry::File(blob)) {
                        Some(Entry::File(_)) => return Err(GraphError::DuplicatePath),
                        Some(Entry::Directory(_)) => {
                            return Err(GraphError::PathDirectoryCollision)
                        }
                        None => nodes += 1,
                    }
                    break;
                }
                let entry = dir.0.entry(name.to_owned()).or_insert_with(|| {
                    nodes += 1;
                    Entry::Directory(Self::default())
                });
                let Entry::Directory(child) = entry else {
                    return Err(GraphError::PathDirectoryCollision);
                };
                dir = child;
            }
            if nodes > MAX_TREE_NODES {
                return Err(GraphError::NodeLimit);
            }
        }
        Ok(root)
    }

    pub fn oid(&self) -> Oid {
        // Git compares directories with a virtual trailing slash. For example,
        // "docs.txt" precedes directory "docs", but follows file "docs".
        let mut entries: Vec<_> = self.0.iter().collect();
        entries.sort_by_cached_key(|(name, entry)| match entry {
            Entry::File(_) => name.to_string(),
            Entry::Directory(_) => format!("{name}/"),
        });
        let mut body = Vec::new();
        for (name, entry) in entries {
            let (mode, oid) = match entry {
                Entry::File(blob) => ("100644 ", *blob),
                Entry::Directory(tree) => ("40000 ", tree.oid()),
            };
            body.extend_from_slice(mode.as_bytes());
            body.extend_from_slice(name.as_bytes());
            body.push(0);
            body.extend_from_slice(&oid.0);
        }
        object_oid("tree", &body)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conflict {
    ModifyModify,
    DeleteModify,
    PathDirectory,
}

/// Only resolved paths appear in files. A directory conflict covers its subtree.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MergePlan {
    pub files: BTreeMap<String, Oid>,
    pub conflicts: BTreeMap<String, Conflict>,
}

pub fn merge_trees(
    base: &FileTree,
    ours: &FileTree,
    theirs: &FileTree,
) -> Result<MergePlan, GraphError> {
    let mut plan = MergePlan::default();
    let mut remaining = MAX_TREE_NODES;
    plan.merge_directory("", base, ours, theirs, &mut remaining)?;
    Ok(plan)
}

impl MergePlan {
    fn merge_directory(
        &mut self,
        prefix: &str,
        base: &FileTree,
        ours: &FileTree,
        theirs: &FileTree,
        remaining: &mut usize,
    ) -> Result<(), GraphError> {
        use Entry::{Directory, File};
        let names: BTreeSet<_> = base
            .0
            .keys()
            .chain(ours.0.keys())
            .chain(theirs.0.keys())
            .collect();
        let empty = FileTree::default();
        for name in names {
            *remaining = remaining.checked_sub(1).ok_or(GraphError::NodeLimit)?;
            let path = format!("{prefix}{name}");
            let [original, left, right] = [base, ours, theirs].map(|tree| tree.0.get(name));
            // Recurse even for directory deletion so unchanged children are
            // removed and only edited descendants get delete/modify conflicts.
            if !matches!(left, Some(File(_))) && !matches!(right, Some(File(_))) {
                let [base_dir, left, right] = [original, left, right].map(|entry| match entry {
                    Some(Directory(tree)) => tree,
                    _ => &empty,
                });
                self.merge_directory(&format!("{path}/"), base_dir, left, right, remaining)?;
                continue;
            }
            // If both sides removed a directory, a file at its old name
            // is an addition, independent of the deleted children.
            let original = match (original, left, right) {
                (Some(Directory(_)), None, _) | (Some(Directory(_)), _, None) => None,
                _ => original,
            };
            let resolved = if left == right || right == original {
                left
            } else if left == original {
                right
            } else {
                let conflict = match (left, right) {
                    (Some(Directory(_)), _) | (_, Some(Directory(_))) => Conflict::PathDirectory,
                    (None, _) | (_, None) => Conflict::DeleteModify,
                    _ => Conflict::ModifyModify,
                };
                self.conflicts.insert(path, conflict);
                continue;
            };
            match resolved {
                Some(File(blob)) => {
                    self.files.insert(path, *blob);
                }
                Some(Directory(tree)) => {
                    self.merge_directory(&format!("{path}/"), &empty, tree, tree, remaining)?;
                }
                None => {}
            }
        }
        Ok(())
    }
}

/// Both Git identities use the supplied author and UTC timestamp. Message
/// bytes are preserved verbatim, including any final newline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    pub tree: Oid,
    pub parents: Vec<Oid>,
    pub name: String,
    pub email: String,
    pub timestamp: u64,
    pub message: String,
}

impl Commit {
    pub fn oid(&self) -> Result<Oid, GraphError> {
        if self.parents.len() > MAX_PARENTS {
            return Err(GraphError::NodeLimit);
        }
        if self.parents.iter().collect::<BTreeSet<_>>().len() != self.parents.len() {
            return Err(GraphError::DuplicateParent);
        }
        if [&self.name, &self.email]
            .iter()
            .any(|s| s.trim().is_empty() || s.contains(['<', '>', '\r', '\n', '\0']))
            || self.message.contains('\0')
        {
            return Err(GraphError::InvalidCommit);
        }
        let mut body = format!("tree {}\n", self.tree);
        for parent in &self.parents {
            body.push_str(&format!("parent {parent}\n"));
        }
        let identity = format!("{} <{}> {} +0000", self.name, self.email, self.timestamp);
        body.push_str(&format!("author {identity}\ncommitter {identity}\n\n"));
        body.push_str(&self.message);
        Ok(object_oid("commit", body.as_bytes()))
    }
}

#[derive(Debug, Default)]
pub struct VersionGraph {
    // The generation is one plus the longest parent chain, roots start at 1.
    commits: BTreeMap<Oid, (Commit, usize)>,
    branches: BTreeMap<String, Oid>,
}

impl VersionGraph {
    /// Import an unordered snapshot, checking links before trusting claimed IDs.
    /// The explicit DFS stack keeps deep or cyclic input off the call stack.
    pub fn from_commits(mut pending: BTreeMap<Oid, Commit>) -> Result<Self, GraphError> {
        if pending.len() > MAX_COMMITS {
            return Err(GraphError::NodeLimit);
        }
        let mut graph = Self::default();
        let mut active = BTreeSet::new();
        while let Some((&tip, _)) = pending.first_key_value() {
            let mut stack = vec![(tip, false)];
            while let Some((oid, exiting)) = stack.pop() {
                if graph.commits.contains_key(&oid) {
                    continue;
                }
                if exiting {
                    active.remove(&oid);
                    let commit = pending.remove(&oid).ok_or(GraphError::MissingCommit(oid))?;
                    if graph.insert(commit)? != oid {
                        return Err(GraphError::OidMismatch(oid));
                    }
                    continue;
                }
                let commit = pending.get(&oid).ok_or(GraphError::MissingCommit(oid))?;
                if !active.insert(oid) {
                    return Err(GraphError::Cycle(oid));
                }
                if active.len() > MAX_DEPTH {
                    return Err(GraphError::DepthLimit);
                }
                if commit.parents.len() > MAX_PARENTS {
                    return Err(GraphError::NodeLimit);
                }
                stack.push((oid, true));
                stack.extend(commit.parents.iter().rev().map(|&parent| (parent, false)));
            }
        }
        Ok(graph)
    }

    pub fn commit(&self, oid: Oid) -> Result<&Commit, GraphError> {
        self.commits
            .get(&oid)
            .map(|(commit, _)| commit)
            .ok_or(GraphError::MissingCommit(oid))
    }

    /// Only existing, immutable parents can be linked, preserving acyclicity.
    pub fn insert(&mut self, commit: Commit) -> Result<Oid, GraphError> {
        let oid = commit.oid()?;
        if self.commits.contains_key(&oid) {
            return Ok(oid);
        }
        if self.commits.len() >= MAX_COMMITS {
            return Err(GraphError::NodeLimit);
        }
        let mut generation = 1;
        for parent in &commit.parents {
            let (_, depth) = self
                .commits
                .get(parent)
                .ok_or(GraphError::MissingCommit(*parent))?;
            generation = generation.max(depth + 1);
        }
        if generation > MAX_DEPTH {
            return Err(GraphError::DepthLimit);
        }
        self.commits.insert(oid, (commit, generation));
        Ok(oid)
    }

    pub fn branch(&self, name: &str) -> Option<Oid> {
        self.branches.get(name).copied()
    }

    /// Short branch names only. None requires an absent ref. A successful
    /// comparison permits a non-fast-forward move, including a planned rebase.
    pub fn update_branch(
        &mut self,
        name: &str,
        expected_oid: Option<Oid>,
        new_oid: Oid,
    ) -> Result<(), GraphError> {
        if name.len() > MAX_PATH_BYTES
            || matches!(name, "HEAD" | "@")
            || name.starts_with('-')
            || name.starts_with("refs/")
            || name.ends_with('.')
            || name.contains("..")
            || name.contains("@{")
            || name.contains([' ', '~', '^', ':', '?', '*', '[', '\\'])
            || name.chars().any(char::is_control)
            || name
                .split('/')
                .any(|part| part.is_empty() || part.starts_with('.') || part.ends_with(".lock"))
        {
            return Err(GraphError::InvalidBranch);
        }
        let actual = self.branch(name);
        if actual != expected_oid {
            return Err(GraphError::RefMismatch { actual });
        }
        self.commit(new_oid)?;
        if actual.is_none() {
            if self.branches.len() >= MAX_BRANCHES {
                return Err(GraphError::NodeLimit);
            }
            // A Git ref cannot also be a directory containing another ref.
            let prefix = format!("{name}/");
            let has_child = self
                .branches
                .range(prefix.clone()..)
                .next()
                .is_some_and(|(key, _)| key.starts_with(&prefix));
            let has_parent = name.match_indices('/').any(|(end, _)| {
                name.get(..end)
                    .is_some_and(|parent| self.branches.contains_key(parent))
            });
            if has_child || has_parent {
                return Err(GraphError::InvalidBranch);
            }
        }
        self.branches.insert(name.to_owned(), new_oid);
        Ok(())
    }

    fn ancestors(&self, tip: Oid) -> Result<BTreeSet<Oid>, GraphError> {
        let mut seen = BTreeSet::new();
        let mut stack = vec![tip];
        while let Some(oid) = stack.pop() {
            if seen.insert(oid) {
                stack.extend(&self.commit(oid)?.parents);
            }
        }
        Ok(seen)
    }

    /// All lowest common ancestors, ordered by OID. Unrelated histories have
    /// none, and criss-cross merges can have more than one.
    pub fn merge_bases(&self, left: Oid, right: Oid) -> Result<Vec<Oid>, GraphError> {
        let left = self.ancestors(left)?;
        let right = self.ancestors(right)?;
        let common: BTreeSet<_> = left.intersection(&right).copied().collect();
        let mut bases = common.clone();
        // The common set is ancestor-closed. Every non-lowest member is a
        // direct parent of another common member, even with shortcut edges.
        for oid in common {
            for parent in &self.commit(oid)?.parents {
                bases.remove(parent);
            }
        }
        Ok(bases.into_iter().collect())
    }

    /// Deterministic single LCA for callers that accept a tie broken by OID.
    pub fn lca(&self, left: Oid, right: Oid) -> Result<Option<Oid>, GraphError> {
        Ok(self.merge_bases(left, right)?.into_iter().next())
    }

    /// Like a flattening rebase, replay non-merge commits reachable from head
    /// but not onto, parents first. This never moves a ref or rewrites a commit.
    pub fn rebase_plan(&self, head: Oid, onto: Oid) -> Result<Vec<Oid>, GraphError> {
        let head = self.ancestors(head)?;
        let onto = self.ancestors(onto)?;
        let mut replay = Vec::new();
        for &oid in head.difference(&onto) {
            let (commit, generation) = self
                .commits
                .get(&oid)
                .ok_or(GraphError::MissingCommit(oid))?;
            if commit.parents.len() <= 1 {
                replay.push((*generation, oid));
            }
        }
        replay.sort_unstable();
        Ok(replay.into_iter().map(|(_, oid)| oid).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn commit(message: &str, parents: &[Oid]) -> Commit {
        Commit {
            tree: FileTree::default().oid(),
            parents: parents.to_vec(),
            name: "Drive".into(),
            email: "drive@example.invalid".into(),
            timestamp: 0,
            message: message.into(),
        }
    }

    #[test]
    fn matches_git_sha256_objects() -> Result<(), GraphError> {
        // Git hash-object and mktree in an --object-format=sha256 repository.
        let blob = blob_oid(b"hello\n");
        assert_eq!(
            blob.to_string(),
            "2cf8d83d9ee29543b34a87727421fdecb7e3f3a183d337639025de576db9ebb4"
        );
        let tree = FileTree::from_files([("docs/note", blob), ("docs.txt", blob)])?;
        assert_eq!(
            tree.oid().to_string(),
            "6a272f933ec610f388be53ffde97a88b4e3c027c8cf94a4663b55ad5853641e2"
        );
        assert_eq!(
            tree,
            FileTree::from_files([("docs.txt", blob), ("docs/note", blob)])?
        );
        let root = Commit {
            tree: tree.oid(),
            ..commit("initial\n", &[])
        };
        assert_eq!(
            root.oid()?.to_string(),
            "f284e3af1ccaa9b1613cf329923f727556ef9c670d265e14712eb1398e364601"
        );
        Ok(())
    }

    #[test]
    fn import_checks_cycles_links_and_identity() -> Result<(), GraphError> {
        let a = Oid([1; 32]);
        let b = Oid([2; 32]);
        let cycle = BTreeMap::from([(a, commit("a", &[b])), (b, commit("b", &[a]))]);
        assert!(matches!(VersionGraph::from_commits(cycle), Err(GraphError::Cycle(id)) if id == a));
        let fake = BTreeMap::from([(a, commit("a", &[]))]);
        assert!(
            matches!(VersionGraph::from_commits(fake), Err(GraphError::OidMismatch(id)) if id == a)
        );
        let mut graph = VersionGraph::default();
        assert_eq!(
            graph.insert(commit("orphan", &[a])),
            Err(GraphError::MissingCommit(a))
        );
        assert_eq!(
            graph.insert(commit("duplicate", &[a, a])),
            Err(GraphError::DuplicateParent)
        );
        let mut injected = commit("message", &[]);
        injected.name.push_str("\nparent extra");
        assert_eq!(graph.insert(injected), Err(GraphError::InvalidCommit));
        assert!(graph.commits.is_empty());

        let root = commit("root", &[]);
        let root_id = root.oid()?;
        let child = commit("child", &[root_id]);
        let id = child.oid()?;
        let mut loaded =
            VersionGraph::from_commits(BTreeMap::from([(id, child.clone()), (root_id, root)]))?;
        assert_eq!(loaded.insert(child)?, id);
        assert_eq!(loaded.lca(root_id, id)?, Some(root_id));
        Ok(())
    }

    #[test]
    fn branch_cas_preserves_tip_on_failure() -> Result<(), GraphError> {
        let mut graph = VersionGraph::default();
        let a = graph.insert(commit("a", &[]))?;
        let b = graph.insert(commit("b", &[a]))?;
        let missing = Oid([9; 32]);
        graph.update_branch("main", None, a)?;
        graph.update_branch("topic/v2", None, a)?;
        graph.update_branch("main", Some(a), b)?;
        for expected in [None, Some(a)] {
            assert_eq!(
                graph.update_branch("main", expected, a),
                Err(GraphError::RefMismatch { actual: Some(b) })
            );
        }
        assert_eq!(
            graph.update_branch("main", Some(b), missing),
            Err(GraphError::MissingCommit(missing))
        );
        for name in [
            "", "bad..ref", "bad//ref", "bad.lock", "x@{0}", "HEAD", "topic", "main/sub",
        ] {
            assert_eq!(
                graph.update_branch(name, None, b),
                Err(GraphError::InvalidBranch)
            );
        }
        assert_eq!(graph.branch("main"), Some(b));
        assert_eq!(graph.branch("topic/v2"), Some(a));
        graph.update_branch("main", Some(b), a)?;
        assert_eq!(graph.branch("main"), Some(a));
        Ok(())
    }

    #[test]
    fn merge_bases_handle_shortcuts_and_criss_cross() -> Result<(), GraphError> {
        let mut graph = VersionGraph::default();
        let root = graph.insert(commit("root", &[]))?;
        let shared = graph.insert(commit("shared", &[root]))?;
        let a = graph.insert(commit("a", &[shared]))?;
        let b = graph.insert(commit("b", &[shared]))?;
        let left = graph.insert(commit("left", &[root, a]))?;
        let right = graph.insert(commit("right", &[root, b]))?;
        assert_eq!(graph.lca(left, right)?, Some(shared));
        let ab = graph.insert(commit("merge", &[a, b]))?;
        let ba = graph.insert(commit("merge", &[b, a]))?;
        assert_ne!(ab, ba);
        assert_eq!(graph.merge_bases(ab, ba)?, [a.min(b), a.max(b)]);
        assert_eq!(graph.lca(ba, ab)?, Some(a.min(b)));
        assert_eq!(graph.lca(a, a)?, Some(a));
        let other = graph.insert(commit("other", &[]))?;
        assert_eq!(graph.lca(other, ab)?, None);
        Ok(())
    }

    #[test]
    fn rebase_flattens_both_sides_excluding_upstream_history() -> Result<(), GraphError> {
        let mut graph = VersionGraph::default();
        let root = graph.insert(commit("root", &[]))?;
        let a = graph.insert(commit("a", &[root]))?;
        let b = graph.insert(commit("b", &[root]))?;
        let c = graph.insert(commit("c", &[b]))?;
        let merged = graph.insert(commit("merge", &[a, c]))?;
        let tip = graph.insert(commit("tip", &[merged]))?;
        let onto = graph.insert(commit("onto", &[b]))?;
        assert_eq!(graph.rebase_plan(tip, onto)?, [a, c, tip]);
        assert_eq!(graph.rebase_plan(tip, root)?, [a.min(b), a.max(b), c, tip]);
        assert!(graph.rebase_plan(a, tip)?.is_empty());
        Ok(())
    }

    #[test]
    fn resolves_equal_edits_deletions_and_one_sided_changes() -> Result<(), GraphError> {
        let a = blob_oid(b"one");
        let b = blob_oid(b"two");
        let base = FileTree::from_files([("drop", a), ("keep", a), ("docs/x", a), ("same", a)])?;
        let ours = FileTree::from_files([("keep", a), ("docs/x", b), ("same", b)])?;
        let theirs = FileTree::from_files([
            ("drop", a),
            ("keep", a),
            ("docs/x", a),
            ("docs/y", b),
            ("same", b),
        ])?;
        let plan = merge_trees(&base, &ours, &theirs)?;
        assert!(plan.conflicts.is_empty());
        assert_eq!(
            plan.files,
            BTreeMap::from([
                ("keep".into(), a),
                ("docs/x".into(), b),
                ("docs/y".into(), b),
                ("same".into(), b)
            ])
        );
        Ok(())
    }

    #[test]
    fn one_sided_directory_replacements_are_clean() -> Result<(), GraphError> {
        let a = blob_oid(b"a");
        let base = FileTree::from_files([("file", a), ("dir/x", a), ("removed/x", a)])?;
        let ours = FileTree::from_files([("file/x", a), ("dir", a), ("removed", a)])?;
        let theirs = FileTree::from_files([("file", a), ("dir/x", a)])?;
        let plan = merge_trees(&base, &ours, &theirs)?;
        assert!(plan.conflicts.is_empty());
        assert_eq!(FileTree::from_files(plan.files)?, ours);
        Ok(())
    }

    #[test]
    fn conflicting_paths_are_not_auto_resolved() -> Result<(), GraphError> {
        let a = blob_oid(b"one");
        let b = blob_oid(b"two");
        let c = blob_oid(b"three");
        let base = FileTree::from_files([
            ("edit", a),
            ("dir/gone", a),
            ("dir/changed", a),
            ("replace", a),
        ])?;
        let ours = FileTree::from_files([("edit", b), ("new", a), ("replace", b), ("added", b)])?;
        let theirs = FileTree::from_files([
            ("edit", c),
            ("dir/gone", a),
            ("dir/changed", b),
            ("new/sub/file", b),
            ("replace/file", a),
            ("added", c),
        ])?;
        let plan = merge_trees(&base, &ours, &theirs)?;
        assert_eq!(plan, merge_trees(&base, &theirs, &ours)?);
        assert!(plan.files.is_empty());
        assert_eq!(
            plan.conflicts,
            BTreeMap::from([
                ("added".into(), Conflict::ModifyModify),
                ("edit".into(), Conflict::ModifyModify),
                ("dir/changed".into(), Conflict::DeleteModify),
                ("new".into(), Conflict::PathDirectory),
                ("replace".into(), Conflict::PathDirectory),
            ])
        );
        Ok(())
    }

    #[test]
    fn rejects_malformed_trees_and_excessive_depth() {
        let a = blob_oid(b"a");
        for bad in [
            "",
            "a/",
            "/a",
            "a//b",
            ".git/config",
            "../a",
            "a\\b",
            "a\0b",
        ] {
            assert_eq!(
                FileTree::from_files([(bad, a)]),
                Err(GraphError::InvalidPath)
            );
        }
        assert_eq!(
            FileTree::from_files([("x", a), ("x", a)]),
            Err(GraphError::DuplicatePath)
        );
        for paths in [[("x", a), ("x/y", a)], [("x/y", a), ("x", a)]] {
            assert_eq!(
                FileTree::from_files(paths),
                Err(GraphError::PathDirectoryCollision)
            );
        }
        let deep = "dir/".repeat(MAX_PATH_DEPTH) + "x";
        assert_eq!(
            FileTree::from_files([(deep, a)]),
            Err(GraphError::DepthLimit)
        );
        let wide = (0..=MAX_TREE_NODES).map(|i| (i.to_string(), a));
        assert_eq!(FileTree::from_files(wide), Err(GraphError::NodeLimit));
    }

    #[test]
    fn longest_parent_chain_is_bounded_even_with_shortcuts() -> Result<(), GraphError> {
        let mut graph = VersionGraph::default();
        let root = graph.insert(commit("root", &[]))?;
        let mut tip = root;
        for _ in 1..MAX_DEPTH {
            tip = graph.insert(commit("next", &[tip]))?;
        }
        assert_eq!(
            graph.insert(commit("too deep", &[root, tip])),
            Err(GraphError::DepthLimit)
        );
        assert_eq!(graph.lca(root, tip)?, Some(root));
        assert_eq!(
            graph.insert(commit("too wide", &[tip; MAX_PARENTS + 1])),
            Err(GraphError::NodeLimit)
        );
        Ok(())
    }
}
