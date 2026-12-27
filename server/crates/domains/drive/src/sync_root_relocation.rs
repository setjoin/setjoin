//! F09 in-memory planning for one authenticated profile. The host supplies
//! verified targets, ancestry, receipts and fresh filesystem observations.
//! Recheck grants and apply local moves exclusively in the host. This module
//! performs no I/O and has no remote mutation or deletion operations.
#![forbid(unsafe_code)]

use std::collections::{btree_map::Entry, BTreeMap, BTreeSet};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    InvalidIdentity,
    WrongScope,
    DuplicateRoot,
    UnknownRoot,
    DuplicateShortcut,
    InvalidCheckpoint,
    InvalidPath,
    Overlap,
    Conflict,
    RollbackRequired,
    InvalidRollback,
    StalePreview,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct NodeKey {
    pub tenant_id: i64,
    pub space_id: i64,
    pub node_id: i64,
}

impl NodeKey {
    fn validate(self) -> Result<(), PlanError> {
        if self.tenant_id <= 0 || self.space_id <= 0 || self.node_id <= 0 {
            return Err(PlanError::InvalidIdentity);
        }
        Ok(())
    }

    fn check_child(self, child: Self) -> Result<(), PlanError> {
        child.validate()?;
        if self.tenant_id != child.tenant_id || self.space_id != child.space_id || self == child {
            return Err(PlanError::WrongScope);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    ReadOnly,
    ReadWrite,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Target {
    pub key: NodeKey,
    /// Presentation only. Never used as a lookup key or directory name.
    pub display_name: String,
    pub access: Access,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Shortcut {
    pub root: NodeKey,
    pub display_name: String,
    pub target: Target,
    /// The target grant is preserved separately from the containing root's cap.
    pub effective_access: Access,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Content {
    pub sha256: [u8; 32],
    pub size: u64,
}

/// A server-confirmed receipt. An absent entry differs from a completed
/// zero-byte file.
#[derive(Debug, PartialEq, Eq)]
pub struct UploadCheckpoint {
    pub content: Content,
    pub confirmed_bytes: u64,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ResumeCursors {
    pub change_seq: u64,
    pub access_invalidations: Option<String>,
    pub uploads: BTreeMap<NodeKey, UploadCheckpoint>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UploadPlan {
    Excluded,
    Shortcut,
    ReadOnly,
    Current,
    Transfer { offset: u64 },
}

/// Clear and KnownFolder require a host-resolved, confined destination with
/// no competing provider, alias, unresolved link, marker or file conflict.
/// Report any uncertainty, including a source conflict, as Conflict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderState {
    Clear,
    KnownFolder,
    Conflict,
}

#[derive(Clone, Copy, Debug)]
pub struct Location<'a> {
    /// Canonical absolute path with forward slashes, including on Windows.
    pub path: &'a str,
    pub state: FolderState,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RollbackPlan {
    pub from: String,
    pub to: String,
}

/// Only a successful dry run can construct a preview. The revision prevents
/// replay after a move away and back, even across identical profiles.
#[derive(Debug)]
pub struct RelocationPreview {
    root: NodeKey,
    from: String,
    to: String,
    rollback: Option<RollbackPlan>,
    revision: Arc<()>,
}

impl RelocationPreview {
    pub fn paths(&self) -> (&str, &str) {
        (&self.from, &self.to)
    }

    pub fn rollback(&self) -> Option<&RollbackPlan> {
        self.rollback.as_ref()
    }
}

#[derive(Debug)]
pub struct SyncRoot {
    pub target: Target,
    pub path: String,
    pub cursors: ResumeCursors,
    pub rollback: Option<RollbackPlan>,
    excluded: BTreeSet<NodeKey>,
    revision: Arc<()>,
}

impl SyncRoot {
    /// Supply the complete verified chain below this root, ending at the
    /// item itself. Walk the shortcut node only, never its target implicitly.
    pub fn is_excluded(&self, descendants: &[NodeKey]) -> Result<bool, PlanError> {
        let mut excluded = false;
        for &node in descendants {
            self.target.key.check_child(node)?;
            excluded |= self.excluded.contains(&node);
        }
        Ok(excluded)
    }

    fn switch_to(&mut self, path: String, rollback: Option<RollbackPlan>) {
        self.path = path;
        self.rollback = rollback;
        self.revision = Arc::new(());
    }
}

#[derive(Default)]
pub struct SyncPlanner {
    roots: BTreeMap<NodeKey, SyncRoot>,
    shortcuts: BTreeMap<NodeKey, Shortcut>,
}

impl SyncPlanner {
    pub fn root(&self, key: NodeKey) -> Result<&SyncRoot, PlanError> {
        self.roots.get(&key).ok_or(PlanError::UnknownRoot)
    }

    pub fn select(
        &mut self,
        target: Target,
        location: Location<'_>,
        cursors: ResumeCursors,
    ) -> Result<(), PlanError> {
        target.key.validate()?;
        if self.roots.contains_key(&target.key) {
            return Err(PlanError::DuplicateRoot);
        }
        for (&node, checkpoint) in &cursors.uploads {
            target.key.check_child(node)?;
            if checkpoint.confirmed_bytes > checkpoint.content.size {
                return Err(PlanError::InvalidCheckpoint);
            }
        }
        self.check_location(location, None)?;
        if location.state == FolderState::KnownFolder {
            return Err(PlanError::RollbackRequired);
        }
        self.roots.insert(
            target.key,
            SyncRoot {
                target,
                path: location.path.to_owned(),
                cursors,
                rollback: None,
                excluded: BTreeSet::new(),
                revision: Arc::new(()),
            },
        );
        Ok(())
    }

    /// The shortcut and its target have independent identities. A share may
    /// point into another space, but cannot import another tenant's grant.
    pub fn bind_shortcut(
        &mut self,
        root: NodeKey,
        shortcut: NodeKey,
        display_name: String,
        target: Target,
    ) -> Result<(), PlanError> {
        let parent = self.roots.get_mut(&root).ok_or(PlanError::UnknownRoot)?;
        root.check_child(shortcut)?;
        target.key.validate()?;
        if root.tenant_id != target.key.tenant_id || shortcut == target.key {
            return Err(PlanError::WrongScope);
        }
        let Entry::Vacant(slot) = self.shortcuts.entry(shortcut) else {
            return Err(PlanError::DuplicateShortcut);
        };
        slot.insert(Shortcut {
            root,
            display_name,
            effective_access: match parent.target.access {
                Access::ReadOnly => Access::ReadOnly,
                Access::ReadWrite => target.access,
            },
            target,
        });
        parent.revision = Arc::new(());
        Ok(())
    }

    pub fn shortcut(&self, shortcut: NodeKey) -> Option<&Shortcut> {
        self.shortcuts.get(&shortcut)
    }

    /// Use the complete chain described by SyncRoot::is_excluded. Never
    /// follow a shortcut with the containing space's upload permissions.
    pub fn plan_upload(
        &self,
        root: NodeKey,
        descendants: &[NodeKey],
        content: Content,
    ) -> Result<UploadPlan, PlanError> {
        let root = self.root(root)?;
        let file = descendants.last().ok_or(PlanError::InvalidIdentity)?;
        if root.is_excluded(descendants)? {
            return Ok(UploadPlan::Excluded);
        }
        if descendants
            .iter()
            .any(|key| self.shortcuts.contains_key(key))
        {
            return Ok(UploadPlan::Shortcut);
        }
        if root.target.access == Access::ReadOnly {
            return Ok(UploadPlan::ReadOnly);
        }
        let checkpoint = root
            .cursors
            .uploads
            .get(file)
            .filter(|p| p.content == content);
        Ok(match checkpoint {
            Some(saved) if saved.confirmed_bytes == content.size => UploadPlan::Current,
            Some(saved) => UploadPlan::Transfer {
                offset: saved.confirmed_bytes,
            },
            None => UploadPlan::Transfer { offset: 0 },
        })
    }

    /// A local filter change only. Retain the subtree's bindings and receipts.
    pub fn set_excluded(
        &mut self,
        root: NodeKey,
        subtree: NodeKey,
        excluded: bool,
    ) -> Result<(), PlanError> {
        let selected = self.roots.get_mut(&root).ok_or(PlanError::UnknownRoot)?;
        root.check_child(subtree)?;
        let changed = if excluded {
            selected.excluded.insert(subtree)
        } else {
            selected.excluded.remove(&subtree)
        };
        if changed {
            selected.revision = Arc::new(());
        }
        Ok(())
    }

    /// Known-folder redirection requires the caller's explicit, exact inverse
    /// move. An active redirection must be rolled back before moving again.
    pub fn dry_run(
        &self,
        key: NodeKey,
        destination: Location<'_>,
        rollback: Option<RollbackPlan>,
    ) -> Result<RelocationPreview, PlanError> {
        let root = self.root(key)?;
        if root.rollback.is_some() {
            return Err(PlanError::RollbackRequired);
        }
        self.check_location(destination, None)?;
        match (&rollback, destination.state) {
            (None, FolderState::KnownFolder) => return Err(PlanError::RollbackRequired),
            (Some(plan), FolderState::KnownFolder)
                if plan.from == destination.path && plan.to == root.path => {}
            (Some(_), _) => return Err(PlanError::InvalidRollback),
            (None, _) => {}
        }
        Ok(RelocationPreview {
            root: key,
            from: root.path.clone(),
            to: destination.path.to_owned(),
            rollback,
            revision: Arc::clone(&root.revision),
        })
    }

    /// Recheck the live destination and all reservations before publishing
    /// any change to the in-memory plan. A failed confirmation consumes it.
    pub fn confirm(
        &mut self,
        preview: RelocationPreview,
        live: Location<'_>,
    ) -> Result<(), PlanError> {
        if !Arc::ptr_eq(&self.root(preview.root)?.revision, &preview.revision)
            || live.path != preview.to
        {
            return Err(PlanError::StalePreview);
        }
        self.check_location(live, None)?;
        if (live.state == FolderState::KnownFolder) != preview.rollback.is_some() {
            return Err(PlanError::StalePreview);
        }
        self.roots
            .get_mut(&preview.root)
            .ok_or(PlanError::UnknownRoot)?
            .switch_to(preview.to, preview.rollback);
        Ok(())
    }

    pub fn rollback(&mut self, key: NodeKey, live: Location<'_>) -> Result<(), PlanError> {
        let plan = self
            .root(key)?
            .rollback
            .as_ref()
            .ok_or(PlanError::InvalidRollback)?;
        if live.path != plan.to || live.state == FolderState::KnownFolder {
            return Err(PlanError::InvalidRollback);
        }
        self.check_location(live, Some(key))?;
        self.roots
            .get_mut(&key)
            .ok_or(PlanError::UnknownRoot)?
            .switch_to(live.path.to_owned(), None);
        Ok(())
    }

    fn check_location(
        &self,
        location: Location<'_>,
        undoing: Option<NodeKey>,
    ) -> Result<(), PlanError> {
        if location.state == FolderState::Conflict {
            return Err(PlanError::Conflict);
        }
        validate_path(location.path)?;
        let path = location.path.to_lowercase();
        for (&key, root) in &self.roots {
            let reserved = root
                .rollback
                .iter()
                .filter(|_| undoing != Some(key))
                .map(|p| &p.to);
            for other in std::iter::once(&root.path).chain(reserved) {
                let other = other.to_lowercase();
                if within(&path, &other) || within(&other, &path) {
                    return Err(PlanError::Overlap);
                }
            }
        }
        Ok(())
    }
}

fn within(path: &str, parent: &str) -> bool {
    path == parent
        || path
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn validate_path(path: &str) -> Result<(), PlanError> {
    let relative = match path.split_once('/') {
        Some(("", rest)) => rest,
        Some((drive, rest)) if matches!(drive.as_bytes(), [letter, b':'] if letter.is_ascii_alphabetic()) => {
            rest
        }
        _ => return Err(PlanError::InvalidPath),
    };
    for part in relative.split('/') {
        let stem = part.split_once('.').map_or(part, |(name, _)| name);
        let device = stem.trim_end().to_ascii_uppercase();
        if part.is_empty()
            || part.trim() != part
            || part.ends_with('.')
            || part.contains(['\\', ':', '*', '?', '"', '<', '>', '|'])
            || part.chars().any(char::is_control)
            || matches!(
                device.as_str(),
                "CON" | "AUX" | "PRN" | "NUL" | "CONIN$" | "CONOUT$"
            )
            || device
                .strip_prefix("COM")
                .or_else(|| device.strip_prefix("LPT"))
                .is_some_and(|n| {
                    matches!(n, "¹" | "²" | "³")
                        || (n.len() == 1 && n.bytes().all(|b| b.is_ascii_digit()))
                })
        {
            return Err(PlanError::InvalidPath);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Access::{ReadOnly, ReadWrite};
    use FolderState::{Clear, Conflict, KnownFolder};

    const ROOT: NodeKey = node(1, 2, 3);
    const OTHER: NodeKey = node(1, 4, 3);
    const FOLDER: NodeKey = node(1, 2, 4);
    const FILE: NodeKey = node(1, 2, 5);
    const DATA: Content = Content {
        sha256: [9; 32],
        size: 12,
    };

    const fn node(tenant_id: i64, space_id: i64, node_id: i64) -> NodeKey {
        NodeKey {
            tenant_id,
            space_id,
            node_id,
        }
    }

    fn target(key: NodeKey, access: Access) -> Target {
        Target {
            key,
            display_name: "Team".into(),
            access,
        }
    }

    fn location(path: &str, state: FolderState) -> Location<'_> {
        Location { path, state }
    }

    fn cursors(confirmed_bytes: u64) -> ResumeCursors {
        ResumeCursors {
            change_seq: 42,
            access_invalidations: Some("resume-7".into()),
            uploads: BTreeMap::from([(
                FILE,
                UploadCheckpoint {
                    content: DATA,
                    confirmed_bytes,
                },
            )]),
        }
    }

    fn selected(confirmed: u64) -> Result<SyncPlanner, PlanError> {
        let mut planner = SyncPlanner::default();
        planner.select(
            target(ROOT, ReadWrite),
            location("/sync/team", Clear),
            cursors(confirmed),
        )?;
        Ok(planner)
    }

    fn inverse() -> RollbackPlan {
        RollbackPlan {
            from: "/Documents".into(),
            to: "/sync/team".into(),
        }
    }

    #[test]
    fn same_labels_and_repeated_ids_do_not_merge_roots_or_shortcuts() -> Result<(), PlanError> {
        let mut planner = selected(0)?;
        let foreign = node(9, 2, 3);
        for (key, path) in [(OTHER, "/sync/team2"), (foreign, "/b"), (FOLDER, "/c")] {
            planner.select(
                target(key, ReadOnly),
                location(path, Clear),
                ResumeCursors::default(),
            )?;
            assert_eq!(planner.root(key)?.path, path);
            assert_eq!(planner.root(key)?.target.display_name, "Team");
        }
        assert_eq!(
            planner.select(
                target(ROOT, ReadOnly),
                location("/new", Clear),
                ResumeCursors::default()
            ),
            Err(PlanError::DuplicateRoot)
        );
        assert_eq!(planner.root(ROOT)?.target.access, ReadWrite);
        let a = node(1, 2, 7);
        let b = node(1, 4, 7);
        let c = node(1, 2, 8);
        planner.bind_shortcut(ROOT, a, "Reports".into(), target(OTHER, ReadOnly))?;
        planner.bind_shortcut(OTHER, b, "Reports".into(), target(ROOT, ReadWrite))?;
        planner.bind_shortcut(ROOT, c, "Reports".into(), target(FOLDER, ReadOnly))?;
        assert_eq!(
            planner.bind_shortcut(ROOT, a, "Renamed".into(), target(ROOT, ReadWrite)),
            Err(PlanError::DuplicateShortcut)
        );
        for (alias, expected) in [
            (a, target(OTHER, ReadOnly)),
            (b, target(ROOT, ReadWrite)),
            (c, target(FOLDER, ReadOnly)),
        ] {
            let bound = planner.shortcut(alias).ok_or(PlanError::InvalidIdentity)?;
            assert_eq!(bound.target, expected);
            assert_eq!(bound.effective_access, ReadOnly);
        }
        assert_eq!(
            planner.plan_upload(ROOT, &[a, FILE], DATA)?,
            UploadPlan::Shortcut
        );
        assert_eq!(
            planner.plan_upload(OTHER, &[node(1, 4, 5)], DATA)?,
            UploadPlan::ReadOnly
        );
        assert_eq!(
            planner.bind_shortcut(ROOT, FILE, "Reports".into(), target(foreign, ReadWrite)),
            Err(PlanError::WrongScope)
        );
        assert!(planner.shortcut(FILE).is_none());
        Ok(())
    }

    #[test]
    fn exclusion_only_filters_this_subtree_and_keeps_progress() -> Result<(), PlanError> {
        let mut planner = selected(5)?;
        let chain = [FOLDER, FILE];
        planner.set_excluded(ROOT, FOLDER, true)?;
        assert!(planner.root(ROOT)?.is_excluded(&[FOLDER])?);
        assert_eq!(
            planner.plan_upload(ROOT, &chain, DATA)?,
            UploadPlan::Excluded
        );
        assert_eq!(
            planner.plan_upload(ROOT, &[node(1, 2, 40)], DATA)?,
            UploadPlan::Transfer { offset: 0 }
        );
        assert_eq!(
            planner.set_excluded(ROOT, OTHER, true),
            Err(PlanError::WrongScope)
        );
        assert_eq!(
            planner.plan_upload(ROOT, &[FOLDER, OTHER], DATA),
            Err(PlanError::WrongScope)
        );

        let dest = location("/moved", Clear);
        let preview = planner.dry_run(ROOT, dest, None)?;
        planner.confirm(preview, dest)?;
        assert_eq!(
            planner.plan_upload(ROOT, &chain, DATA)?,
            UploadPlan::Excluded
        );
        planner.set_excluded(ROOT, FOLDER, false)?;
        assert_eq!(planner.root(ROOT)?.cursors, cursors(5));
        assert_eq!(
            planner.plan_upload(ROOT, &chain, DATA)?,
            UploadPlan::Transfer { offset: 5 }
        );
        Ok(())
    }

    #[test]
    fn relocation_skips_completed_content_and_restarts_edits() -> Result<(), PlanError> {
        let mut planner = selected(DATA.size)?;
        let dest = location("D:/Mirror", Clear);
        let preview = planner.dry_run(ROOT, dest, None)?;
        assert_eq!(preview.paths(), ("/sync/team", dest.path));
        assert_eq!(planner.root(ROOT)?.path, "/sync/team");
        planner.confirm(preview, dest)?;
        assert_eq!(planner.root(ROOT)?.path, dest.path);
        assert_eq!(planner.root(ROOT)?.cursors, cursors(DATA.size));
        assert_eq!(
            planner.plan_upload(ROOT, &[FILE], DATA)?,
            UploadPlan::Current
        );
        let edited = Content {
            sha256: [8; 32],
            ..DATA
        };
        assert_eq!(
            planner.plan_upload(ROOT, &[FILE], edited)?,
            UploadPlan::Transfer { offset: 0 }
        );
        Ok(())
    }

    #[test]
    fn zero_length_upload_needs_a_receipt_even_after_a_move() -> Result<(), PlanError> {
        let mut planner = SyncPlanner::default();
        let mut saved = cursors(0);
        let empty = Content { size: 0, ..DATA };
        saved.uploads.insert(
            FILE,
            UploadCheckpoint {
                content: empty,
                confirmed_bytes: 0,
            },
        );
        planner.select(target(ROOT, ReadWrite), location("/a", Clear), saved)?;
        let dest = location("/b", Clear);
        let preview = planner.dry_run(ROOT, dest, None)?;
        planner.confirm(preview, dest)?;
        assert_eq!(
            planner.plan_upload(ROOT, &[FILE], empty)?,
            UploadPlan::Current
        );
        assert_eq!(
            planner.plan_upload(ROOT, &[node(1, 2, 6)], empty)?,
            UploadPlan::Transfer { offset: 0 }
        );
        Ok(())
    }

    #[test]
    fn selection_changes_require_a_fresh_preview_and_bindings_survive() -> Result<(), PlanError> {
        let mut planner = selected(4)?;
        let dest = location("/Documents", KnownFolder);
        let stale = planner.dry_run(ROOT, dest, Some(inverse()))?;
        let alias = node(1, 2, 9);
        planner.bind_shortcut(ROOT, alias, "Reports".into(), target(OTHER, ReadWrite))?;
        assert_eq!(planner.confirm(stale, dest), Err(PlanError::StalePreview));
        let stale = planner.dry_run(ROOT, dest, Some(inverse()))?;
        planner.set_excluded(ROOT, FOLDER, true)?;
        assert_eq!(planner.confirm(stale, dest), Err(PlanError::StalePreview));

        let preview = planner.dry_run(ROOT, dest, Some(inverse()))?;
        planner.set_excluded(ROOT, FOLDER, true)?;
        planner.confirm(preview, dest)?;
        let binding = planner.shortcut(alias).ok_or(PlanError::InvalidIdentity)?;
        assert_eq!(binding.target.key, OTHER);
        assert_eq!(binding.effective_access, ReadWrite);
        assert!(planner.root(ROOT)?.is_excluded(&[FOLDER, alias])?);
        Ok(())
    }

    #[test]
    fn known_folder_requires_preview_and_exact_reserved_rollback() -> Result<(), PlanError> {
        let mut planner = selected(6)?;
        let dest = location("/Documents", KnownFolder);
        let original = location("/sync/team", Clear);
        assert_eq!(
            planner.select(target(OTHER, ReadWrite), dest, ResumeCursors::default()),
            Err(PlanError::RollbackRequired)
        );
        assert_eq!(
            planner.dry_run(ROOT, dest, None).unwrap_err(),
            PlanError::RollbackRequired
        );
        let wrong = RollbackPlan {
            to: "/other".into(),
            ..inverse()
        };
        assert_eq!(
            planner.dry_run(ROOT, dest, Some(wrong)).unwrap_err(),
            PlanError::InvalidRollback
        );
        let preview = planner.dry_run(ROOT, dest, Some(inverse()))?;
        assert_eq!(preview.rollback(), Some(&inverse()));
        assert_eq!(planner.root(ROOT)?.path, original.path);
        planner.confirm(preview, dest)?;
        assert_eq!(planner.root(ROOT)?.rollback, Some(inverse()));
        assert_eq!(
            planner.select(target(OTHER, ReadWrite), original, ResumeCursors::default()),
            Err(PlanError::Overlap)
        );
        assert_eq!(
            planner
                .dry_run(ROOT, location("/new", Clear), None)
                .unwrap_err(),
            PlanError::RollbackRequired
        );
        assert_eq!(
            planner.rollback(ROOT, location("/other", Clear)),
            Err(PlanError::InvalidRollback)
        );
        assert_eq!(
            planner.rollback(ROOT, location(original.path, Conflict)),
            Err(PlanError::Conflict)
        );
        assert_eq!(planner.root(ROOT)?.path, dest.path);
        assert_eq!(planner.root(ROOT)?.rollback, Some(inverse()));
        planner.rollback(ROOT, original)?;
        assert_eq!(planner.root(ROOT)?.path, original.path);
        assert!(planner.root(ROOT)?.rollback.is_none());
        assert_eq!(planner.root(ROOT)?.cursors, cursors(6));
        Ok(())
    }

    #[test]
    fn fresh_conflicts_and_stale_previews_leave_original_intact() -> Result<(), PlanError> {
        let mut planner = selected(4)?;
        let dest = location("/Documents", KnownFolder);
        for (live, error) in [
            (location(dest.path, Conflict), PlanError::Conflict),
            (location(dest.path, Clear), PlanError::StalePreview),
            (location("/Pictures", KnownFolder), PlanError::StalePreview),
        ] {
            let preview = planner.dry_run(ROOT, dest, Some(inverse()))?;
            assert_eq!(planner.confirm(preview, live), Err(error));
            assert_eq!(planner.root(ROOT)?.path, "/sync/team");
            assert!(planner.root(ROOT)?.rollback.is_none());
            assert_eq!(planner.root(ROOT)?.cursors, cursors(4));
        }
        let stale = planner.dry_run(ROOT, dest, Some(inverse()))?;
        for path in ["/new", "/sync/team"] {
            let live = location(path, Clear);
            let preview = planner.dry_run(ROOT, live, None)?;
            planner.confirm(preview, live)?;
        }
        assert_eq!(planner.confirm(stale, dest), Err(PlanError::StalePreview));
        let pending = planner.dry_run(ROOT, dest, Some(inverse()))?;
        planner.select(
            target(OTHER, ReadWrite),
            location("/documents/sub", Clear),
            ResumeCursors::default(),
        )?;
        assert_eq!(planner.confirm(pending, dest), Err(PlanError::Overlap));
        assert_eq!(planner.root(ROOT)?.path, "/sync/team");
        Ok(())
    }

    #[test]
    fn invalid_inputs_never_reserve_paths_or_replace_progress() -> Result<(), PlanError> {
        let mut planner = SyncPlanner::default();
        let original = location("/sync/team", Clear);
        assert_eq!(
            planner.select(target(ROOT, ReadWrite), original, cursors(13)),
            Err(PlanError::InvalidCheckpoint)
        );
        assert_eq!(
            planner.select(target(OTHER, ReadWrite), original, cursors(3)),
            Err(PlanError::WrongScope)
        );
        assert_eq!(
            planner.select(target(node(0, 2, 3), ReadWrite), original, cursors(3)),
            Err(PlanError::InvalidIdentity)
        );
        planner.select(target(ROOT, ReadWrite), original, cursors(3))?;
        for path in [
            "/",
            "../x",
            "C:/",
            "/a/../b",
            "/a//b",
            "/a/CON.txt",
            "C:/a.",
            "/a\0b",
            r"C:\a",
        ] {
            assert_eq!(
                planner
                    .dry_run(ROOT, location(path, Clear), None)
                    .unwrap_err(),
                PlanError::InvalidPath
            );
        }
        for path in ["/sync", "/SYNC/team", "/sync/team/sub"] {
            assert_eq!(
                planner
                    .dry_run(ROOT, location(path, Clear), None)
                    .unwrap_err(),
                PlanError::Overlap
            );
        }
        assert_eq!(planner.root(ROOT)?.cursors, cursors(3));
        Ok(())
    }
}
