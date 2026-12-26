//! Admission of a single signed SHA-256 notes ref transition. Supply the live
//! grant, ACL-filtered commit graph and complete resolved trees from one Drive
//! repository snapshot. Enforce the same limits during decoding. Recheck the
//! grant, signing key and expected tip at the authoritative atomic ref write.
#![forbid(unsafe_code)]

use crate::git_lfs_lock_table::Access;
use crate::git_pack_delta_guard::RepoScope;
use crate::git_smart_http::{validate_ref_name, RefUpdate};
use crate::git_version_graph::{blob_oid, FileTree, Oid, VersionGraph};
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_contracts::ids::Digest;

/// Maximum uncompressed size of one nonempty note.
pub const MAX_NOTE_BYTES: usize = 64 * 1024;
/// Maximum annotated commits in the complete tree of one notes ref.
pub const MAX_NOTES: usize = 1024;
/// Charge uncompressed blob bytes per annotated target, even for shared blobs.
pub const MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Namespace {
    Commits,
    Audit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotesError {
    Denied,
    InvalidRef,
    InvalidOid,
    StaleTip,
    NoChange,
    UnverifiedUpdate,
    InvalidHistory,
    ProtectedRewrite,
    TooManyNotes,
    InvalidSize,
    TotalLimit,
    InvalidTarget,
    DuplicateTarget,
    TreeMismatch,
    AllocationFailed,
}

/// An exact allowlist. A child of an allowed ref never inherits its grant.
pub fn validate_notes_ref(name: &str) -> Result<Namespace, NotesError> {
    validate_ref_name(name).map_err(|_| NotesError::InvalidRef)?;
    match name {
        "refs/notes/commits" => Ok(Namespace::Commits),
        "refs/notes/audit" => Ok(Namespace::Audit),
        _ => Err(NotesError::InvalidRef),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotesScope {
    pub tenant_id: i64,
    /// The Drive space identifies the repository.
    pub authority: AuthorityKey,
}

/// Trusted result of verifying a detached signature over this entire
/// transition. Resolve the actor from the currently trusted signing key.
/// Supply None for absent, invalid, revoked, expired or unavailable evidence.
/// The new commit binds every target and note body through its tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedUpdate {
    pub scope: NotesScope,
    pub namespace: Namespace,
    pub old: Option<Oid>,
    pub new: Option<Oid>,
}

/// A regular file from the resolved notes tree. Bind the repository at
/// lookup. Preserve the Git path and uncompressed blob bytes exactly.
#[derive(Clone, Copy)]
pub struct Note<'a> {
    pub repo: RepoScope,
    pub path: &'a str,
    pub body: &'a [u8],
}

/// Server observations for one exact ref. The graph must include both
/// notes commits and all annotated commits visible to this actor.
pub struct NotesPolicy<'a> {
    pub scope: NotesScope,
    pub access: Access,
    pub namespace: Namespace,
    pub graph: &'a VersionGraph,
    pub current: Option<Oid>,
    pub current_notes: &'a [Note<'a>],
}

impl NotesPolicy<'_> {
    /// Use the authenticated request scope independently of the live grant
    /// and signer. A new tip must be a root on creation or a direct child
    /// on update so unchecked intermediate commits cannot bypass the caps.
    /// Writers can edit or delete ordinary notes. Audit is admin-only and
    /// append-only. Supply an empty slice for an absent side of the update.
    pub fn evaluate(
        &self,
        request: NotesScope,
        update: &RefUpdate<'_>,
        proposed: &[Note<'_>],
        verified: Option<VerifiedUpdate>,
    ) -> Result<(), NotesError> {
        let ResourceScope::Drive(space_id) = request.authority.scope else {
            return Err(NotesError::Denied);
        };
        let audit = self.namespace == Namespace::Audit;
        if request.tenant_id <= 0
            || request.authority.generation.0 == 0
            || request != self.scope
            || !matches!(self.access, Access::Writer | Access::Admin)
            || (audit && self.access != Access::Admin)
            || validate_notes_ref(update.name)? != self.namespace
        {
            return Err(NotesError::Denied);
        }
        let old = update.old.map(parse_oid).transpose()?;
        let new = update.new.map(parse_oid).transpose()?;
        if old != self.current {
            return Err(NotesError::StaleTip);
        }
        if old == new {
            return Err(NotesError::NoChange);
        }
        let expected = VerifiedUpdate {
            scope: request,
            namespace: self.namespace,
            old,
            new,
        };
        if verified != Some(expected) {
            return Err(NotesError::UnverifiedUpdate);
        }
        if audit && new.is_none() {
            return Err(NotesError::ProtectedRewrite);
        }
        let resolve = |tip| {
            self.graph
                .commit(tip)
                .map_err(|_| NotesError::InvalidHistory)
        };
        let next = new.map(resolve).transpose()?;
        if next.is_some_and(|commit| commit.parents.as_slice() != old.as_slice()) {
            return Err(NotesError::InvalidHistory);
        }
        let repo = RepoScope {
            tenant_id: request.tenant_id,
            space_id,
        };
        let current = old.map(resolve).transpose()?;
        let before = self.check_tree(repo, current.map(|c| c.tree), self.current_notes)?;
        let after = self.check_tree(repo, next.map(|c| c.tree), proposed)?;
        if before == after {
            return Err(NotesError::NoChange);
        }
        // A fast-forward can still overwrite or remove an audit blob. Compare
        // logical targets so a change in Git's directory fanout is harmless.
        if audit
            && before
                .iter()
                .any(|entry| after.binary_search(entry).is_err())
        {
            return Err(NotesError::ProtectedRewrite);
        }
        Ok(())
    }

    fn check_tree(
        &self,
        repo: RepoScope,
        expected_tree: Option<Oid>,
        notes: &[Note<'_>],
    ) -> Result<Vec<(Oid, Oid)>, NotesError> {
        if notes.len() > MAX_NOTES {
            return Err(NotesError::TooManyNotes);
        }
        let expected = match (expected_tree, notes.is_empty()) {
            (None, true) => return Ok(Vec::new()),
            (Some(tree), false) => tree,
            _ => return Err(NotesError::TreeMismatch),
        };
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(notes.len())
            .map_err(|_| NotesError::AllocationFailed)?;
        let mut remaining = MAX_TOTAL_BYTES;
        for note in notes {
            if note.repo != repo {
                return Err(NotesError::Denied);
            }
            if !(1..=MAX_NOTE_BYTES).contains(&note.body.len()) {
                return Err(NotesError::InvalidSize);
            }
            remaining = remaining
                .checked_sub(note.body.len())
                .ok_or(NotesError::TotalLimit)?;
            let target = note_target(note.path)?;
            self.graph
                .commit(target)
                .map_err(|_| NotesError::InvalidTarget)?;
            entries.push((target, blob_oid(note.body)));
        }
        let files = notes
            .iter()
            .zip(&entries)
            .map(|(note, &(_, blob))| (note.path, blob));
        let tree = FileTree::from_files(files).map_err(|_| NotesError::TreeMismatch)?;
        if tree.oid() != expected {
            return Err(NotesError::TreeMismatch);
        }
        entries.sort_unstable();
        if entries
            .windows(2)
            .any(|pair| matches!(pair, [a, b] if a.0 == b.0))
        {
            return Err(NotesError::DuplicateTarget);
        }
        Ok(entries)
    }
}

fn parse_oid(text: &str) -> Result<Oid, NotesError> {
    let digest = Digest::from_hex(text).map_err(|_| NotesError::InvalidOid)?;
    if digest.0 == [0; 32] {
        return Err(NotesError::InvalidOid);
    }
    Ok(Oid(digest.0))
}

// A SHA-256 target has 64 hex digits with up to 31 two-digit fanout dirs.
fn note_target(path: &str) -> Result<Oid, NotesError> {
    if !(64..=95).contains(&path.len()) {
        return Err(NotesError::InvalidTarget);
    }
    let mut hex = [0; 64];
    let mut rest = hex.as_mut_slice();
    let mut parts = path.split('/').peekable();
    while let Some(part) = parts.next() {
        if part.is_empty() || (parts.peek().is_some() && part.len() != 2) {
            return Err(NotesError::InvalidTarget);
        }
        let (digits, tail) = rest
            .split_at_mut_checked(part.len())
            .ok_or(NotesError::InvalidTarget)?;
        digits.copy_from_slice(part.as_bytes());
        rest = tail;
    }
    let text = std::str::from_utf8(&hex).map_err(|_| NotesError::InvalidTarget)?;
    parse_oid(text).map_err(|_| NotesError::InvalidTarget)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_smart_http::{encode_pkt_line, parse_push, ObjectFormat, PktLine};
    use crate::git_version_graph::Commit;
    use setjoin_contracts::ids::{ActorId, Generation, SpaceId};
    use NotesError::*;

    fn repo() -> RepoScope {
        RepoScope {
            tenant_id: 7,
            space_id: SpaceId::new(3).unwrap(),
        }
    }

    fn scope() -> NotesScope {
        NotesScope {
            tenant_id: repo().tenant_id,
            authority: AuthorityKey {
                actor: ActorId::new(5).unwrap(),
                scope: ResourceScope::Drive(repo().space_id),
                generation: Generation(2),
            },
        }
    }

    fn note<'a>(path: &'a str, body: &'a [u8]) -> Note<'a> {
        Note {
            repo: repo(),
            path,
            body,
        }
    }

    fn commit(graph: &mut VersionGraph, message: &str, parents: &[Oid], notes: &[Note<'_>]) -> Oid {
        let files = notes.iter().map(|n| (n.path, blob_oid(n.body)));
        let tree = FileTree::from_files(files).unwrap();
        graph
            .insert(Commit {
                tree: tree.oid(),
                parents: parents.to_vec(),
                name: "Drive".into(),
                email: "drive@example.invalid".into(),
                timestamp: 1,
                message: message.into(),
            })
            .unwrap()
    }

    fn policy(graph: &VersionGraph) -> NotesPolicy<'_> {
        NotesPolicy {
            scope: scope(),
            access: Access::Writer,
            namespace: Namespace::Commits,
            graph,
            current: None,
            current_notes: &[],
        }
    }

    fn signed(policy: &NotesPolicy<'_>, new: Option<Oid>) -> VerifiedUpdate {
        VerifiedUpdate {
            scope: policy.scope,
            namespace: policy.namespace,
            old: policy.current,
            new,
        }
    }

    fn evaluate(
        policy: &NotesPolicy<'_>,
        new: Option<Oid>,
        proposed: &[Note<'_>],
    ) -> Result<(), NotesError> {
        let old_text = policy.current.map(|id| id.to_string());
        let new_text = new.map(|id| id.to_string());
        let update = RefUpdate {
            name: match policy.namespace {
                Namespace::Commits => "refs/notes/commits",
                Namespace::Audit => "refs/notes/audit",
            },
            old: old_text.as_deref(),
            new: new_text.as_deref(),
        };
        policy.evaluate(scope(), &update, proposed, Some(signed(policy, new)))
    }

    #[test]
    fn only_exact_namespaces_and_canonical_ids() {
        for name in [
            "refs/heads/audit",
            "refs/tags/commits",
            "refs/notes",
            "refs/notes/",
            "refs/notes/private",
            "refs/notes/Audit",
            "refs/notes/audit/log",
            "refs/notes/commits/",
            "refs/notes/commits.lock",
            "refs/notes/../audit",
            "refs/notes//audit",
            "refs/notes/commits\0",
            "refs/notes/audit\u{202e}",
            &"x".repeat(4097),
        ] {
            assert_eq!(validate_notes_ref(name), Err(InvalidRef));
        }
        for id in [
            "0".repeat(64),
            "a".repeat(40),
            "A".repeat(64),
            "f".repeat(65),
        ] {
            assert_eq!(parse_oid(&id), Err(InvalidOid));
        }
    }

    #[test]
    fn fanout_only_splits_whole_bytes_of_a_single_target() {
        let flat = "ab".repeat(32);
        let deepest = ["ab"; 32].join("/");
        assert_eq!(note_target(&flat), Ok(Oid([0xab; 32])));
        assert_eq!(note_target(&deepest), note_target(&flat));
        for path in [
            format!("{deepest}/"),
            format!("{flat}/"),
            format!("ab//{}", "cd".repeat(31)),
            format!("ab/{}", "c".repeat(61)),
            format!("AB/{}", "cd".repeat(31)),
        ] {
            assert_eq!(note_target(&path), Err(InvalidTarget));
        }
    }

    #[test]
    fn wire_create_needs_exact_grant_and_signed_transition() {
        let mut graph = VersionGraph::default();
        let path = commit(&mut graph, "target", &[], &[]).to_string();
        let notes = [note(&path, b"first")];
        let tip = commit(&mut graph, "notes", &[], &notes);
        let mut policy = policy(&graph);
        let command = format!(
            "{} {tip} refs/notes/commits\0object-format=sha256\n",
            "0".repeat(64)
        );
        let mut wire = Vec::new();
        encode_pkt_line(&mut wire, PktLine::Data(command.as_bytes())).unwrap();
        encode_pkt_line(&mut wire, PktLine::Flush).unwrap();
        let push = parse_push(&wire, ObjectFormat::Sha256).unwrap();
        let update = &push.updates[0];
        let proof = signed(&policy, Some(tip));
        assert_eq!(
            policy.evaluate(scope(), update, &notes, Some(proof)),
            Ok(())
        );
        assert_eq!(
            policy.evaluate(scope(), update, &notes, None),
            Err(UnverifiedUpdate)
        );
        for wrong in [
            VerifiedUpdate {
                namespace: Namespace::Audit,
                ..proof
            },
            VerifiedUpdate {
                old: Some(tip),
                ..proof
            },
            VerifiedUpdate { new: None, ..proof },
        ] {
            assert_eq!(
                policy.evaluate(scope(), update, &notes, Some(wrong)),
                Err(UnverifiedUpdate)
            );
        }
        let mut foreign = scope();
        foreign.tenant_id += 1;
        let mut other_repo = scope();
        other_repo.authority.scope = ResourceScope::Drive(SpaceId::new(9).unwrap());
        let mut other_actor = scope();
        other_actor.authority.actor = ActorId::new(9).unwrap();
        let mut stale = scope();
        stale.authority.generation = Generation(1);
        for wrong in [foreign, other_repo, other_actor, stale] {
            let mismatched = Some(VerifiedUpdate {
                scope: wrong,
                ..proof
            });
            assert_eq!(
                policy.evaluate(wrong, update, &notes, mismatched),
                Err(Denied)
            );
            assert_eq!(
                policy.evaluate(scope(), update, &notes, mismatched),
                Err(UnverifiedUpdate)
            );
        }
        let other_ref = RefUpdate {
            name: "refs/notes/audit",
            ..*update
        };
        assert_eq!(
            policy.evaluate(scope(), &other_ref, &notes, Some(proof)),
            Err(Denied)
        );
        policy.access = Access::Revoked;
        assert_eq!(evaluate(&policy, Some(tip), &notes), Err(Denied));
    }

    #[test]
    fn invalid_scopes_fail_even_if_all_sources_agree() {
        let graph = VersionGraph::default();
        let mut policy = policy(&graph);
        let update = RefUpdate {
            name: "refs/notes/commits",
            old: None,
            new: None,
        };
        let mut zero = scope();
        zero.authority.generation = Generation(0);
        let mut user = scope();
        user.authority.scope = ResourceScope::User(user.authority.actor);
        for invalid in [
            NotesScope {
                tenant_id: 0,
                ..scope()
            },
            zero,
            user,
        ] {
            policy.scope = invalid;
            assert_eq!(
                policy.evaluate(invalid, &update, &[], Some(signed(&policy, None))),
                Err(Denied)
            );
        }
    }

    #[test]
    fn audit_preserves_existing_targets_across_fanout_and_rejects_forced_history() {
        let mut graph = VersionGraph::default();
        let a = commit(&mut graph, "a", &[], &[]).to_string();
        let b = commit(&mut graph, "b", &[], &[]).to_string();
        let fanout = format!("{}/{}", &a[..2], &a[2..]);
        let initial = [note(&a, b"original")];
        let added = [note(&b, b"second"), note(&fanout, b"original")];
        let edited = [note(&a, b"edited"), note(&b, b"second")];
        let removed = [note(&b, b"second")];
        let old = commit(&mut graph, "initial", &[], &initial);
        let unchanged = commit(&mut graph, "unchanged", &[old], &initial);
        let append = commit(&mut graph, "append", &[old], &added);
        let rewrite = commit(&mut graph, "rewrite", &[], &added);
        let merge = commit(&mut graph, "merge", &[old, rewrite], &added);
        let edit = commit(&mut graph, "edit", &[old], &edited);
        let remove = commit(&mut graph, "remove", &[old], &removed);
        let mut audit = NotesPolicy {
            namespace: Namespace::Audit,
            ..policy(&graph)
        };
        assert_eq!(evaluate(&audit, Some(old), &initial), Err(Denied));
        audit.access = Access::Admin;
        assert_eq!(evaluate(&audit, Some(old), &initial), Ok(()));
        audit.current = Some(old);
        audit.current_notes = &initial;
        assert_eq!(evaluate(&audit, Some(append), &added), Ok(()));
        assert_eq!(evaluate(&audit, Some(unchanged), &initial), Err(NoChange));
        for tip in [rewrite, merge] {
            assert_eq!(evaluate(&audit, Some(tip), &added), Err(InvalidHistory));
        }
        assert_eq!(evaluate(&audit, Some(edit), &edited), Err(ProtectedRewrite));
        assert_eq!(
            evaluate(&audit, Some(remove), &removed),
            Err(ProtectedRewrite)
        );
        assert_eq!(evaluate(&audit, None, &[]), Err(ProtectedRewrite));
        let regular = NotesPolicy {
            namespace: Namespace::Commits,
            access: Access::Writer,
            ..audit
        };
        assert_eq!(evaluate(&regular, Some(edit), &edited), Ok(()));
        assert_eq!(evaluate(&regular, None, &[]), Ok(()));
        assert_eq!(evaluate(&regular, None, &initial), Err(TreeMismatch));
    }

    #[test]
    fn signed_tip_cannot_hide_missing_substituted_or_ambiguous_notes() {
        let mut graph = VersionGraph::default();
        let a = commit(&mut graph, "target", &[], &[]).to_string();
        let fanout = format!("{}/{}", &a[..2], &a[2..]);
        let notes = [note(&a, b"original")];
        let duplicate = [notes[0], note(&fanout, b"other")];
        let tip = commit(&mut graph, "create", &[], &notes);
        let alias = commit(&mut graph, "alias", &[], &duplicate);
        let mut policy = policy(&graph);
        assert_eq!(
            evaluate(&policy, Some(alias), &duplicate),
            Err(DuplicateTarget)
        );
        assert_eq!(evaluate(&policy, Some(tip), &[]), Err(TreeMismatch));
        let changed = [note(&a, b"changed")];
        assert_eq!(evaluate(&policy, Some(tip), &changed), Err(TreeMismatch));
        for path in [
            &"f".repeat(64),
            &"0".repeat(64),
            &format!("/{a}"),
            &format!("ab/{a}"),
            &format!("{}/{}", &a[..3], &a[3..]),
        ] {
            assert_eq!(
                evaluate(&policy, Some(tip), &[note(path, b"body")]),
                Err(InvalidTarget)
            );
        }
        let mut foreign = notes;
        foreign[0].repo.tenant_id += 1;
        assert_eq!(evaluate(&policy, Some(tip), &foreign), Err(Denied));
        foreign[0].repo = RepoScope {
            space_id: SpaceId::new(9).unwrap(),
            ..repo()
        };
        assert_eq!(evaluate(&policy, Some(tip), &foreign), Err(Denied));
        let missing = Oid([42; 32]);
        assert_eq!(
            evaluate(&policy, Some(missing), &notes),
            Err(InvalidHistory)
        );
        policy.current = Some(tip);
        policy.current_notes = &changed;
        assert_eq!(evaluate(&policy, None, &[]), Err(TreeMismatch));
        assert_eq!(evaluate(&policy, Some(tip), &notes), Err(NoChange));
        let stale = RefUpdate {
            name: "refs/notes/commits",
            old: None,
            new: None,
        };
        assert_eq!(policy.evaluate(scope(), &stale, &[], None), Err(StaleTip));
    }

    #[test]
    fn limits_charge_every_entry_and_uncompressed_byte() {
        let mut graph = VersionGraph::default();
        let paths: Vec<_> = (0..MAX_NOTES)
            .map(|n| commit(&mut graph, &n.to_string(), &[], &[]).to_string())
            .collect();
        let mut many: Vec<_> = paths.iter().map(|p| note(p, b"x")).collect();
        let full = commit(&mut graph, "full", &[], &many);
        let body = vec![1; MAX_NOTE_BYTES];
        let mut large: Vec<_> = paths
            .iter()
            .take(MAX_TOTAL_BYTES / MAX_NOTE_BYTES)
            .map(|p| note(p, &body))
            .collect();
        let limit = commit(&mut graph, "limit", &[], &large);
        let policy = policy(&graph);
        assert_eq!(evaluate(&policy, Some(full), &many), Ok(()));
        many.push(note(&paths[0], b"x"));
        assert_eq!(evaluate(&policy, Some(full), &many), Err(TooManyNotes));
        assert_eq!(evaluate(&policy, Some(limit), &large), Ok(()));
        large.push(note(&paths[large.len()], b"x"));
        assert_eq!(evaluate(&policy, Some(limit), &large), Err(TotalLimit));
        for invalid in [vec![], vec![0; MAX_NOTE_BYTES + 1]] {
            assert_eq!(
                evaluate(&policy, Some(limit), &[note(&paths[0], &invalid)]),
                Err(InvalidSize)
            );
        }
    }
}
