//! Admission of one Drive Git branch transition. Read the live grant, exact
//! branch policy, staged graph and review evidence from one repository snapshot.
//! Recheck them at the authoritative compare-and-swap. This guard neither
//! publishes refs nor replaces commit verification or the reflog audit.
#![forbid(unsafe_code)]

use crate::git_commit_sig_guard::{SignatureState, MAX_EMAIL_BYTES};
use crate::git_lfs_lock_table::Access;
use crate::git_pack_delta_guard::RepoScope;
use crate::git_reflog_audit::{Change, Protection, RefPolicy};
use crate::git_smart_http::{validate_ref_name, RefUpdate};
use crate::git_version_graph::{Oid, VersionGraph, MAX_COMMITS};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{ActorId, Digest},
};
use std::collections::HashSet;

pub const MAX_APPROVALS: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RefScope {
    pub tenant_id: i64,
    pub authority: AuthorityKey,
}

/// Resolve the author of this object to a canonical actor independently of the
/// pusher and signing key. Use the verifier result checked by CommitPolicy.
#[derive(Clone, Copy)]
pub struct CommitEvidence<'a> {
    pub repo: RepoScope,
    pub oid: Oid,
    pub author: ActorId,
    pub signature: SignatureState<'a>,
}

/// A current, authorized approval from the review store. Exclude superseded,
/// dismissed and revoked decisions before projecting these records.
#[derive(Clone, Copy)]
pub struct Approval<'a> {
    pub repo: RepoScope,
    pub name: &'a str,
    pub old: Option<Oid>,
    pub new: Oid,
    pub reviewer: ActorId,
}

pub struct RefProtectionGuard<'a> {
    pub scope: RefScope,
    pub access: Access,
    pub branch: &'a RefPolicy<'a>,
    /// Protected branches require 1..=MAX_APPROVALS. Explicitly unprotected
    /// branches require zero and take no protection evidence.
    pub min_approvals: usize,
    pub graph: &'a VersionGraph,
}

/// No ref names, object IDs, identities or verifier details leave the guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    Denied,
    InvalidPolicy,
    InvalidRef,
    InvalidOid,
    StaleTip,
    NoChange,
    UnknownCommit,
    ProtectedDeletion,
    NonFastForward,
    UnexpectedEvidence,
    SignatureRequired,
    InvalidApproval,
    InsufficientApprovals,
    LimitExceeded,
    AllocationFailed,
}

impl RefProtectionGuard<'_> {
    fn authorize(&self, request: RefScope) -> Result<RepoScope, Denial> {
        let ResourceScope::Drive(space_id) = request.authority.scope else {
            return Err(Denial::Denied);
        };
        if request != self.scope
            || request.tenant_id <= 0
            || request.authority.generation.0 == 0
            || !matches!(self.access, Access::Writer | Access::Admin)
        {
            return Err(Denial::Denied);
        }
        Ok(RepoScope {
            tenant_id: request.tenant_id,
            space_id,
        })
    }

    /// Supply the authenticated request independently of the live scope.
    /// Protected creates and fast-forwards need one signature per newly
    /// reachable commit, including every side of a merge, in any order.
    pub fn evaluate(
        &self,
        request: RefScope,
        update: &RefUpdate<'_>,
        commits: &[CommitEvidence<'_>],
        approvals: &[Approval<'_>],
    ) -> Result<Change, Denial> {
        let repo = self.authorize(request)?;
        let protected = match self.branch.protection {
            Protection::ProtectedBranch if (1..=MAX_APPROVALS).contains(&self.min_approvals) => {
                true
            }
            Protection::UnprotectedBranch if self.min_approvals == 0 => false,
            _ => return Err(Denial::InvalidPolicy),
        };
        let short = branch_name(update.name)?;
        if update.name != self.branch.name {
            return Err(Denial::InvalidPolicy);
        }
        if commits.len() > MAX_COMMITS || approvals.len() > MAX_APPROVALS {
            return Err(Denial::LimitExceeded);
        }
        if !protected && (!commits.is_empty() || !approvals.is_empty()) {
            return Err(Denial::UnexpectedEvidence);
        }
        let old = update.old.map(parse_oid).transpose()?;
        let new = update.new.map(parse_oid).transpose()?;
        if old != self.graph.branch(short) {
            return Err(Denial::StaleTip);
        }
        if old == new {
            return Err(Denial::NoChange);
        }
        let Some(tip) = new else {
            return if protected {
                Err(Denial::ProtectedDeletion)
            } else {
                Ok(Change::DeleteBranch)
            };
        };

        // Derive ancestry from immutable parents. Never trust a push flag or
        // the caller's list of signed objects to delimit the change.
        let mut introduced = history(self.graph, tip)?;
        let change = match old {
            None => Change::CreateBranch,
            Some(base) if introduced.contains(&base) => {
                if protected {
                    let prior = history(self.graph, base)?;
                    introduced.retain(|oid| !prior.contains(oid));
                }
                Change::FastForward
            }
            Some(_) if protected => return Err(Denial::NonFastForward),
            Some(_) => Change::ForcePush,
        };
        if !protected {
            return Ok(change);
        }

        let mut reviewers = HashSet::new();
        reviewers
            .try_reserve(approvals.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for approval in approvals {
            if approval.repo != repo
                || approval.name != update.name
                || approval.old != old
                || approval.new != tip
            {
                return Err(Denial::InvalidApproval);
            }
            reviewers.insert(approval.reviewer);
        }
        for evidence in commits {
            if evidence.repo != repo {
                return Err(Denial::Denied);
            }
            let oid = evidence.verified_oid(self.graph)?;
            if !introduced.remove(&oid) {
                return Err(Denial::SignatureRequired);
            }
            // An author on any introduced commit cannot review the push.
            reviewers.remove(&evidence.author);
        }
        if !introduced.is_empty() {
            return Err(Denial::SignatureRequired);
        }
        if reviewers.len() < self.min_approvals {
            return Err(Denial::InsufficientApprovals);
        }
        Ok(change)
    }
}

impl CommitEvidence<'_> {
    fn verified_oid(&self, graph: &VersionGraph) -> Result<Oid, Denial> {
        let SignatureState::Verified {
            commit,
            signer_email,
        } = self.signature
        else {
            return Err(Denial::SignatureRequired);
        };
        let object = graph.commit(commit).map_err(|_| Denial::UnknownCommit)?;
        if commit != self.oid
            || signer_email.is_empty()
            || signer_email.len() > MAX_EMAIL_BYTES
            || signer_email.chars().any(unsafe_char)
            || signer_email != object.email
        {
            return Err(Denial::SignatureRequired);
        }
        Ok(commit)
    }
}

fn unsafe_char(c: char) -> bool {
    c.is_control()
        || c.is_whitespace()
        || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

fn branch_name(name: &str) -> Result<&str, Denial> {
    validate_ref_name(name).map_err(|_| Denial::InvalidRef)?;
    let short = name.strip_prefix("refs/heads/").ok_or(Denial::InvalidRef)?;
    if matches!(short, "HEAD" | "@") || short.starts_with("refs/") || short.chars().any(unsafe_char)
    {
        return Err(Denial::InvalidRef);
    }
    Ok(short)
}

fn parse_oid(text: &str) -> Result<Oid, Denial> {
    let id = Digest::from_hex(text).map_err(|_| Denial::InvalidOid)?;
    if id.0 == [0; 32] {
        return Err(Denial::InvalidOid);
    }
    Ok(Oid(id.0))
}

// VersionGraph bounds commits and parents. Mark on discovery so even a
// deeply shared DAG queues each object at most once per walk.
fn history(graph: &VersionGraph, tip: Oid) -> Result<HashSet<Oid>, Denial> {
    let mut seen = HashSet::new();
    seen.try_reserve(1).map_err(|_| Denial::AllocationFailed)?;
    seen.insert(tip);
    let mut pending = Vec::new();
    let mut next = Some(tip);
    while let Some(oid) = next {
        let commit = graph.commit(oid).map_err(|_| Denial::UnknownCommit)?;
        seen.try_reserve(commit.parents.len())
            .map_err(|_| Denial::AllocationFailed)?;
        pending
            .try_reserve(commit.parents.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for &parent in &commit.parents {
            if seen.insert(parent) {
                pending.push(parent);
            }
        }
        next = pending.pop();
    }
    Ok(seen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_version_graph::Commit;
    use setjoin_contracts::ids::{Generation, SpaceId};
    use Denial::*;

    const MAIN: &str = "refs/heads/main";
    const EMAIL: &str = "committer@example.invalid";
    const PROTECTED: RefPolicy<'static> = RefPolicy {
        name: MAIN,
        protection: Protection::ProtectedBranch,
        compliance_pinned: false,
    };
    const OPEN: RefPolicy<'static> = RefPolicy {
        protection: Protection::UnprotectedBranch,
        ..PROTECTED
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn repo() -> RepoScope {
        RepoScope {
            tenant_id: 7,
            space_id: SpaceId::new(8).unwrap(),
        }
    }

    fn scope() -> RefScope {
        RefScope {
            tenant_id: repo().tenant_id,
            authority: AuthorityKey {
                actor: actor(1),
                scope: ResourceScope::Drive(repo().space_id),
                generation: Generation(3),
            },
        }
    }

    fn commit(graph: &mut VersionGraph, parents: &[Oid], message: &str) -> Oid {
        graph
            .insert(Commit {
                tree: Oid([9; 32]),
                parents: parents.to_vec(),
                name: "Drive".into(),
                email: EMAIL.into(),
                timestamp: 1,
                message: message.into(),
            })
            .unwrap()
    }

    fn history_pair() -> (VersionGraph, Oid, Oid) {
        let mut graph = VersionGraph::default();
        let base = commit(&mut graph, &[], "base");
        let tip = commit(&mut graph, &[base], "tip");
        graph.update_branch("main", None, base).unwrap();
        (graph, base, tip)
    }

    fn guard(graph: &VersionGraph) -> RefProtectionGuard<'_> {
        RefProtectionGuard {
            scope: scope(),
            access: Access::Writer,
            branch: &PROTECTED,
            min_approvals: 1,
            graph,
        }
    }

    fn signed(commit: Oid, author: i64) -> CommitEvidence<'static> {
        CommitEvidence {
            repo: repo(),
            oid: commit,
            author: actor(author),
            signature: SignatureState::Verified {
                commit,
                signer_email: EMAIL,
            },
        }
    }

    fn approval(old: Option<Oid>, new: Oid, reviewer: i64) -> Approval<'static> {
        Approval {
            repo: repo(),
            name: MAIN,
            old,
            new,
            reviewer: actor(reviewer),
        }
    }

    fn check(
        guard: &RefProtectionGuard<'_>,
        old: Option<Oid>,
        new: Option<Oid>,
        commits: &[CommitEvidence<'_>],
        approvals: &[Approval<'_>],
    ) -> Result<Change, Denial> {
        let old = old.map(|oid| oid.to_string());
        let new = new.map(|oid| oid.to_string());
        let update = RefUpdate {
            name: MAIN,
            old: old.as_deref(),
            new: new.as_deref(),
        };
        guard.evaluate(scope(), &update, commits, approvals)
    }

    #[test]
    fn no_admin_override_or_disguised_creation() {
        let (mut graph, base, tip) = history_pair();
        graph.update_branch("main", Some(base), tip).unwrap();
        let sibling = commit(&mut graph, &[base], "divergent");
        let mut policy = guard(&graph);
        policy.access = Access::Admin;
        for target in [base, sibling] {
            assert_eq!(
                check(
                    &policy,
                    Some(tip),
                    Some(target),
                    &[signed(target, 1)],
                    &[approval(Some(tip), target, 2)]
                ),
                Err(NonFastForward)
            );
        }
        assert_eq!(
            check(&policy, Some(tip), None, &[], &[]),
            Err(ProtectedDeletion)
        );
        assert_eq!(check(&policy, None, Some(sibling), &[], &[]), Err(StaleTip));
        assert_eq!(check(&policy, Some(base), None, &[], &[]), Err(StaleTip));
        assert_eq!(
            check(&policy, Some(tip), Some(tip), &[], &[]),
            Err(NoChange)
        );
        assert_eq!(graph.branch("main"), Some(tip));
    }

    #[test]
    fn protected_creation_checks_all_history_and_requires_review() {
        let mut graph = VersionGraph::default();
        let root = commit(&mut graph, &[], "root");
        let tip = commit(&mut graph, &[root], "tip");
        let policy = guard(&graph);
        let review = approval(None, tip, 3);
        let both = [signed(tip, 1), signed(root, 2)];
        assert_eq!(
            check(&policy, None, Some(tip), &both, &[review]),
            Ok(Change::CreateBranch)
        );
        assert_eq!(
            check(&policy, None, Some(tip), &[signed(tip, 1)], &[review]),
            Err(SignatureRequired)
        );
        assert_eq!(
            check(&policy, None, Some(tip), &both, &[]),
            Err(InsufficientApprovals)
        );
        assert_eq!(check(&policy, None, None, &[], &[]), Err(NoChange));
    }

    #[test]
    fn merge_checks_every_new_commit_and_excludes_all_their_authors() {
        let (mut graph, base, side) = history_pair();
        let next = commit(&mut graph, &[base], "main advance");
        graph.update_branch("main", Some(base), next).unwrap();
        let merge = commit(&mut graph, &[side, next], "merge");
        let policy = guard(&graph);
        let review = approval(Some(next), merge, 3);
        let check_merge = |commits: &[CommitEvidence<'_>], reviews: &[Approval<'_>]| {
            check(&policy, Some(next), Some(merge), commits, reviews)
        };
        let both = [signed(merge, 1), signed(side, 2)];
        assert_eq!(check_merge(&both, &[review]), Ok(Change::FastForward));
        for bad in [
            [signed(merge, 1), signed(merge, 1)],
            [signed(merge, 1), signed(base, 2)],
            [signed(side, 2), signed(next, 1)],
        ] {
            assert_eq!(check_merge(&bad, &[review]), Err(SignatureRequired));
        }
        assert_eq!(
            check_merge(&[signed(merge, 1)], &[review]),
            Err(SignatureRequired)
        );
        let self_reviews = [
            approval(Some(next), merge, 1),
            approval(Some(next), merge, 2),
        ];
        assert_eq!(
            check_merge(&both, &self_reviews),
            Err(InsufficientApprovals)
        );
    }

    #[test]
    fn only_verified_signatures_for_the_exact_commit_and_signer() {
        let (graph, base, tip) = history_pair();
        let policy = guard(&graph);
        let review = approval(Some(base), tip, 2);
        for signature in [
            SignatureState::Unsigned,
            SignatureState::Invalid,
            SignatureState::ExpiredKey,
            SignatureState::RevokedKey,
            SignatureState::UnknownKey,
            SignatureState::Unavailable,
            SignatureState::Verified {
                commit: base,
                signer_email: EMAIL,
            },
            SignatureState::Verified {
                commit: tip,
                signer_email: "wrong@example.invalid",
            },
        ] {
            let evidence = CommitEvidence {
                signature,
                ..signed(tip, 1)
            };
            assert_eq!(
                check(&policy, Some(base), Some(tip), &[evidence], &[review]),
                Err(SignatureRequired)
            );
        }
    }

    #[test]
    fn signature_cannot_be_attached_to_an_unrelated_author_record() {
        let (graph, base, tip) = history_pair();
        let substituted = CommitEvidence {
            oid: base,
            ..signed(tip, 2)
        };
        let review = approval(Some(base), tip, 3);
        assert_eq!(
            check(
                &guard(&graph),
                Some(base),
                Some(tip),
                &[substituted],
                &[review]
            ),
            Err(SignatureRequired)
        );
    }

    #[test]
    fn evidence_limits_are_inclusive_and_never_truncate() {
        let (graph, base, tip) = history_pair();
        let policy = RefProtectionGuard {
            min_approvals: MAX_APPROVALS,
            ..guard(&graph)
        };
        let reviews: Vec<_> = (2..)
            .take(MAX_APPROVALS)
            .map(|id| approval(Some(base), tip, id))
            .collect();
        let evaluate = |commits: &[CommitEvidence<'_>]| {
            check(&policy, Some(base), Some(tip), commits, &reviews)
        };
        let proof = signed(tip, 1);
        assert_eq!(evaluate(&[proof]), Ok(Change::FastForward));
        let oversized = vec![proof; MAX_COMMITS + 1];
        assert_eq!(evaluate(&oversized), Err(LimitExceeded));
    }

    #[test]
    fn distinct_reviewers_must_approve_the_exact_transition() {
        let (graph, base, tip) = history_pair();
        let policy = RefProtectionGuard {
            min_approvals: 2,
            ..guard(&graph)
        };
        let first = approval(Some(base), tip, 2);
        let second = approval(Some(base), tip, 3);
        let reviews = |items: &[Approval<'_>]| {
            check(&policy, Some(base), Some(tip), &[signed(tip, 1)], items)
        };
        assert_eq!(
            reviews(&[first, first, approval(Some(base), tip, 1)]),
            Err(InsufficientApprovals)
        );
        assert_eq!(reviews(&[first, second, first]), Ok(Change::FastForward));
        for stale in [
            Approval {
                name: "refs/heads/Main",
                ..first
            },
            Approval { old: None, ..first },
            Approval { new: base, ..first },
        ] {
            assert_eq!(reviews(&[first, second, stale]), Err(InvalidApproval));
        }
        assert_eq!(reviews(&[first; MAX_APPROVALS + 1]), Err(LimitExceeded));
    }

    #[test]
    fn foreign_evidence_is_never_counted_or_ignored() {
        let (graph, base, tip) = history_pair();
        let policy = guard(&graph);
        let proof = signed(tip, 1);
        let review = approval(Some(base), tip, 2);
        for foreign in [
            RepoScope {
                tenant_id: 8,
                ..repo()
            },
            RepoScope {
                space_id: SpaceId::new(9).unwrap(),
                ..repo()
            },
        ] {
            let wrong_commit = CommitEvidence {
                repo: foreign,
                ..proof
            };
            let wrong_review = Approval {
                repo: foreign,
                ..review
            };
            assert_eq!(
                check(&policy, Some(base), Some(tip), &[wrong_commit], &[review]),
                Err(Denied)
            );
            assert_eq!(
                check(
                    &policy,
                    Some(base),
                    Some(tip),
                    &[proof],
                    &[review, wrong_review]
                ),
                Err(InvalidApproval)
            );
        }
    }

    #[test]
    fn explicit_unprotected_policy_still_requires_live_scope_and_known_objects() {
        let (mut graph, base, tip) = history_pair();
        graph.update_branch("main", Some(base), tip).unwrap();
        let mut policy = RefProtectionGuard {
            branch: &OPEN,
            min_approvals: 0,
            ..guard(&graph)
        };
        assert_eq!(
            check(&policy, Some(tip), None, &[], &[]),
            Ok(Change::DeleteBranch)
        );
        assert_eq!(
            check(&policy, Some(tip), Some(base), &[], &[]),
            Ok(Change::ForcePush)
        );
        assert_eq!(
            check(&policy, Some(tip), Some(Oid([3; 32])), &[], &[]),
            Err(UnknownCommit)
        );
        assert_eq!(
            check(&policy, Some(tip), None, &[], &[approval(None, tip, 2)]),
            Err(UnexpectedEvidence)
        );
        let text = tip.to_string();
        let delete = RefUpdate {
            name: MAIN,
            old: Some(&text),
            new: None,
        };
        let request = scope();
        let key = request.authority;
        for authority in [
            AuthorityKey {
                actor: actor(2),
                ..key
            },
            AuthorityKey {
                generation: Generation(4),
                ..key
            },
            AuthorityKey {
                scope: ResourceScope::Drive(SpaceId::new(9).unwrap()),
                ..key
            },
        ] {
            let other = RefScope {
                authority,
                ..request
            };
            assert_eq!(policy.evaluate(other, &delete, &[], &[]), Err(Denied));
        }
        policy.scope.tenant_id = 8;
        assert_eq!(policy.evaluate(request, &delete, &[], &[]), Err(Denied));
        for tenant_id in [0, -1] {
            policy.scope.tenant_id = tenant_id;
            assert_eq!(
                policy.evaluate(policy.scope, &delete, &[], &[]),
                Err(Denied)
            );
        }
        policy.scope = request;
        policy.scope.authority.scope = ResourceScope::User(key.actor);
        assert_eq!(
            policy.evaluate(policy.scope, &delete, &[], &[]),
            Err(Denied)
        );
        policy.scope = request;
        policy.scope.authority.generation = Generation(0);
        assert_eq!(
            policy.evaluate(policy.scope, &delete, &[], &[]),
            Err(Denied)
        );
        policy.scope = request;
        policy.access = Access::Revoked;
        assert_eq!(policy.evaluate(request, &delete, &[], &[]), Err(Denied));
    }

    #[test]
    fn invalid_policy_cannot_downgrade_protection() {
        let (graph, base, _) = history_pair();
        let tag = RefPolicy {
            protection: Protection::SignedTag {
                current: None,
                verified: None,
            },
            ..PROTECTED
        };
        let other = RefPolicy {
            name: "refs/heads/Main",
            ..OPEN
        };
        for (branch, min_approvals) in [
            (&PROTECTED, 0),
            (&PROTECTED, MAX_APPROVALS + 1),
            (&OPEN, 1),
            (&tag, 0),
            (&other, 0),
        ] {
            let policy = RefProtectionGuard {
                branch,
                min_approvals,
                ..guard(&graph)
            };
            assert_eq!(
                check(&policy, Some(base), None, &[], &[]),
                Err(InvalidPolicy)
            );
        }
    }

    #[test]
    fn reject_malformed_refs_and_noncanonical_wire_ids_without_echoing_inputs() {
        let (graph, base, _) = history_pair();
        let policy = guard(&graph);
        let text = base.to_string();
        let delete = RefUpdate {
            name: MAIN,
            old: Some(&text),
            new: None,
        };
        for name in [
            "",
            "main",
            "refs/tags/main",
            "refs/heads/",
            "refs/heads/@",
            "refs/heads/HEAD",
            "refs/heads/refs/heads/main",
            "refs/heads/../private",
            "refs/heads/.secret",
            "refs/heads/a//b",
            "refs/heads/a.lock/b",
            "refs/heads/a\\b",
            "refs/heads/-opt",
            "refs/heads/x@{1}",
            "refs/heads/x\n",
            "refs/heads/x\u{85}",
            "refs/heads/x\u{061c}",
            "refs/heads/x\u{200e}",
            "refs/heads/x\u{202e}",
            "refs/heads/x\u{2066}",
            "refs/heads/x\u{2028}",
            "refs/heads/x\u{2029}",
            &format!("refs/heads/{}", "a".repeat(4096)),
        ] {
            let result = policy.evaluate(scope(), &RefUpdate { name, ..delete }, &[], &[]);
            assert_eq!(result, Err(InvalidRef));
            assert_eq!(format!("{result:?}"), "Err(InvalidRef)");
        }
        assert_eq!(branch_name("refs/heads/release/v1.2"), Ok("release/v1.2"));
        for id in ["", "abc", &"0".repeat(64), &"A".repeat(64), &"a".repeat(65)] {
            for update in [
                RefUpdate {
                    old: Some(id),
                    ..delete
                },
                RefUpdate {
                    new: Some(id),
                    ..delete
                },
            ] {
                assert_eq!(policy.evaluate(scope(), &update, &[], &[]), Err(InvalidOid));
            }
        }
    }
}
