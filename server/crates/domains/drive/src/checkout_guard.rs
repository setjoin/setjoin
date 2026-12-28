//! Stage B (#1120, #1116). Serialize one guard per Drive file and ref, including
//! revocations. Supply fresh server grants, reserved version IDs and server time.
//! The model performs no I/O. Recheck the lease, grants and head atomically in
//! the reducer before applying a decision. Save As creates a fresh Drive branch
//! (ARCH-046), never a sibling file or an update to an existing branch.
#![forbid(unsafe_code)]

use crate::collab_save_conflict::{App, File, Version};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation, ReferenceId, VersionId};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::NonZeroU128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Denied,
    InvalidLineage,
    ReusedVersion,
    InvalidTime,
    InvalidTtl,
    EpochExhausted,
    Locked,
    LeaseLost,
    StaleBase,
}

/// Server-resolved file incarnation. None selects main.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner: ActorId,
    pub file: File,
    pub branch: Option<ReferenceId>,
    pub generation: Generation,
    pub app: App,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Share {
    pub id: ReferenceId,
    pub generation: Generation,
}

/// Verified read and modify rights. Only the owner may omit the share.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Grant {
    pub scope: Scope,
    pub actor: ActorId,
    pub user_generation: Generation,
    pub share: Option<Share>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Holder {
    grant: Grant,
    session: NonZeroU128,
}

/// A single operation by a verified direct member.
pub struct Access(Holder);

impl Access {
    /// Bind the authenticated session independently of the draft. Pass None
    /// for missing, expired, read-only, revoked or incomplete authority.
    pub fn for_user(
        user: &UserPrincipal,
        session: NonZeroU128,
        live: Option<Grant>,
    ) -> Result<Self, Error> {
        if user.is_guest() || user.impersonator().is_some() || user.agent_grant_id().is_some() {
            return Err(Error::Denied);
        }
        Self::bind(
            user.domain_id(),
            user.user(),
            user.generation(),
            session,
            live,
        )
    }

    fn bind(
        tenant: Option<i64>,
        actor: ActorId,
        generation: Generation,
        session: NonZeroU128,
        live: Option<Grant>,
    ) -> Result<Self, Error> {
        let grant = live.ok_or(Error::Denied)?;
        if grant.scope.tenant_id <= 0
            || tenant != Some(grant.scope.tenant_id)
            || grant.scope.generation.0 == 0
            || actor != grant.actor
            || generation.0 == 0
            || generation != grant.user_generation
            || (actor == grant.scope.owner) != grant.share.is_none()
            || grant.share.is_some_and(|share| share.generation.0 == 0)
        {
            return Err(Error::Denied);
        }
        Ok(Self(Holder { grant, session }))
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum Subject {
    User(ActorId),
    Share(ReferenceId),
}

impl Grant {
    fn generation_for(self, subject: Subject) -> Option<Generation> {
        match subject {
            Subject::User(id) => (self.actor == id).then_some(self.user_generation),
            Subject::Share(id) => self.share.filter(|s| s.id == id).map(|s| s.generation),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Soft,
    Hard,
}

/// Opaque editing handle. Use the replacement handle after each advance.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Edit {
    holder: Holder,
    epoch: u64,
    base: Version,
}

impl Edit {
    pub fn base(self) -> Version {
        self.base
    }

    pub fn epoch(self) -> u64 {
        self.epoch
    }
}

impl fmt::Debug for Edit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Edit([redacted])")
    }
}

struct Lease {
    edit: Edit,
    mode: Mode,
    expires_at: u64,
}

pub enum Save {
    CheckedOut(Edit),
    /// Explicit recovery from a verified ancestor. Resolve the original grant
    /// from the pinned draft independently of the current access check.
    SaveAs {
        origin: Grant,
        base: Version,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    Explicit,
    StaleBase,
    Expired,
    Replaced,
}

#[must_use]
#[derive(Eq, PartialEq)]
pub enum Outcome {
    Advanced(Edit),
    SaveAs {
        grant: Grant,
        source: Version,
        current_head: Version,
        branch_head: Version,
        reason: Reason,
    },
}

impl fmt::Debug for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Advanced(_) => f.write_str("Advanced([redacted])"),
            Self::SaveAs { .. } => f.write_str("SaveAs([redacted])"),
        }
    }
}

pub struct CheckoutGuard {
    scope: Scope,
    head: Version,
    lineage: BTreeMap<VersionId, Version>,
    branch_tips: BTreeSet<VersionId>,
    last_epoch: u64,
    last_time: u64,
    lease: Option<Lease>,
    revoked: BTreeMap<Subject, Generation>,
}

fn check_child(parent: Version, child: Version) -> Result<(), Error> {
    if child.parent != Some(parent.id) || parent.revision.checked_add(1) != Some(child.revision) {
        return Err(Error::InvalidLineage);
    }
    Ok(())
}

fn deadline(now: u64, ttl_minutes: u32) -> Result<u64, Error> {
    // Match Drive's five-minute to one-day checkout window.
    if !(5..=1440).contains(&ttl_minutes) {
        return Err(Error::InvalidTtl);
    }
    now.checked_add(u64::from(ttl_minutes) * 60)
        .ok_or(Error::InvalidTtl)
}

impl CheckoutGuard {
    /// Initialize an unlocked ref from its authoritative root-to-head path.
    /// Retain the last issued epoch across reconstruction and replay revocation
    /// fences before admitting operations. Zero means no checkout has existed.
    pub fn new(scope: Scope, path: &[Version], last_epoch: u64) -> Result<Self, Error> {
        if scope.tenant_id <= 0 || scope.generation.0 == 0 {
            return Err(Error::Denied);
        }
        let (&root, rest) = path.split_first().ok_or(Error::InvalidLineage)?;
        if root.parent.is_some() || root.revision.get() != 1 {
            return Err(Error::InvalidLineage);
        }
        let mut lineage = BTreeMap::from([(root.id, root)]);
        let mut head = root;
        for &child in rest {
            check_child(head, child)?;
            if lineage.insert(child.id, child).is_some() {
                return Err(Error::ReusedVersion);
            }
            head = child;
        }
        Ok(Self {
            scope,
            head,
            lineage,
            branch_tips: BTreeSet::new(),
            last_epoch,
            last_time: 0,
            lease: None,
            revoked: BTreeMap::new(),
        })
    }

    /// Apply a trusted revocation through the indicated generation (inclusive).
    /// Deliver to every affected ref. No clock tick or holder request is needed.
    /// Returns true only when this event removed a checkout.
    pub fn revoke(
        &mut self,
        scope: Scope,
        subject: Subject,
        through: Generation,
    ) -> Result<bool, Error> {
        if scope != self.scope || through.0 == 0 {
            return Err(Error::Denied);
        }
        let fence = self.revoked.entry(subject).or_insert(through);
        *fence = (*fence).max(through);
        let release = self.lease.as_ref().is_some_and(|lease| {
            lease
                .edit
                .holder
                .grant
                .generation_for(subject)
                .is_some_and(|g| g <= *fence)
        });
        if release {
            self.lease = None;
        }
        Ok(release)
    }

    fn admit(&mut self, access: Access, now: u64) -> Result<Holder, Error> {
        let holder = access.0;
        let grant = holder.grant;
        let revoked = |subject, generation| {
            self.revoked
                .get(&subject)
                .is_some_and(|&fence| generation <= fence)
        };
        if grant.scope != self.scope
            || revoked(Subject::User(grant.actor), grant.user_generation)
            || grant
                .share
                .is_some_and(|s| revoked(Subject::Share(s.id), s.generation))
        {
            return Err(Error::Denied);
        }
        if now < self.last_time {
            return Err(Error::InvalidTime);
        }
        self.last_time = now;
        Ok(holder)
    }

    pub fn checkout(
        &mut self,
        access: Access,
        expected: Version,
        mode: Mode,
        now: u64,
        ttl_minutes: u32,
    ) -> Result<Edit, Error> {
        let holder = self.admit(access, now)?;
        if expected != self.head {
            return Err(Error::StaleBase);
        }
        if self.lease.as_ref().is_some_and(|l| now < l.expires_at) {
            return Err(Error::Locked);
        }
        let expires_at = deadline(now, ttl_minutes)?;
        let epoch = self
            .last_epoch
            .checked_add(1)
            .ok_or(Error::EpochExhausted)?;
        let edit = Edit {
            holder,
            epoch,
            base: self.head,
        };
        self.last_epoch = epoch;
        self.lease = Some(Lease {
            edit,
            mode,
            expires_at,
        });
        Ok(edit)
    }

    fn held(&mut self, access: Access, edit: Edit, now: u64) -> Result<&mut Lease, Error> {
        if self.admit(access, now)? != edit.holder {
            return Err(Error::Denied);
        }
        self.lease
            .as_mut()
            .filter(|l| l.edit == edit && now < l.expires_at)
            .ok_or(Error::LeaseLost)
    }

    /// Return the exclusive deadline in server seconds. Retries cannot shorten it.
    pub fn renew(
        &mut self,
        access: Access,
        edit: Edit,
        now: u64,
        ttl_minutes: u32,
    ) -> Result<u64, Error> {
        let lease = self.held(access, edit, now)?;
        lease.expires_at = lease.expires_at.max(deadline(now, ttl_minutes)?);
        Ok(lease.expires_at)
    }

    pub fn release(&mut self, access: Access, edit: Edit, now: u64) -> Result<(), Error> {
        self.held(access, edit, now)?;
        self.lease = None;
        Ok(())
    }

    /// A draft must be a fresh direct child of its pinned source. Only the
    /// current lease and exact head can advance this ref. Branch tips cannot
    /// become ancestors of this ref through a later Save As.
    pub fn save(
        &mut self,
        access: Access,
        request: Save,
        draft: Version,
        now: u64,
    ) -> Result<Outcome, Error> {
        let holder = self.admit(access, now)?;
        let (source, edit) = match request {
            Save::CheckedOut(edit) if edit.holder == holder => (edit.base, Some(edit)),
            Save::SaveAs { origin, base } if origin == holder.grant => (base, None),
            _ => return Err(Error::Denied),
        };
        let live = self.lease.as_ref().filter(|l| now < l.expires_at);
        if live.is_some_and(|l| {
            l.mode == Mode::Hard
                && (l.edit.holder != holder || edit.is_some_and(|e| e.epoch != l.edit.epoch))
        }) {
            return Err(Error::Locked);
        }
        if self.lineage.get(&source.id) != Some(&source) {
            return Err(Error::InvalidLineage);
        }
        check_child(source, draft)?;
        if self.lineage.contains_key(&draft.id) || self.branch_tips.contains(&draft.id) {
            return Err(Error::ReusedVersion);
        }
        let reason = match (edit, self.lease.as_mut()) {
            (None, _) => Reason::Explicit,
            _ if source != self.head => Reason::StaleBase,
            (Some(edit), Some(lease)) if lease.edit == edit => {
                if now >= lease.expires_at {
                    Reason::Expired
                } else {
                    self.lineage.insert(draft.id, draft);
                    self.head = draft;
                    lease.edit.base = draft;
                    return Ok(Outcome::Advanced(lease.edit));
                }
            }
            _ => Reason::Replaced,
        };
        self.branch_tips.insert(draft.id);
        Ok(Outcome::SaveAs {
            grant: holder.grant,
            source,
            current_head: self.head,
            branch_head: draft,
            reason,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{NodeId, SpaceId};
    use std::num::NonZeroU64;

    fn scope() -> Scope {
        Scope {
            tenant_id: 1,
            owner: ActorId::new(2).unwrap(),
            file: File {
                space: SpaceId::new(3).unwrap(),
                node: NodeId::new(4).unwrap(),
            },
            branch: None,
            generation: Generation(5),
            app: App::WordSet,
        }
    }

    fn owner() -> Grant {
        Grant {
            scope: scope(),
            actor: scope().owner,
            user_generation: Generation(6),
            share: None,
        }
    }

    fn share() -> Share {
        Share {
            id: ReferenceId::new(7).unwrap(),
            generation: Generation(8),
        }
    }

    fn writer() -> Grant {
        Grant {
            actor: ActorId::new(9).unwrap(),
            share: Some(share()),
            ..owner()
        }
    }

    fn access(grant: Grant) -> Access {
        Access::bind(
            Some(grant.scope.tenant_id),
            grant.actor,
            grant.user_generation,
            NonZeroU128::MIN,
            Some(grant),
        )
        .unwrap()
    }

    fn version(id: i64, revision: u64, parent: Option<i64>) -> Version {
        Version {
            id: VersionId::new(id).unwrap(),
            revision: NonZeroU64::new(revision).unwrap(),
            parent: parent.map(|p| VersionId::new(p).unwrap()),
        }
    }

    fn root() -> Version {
        version(10, 1, None)
    }

    fn base() -> Version {
        version(20, 2, Some(10))
    }

    fn draft(id: i64) -> Version {
        version(id, 3, Some(20))
    }

    fn guard() -> CheckoutGuard {
        CheckoutGuard::new(scope(), &[root(), base()], 4).unwrap()
    }

    fn open(g: &mut CheckoutGuard, grant: Grant, mode: Mode, now: u64) -> Edit {
        g.checkout(access(grant), base(), mode, now, 5).unwrap()
    }

    fn offline(origin: Grant, base: Version) -> Save {
        Save::SaveAs { origin, base }
    }

    fn branch(grant: Grant, current_head: Version, id: i64, reason: Reason) -> Outcome {
        Outcome::SaveAs {
            grant,
            source: base(),
            current_head,
            branch_head: draft(id),
            reason,
        }
    }

    #[test]
    fn require_live_edit_rights_for_the_exact_authenticated_member() {
        let w = writer();
        let bind = |domain, actor, generation, live| {
            Access::bind(domain, actor, generation, NonZeroU128::MIN, live).err()
        };
        for domain in [None, Some(0), Some(2)] {
            assert_eq!(
                bind(domain, w.actor, w.user_generation, Some(w)),
                Some(Error::Denied)
            );
        }
        assert_eq!(
            bind(Some(1), w.actor, w.user_generation, None),
            Some(Error::Denied)
        );
        assert_eq!(
            bind(Some(1), owner().actor, w.user_generation, Some(w)),
            Some(Error::Denied)
        );
        assert_eq!(
            bind(Some(1), w.actor, Generation(7), Some(w)),
            Some(Error::Denied)
        );
        for grant in [
            Grant { share: None, ..w },
            Grant {
                share: Some(share()),
                ..owner()
            },
            Grant {
                user_generation: Generation(0),
                ..w
            },
            Grant {
                share: Some(Share {
                    generation: Generation(0),
                    ..share()
                }),
                ..w
            },
        ] {
            assert_eq!(
                bind(Some(1), grant.actor, grant.user_generation, Some(grant)),
                Some(Error::Denied)
            );
        }
    }

    #[test]
    fn reject_invalid_and_substituted_scopes_before_lock_or_history_checks() {
        let s = scope();
        for invalid in [
            Scope { tenant_id: 0, ..s },
            Scope { tenant_id: -1, ..s },
            Scope {
                generation: Generation(0),
                ..s
            },
        ] {
            assert!(matches!(
                CheckoutGuard::new(invalid, &[root()], 0),
                Err(Error::Denied)
            ));
        }
        let mut g = guard();
        let edit = open(&mut g, writer(), Mode::Hard, 5);
        for other in [
            Scope { tenant_id: 2, ..s },
            Scope {
                owner: ActorId::new(11).unwrap(),
                ..s
            },
            Scope {
                generation: Generation(6),
                ..s
            },
            Scope {
                branch: Some(ReferenceId::new(1).unwrap()),
                ..s
            },
            Scope {
                file: File {
                    space: SpaceId::new(1).unwrap(),
                    ..s.file
                },
                ..s
            },
            Scope {
                file: File {
                    node: NodeId::new(1).unwrap(),
                    ..s.file
                },
                ..s
            },
            Scope {
                app: App::GridSet,
                ..s
            },
        ] {
            let grant = Grant {
                scope: other,
                ..writer()
            };
            assert_eq!(
                g.checkout(access(grant), root(), Mode::Soft, 5, 5),
                Err(Error::Denied)
            );
            assert_eq!(
                g.save(access(grant), offline(grant, root()), draft(30), 5),
                Err(Error::Denied)
            );
            assert_eq!(
                g.revoke(other, Subject::User(grant.actor), Generation(6)),
                Err(Error::Denied)
            );
        }
        assert_eq!(g.release(access(writer()), edit, 5), Ok(()));
    }

    #[test]
    fn a_handle_cannot_change_session_actor_share_or_generation() {
        let mut g = guard();
        let w = writer();
        let edit = open(&mut g, w, Mode::Soft, 1);
        let other_session = || {
            Access::bind(
                Some(1),
                w.actor,
                w.user_generation,
                NonZeroU128::new(2).unwrap(),
                Some(w),
            )
            .unwrap()
        };
        assert_eq!(g.release(other_session(), edit, 1), Err(Error::Denied));
        assert_eq!(
            g.save(other_session(), Save::CheckedOut(edit), draft(30), 1),
            Err(Error::Denied)
        );
        for other in [
            owner(),
            Grant {
                actor: ActorId::new(10).unwrap(),
                ..w
            },
            Grant {
                user_generation: Generation(7),
                ..w
            },
            Grant {
                share: Some(Share {
                    id: ReferenceId::new(8).unwrap(),
                    ..share()
                }),
                ..w
            },
            Grant {
                share: Some(Share {
                    generation: Generation(9),
                    ..share()
                }),
                ..w
            },
        ] {
            assert_eq!(g.renew(access(other), edit, 1, 5), Err(Error::Denied));
            assert_eq!(g.release(access(other), edit, 1), Err(Error::Denied));
            assert_eq!(
                g.save(access(other), Save::CheckedOut(edit), draft(30), 1),
                Err(Error::Denied)
            );
        }
        assert_eq!(g.renew(access(w), edit, 1, 5), Ok(301));
    }

    #[test]
    fn exact_expiry_fences_old_handles_even_after_same_session_reacquisition() {
        let mut g = guard();
        let old = open(&mut g, owner(), Mode::Soft, 1);
        assert_eq!(old.epoch(), 5);
        assert_eq!(g.renew(access(owner()), old, 2, 10), Ok(602));
        assert_eq!(g.renew(access(owner()), old, 3, 5), Ok(602));
        for grant in [owner(), writer()] {
            assert_eq!(
                g.checkout(access(grant), base(), Mode::Hard, 601, 5),
                Err(Error::Locked)
            );
        }
        assert_eq!(g.renew(access(owner()), old, 602, 5), Err(Error::LeaseLost));
        assert_eq!(
            g.release(access(owner()), old, 601),
            Err(Error::InvalidTime)
        );
        assert_eq!(
            g.save(access(owner()), Save::CheckedOut(old), draft(30), 602),
            Ok(branch(owner(), base(), 30, Reason::Expired))
        );
        let current = open(&mut g, owner(), Mode::Soft, 602);
        assert_eq!(current.epoch(), 6);
        assert_eq!(g.release(access(owner()), old, 602), Err(Error::LeaseLost));
        assert_eq!(
            g.save(access(owner()), Save::CheckedOut(old), draft(31), 602),
            Ok(branch(owner(), base(), 31, Reason::Replaced))
        );
        assert_eq!(g.release(access(owner()), current, 602), Ok(()));
        assert_eq!(open(&mut g, writer(), Mode::Hard, 602).epoch(), 7);
    }

    #[test]
    fn invalid_deadlines_and_epoch_overflow_never_issue_or_extend_a_lease() {
        let mut g = guard();
        for ttl in [0, 4, 1441, u32::MAX] {
            assert_eq!(
                g.checkout(access(owner()), base(), Mode::Soft, 1, ttl),
                Err(Error::InvalidTtl)
            );
        }
        let edit = g
            .checkout(access(owner()), base(), Mode::Soft, 1, 1440)
            .unwrap();
        assert_eq!(edit.epoch(), 5);
        assert_eq!(
            g.renew(access(owner()), edit, 2, 1441),
            Err(Error::InvalidTtl)
        );
        assert_eq!(g.renew(access(owner()), edit, 2, 5), Ok(86401));
        assert_eq!(
            g.checkout(access(owner()), base(), Mode::Soft, u64::MAX - 299, 5),
            Err(Error::InvalidTtl)
        );

        let mut g = CheckoutGuard::new(scope(), &[root(), base()], u64::MAX - 1).unwrap();
        let edit = open(&mut g, owner(), Mode::Soft, u64::MAX - 300);
        assert_eq!(edit.epoch(), u64::MAX);
        assert_eq!(
            g.renew(access(owner()), edit, u64::MAX - 1, 5),
            Err(Error::InvalidTtl)
        );
        assert_eq!(
            g.checkout(access(writer()), base(), Mode::Soft, u64::MAX, 5),
            Err(Error::InvalidTtl)
        );
        let mut exhausted = CheckoutGuard::new(scope(), &[root()], u64::MAX).unwrap();
        assert_eq!(
            exhausted.checkout(access(owner()), root(), Mode::Hard, 0, 5),
            Err(Error::EpochExhausted)
        );
    }

    #[test]
    fn reject_broken_paths_and_forged_lineage_before_reserving_a_draft() {
        for path in [
            vec![],
            vec![base()],
            vec![version(10, 1, Some(10))],
            vec![root(), version(20, 2, None)],
            vec![root(), version(20, 2, Some(11))],
            vec![root(), version(20, 3, Some(10))],
        ] {
            assert!(matches!(
                CheckoutGuard::new(scope(), &path, 0),
                Err(Error::InvalidLineage)
            ));
        }
        assert!(matches!(
            CheckoutGuard::new(scope(), &[root(), base(), draft(10)], 0),
            Err(Error::ReusedVersion)
        ));
        assert_eq!(
            check_child(version(10, u64::MAX, None), base()),
            Err(Error::InvalidLineage)
        );

        let mut g = guard();
        for forged in [
            version(20, 2, Some(11)),
            version(20, 3, Some(10)),
            version(22, 2, Some(10)),
        ] {
            assert_eq!(
                g.checkout(access(owner()), forged, Mode::Soft, 1, 5),
                Err(Error::StaleBase)
            );
            assert_eq!(
                g.save(access(owner()), offline(owner(), forged), draft(30), 1),
                Err(Error::InvalidLineage)
            );
        }
        let edit = open(&mut g, owner(), Mode::Soft, 1);
        for invalid in [
            version(30, 3, Some(10)),
            version(30, 4, Some(20)),
            version(30, 3, None),
        ] {
            assert_eq!(
                g.save(access(owner()), Save::CheckedOut(edit), invalid, 1),
                Err(Error::InvalidLineage)
            );
        }
        for id in [10, 20] {
            assert_eq!(
                g.save(access(owner()), Save::CheckedOut(edit), draft(id), 1),
                Err(Error::ReusedVersion)
            );
        }
        assert!(
            matches!(g.save(access(owner()), Save::CheckedOut(edit), draft(30), 1),
            Ok(Outcome::Advanced(next)) if next.base() == draft(30))
        );
    }

    #[test]
    fn stale_saves_branch_from_their_own_base_without_moving_the_winning_head() {
        let mut g = guard();
        let old = open(&mut g, writer(), Mode::Soft, 0);
        let winner = open(&mut g, owner(), Mode::Soft, 300);
        let next = Edit {
            base: draft(30),
            ..winner
        };
        assert_eq!(
            g.save(access(owner()), Save::CheckedOut(winner), draft(30), 301),
            Ok(Outcome::Advanced(next))
        );
        assert_eq!(
            g.renew(access(owner()), winner, 302, 5),
            Err(Error::LeaseLost)
        );
        for (grant, edit, id) in [(owner(), winner, 31), (writer(), old, 32)] {
            assert_eq!(
                g.save(access(grant), Save::CheckedOut(edit), draft(id), 302),
                Ok(branch(grant, draft(30), id, Reason::StaleBase))
            );
            assert_eq!(
                g.save(access(grant), Save::CheckedOut(edit), draft(id), 302),
                Err(Error::ReusedVersion)
            );
            assert_eq!(
                g.save(
                    access(grant),
                    offline(grant, draft(id)),
                    version(40, 4, Some(id)),
                    302
                ),
                Err(Error::InvalidLineage)
            );
        }
        let child = version(40, 4, Some(30));
        assert_eq!(
            g.save(access(owner()), Save::CheckedOut(next), child, 303),
            Ok(Outcome::Advanced(Edit {
                base: child,
                ..next
            }))
        );
        assert_eq!(
            g.save(access(writer()), offline(writer(), base()), draft(33), 303),
            Ok(branch(writer(), child, 33, Reason::Explicit))
        );
        assert_eq!(g.head, child);
    }

    #[test]
    fn hard_lock_blocks_other_sessions_and_soft_lock_preserves_both_versions() {
        let mut g = guard();
        let old = open(&mut g, writer(), Mode::Soft, 0);
        let hard = open(&mut g, owner(), Mode::Hard, 300);
        for request in [Save::CheckedOut(old), offline(writer(), base())] {
            assert_eq!(
                g.save(access(writer()), request, draft(30), 301),
                Err(Error::Locked)
            );
        }
        assert_eq!(g.release(access(owner()), hard, 301), Ok(()));
        let soft = open(&mut g, owner(), Mode::Soft, 301);
        assert_eq!(
            g.save(access(writer()), Save::CheckedOut(old), draft(30), 301),
            Ok(branch(writer(), base(), 30, Reason::Replaced))
        );
        assert_eq!(
            g.save(access(writer()), offline(writer(), base()), draft(31), 301),
            Ok(branch(writer(), base(), 31, Reason::Explicit))
        );
        assert_eq!(
            g.save(access(owner()), Save::CheckedOut(soft), draft(31), 301),
            Err(Error::ReusedVersion)
        );
        assert_eq!(g.head, base());
        assert_eq!(g.renew(access(owner()), soft, 302, 5), Ok(602));
    }

    #[test]
    fn user_and_share_revocation_evict_immediately_and_fence_delayed_operations() {
        let w = writer();
        for (subject, through, regrant) in [
            (
                Subject::User(w.actor),
                w.user_generation,
                Grant {
                    user_generation: Generation(7),
                    ..w
                },
            ),
            (
                Subject::Share(share().id),
                share().generation,
                Grant {
                    share: Some(Share {
                        generation: Generation(9),
                        ..share()
                    }),
                    ..w
                },
            ),
        ] {
            let mut g = guard();
            let old = open(&mut g, w, Mode::Hard, 0);
            let pending = access(w);
            assert_eq!(
                g.revoke(scope(), subject, Generation(0)),
                Err(Error::Denied)
            );
            assert_eq!(g.revoke(scope(), subject, Generation(1)), Ok(false));
            assert_eq!(g.revoke(scope(), subject, through), Ok(true));
            assert_eq!(g.revoke(scope(), subject, through), Ok(false));
            assert_eq!(
                g.save(pending, Save::CheckedOut(old), draft(30), 0),
                Err(Error::Denied)
            );
            assert_eq!(
                g.save(access(w), offline(writer(), base()), draft(30), 0),
                Err(Error::Denied)
            );
            assert_eq!(g.renew(access(w), old, 0, 5), Err(Error::Denied));
            assert_eq!(g.release(access(w), old, 0), Err(Error::Denied));
            assert_eq!(
                g.checkout(access(w), base(), Mode::Hard, 0, 5),
                Err(Error::Denied)
            );
            let replacement = open(&mut g, owner(), Mode::Hard, 0);
            assert_eq!(g.release(access(owner()), replacement, 0), Ok(()));
            assert_eq!(
                g.save(access(regrant), offline(w, base()), draft(30), 0),
                Err(Error::Denied)
            );
            let fresh = open(&mut g, regrant, Mode::Soft, 0);
            assert_eq!(g.revoke(scope(), subject, Generation(1)), Ok(false));
            assert_eq!(g.revoke(scope(), subject, through), Ok(false));
            assert_eq!(
                g.save(access(regrant), Save::CheckedOut(old), draft(30), 0),
                Err(Error::Denied)
            );
            assert_eq!(
                g.save(access(regrant), Save::CheckedOut(fresh), draft(30), 0),
                Ok(Outcome::Advanced(Edit {
                    base: draft(30),
                    ..fresh
                }))
            );
        }
    }

    #[test]
    fn unrelated_revocations_do_not_break_the_lease_or_reset_a_fence() {
        let mut g = guard();
        let edit = open(&mut g, owner(), Mode::Hard, 5);
        let user = Subject::User(writer().actor);
        assert_eq!(g.revoke(scope(), user, Generation(10)), Ok(false));
        assert_eq!(g.revoke(scope(), user, Generation(1)), Ok(false));
        assert_eq!(
            g.revoke(scope(), Subject::Share(share().id), Generation(1)),
            Ok(false)
        );
        assert_eq!(
            g.checkout(access(writer()), base(), Mode::Soft, 5, 5),
            Err(Error::Denied)
        );
        assert_eq!(g.renew(access(owner()), edit, 5, 5), Ok(305));
        assert_eq!(
            g.revoke(scope(), Subject::User(owner().actor), Generation(6)),
            Ok(true)
        );
        assert_eq!(
            g.save(access(owner()), Save::CheckedOut(edit), draft(30), 5),
            Err(Error::Denied)
        );
        let fresh = Grant {
            user_generation: Generation(11),
            ..writer()
        };
        assert_eq!(open(&mut g, fresh, Mode::Hard, 5).epoch(), 6);
    }

    #[test]
    fn debug_omits_sessions_grants_and_history() {
        let edit = open(&mut guard(), writer(), Mode::Hard, 1);
        assert_eq!(format!("{edit:?}"), "Edit([redacted])");
        assert_eq!(
            format!("{:?}", Outcome::Advanced(edit)),
            "Advanced([redacted])"
        );
        assert_eq!(
            format!("{:?}", branch(writer(), base(), 31, Reason::Explicit)),
            "SaveAs([redacted])"
        );
    }
}
