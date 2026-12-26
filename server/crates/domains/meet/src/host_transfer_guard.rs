//! In-memory role guard for one meeting. Serialize all role checks, changes
//! and committed presence events through the same instance. Bind the caller
//! to its verified session and check the epoch again at the point of use.
//! Reducers own durable authority. This guard performs no I/O or media eviction.
#![forbid(unsafe_code)]

use crate::lobby_guest_policy::Identity;
use setjoin_contracts::ids::{ActorId, MeetingId};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const MAX_MEMBERS: usize = 1024;
const MAX_COHOSTS: usize = 32;
const MAX_REVOKED: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Membership {
    TenantMember,
    GuestAccount,
    External,
    Unverified,
}

/// Supply live, admitted participants from committed meeting and directory
/// facts only. Authenticated guest accounts also have a User identity.
#[derive(Clone, Copy, Debug)]
pub struct Participant {
    pub meeting: MeetingId,
    pub identity: Identity,
    pub membership: Membership,
}

impl Participant {
    fn eligible_user(self) -> Result<ActorId, Denial> {
        match (self.identity, self.membership) {
            (Identity::User(user), Membership::TenantMember) => Ok(user),
            _ => Err(Denial::Ineligible),
        }
    }
}

/// Server-held handle for one admission. Pointer identity distinguishes even
/// identical users and epochs across reconnects and guard replacements.
pub struct Session {
    user: ActorId,
    admission: Arc<()>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Member,
    CoHost,
    Host,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    GrantCoHost,
    RevokeCoHost,
    TransferHost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Ineligible,
    WrongMeeting,
    AlreadyActive,
    Inactive,
    Revoked,
    NotHost,
    InvalidTransition,
    StaleEpoch,
    Capacity,
    EpochExhausted,
    Closed,
}

pub struct HostTransferGuard {
    meeting: MeetingId,
    epoch: u64,
    host: Option<ActorId>,
    members: BTreeMap<ActorId, Arc<()>>,
    cohosts: BTreeSet<ActorId>,
    revoked: BTreeSet<ActorId>,
}

impl HostTransferGuard {
    /// Initialize once from the committed active owner. There is no subsequent
    /// join-as-host path or automatic succession.
    pub fn new(owner: Participant) -> Result<(Self, Session), Denial> {
        let user = owner.eligible_user()?;
        let mut guard = Self {
            meeting: owner.meeting,
            epoch: 1,
            host: Some(user),
            members: BTreeMap::new(),
            cohosts: BTreeSet::new(),
            revoked: BTreeSet::new(),
        };
        let session = guard.register(user);
        Ok((guard, session))
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn host(&self) -> Option<ActorId> {
        self.host
    }

    /// Only eligible members need handles. A lobby admission alone can never
    /// be used as a role grant. Rejoining never restores a previous role.
    pub fn join(&mut self, participant: Participant) -> Result<Session, Denial> {
        if participant.meeting != self.meeting {
            return Err(Denial::WrongMeeting);
        }
        self.host.ok_or(Denial::Closed)?;
        let user = participant.eligible_user()?;
        if self.revoked.contains(&user) {
            return Err(Denial::Revoked);
        }
        if self.members.contains_key(&user) {
            return Err(Denial::AlreadyActive);
        }
        if self.members.len() >= MAX_MEMBERS {
            return Err(Denial::Capacity);
        }
        Ok(self.register(user))
    }

    fn register(&mut self, user: ActorId) -> Session {
        let admission = Arc::new(());
        self.members.insert(user, Arc::clone(&admission));
        Session { user, admission }
    }

    fn check_session(&self, session: &Session) -> Result<(), Denial> {
        self.host.ok_or(Denial::Closed)?;
        if !self
            .members
            .get(&session.user)
            .is_some_and(|current| Arc::ptr_eq(current, &session.admission))
        {
            return Err(Denial::Inactive);
        }
        Ok(())
    }

    /// Role snapshots are valid only at the supplied meeting epoch.
    pub fn role(&self, session: &Session, expected_epoch: u64) -> Result<Role, Denial> {
        self.check_session(session)?;
        if expected_epoch != self.epoch {
            return Err(Denial::StaleEpoch);
        }
        if self.host == Some(session.user) {
            Ok(Role::Host)
        } else if self.cohosts.contains(&session.user) {
            Ok(Role::CoHost)
        } else {
            Ok(Role::Member)
        }
    }

    /// Only the current host can change another live member's role. A transfer
    /// demotes the old host to member and consumes the target's co-host grant.
    pub fn change(
        &mut self,
        actor: &Session,
        target: &Session,
        expected_epoch: u64,
        change: Change,
    ) -> Result<u64, Denial> {
        if self.role(actor, expected_epoch)? != Role::Host {
            return Err(Denial::NotHost);
        }
        let role = self.role(target, expected_epoch)?;
        match (change, role) {
            (Change::GrantCoHost, Role::Member) => {
                if self.cohosts.len() >= MAX_COHOSTS {
                    return Err(Denial::Capacity);
                }
                self.advance()?;
                self.cohosts.insert(target.user);
            }
            (Change::RevokeCoHost, Role::CoHost) => {
                self.advance()?;
                self.cohosts.remove(&target.user);
            }
            (Change::TransferHost, Role::Member | Role::CoHost) => {
                self.advance()?;
                self.cohosts.remove(&target.user);
                self.host = Some(target.user);
            }
            _ => return Err(Denial::InvalidTransition),
        }
        Ok(self.epoch)
    }

    /// Apply a confirmed departure immediately, independent of request epochs.
    /// A delayed leave for an old admission cannot evict a replacement.
    pub fn depart(&mut self, session: &Session) -> Result<u64, Denial> {
        self.check_session(session)?;
        self.evict(session.user)
    }

    /// Committed loss of eligibility bars even a later join for this meeting.
    /// Fence revocations that arrive before admission as well.
    pub fn revoke(&mut self, user: ActorId) -> Result<u64, Denial> {
        self.host.ok_or(Denial::Closed)?;
        if self.revoked.contains(&user) {
            return Ok(self.epoch);
        }
        if self.revoked.len() >= MAX_REVOKED {
            self.advance()?;
            self.close();
            return Err(Denial::Capacity);
        }
        self.revoked.insert(user);
        self.evict(user)
    }

    fn evict(&mut self, user: ActorId) -> Result<u64, Denial> {
        self.advance()?;
        if self.host == Some(user) {
            self.close();
        } else {
            self.members.remove(&user);
            self.cohosts.remove(&user);
        }
        Ok(self.epoch)
    }

    fn advance(&mut self) -> Result<(), Denial> {
        let Some(next) = self.epoch.checked_add(1) else {
            // Never preserve authority if a revocation cannot be fenced.
            self.close();
            return Err(Denial::EpochExhausted);
        };
        self.epoch = next;
        Ok(())
    }

    fn close(&mut self) {
        self.host = None;
        self.members.clear();
        self.cohosts.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::ReferenceId;

    fn user(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn member(id: i64) -> Participant {
        Participant {
            meeting: MeetingId::new(1).unwrap(),
            identity: Identity::User(user(id)),
            membership: Membership::TenantMember,
        }
    }

    #[test]
    fn lobby_admission_and_user_identity_are_insufficient_for_either_role() -> Result<(), Denial> {
        let (mut guard, owner) = HostTransferGuard::new(member(1))?;
        let anonymous = Identity::Anonymous(ReferenceId::new(1).unwrap());
        for participant in [
            Participant {
                membership: Membership::GuestAccount,
                ..member(2)
            },
            Participant {
                membership: Membership::External,
                ..member(2)
            },
            Participant {
                membership: Membership::Unverified,
                ..member(2)
            },
            Participant {
                identity: anonymous,
                ..member(1)
            },
        ] {
            assert!(matches!(
                HostTransferGuard::new(participant),
                Err(Denial::Ineligible)
            ));
            assert!(matches!(guard.join(participant), Err(Denial::Ineligible)));
        }
        assert_eq!(guard.role(&owner, 1), Ok(Role::Host));
        Ok(())
    }

    #[test]
    fn only_the_host_can_delegate_and_self_changes_are_forbidden() -> Result<(), Denial> {
        let (mut guard, owner) = HostTransferGuard::new(member(1))?;
        let deputy = guard.join(member(2))?;
        let other = guard.join(member(3))?;
        assert_eq!(guard.change(&owner, &deputy, 1, Change::GrantCoHost), Ok(2));
        for change in [
            Change::GrantCoHost,
            Change::RevokeCoHost,
            Change::TransferHost,
        ] {
            assert_eq!(
                guard.change(&owner, &owner, 2, change),
                Err(Denial::InvalidTransition)
            );
            assert_eq!(
                guard.change(&deputy, &other, 2, change),
                Err(Denial::NotHost)
            );
            assert_eq!(
                guard.change(&other, &deputy, 2, change),
                Err(Denial::NotHost)
            );
        }
        assert_eq!(
            guard.change(&owner, &deputy, 2, Change::GrantCoHost),
            Err(Denial::InvalidTransition)
        );
        assert_eq!(
            guard.change(&owner, &other, 2, Change::RevokeCoHost),
            Err(Denial::InvalidTransition)
        );
        assert_eq!(guard.role(&deputy, 2), Ok(Role::CoHost));
        assert_eq!(guard.role(&other, 2), Ok(Role::Member));
        Ok(())
    }

    #[test]
    fn competing_transfers_have_one_winner_even_when_ownership_cycles() -> Result<(), Denial> {
        let (mut guard, first) = HostTransferGuard::new(member(1))?;
        let second = guard.join(member(2))?;
        let third = guard.join(member(3))?;
        guard.change(&first, &second, 1, Change::GrantCoHost)?;
        assert_eq!(
            guard.change(&first, &second, 2, Change::TransferHost),
            Ok(3)
        );
        assert_eq!(guard.host(), Some(user(2)));
        assert_eq!(guard.role(&first, 3), Ok(Role::Member));
        assert_eq!(guard.role(&second, 3), Ok(Role::Host));
        assert_eq!(
            guard.change(&first, &third, 2, Change::TransferHost),
            Err(Denial::StaleEpoch)
        );
        assert_eq!(
            guard.change(&first, &third, 3, Change::TransferHost),
            Err(Denial::NotHost)
        );
        assert_eq!(
            guard.change(&second, &first, 3, Change::TransferHost),
            Ok(4)
        );
        assert_eq!(
            guard.change(&first, &third, 2, Change::TransferHost),
            Err(Denial::StaleEpoch)
        );
        assert_eq!(guard.host(), Some(user(1)));
        assert_eq!(guard.role(&second, 4), Ok(Role::Member));
        assert_eq!(guard.role(&third, 4), Ok(Role::Member));
        Ok(())
    }

    #[test]
    fn revoke_cohost_fences_old_checks_and_pending_promotions() -> Result<(), Denial> {
        let (mut guard, owner) = HostTransferGuard::new(member(1))?;
        let deputy = guard.join(member(2))?;
        guard.change(&owner, &deputy, 1, Change::GrantCoHost)?;
        assert_eq!(
            guard.change(&owner, &deputy, 2, Change::RevokeCoHost),
            Ok(3)
        );
        assert_eq!(guard.role(&deputy, 2), Err(Denial::StaleEpoch));
        assert_eq!(guard.role(&deputy, 3), Ok(Role::Member));
        assert_eq!(
            guard.change(&owner, &deputy, 2, Change::TransferHost),
            Err(Denial::StaleEpoch)
        );
        assert_eq!(
            guard.change(&owner, &deputy, 4, Change::GrantCoHost),
            Err(Denial::StaleEpoch)
        );
        assert_eq!(guard.epoch(), 3);
        Ok(())
    }

    #[test]
    fn departure_strips_cohost_and_old_sessions_cannot_affect_rejoins() -> Result<(), Denial> {
        let (mut guard, owner) = HostTransferGuard::new(member(1))?;
        let old = guard.join(member(2))?;
        guard.change(&owner, &old, 1, Change::GrantCoHost)?;
        assert_eq!(guard.depart(&old), Ok(3));
        assert_eq!(guard.role(&old, 3), Err(Denial::Inactive));
        let current = guard.join(member(2))?;
        assert_eq!(guard.role(&current, 3), Ok(Role::Member));
        assert_eq!(
            guard.change(&owner, &old, 3, Change::TransferHost),
            Err(Denial::Inactive)
        );
        guard.change(&owner, &current, 3, Change::GrantCoHost)?;
        assert_eq!(guard.depart(&old), Err(Denial::Inactive));
        assert_eq!(guard.role(&current, 4), Ok(Role::CoHost));
        Ok(())
    }

    #[test]
    fn revocation_fences_live_and_future_admissions() -> Result<(), Denial> {
        let (mut guard, owner) = HostTransferGuard::new(member(1))?;
        let deputy = guard.join(member(2))?;
        guard.change(&owner, &deputy, 1, Change::GrantCoHost)?;
        assert_eq!(guard.revoke(user(2)), Ok(3));
        assert_eq!(guard.revoke(user(2)), Ok(3));
        assert_eq!(guard.role(&deputy, 3), Err(Denial::Inactive));
        assert_eq!(
            guard.change(&owner, &deputy, 3, Change::GrantCoHost),
            Err(Denial::Inactive)
        );
        assert_eq!(guard.revoke(user(3)), Ok(4));
        for id in [2, 3] {
            assert!(matches!(guard.join(member(id)), Err(Denial::Revoked)));
        }
        Ok(())
    }

    #[test]
    fn losing_the_host_closes_all_authority_without_succession() -> Result<(), Denial> {
        for revoked in [false, true] {
            let (mut guard, owner) = HostTransferGuard::new(member(1))?;
            let deputy = guard.join(member(2))?;
            guard.change(&owner, &deputy, 1, Change::GrantCoHost)?;
            if revoked {
                assert_eq!(guard.revoke(user(1)), Ok(3));
            } else {
                assert_eq!(guard.depart(&owner), Ok(3));
            }
            assert_eq!(guard.host(), None);
            assert_eq!(guard.role(&deputy, 3), Err(Denial::Closed));
            assert_eq!(
                guard.change(&owner, &deputy, 3, Change::TransferHost),
                Err(Denial::Closed)
            );
            assert!(matches!(guard.join(member(1)), Err(Denial::Closed)));
        }
        Ok(())
    }

    #[test]
    fn sessions_are_scoped_to_one_guard_even_with_same_ids() -> Result<(), Denial> {
        let (mut guard, owner) = HostTransferGuard::new(member(1))?;
        let (mut other, foreign) = HostTransferGuard::new(member(1))?;
        let target = guard.join(member(2))?;
        let foreign_target = other.join(member(2))?;
        let wrong_meeting = Participant {
            meeting: MeetingId::new(2).unwrap(),
            ..member(3)
        };
        assert!(matches!(
            guard.join(wrong_meeting),
            Err(Denial::WrongMeeting)
        ));
        assert!(matches!(guard.join(member(1)), Err(Denial::AlreadyActive)));
        assert_eq!(
            guard.change(&foreign, &target, 1, Change::TransferHost),
            Err(Denial::Inactive)
        );
        assert_eq!(
            guard.change(&owner, &foreign_target, 1, Change::GrantCoHost),
            Err(Denial::Inactive)
        );
        assert_eq!(guard.depart(&foreign), Err(Denial::Inactive));
        assert_eq!(guard.role(&owner, 1), Ok(Role::Host));
        Ok(())
    }

    #[test]
    fn cohost_limit_releases_on_departure_and_roster_is_bounded() -> Result<(), Denial> {
        let (mut guard, owner) = HostTransferGuard::new(member(1))?;
        let first = guard.join(member(2))?;
        guard.change(&owner, &first, 1, Change::GrantCoHost)?;
        for id in 3..=33 {
            let target = guard.join(member(id))?;
            guard.change(&owner, &target, guard.epoch(), Change::GrantCoHost)?;
        }
        let next = guard.join(member(34))?;
        assert_eq!(
            guard.change(&owner, &next, 33, Change::GrantCoHost),
            Err(Denial::Capacity)
        );
        guard.depart(&first)?;
        guard.change(&owner, &next, 34, Change::GrantCoHost)?;
        for id in 35..=1025 {
            guard.join(member(id))?;
        }
        assert!(matches!(guard.join(member(1026)), Err(Denial::Capacity)));
        assert_eq!(guard.role(&next, 35), Ok(Role::CoHost));
        Ok(())
    }

    #[test]
    fn exhausted_fences_never_wrap_or_leave_usable_grants() -> Result<(), Denial> {
        let (mut guard, owner) = HostTransferGuard::new(member(1))?;
        let deputy = guard.join(member(2))?;
        guard.epoch = u64::MAX - 1;
        guard.change(&owner, &deputy, guard.epoch(), Change::GrantCoHost)?;
        assert_eq!(guard.depart(&deputy), Err(Denial::EpochExhausted));
        assert_eq!(guard.epoch(), u64::MAX);
        assert_eq!(guard.role(&deputy, u64::MAX), Err(Denial::Closed));
        assert_eq!(guard.host(), None);

        let (mut guard, owner) = HostTransferGuard::new(member(1))?;
        for id in 2..=4097 {
            guard.revoke(user(id))?;
        }
        assert_eq!(guard.revoke(user(1)), Err(Denial::Capacity));
        assert_eq!(guard.epoch(), 4098);
        assert_eq!(guard.role(&owner, guard.epoch()), Err(Denial::Closed));
        Ok(())
    }
}
