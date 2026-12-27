//! G05 Stage A. In-memory invariants for one team's current membership.
//! Load the complete channel catalog and only active members from trusted
//! server state. Mutations model already authorized roster changes. Use
//! `visible_channel` for both discovery and access, with a verified viewer.
#![forbid(unsafe_code)]

pub use crate::direct_msg_block_guard::User;
use std::collections::{btree_map::Entry, BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Team {
    pub tenant_id: i64,
    pub team_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Channel {
    pub team: Team,
    pub channel_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelKind {
    Standard,
    Private,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TeamRole {
    Owner,
    Member,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    DuplicateChannel,
    DuplicateMember,
    NotActiveMember,
    LastOwner,
    UnavailableChannel,
}

struct ActiveMember {
    role: TeamRole,
    // A private grant cannot outlive this particular team membership.
    private_channels: BTreeSet<i64>,
}

pub struct ChannelMembershipPolicy {
    team: Team,
    standard: BTreeSet<i64>,
    private: BTreeSet<i64>,
    active: BTreeMap<i64, ActiveMember>,
}

impl ChannelMembershipPolicy {
    pub fn new(
        team: Team,
        owner: User,
        channels: &[(Channel, ChannelKind)],
    ) -> Result<Self, Denial> {
        if team.tenant_id <= 0 || team.team_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        let mut policy = Self {
            team,
            standard: BTreeSet::new(),
            private: BTreeSet::new(),
            active: BTreeMap::new(),
        };
        policy.add_team_member(owner, TeamRole::Owner)?;
        for &(channel, kind) in channels {
            if channel.team != team || channel.channel_id <= 0 {
                return Err(Denial::InvalidScope);
            }
            let (catalog, other) = match kind {
                ChannelKind::Standard => (&mut policy.standard, &policy.private),
                ChannelKind::Private => (&mut policy.private, &policy.standard),
            };
            if other.contains(&channel.channel_id) || !catalog.insert(channel.channel_id) {
                return Err(Denial::DuplicateChannel);
            }
        }
        Ok(policy)
    }

    fn user_id(&self, user: User) -> Result<i64, Denial> {
        if user.tenant_id != self.team.tenant_id || user.user_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        Ok(user.user_id)
    }

    /// A duplicate admission must never overwrite an owner's role or grants.
    pub fn add_team_member(&mut self, user: User, role: TeamRole) -> Result<(), Denial> {
        let id = self.user_id(user)?;
        let Entry::Vacant(slot) = self.active.entry(id) else {
            return Err(Denial::DuplicateMember);
        };
        slot.insert(ActiveMember {
            role,
            private_channels: BTreeSet::new(),
        });
        Ok(())
    }

    /// Removal also models deactivation. A later admission starts with no
    /// private grants, even if the user rejoins with the same ID.
    pub fn remove_team_member(&mut self, user: User) -> Result<(), Denial> {
        let id = self.user_id(user)?;
        let member = self.active.get(&id).ok_or(Denial::NotActiveMember)?;
        if member.role == TeamRole::Owner
            && !self
                .active
                .iter()
                .any(|(&other, m)| other != id && m.role == TeamRole::Owner)
        {
            return Err(Denial::LastOwner);
        }
        self.active.remove(&id);
        Ok(())
    }

    /// Apply an explicit server grant. This is never a self-join operation.
    pub fn grant_private(&mut self, user: User, channel: Channel) -> Result<(), Denial> {
        let id = self.user_id(user)?;
        let member = self.active.get_mut(&id).ok_or(Denial::NotActiveMember)?;
        if channel.team != self.team || !self.private.contains(&channel.channel_id) {
            return Err(Denial::UnavailableChannel);
        }
        member.private_channels.insert(channel.channel_id);
        Ok(())
    }

    /// Hidden and missing channels have the same result, including for team owners.
    pub fn visible_channel(&self, viewer: User, channel: Channel) -> Option<ChannelKind> {
        if channel.team != self.team {
            return None;
        }
        let id = self.user_id(viewer).ok()?;
        let member = self.active.get(&id)?;
        // Never consult the private catalog on a viewer's lookup.
        if self.standard.contains(&channel.channel_id) {
            return Some(ChannelKind::Standard);
        }
        member
            .private_channels
            .contains(&channel.channel_id)
            .then_some(ChannelKind::Private)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ChannelKind::{Private, Standard};
    use TeamRole::{Member, Owner};

    const TEAM: Team = Team {
        tenant_id: 1,
        team_id: 10,
    };
    const ALICE: User = User {
        tenant_id: 1,
        user_id: 11,
    };
    const BOB: User = User {
        tenant_id: 1,
        user_id: 12,
    };

    const fn channel(channel_id: i64) -> Channel {
        Channel {
            team: TEAM,
            channel_id,
        }
    }

    const GENERAL: Channel = channel(1);
    const PROJECT: Channel = channel(2);
    const FINANCE: Channel = channel(3);
    const LEGAL: Channel = channel(4);
    const MISSING: Channel = channel(5);

    fn policy() -> Result<ChannelMembershipPolicy, Denial> {
        ChannelMembershipPolicy::new(
            TEAM,
            ALICE,
            &[
                (GENERAL, Standard),
                (PROJECT, Standard),
                (FINANCE, Private),
                (LEGAL, Private),
            ],
        )
    }

    #[test]
    fn private_grant_requires_active_membership_in_this_team() -> Result<(), Denial> {
        let mut policy = policy()?;
        assert_eq!(
            policy.grant_private(BOB, FINANCE),
            Err(Denial::NotActiveMember)
        );
        assert_eq!(policy.visible_channel(BOB, GENERAL), None);
        policy.add_team_member(BOB, Member)?;
        assert_eq!(policy.visible_channel(BOB, GENERAL), Some(Standard));
        assert_eq!(policy.visible_channel(BOB, FINANCE), None);
        assert_eq!(
            policy.grant_private(BOB, GENERAL),
            Err(Denial::UnavailableChannel)
        );
        policy.grant_private(BOB, FINANCE)?;
        assert_eq!(policy.visible_channel(BOB, FINANCE), Some(Private));
        assert_eq!(policy.visible_channel(BOB, LEGAL), None);
        Ok(())
    }

    #[test]
    fn removal_revokes_every_channel_and_rejoin_only_restores_standard() -> Result<(), Denial> {
        let mut policy = policy()?;
        policy.add_team_member(BOB, Member)?;
        policy.grant_private(ALICE, FINANCE)?;
        for channel in [FINANCE, LEGAL] {
            policy.grant_private(BOB, channel)?;
            assert_eq!(policy.visible_channel(BOB, channel), Some(Private));
        }
        for channel in [GENERAL, PROJECT] {
            assert_eq!(policy.visible_channel(BOB, channel), Some(Standard));
        }

        policy.remove_team_member(BOB)?;
        for channel in [GENERAL, PROJECT, FINANCE, LEGAL] {
            assert_eq!(policy.visible_channel(BOB, channel), None);
        }
        assert_eq!(
            policy.grant_private(BOB, LEGAL),
            Err(Denial::NotActiveMember)
        );
        assert_eq!(policy.visible_channel(ALICE, FINANCE), Some(Private));
        policy.add_team_member(BOB, Member)?;
        for channel in [GENERAL, PROJECT] {
            assert_eq!(policy.visible_channel(BOB, channel), Some(Standard));
        }
        for channel in [FINANCE, LEGAL] {
            assert_eq!(policy.visible_channel(BOB, channel), None);
        }
        Ok(())
    }

    #[test]
    fn last_owner_cannot_be_replaced_or_removed_even_with_other_members() -> Result<(), Denial> {
        let mut policy = policy()?;
        policy.add_team_member(BOB, Member)?;
        policy.grant_private(ALICE, LEGAL)?;
        assert_eq!(
            policy.add_team_member(ALICE, Member),
            Err(Denial::DuplicateMember)
        );
        assert_eq!(policy.remove_team_member(ALICE), Err(Denial::LastOwner));
        assert_eq!(policy.visible_channel(ALICE, LEGAL), Some(Private));
        policy.remove_team_member(BOB)?;
        policy.add_team_member(BOB, Owner)?;
        policy.remove_team_member(ALICE)?;
        assert_eq!(policy.visible_channel(ALICE, LEGAL), None);
        assert_eq!(policy.remove_team_member(BOB), Err(Denial::LastOwner));
        Ok(())
    }

    #[test]
    fn foreign_users_and_channels_cannot_reuse_local_ids() -> Result<(), Denial> {
        let mut policy = policy()?;
        policy.add_team_member(BOB, Member)?;
        policy.grant_private(BOB, FINANCE)?;
        let foreign = User {
            tenant_id: 2,
            ..BOB
        };
        assert_eq!(policy.visible_channel(foreign, GENERAL), None);
        assert_eq!(policy.visible_channel(foreign, FINANCE), None);
        assert_eq!(
            policy.add_team_member(foreign, Owner),
            Err(Denial::InvalidScope)
        );
        assert_eq!(
            policy.grant_private(foreign, LEGAL),
            Err(Denial::InvalidScope)
        );
        assert_eq!(
            policy.remove_team_member(foreign),
            Err(Denial::InvalidScope)
        );
        for team in [
            Team {
                tenant_id: 2,
                ..TEAM
            },
            Team {
                team_id: 20,
                ..TEAM
            },
        ] {
            let other = Channel { team, ..FINANCE };
            assert_eq!(policy.visible_channel(BOB, other), None);
            assert_eq!(
                policy.grant_private(ALICE, other),
                Err(Denial::UnavailableChannel)
            );
        }
        assert_eq!(policy.visible_channel(BOB, FINANCE), Some(Private));
        assert_eq!(policy.visible_channel(BOB, LEGAL), None);
        assert_eq!(policy.visible_channel(ALICE, FINANCE), None);
        Ok(())
    }

    #[test]
    fn private_channels_look_missing_even_to_uninvited_owners() -> Result<(), Denial> {
        let mut policy = policy()?;
        policy.add_team_member(BOB, Member)?;
        policy.grant_private(ALICE, FINANCE)?;
        policy.grant_private(BOB, LEGAL)?;
        for (viewer, hidden) in [(ALICE, LEGAL), (BOB, FINANCE)] {
            assert_eq!(policy.visible_channel(viewer, MISSING), None);
            assert_eq!(
                policy.visible_channel(viewer, hidden),
                policy.visible_channel(viewer, MISSING)
            );
        }
        Ok(())
    }

    #[test]
    fn conflicting_channel_kinds_cannot_expose_a_private_channel() {
        assert!(matches!(
            ChannelMembershipPolicy::new(TEAM, ALICE, &[(LEGAL, Private), (LEGAL, Standard)]),
            Err(Denial::DuplicateChannel)
        ));
    }
}
