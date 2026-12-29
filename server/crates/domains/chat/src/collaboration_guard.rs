//! G01/G18 Stage B. One trusted channel snapshot, with a hard tenant boundary.
//! Serialize dispatch with committed revocations. Drop the old guard before
//! reloading, including on lookup failure. Always recheck the database grants
//! at commit and the recipient's current scope just before delivery.
//!
//! This check supplements Chat admission and the domain federation policy.
//! It confers no rights to attachments, other channels or non-Chat resources.
#![forbid(unsafe_code)]

use crate::channel_federation_policy::{GuestAccess, MAX_DOMAINS_PER_LIST};
use crate::presence_typing_policy::MAX_ROSTER_ROWS;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;
use std::sync::{mpsc, Arc, Weak};

pub const MAX_SESSIONS_PER_MEMBER: usize = 32;

/// The same external result for every failure, including missing resources.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct Principal {
    pub tenant_id: i64,
    pub org_id: i64,
    pub user_id: i64,
}

impl Principal {
    fn valid(self) -> bool {
        self.tenant_id > 0 && self.org_id > 0 && self.user_id > 0
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Channel {
    pub owner: Principal,
    pub channel_id: i64,
    /// Rotate on ownership, channel incarnation or sharing policy changes.
    pub generation: i64,
}

/// Resolve the target from the actual resource and the actor from auth.
/// A rejoin always uses a fresh membership generation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub channel: Channel,
    pub actor: Principal,
    pub membership_generation: i64,
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding([redacted])")
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Access {
    ReadOnly,
    Post,
    /// Explicit permission for a local member to send text outside the org.
    PostAndShare,
}

/// Project only active, Chat-entitled members with a live channel grant.
/// The exclusive floor includes the join watermark on re-entry.
#[derive(Clone, Copy)]
pub struct Membership {
    pub binding: Binding,
    pub access: Access,
    pub history_floor: i64,
}

/// A directional, mutually approved share within the channel owner's tenant.
#[derive(Clone, Copy)]
pub struct PeerGrant {
    pub channel: Channel,
    pub peer_org_id: i64,
    pub access: GuestAccess,
}

pub enum Sharing<'a> {
    Internal,
    /// Only for explicitly shared channels with federation enabled.
    Shared(&'a [PeerGrant]),
}

#[derive(Clone, Copy)]
pub enum Audience {
    Internal,
    /// Visible to the host and exactly this peer. No peer-to-peer relay.
    SharedWith(i64),
}

#[derive(Clone, Copy)]
pub enum Action {
    /// Check each row, including search, replay, references and push, using
    /// its stored audience and original sequence.
    ReadText {
        audience: Audience,
        sequence: i64,
    },
    /// New text only. No implicit forwarding, quoted content or attachments.
    PostText(Audience),
    ReadInternalRoster,
    ManageMembers,
}

struct Registration {
    token: Weak<()>,
    // Dropping the only sender wakes the connection even when idle.
    _liveness: mpsc::SyncSender<Infallible>,
}

struct Member {
    grant: Membership,
    sessions: Vec<Registration>,
}

/// Private to one connection. A disconnected receiver requires immediate close.
pub struct Session {
    token: Arc<()>,
    pub eviction: mpsc::Receiver<Infallible>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Session([redacted])")
    }
}

pub struct CollaborationGuard {
    channel: Channel,
    peers: BTreeMap<i64, GuestAccess>,
    members: BTreeMap<Principal, Member>,
}

impl fmt::Debug for CollaborationGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CollaborationGuard([redacted])")
    }
}

impl CollaborationGuard {
    /// Reject the entire snapshot on ambiguity. Neither ownership nor an
    /// allowlisted organization substitutes for a current member row.
    pub fn new(
        channel: Channel,
        sharing: Sharing<'_>,
        roster: &[Membership],
    ) -> Result<Self, Denied> {
        if !channel.owner.valid()
            || channel.channel_id <= 0
            || channel.generation <= 0
            || roster.len() > MAX_ROSTER_ROWS
        {
            return Err(Denied);
        }
        let mut peers = BTreeMap::new();
        if let Sharing::Shared(grants) = sharing {
            if grants.len() > MAX_DOMAINS_PER_LIST {
                return Err(Denied);
            }
            for grant in grants {
                if grant.channel != channel
                    || grant.peer_org_id <= 0
                    || grant.peer_org_id == channel.owner.org_id
                    || peers.insert(grant.peer_org_id, grant.access).is_some()
                {
                    return Err(Denied);
                }
            }
        }

        let mut members = BTreeMap::new();
        for &grant in roster {
            let binding = grant.binding;
            let actor = binding.actor;
            if binding.channel != channel
                || !actor.valid()
                || actor.tenant_id != channel.owner.tenant_id
                || binding.membership_generation <= 0
                || grant.history_floor < 0
                || (actor.org_id != channel.owner.org_id
                    && (!peers.contains_key(&actor.org_id) || grant.access == Access::PostAndShare))
            {
                return Err(Denied);
            }
            let member = Member {
                grant,
                sessions: Vec::new(),
            };
            if members.insert(actor, member).is_some() {
                return Err(Denied);
            }
        }
        if !members.contains_key(&channel.owner) {
            return Err(Denied);
        }
        Ok(Self {
            channel,
            peers,
            members,
        })
    }

    pub fn admit(&mut self, binding: Binding) -> Result<Session, Denied> {
        let member = self.members.get_mut(&binding.actor).ok_or(Denied)?;
        if member.grant.binding != binding {
            return Err(Denied);
        }
        member.sessions.retain(|s| s.token.strong_count() != 0);
        if member.sessions.len() >= MAX_SESSIONS_PER_MEMBER {
            return Err(Denied);
        }
        let token = Arc::new(());
        let (sender, eviction) = mpsc::sync_channel(0);
        member.sessions.push(Registration {
            token: Arc::downgrade(&token),
            _liveness: sender,
        });
        Ok(Session { token, eviction })
    }

    /// Bind the connection to both the verified caller and the actual target.
    /// A handle from a previous snapshot cannot match a new registration.
    pub fn authorize(
        &self,
        session: &Session,
        binding: Binding,
        action: Action,
    ) -> Result<(), Denied> {
        let member = self.members.get(&binding.actor).ok_or(Denied)?;
        let token = Arc::downgrade(&session.token);
        if member.grant.binding != binding
            || !member.sessions.iter().any(|s| s.token.ptr_eq(&token))
        {
            return Err(Denied);
        }
        let local = binding.actor.org_id == self.channel.owner.org_id;
        let allowed = match action {
            Action::ReadInternalRoster => local,
            Action::ManageMembers => binding.actor == self.channel.owner,
            Action::ReadText { audience, sequence } => {
                sequence > member.grant.history_floor
                    && match audience {
                        Audience::Internal => local,
                        Audience::SharedWith(peer) => {
                            self.peers.contains_key(&peer)
                                && (local || binding.actor.org_id == peer)
                        }
                    }
            }
            Action::PostText(Audience::Internal) => {
                local && matches!(member.grant.access, Access::Post | Access::PostAndShare)
            }
            Action::PostText(Audience::SharedWith(peer)) if local => {
                member.grant.access == Access::PostAndShare && self.peers.contains_key(&peer)
            }
            Action::PostText(Audience::SharedWith(peer)) => {
                binding.actor.org_id == peer
                    && member.grant.access == Access::Post
                    && self.peers.get(&peer) == Some(&GuestAccess::ReadAndPost)
            }
        };
        allowed.then_some(()).ok_or(Denied)
    }

    /// Apply a committed removal or entitlement loss. Losing the owner
    /// invalidates the entire snapshot, pending a fresh owner-bound load.
    pub fn revoke(&mut self, binding: Binding) {
        if self.members.get(&binding.actor).map(|m| m.grant.binding) != Some(binding) {
            return;
        }
        if binding.actor == self.channel.owner {
            self.members.clear();
            self.peers.clear();
        } else {
            self.members.remove(&binding.actor);
        }
    }

    /// Withdraw both directions of this share and evict all affected sessions.
    pub fn revoke_peer(&mut self, channel: Channel, peer_org_id: i64) {
        if self.channel == channel && self.peers.remove(&peer_org_id).is_some() {
            self.members.retain(|actor, _| actor.org_id != peer_org_id);
        }
    }

    /// Federation shutdown leaves local collaboration available. Re-enabling
    /// requires a new snapshot and fresh admissions.
    pub fn disable_federation(&mut self, channel: Channel) {
        if channel != self.channel {
            return;
        }
        self.peers.clear();
        self.members
            .retain(|actor, _| actor.org_id == self.channel.owner.org_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpsc::TryRecvError::{Disconnected, Empty};
    use Action::{ManageMembers, PostText, ReadInternalRoster, ReadText};
    use Audience::{Internal, SharedWith};

    const CHANNEL: Channel = Channel {
        owner: Principal {
            tenant_id: 1,
            org_id: 2,
            user_id: 3,
        },
        channel_id: 4,
        generation: 5,
    };

    const fn member(org_id: i64, user_id: i64, access: Access) -> Membership {
        Membership {
            binding: Binding {
                channel: CHANNEL,
                actor: Principal {
                    org_id,
                    user_id,
                    ..CHANNEL.owner
                },
                membership_generation: 6,
            },
            access,
            history_floor: 0,
        }
    }

    const OWNER: Membership = member(2, 3, Access::PostAndShare);
    const LOCAL: Membership = member(2, 7, Access::Post);
    // Deliberately reuse the owner's user ID and the local member's ID.
    const PEER: Membership = member(8, 3, Access::Post);
    const OTHER: Membership = member(9, 7, Access::Post);
    const SHARE: PeerGrant = PeerGrant {
        channel: CHANNEL,
        peer_org_id: 8,
        access: GuestAccess::ReadAndPost,
    };
    const SHARES: [PeerGrant; 2] = [
        SHARE,
        PeerGrant {
            peer_org_id: 9,
            access: GuestAccess::ReadOnly,
            ..SHARE
        },
    ];

    fn changed_channels(value: i64) -> [Channel; 5] {
        let mut variants = [CHANNEL; 5];
        variants[0].owner.tenant_id = value;
        variants[1].owner.org_id = value;
        variants[2].owner.user_id = value;
        variants[3].channel_id = value;
        variants[4].generation = value;
        variants
    }

    fn shared() -> Result<CollaborationGuard, Denied> {
        CollaborationGuard::new(
            CHANNEL,
            Sharing::Shared(&SHARES),
            &[OWNER, LOCAL, PEER, OTHER],
        )
    }

    fn read(audience: Audience) -> Action {
        ReadText {
            audience,
            sequence: 1,
        }
    }

    #[test]
    fn local_access_needs_membership_and_never_implies_sharing() -> Result<(), Denied> {
        let reader = member(2, 10, Access::ReadOnly);
        let mut guard =
            CollaborationGuard::new(CHANNEL, Sharing::Internal, &[OWNER, LOCAL, reader])?;
        let owner = guard.admit(OWNER.binding)?;
        let local = guard.admit(LOCAL.binding)?;
        let viewer = guard.admit(reader.binding)?;
        guard.authorize(&owner, OWNER.binding, ManageMembers)?;
        guard.authorize(&local, LOCAL.binding, PostText(Internal))?;
        guard.authorize(&viewer, reader.binding, read(Internal))?;
        guard.authorize(&viewer, reader.binding, ReadInternalRoster)?;
        assert_eq!(
            guard.authorize(&viewer, reader.binding, PostText(Internal)),
            Err(Denied)
        );
        assert_eq!(
            guard.authorize(&local, LOCAL.binding, ManageMembers),
            Err(Denied)
        );
        assert_eq!(guard.admit(PEER.binding).err(), Some(Denied));
        for action in [read(SharedWith(8)), PostText(SharedWith(8))] {
            assert_eq!(guard.authorize(&owner, OWNER.binding, action), Err(Denied));
        }
        Ok(())
    }

    #[test]
    fn two_allowlisted_peers_cannot_see_each_other_or_internal_content() -> Result<(), Denied> {
        let mut guard = shared()?;
        let owner = guard.admit(OWNER.binding)?;
        let local = guard.admit(LOCAL.binding)?;
        let peer = guard.admit(PEER.binding)?;
        let other = guard.admit(OTHER.binding)?;
        for audience in [SharedWith(8), SharedWith(9)] {
            guard.authorize(&owner, OWNER.binding, PostText(audience))?;
            guard.authorize(&local, LOCAL.binding, read(audience))?;
            assert_eq!(
                guard.authorize(&local, LOCAL.binding, PostText(audience)),
                Err(Denied)
            );
        }
        guard.authorize(&peer, PEER.binding, read(SharedWith(8)))?;
        guard.authorize(&peer, PEER.binding, PostText(SharedWith(8)))?;
        guard.authorize(&other, OTHER.binding, read(SharedWith(9)))?;
        assert_eq!(
            guard.authorize(&other, OTHER.binding, PostText(SharedWith(9))),
            Err(Denied)
        );
        for action in [
            read(Internal),
            PostText(Internal),
            read(SharedWith(9)),
            PostText(SharedWith(9)),
            ReadInternalRoster,
            ManageMembers,
        ] {
            assert_eq!(guard.authorize(&peer, PEER.binding, action), Err(Denied));
        }
        for id in [-1, 0, 2, 10] {
            for action in [read(SharedWith(id)), PostText(SharedWith(id))] {
                assert_eq!(guard.authorize(&owner, OWNER.binding, action), Err(Denied));
            }
        }
        Ok(())
    }

    #[test]
    fn peer_membership_and_org_permission_are_independent() -> Result<(), Denied> {
        let reader = Membership {
            access: Access::ReadOnly,
            ..PEER
        };
        let mut guard =
            CollaborationGuard::new(CHANNEL, Sharing::Shared(&SHARES), &[OWNER, reader])?;
        assert_eq!(guard.admit(OTHER.binding).err(), Some(Denied));
        let session = guard.admit(reader.binding)?;
        guard.authorize(&session, reader.binding, read(SharedWith(8)))?;
        assert_eq!(
            guard.authorize(&session, reader.binding, PostText(SharedWith(8))),
            Err(Denied)
        );
        Ok(())
    }

    #[test]
    fn channel_and_grant_scope_mismatches_are_opaque_and_cannot_revoke() -> Result<(), Denied> {
        let mut guard = shared()?;
        let live = guard.admit(PEER.binding)?;
        for channel in changed_channels(11) {
            let wrong = Binding {
                channel,
                ..PEER.binding
            };
            let grant = PeerGrant { channel, ..SHARE };
            let row = Membership {
                binding: wrong,
                ..PEER
            };
            assert_eq!(
                CollaborationGuard::new(CHANNEL, Sharing::Shared(&[grant]), &[OWNER]).err(),
                Some(Denied)
            );
            assert_eq!(
                CollaborationGuard::new(CHANNEL, Sharing::Shared(&SHARES), &[OWNER, row]).err(),
                Some(Denied)
            );
            assert_eq!(guard.admit(wrong).err(), Some(Denied));
            assert_eq!(
                guard.authorize(&live, wrong, read(SharedWith(8))),
                Err(Denied)
            );
            guard.revoke(wrong);
            guard.revoke_peer(channel, 8);
            guard.disable_federation(channel);
            guard.authorize(&live, PEER.binding, read(SharedWith(8)))?;
        }
        Ok(())
    }

    #[test]
    fn actor_generation_and_registration_must_all_match() -> Result<(), Denied> {
        let mut guard = shared()?;
        let live = guard.admit(PEER.binding)?;
        let owner = guard.admit(OWNER.binding)?;
        let mut variants = [PEER.binding; 4];
        variants[0].actor.tenant_id = 11;
        variants[1].actor.org_id = 11;
        variants[2].actor.user_id = 11;
        variants[3].membership_generation = 11;
        for wrong in variants {
            assert_eq!(guard.admit(wrong).err(), Some(Denied));
            assert_eq!(
                guard.authorize(&live, wrong, read(SharedWith(8))),
                Err(Denied)
            );
            guard.revoke(wrong);
        }
        guard.authorize(&live, PEER.binding, read(SharedWith(8)))?;
        guard.authorize(&owner, OWNER.binding, ManageMembers)?;
        assert_eq!(
            guard.authorize(&live, OWNER.binding, ManageMembers),
            Err(Denied)
        );
        let mut replacement = shared()?;
        let fresh = replacement.admit(PEER.binding)?;
        assert_eq!(
            replacement.authorize(&live, PEER.binding, read(SharedWith(8))),
            Err(Denied)
        );
        replacement.authorize(&fresh, PEER.binding, read(SharedWith(8)))?;
        drop(guard);
        assert_eq!(live.eviction.try_recv(), Err(Disconnected));
        assert_eq!(fresh.eviction.try_recv(), Err(Empty));
        Ok(())
    }

    #[test]
    fn removal_evicts_every_connection_and_rejoin_obeys_a_new_floor() -> Result<(), Denied> {
        let mut guard = shared()?;
        let first = guard.admit(LOCAL.binding)?;
        let second = guard.admit(LOCAL.binding)?;
        let peer = guard.admit(PEER.binding)?;
        let actions = [read(Internal), PostText(Internal)];
        for session in [&first, &second] {
            for action in actions {
                guard.authorize(session, LOCAL.binding, action)?;
            }
        }
        guard.revoke(LOCAL.binding);
        for session in [&first, &second] {
            // Dispatch must stop before either transport observes eviction.
            for action in actions {
                assert_eq!(guard.authorize(session, LOCAL.binding, action), Err(Denied));
            }
            assert_eq!(session.eviction.try_recv(), Err(Disconnected));
        }
        guard.revoke(LOCAL.binding);
        assert_eq!(guard.admit(LOCAL.binding).err(), Some(Denied));
        guard.authorize(&peer, PEER.binding, read(SharedWith(8)))?;
        drop(guard);

        let binding = Binding {
            membership_generation: 7,
            ..LOCAL.binding
        };
        let rejoined = Membership {
            binding,
            history_floor: 42,
            ..LOCAL
        };
        let mut guard = CollaborationGuard::new(CHANNEL, Sharing::Internal, &[OWNER, rejoined])?;
        assert_eq!(guard.admit(LOCAL.binding).err(), Some(Denied));
        let live = guard.admit(binding)?;
        guard.revoke(LOCAL.binding);
        assert_eq!(
            guard.authorize(&first, binding, PostText(Internal)),
            Err(Denied)
        );
        for sequence in [i64::MIN, -1, 0, 41, 42, 43, i64::MAX] {
            let action = ReadText {
                audience: Internal,
                sequence,
            };
            let expected = if sequence > 42 { Ok(()) } else { Err(Denied) };
            assert_eq!(guard.authorize(&live, binding, action), expected);
        }
        Ok(())
    }

    #[test]
    fn peer_revocation_stops_both_directions_and_shutdown_preserves_locals() -> Result<(), Denied> {
        let peer2 = member(8, 7, Access::Post);
        let mut guard = CollaborationGuard::new(
            CHANNEL,
            Sharing::Shared(&SHARES),
            &[OWNER, PEER, peer2, OTHER],
        )?;
        let owner = guard.admit(OWNER.binding)?;
        let first = guard.admit(PEER.binding)?;
        let second = guard.admit(peer2.binding)?;
        let other = guard.admit(OTHER.binding)?;
        guard.revoke_peer(CHANNEL, 2);
        guard.revoke_peer(CHANNEL, 8);
        assert_eq!(first.eviction.try_recv(), Err(Disconnected));
        assert_eq!(second.eviction.try_recv(), Err(Disconnected));
        assert_eq!(guard.admit(PEER.binding).err(), Some(Denied));
        for action in [read(SharedWith(8)), PostText(SharedWith(8))] {
            assert_eq!(guard.authorize(&owner, OWNER.binding, action), Err(Denied));
            assert_eq!(guard.authorize(&first, PEER.binding, action), Err(Denied));
        }
        guard.authorize(&other, OTHER.binding, read(SharedWith(9)))?;
        guard.disable_federation(CHANNEL);
        assert_eq!(other.eviction.try_recv(), Err(Disconnected));
        assert_eq!(guard.admit(OTHER.binding).err(), Some(Denied));
        assert_eq!(
            guard.authorize(&owner, OWNER.binding, PostText(SharedWith(9))),
            Err(Denied)
        );
        guard.authorize(&owner, OWNER.binding, PostText(Internal))?;
        Ok(())
    }

    #[test]
    fn owner_loss_invalidates_all_grants() -> Result<(), Denied> {
        let mut guard = shared()?;
        let owner = guard.admit(OWNER.binding)?;
        let local = guard.admit(LOCAL.binding)?;
        let peer = guard.admit(PEER.binding)?;
        guard.revoke(OWNER.binding);
        for session in [owner, local, peer] {
            assert_eq!(session.eviction.try_recv(), Err(Disconnected));
        }
        for row in [OWNER, LOCAL, PEER, OTHER] {
            assert_eq!(guard.admit(row.binding).err(), Some(Denied));
        }
        Ok(())
    }

    #[test]
    fn invalid_or_ambiguous_snapshots_fail_closed() {
        fn reject(sharing: Sharing<'_>, rows: &[Membership]) {
            assert_eq!(
                CollaborationGuard::new(CHANNEL, sharing, rows).err(),
                Some(Denied)
            );
        }
        reject(Sharing::Internal, &[]);
        reject(Sharing::Internal, &[LOCAL]);
        reject(Sharing::Internal, &[OWNER, PEER]);
        reject(Sharing::Shared(&[]), &[OWNER, PEER]);
        reject(Sharing::Shared(&[SHARE]), &[OWNER, OTHER]);
        reject(
            Sharing::Shared(&SHARES),
            &[OWNER, member(8, 4, Access::PostAndShare)],
        );
        reject(
            Sharing::Internal,
            &[OWNER, LOCAL, member(2, 7, Access::ReadOnly)],
        );
        reject(
            Sharing::Internal,
            &[
                OWNER,
                Membership {
                    history_floor: -1,
                    ..LOCAL
                },
            ],
        );
        let mut cross_tenant = PEER;
        cross_tenant.binding.actor.tenant_id = 10;
        reject(Sharing::Shared(&SHARES), &[OWNER, cross_tenant]);
        let duplicate = [
            SHARE,
            PeerGrant {
                access: GuestAccess::ReadOnly,
                ..SHARE
            },
        ];
        reject(Sharing::Shared(&duplicate), &[OWNER]);
        for id in [-1, 0, 2] {
            let invalid = [PeerGrant {
                peer_org_id: id,
                ..SHARE
            }];
            reject(Sharing::Shared(&invalid), &[OWNER]);
        }
    }

    #[test]
    fn nonpositive_scope_fields_are_invalid_even_when_rows_agree() {
        for id in [i64::MIN, -1, 0] {
            for channel in changed_channels(id) {
                let mut row = OWNER;
                row.binding.channel = channel;
                row.binding.actor = channel.owner;
                assert_eq!(
                    CollaborationGuard::new(channel, Sharing::Internal, &[row]).err(),
                    Some(Denied)
                );
            }
            let mut invalid = LOCAL;
            invalid.binding.membership_generation = id;
            for row in [
                invalid,
                member(2, id, Access::Post),
                member(id, 7, Access::Post),
            ] {
                assert_eq!(
                    CollaborationGuard::new(CHANNEL, Sharing::Internal, &[OWNER, row]).err(),
                    Some(Denied)
                );
            }
        }
    }

    #[test]
    fn roster_and_allowlist_limits_are_inclusive() -> Result<(), Denied> {
        let mut roster = vec![OWNER];
        for id in 1..MAX_ROSTER_ROWS {
            roster.push(member(2, 10 + id as i64, Access::ReadOnly));
        }
        let mut grants: Vec<_> = (0..MAX_DOMAINS_PER_LIST)
            .map(|id| PeerGrant {
                peer_org_id: 10 + id as i64,
                ..SHARE
            })
            .collect();
        CollaborationGuard::new(CHANNEL, Sharing::Shared(&grants), &roster)?;
        grants.push(SHARE);
        assert_eq!(
            CollaborationGuard::new(CHANNEL, Sharing::Shared(&grants), &roster).err(),
            Some(Denied)
        );
        roster.push(LOCAL);
        assert_eq!(
            CollaborationGuard::new(CHANNEL, Sharing::Internal, &roster).err(),
            Some(Denied)
        );
        Ok(())
    }

    #[test]
    fn per_member_capacity_is_reclaimed_and_debug_is_opaque() -> Result<(), Denied> {
        let mut guard = shared()?;
        let mut sessions = Vec::new();
        for _ in 0..MAX_SESSIONS_PER_MEMBER {
            sessions.push(guard.admit(PEER.binding)?);
        }
        assert_eq!(guard.admit(PEER.binding).err(), Some(Denied));
        let local = guard.admit(LOCAL.binding)?;
        sessions.pop();
        guard.admit(PEER.binding)?;
        assert_eq!(format!("{guard:?}"), "CollaborationGuard([redacted])");
        assert_eq!(format!("{local:?}"), "Session([redacted])");
        assert_eq!(format!("{:?}", LOCAL.binding), "Binding([redacted])");
        Ok(())
    }
}
