//! Stage B shared-channel message admission (#1005, #1189, DES-012).
//!
//! Resolve identifiers from canonical domains and room mappings. Supply fresh, trusted
//! owner, policy, author and authenticated stream evidence independently of the message.
//! Serialize roster changes and verification with durable per-peer cursor consumption
//! and delivery. Never reconstruct a missing cursor from an incoming sequence.
//! Keep denials internal. This guard neither authenticates TLS nor dispatches frames.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Disabled,
    NotAllowed,
    UnknownMember,
    StaleMembership,
    InvalidTransition,
    Parked,
    Revoked,
    WrongPeer,
    WrongOrigin,
    WrongRecipient,
    UnauthorizedAuthor,
    Replay,
    Gap,
    Exhausted,
}

/// Local binding of a single room or mirror, including its authenticated owner.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner_id: ActorId,
    pub channel_id: i64,
    pub generation: Generation,
    pub local_org: i64,
    pub hub_org: i64,
}

/// One directional, room-scope approval in the policy's exact binding.
/// DM-only, expired and withdrawn entries must be absent.
#[derive(Clone, Copy)]
pub struct Grant {
    pub scope: Scope,
    pub from_org: i64,
    pub to_org: i64,
    pub member_generation: Generation,
}

/// Complete live room policy. A spoke uses the hub's roster mirror for other spokes.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub scope: Scope,
    pub enabled: bool,
    pub grants: &'a [Grant],
}

impl Policy<'_> {
    fn allows(self, member: Member) -> bool {
        let permits = |from, to| {
            self.grants.iter().any(|grant| {
                grant.scope == self.scope
                    && grant.from_org == from
                    && grant.to_org == to
                    && grant.member_generation == member.generation
            })
        };
        permits(self.scope.hub_org, member.org_id) && permits(member.org_id, self.scope.hub_org)
    }
}

/// An organization on the roster. The hub uses the room generation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Member {
    pub org_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Active,
    Parked,
    Revoked,
}

struct Entry {
    generation: Generation,
    state: State,
}

/// Identity in the author's organization. Resolve org_id from the sender address,
/// independently of the relay's asserted origin. This grants no local account rights.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Author {
    pub org_id: i64,
    pub actor_id: ActorId,
    pub generation: Generation,
}

/// Fresh send authorization for a single user and roster incarnation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct AuthorGrant {
    pub scope: Scope,
    pub member: Member,
    pub author: Author,
}

/// Message metadata only. Control operations cannot enter this path.
#[derive(Clone, Copy)]
pub struct Envelope {
    pub scope: Scope,
    pub origin: Member,
    pub author: Author,
    pub recipient: Member,
    pub peer_seq: i64,
}

impl fmt::Debug for Envelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Envelope([redacted])")
    }
}

/// One authenticated inbound peer stream across all channels and roster generations.
pub struct PeerCursor {
    tenant_id: i64,
    local_org: i64,
    peer_org: i64,
    last_applied: i64,
}

impl PeerCursor {
    /// Bind the durable sequence to the pinned TLS peer. Only a new peer starts at zero.
    pub fn new(
        tenant_id: i64,
        local_org: i64,
        peer_org: i64,
        last_applied: i64,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || local_org <= 0
            || peer_org <= 0
            || peer_org == local_org
            || last_applied < 0
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            local_org,
            peer_org,
            last_applied,
        })
    }

    pub fn last_applied(&self) -> i64 {
        self.last_applied
    }

    fn advance(&mut self, seq: i64) -> Result<(), Denial> {
        let next = self.last_applied.checked_add(1).ok_or(Denial::Exhausted)?;
        if seq < next {
            return Err(Denial::Replay);
        }
        if seq > next {
            return Err(Denial::Gap);
        }
        self.last_applied = seq;
        Ok(())
    }
}

/// Keep revoked entries as generation floors. Never share a roster between mirrors.
pub struct Room {
    scope: Scope,
    members: BTreeMap<i64, Entry>,
}

/// One accepted message. Keep its roster and policy locked through the enqueue decisions.
pub struct Accepted<'a> {
    room: &'a mut Room,
    policy: Policy<'a>,
    origin: Member,
}

impl Accepted<'_> {
    /// Check each exact destination before the hub releases any content to its outbox.
    pub fn authorize_fanout(&mut self, recipient: Member) -> Result<(), Denial> {
        let scope = self.room.scope;
        if scope.local_org != scope.hub_org
            || recipient.org_id == scope.hub_org
            || recipient.org_id == self.origin.org_id
        {
            return Err(Denial::WrongRecipient);
        }
        self.room.require_recipient(self.policy, recipient)
    }
}

impl fmt::Debug for Room {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Room([redacted])")
    }
}

impl Room {
    pub fn new(scope: Scope) -> Result<Self, Denial> {
        if scope.tenant_id <= 0
            || scope.channel_id <= 0
            || scope.generation.0 == 0
            || scope.local_org <= 0
            || scope.hub_org <= 0
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            scope,
            members: BTreeMap::new(),
        })
    }

    fn check_scope(&self, scope: Scope) -> Result<(), Denial> {
        if self.scope != scope {
            return Err(Denial::InvalidBinding);
        }
        Ok(())
    }

    fn observe_member(&mut self, policy: Policy<'_>, org_id: i64) -> Option<(State, &Entry)> {
        let entry = self.members.get_mut(&org_id)?;
        let prior = entry.state;
        if !policy.allows(Member {
            org_id,
            generation: entry.generation,
        }) {
            entry.state = State::Revoked;
        }
        Some((prior, entry))
    }

    /// Only a trusted owner action can admit a member or close a coverage gap.
    pub fn invite(&mut self, policy: Policy<'_>, member: Member) -> Result<(), Denial> {
        self.check_scope(policy.scope)?;
        let hub = self.scope.hub_org;
        let existing = self.observe_member(policy, member.org_id);
        if !policy.enabled {
            return Err(Denial::Disabled);
        }
        if member.org_id <= 0 || member.org_id == hub || member.generation.0 == 0 {
            return Err(Denial::InvalidBinding);
        }
        if !policy.allows(member) {
            return Err(Denial::NotAllowed);
        }
        if let Some((prior, old)) = existing {
            if member.generation <= old.generation {
                return Err(Denial::StaleMembership);
            }
            if prior == State::Active {
                return Err(Denial::InvalidTransition);
            }
        }
        self.members.insert(
            member.org_id,
            Entry {
                generation: member.generation,
                state: State::Active,
            },
        );
        Ok(())
    }

    fn entry(&mut self, member: Member) -> Result<&mut Entry, Denial> {
        let entry = self
            .members
            .get_mut(&member.org_id)
            .ok_or(Denial::UnknownMember)?;
        if entry.generation != member.generation {
            return Err(Denial::StaleMembership);
        }
        Ok(entry)
    }

    pub fn state(&self, scope: Scope, member: Member) -> Result<State, Denial> {
        self.check_scope(scope)?;
        let entry = self
            .members
            .get(&member.org_id)
            .ok_or(Denial::UnknownMember)?;
        if entry.generation != member.generation {
            return Err(Denial::StaleMembership);
        }
        Ok(entry.state)
    }

    /// Trusted backpressure signal. Parking suspends delivery only.
    pub fn park(&mut self, scope: Scope, member: Member) -> Result<(), Denial> {
        self.check_scope(scope)?;
        let entry = self.entry(member)?;
        if entry.state != State::Active {
            return Err(Denial::InvalidTransition);
        }
        entry.state = State::Parked;
        Ok(())
    }

    /// Apply removals even while federation is disabled or delivery is parked.
    pub fn revoke(&mut self, scope: Scope, member: Member) -> Result<(), Denial> {
        self.check_scope(scope)?;
        self.entry(member)?.state = State::Revoked;
        Ok(())
    }

    fn require_member(&mut self, policy: Policy<'_>, member: Member) -> Result<State, Denial> {
        if member.org_id == self.scope.hub_org {
            if member.generation != self.scope.generation {
                return Err(Denial::StaleMembership);
            }
            return Ok(State::Active);
        }
        let (_, entry) = self
            .observe_member(policy, member.org_id)
            .ok_or(Denial::UnknownMember)?;
        if entry.generation != member.generation {
            return Err(Denial::StaleMembership);
        }
        if entry.state == State::Revoked {
            return Err(Denial::Revoked);
        }
        Ok(entry.state)
    }

    fn require_recipient(&mut self, policy: Policy<'_>, member: Member) -> Result<(), Denial> {
        if self.require_member(policy, member)? == State::Parked {
            return Err(Denial::Parked);
        }
        Ok(())
    }

    /// Pass the current authorized author for this room, or None on removal or uncertainty.
    /// A withdrawn grant revokes the member even on denial. Only success consumes sequence.
    pub fn verify<'a>(
        &'a mut self,
        policy: Policy<'a>,
        peer: &mut PeerCursor,
        current_author: Option<AuthorGrant>,
        envelope: Envelope,
    ) -> Result<Accepted<'a>, Denial> {
        self.check_scope(policy.scope)?;
        let scope = self.scope;
        let origin = envelope.origin;
        if peer.tenant_id != scope.tenant_id || peer.local_org != scope.local_org {
            return Err(Denial::WrongPeer);
        }
        // Use the authenticated endpoints even when the envelope misroutes the relay.
        let origin_state = self.require_member(
            policy,
            Member {
                org_id: if scope.local_org == scope.hub_org {
                    peer.peer_org
                } else {
                    origin.org_id
                },
                ..origin
            },
        );
        let recipient_state = self.require_recipient(
            policy,
            Member {
                org_id: scope.local_org,
                ..envelope.recipient
            },
        );
        self.check_scope(envelope.scope)?;
        if envelope.recipient.org_id != scope.local_org {
            return Err(Denial::WrongRecipient);
        }
        if origin.org_id == scope.local_org || envelope.author.org_id != origin.org_id {
            return Err(Denial::WrongOrigin);
        }
        // The hub derives origin from the stream. Only the hub may relay to a spoke.
        let expected_peer = if scope.local_org == scope.hub_org {
            origin.org_id
        } else {
            scope.hub_org
        };
        if peer.peer_org != expected_peer {
            return Err(Denial::WrongPeer);
        }
        if !policy.enabled {
            return Err(Denial::Disabled);
        }
        let required = AuthorGrant {
            scope,
            member: origin,
            author: envelope.author,
        };
        if current_author != Some(required) || envelope.author.generation.0 == 0 {
            return Err(Denial::UnauthorizedAuthor);
        }
        origin_state?;
        recipient_state?;
        peer.advance(envelope.peer_seq)?;
        Ok(Accepted {
            room: self,
            policy,
            origin,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HUB: Member = Member {
        org_id: 11,
        generation: Generation(5),
    };
    const EAST: Member = Member {
        org_id: 22,
        generation: Generation(6),
    };
    const WEST: Member = Member {
        org_id: 33,
        generation: Generation(7),
    };

    fn scope(local: Member) -> Scope {
        Scope {
            tenant_id: 1,
            owner_id: ActorId::new(2).unwrap(),
            channel_id: 3,
            generation: HUB.generation,
            local_org: local.org_id,
            hub_org: HUB.org_id,
        }
    }

    fn grants(scope: Scope, member: Member) -> [Grant; 2] {
        let outbound = Grant {
            scope,
            from_org: scope.hub_org,
            to_org: member.org_id,
            member_generation: member.generation,
        };
        [
            outbound,
            Grant {
                from_org: member.org_id,
                to_org: scope.hub_org,
                ..outbound
            },
        ]
    }

    fn policy(scope: Scope, grants: &[Grant]) -> Policy<'_> {
        Policy {
            scope,
            enabled: true,
            grants,
        }
    }

    struct Case {
        room: Room,
        scope: Scope,
        grants: Vec<Grant>,
        peer: PeerCursor,
        current: Option<AuthorGrant>,
        message: Envelope,
    }

    impl Case {
        fn new(local: Member, origin: Member) -> Self {
            let scope = scope(local);
            let mut room = Room::new(scope).unwrap();
            let mut approvals = grants(scope, EAST).to_vec();
            approvals.extend(grants(scope, WEST));
            let live = policy(scope, &approvals);
            room.invite(live, EAST).unwrap();
            room.invite(live, WEST).unwrap();
            let remote = if local == HUB { origin } else { HUB };
            let peer = PeerCursor::new(scope.tenant_id, local.org_id, remote.org_id, 0).unwrap();
            let author = Author {
                org_id: origin.org_id,
                actor_id: ActorId::new(44).unwrap(),
                generation: Generation(8),
            };
            Self {
                room,
                scope,
                grants: approvals,
                peer,
                current: Some(AuthorGrant {
                    scope,
                    member: origin,
                    author,
                }),
                message: Envelope {
                    scope,
                    origin,
                    recipient: local,
                    author,
                    peer_seq: 1,
                },
            }
        }

        fn accept(&mut self) -> Result<Accepted<'_>, Denial> {
            self.room.verify(
                policy(self.scope, &self.grants),
                &mut self.peer,
                self.current,
                self.message,
            )
        }

        fn verify(&mut self) -> Result<(), Denial> {
            self.accept().map(|_| ())
        }

        fn denied(&mut self, reason: Denial) {
            let before = self.peer.last_applied();
            assert_eq!(self.verify(), Err(reason));
            assert_eq!(self.peer.last_applied(), before);
        }
    }

    #[test]
    fn only_positive_bindings_and_distinct_peers() {
        let s = scope(HUB);
        for id in [i64::MIN, -1, 0] {
            assert!(ActorId::new(id).is_err());
            for invalid in [
                Scope { tenant_id: id, ..s },
                Scope {
                    channel_id: id,
                    ..s
                },
                Scope { local_org: id, ..s },
                Scope { hub_org: id, ..s },
            ] {
                assert_eq!(Room::new(invalid).unwrap_err(), Denial::InvalidBinding);
            }
            assert!(PeerCursor::new(id, 1, 2, 0).is_err());
            assert!(PeerCursor::new(1, id, 2, 0).is_err());
            assert!(PeerCursor::new(1, 2, id, 0).is_err());
            let mut room = Room::new(s).unwrap();
            let bad = Member { org_id: id, ..EAST };
            assert_eq!(
                room.invite(policy(s, &grants(s, bad)), bad),
                Err(Denial::InvalidBinding)
            );
        }
        assert!(PeerCursor::new(1, 2, 2, 0).is_err());
        assert!(PeerCursor::new(1, 2, 3, -1).is_err());
        assert!(Room::new(Scope {
            generation: Generation(0),
            ..s
        })
        .is_err());
        let mut room = Room::new(s).unwrap();
        for bad in [
            HUB,
            Member {
                generation: Generation(0),
                ..EAST
            },
        ] {
            assert_eq!(
                room.invite(policy(s, &grants(s, bad)), bad),
                Err(Denial::InvalidBinding)
            );
        }
    }

    #[test]
    fn requires_both_directions_for_the_exact_member_and_generation() {
        let s = scope(HUB);
        let [out, inbound] = grants(s, EAST);
        let mut room = Room::new(s).unwrap();
        for missing in [
            vec![],
            vec![out, out],
            vec![inbound],
            vec![out, grants(s, WEST)[1]],
            vec![
                out,
                Grant {
                    member_generation: Generation(1),
                    ..inbound
                },
            ],
        ] {
            assert_eq!(
                room.invite(policy(s, &missing), EAST),
                Err(Denial::NotAllowed)
            );
            assert_eq!(room.state(s, EAST), Err(Denial::UnknownMember));
        }
        let mut c = Case::new(HUB, EAST);
        let off = Policy {
            enabled: false,
            ..policy(s, &c.grants)
        };
        assert_eq!(room.invite(off, EAST), Err(Denial::Disabled));
        assert_eq!(
            c.room
                .verify(off, &mut c.peer, c.current, c.message)
                .map(|_| ()),
            Err(Denial::Disabled)
        );
        assert_eq!(c.peer.last_applied(), 0);
        assert_eq!(c.verify(), Ok(()));
    }

    #[test]
    fn scope_is_checked_on_control_actions_grants_authors_and_messages() {
        let s = scope(HUB);
        for other in [
            Scope { tenant_id: 9, ..s },
            Scope {
                owner_id: ActorId::new(9).unwrap(),
                ..s
            },
            Scope { channel_id: 9, ..s },
            Scope {
                generation: Generation(9),
                ..s
            },
            Scope { hub_org: 9, ..s },
            Scope { local_org: 9, ..s },
        ] {
            let mut c = Case::new(HUB, EAST);
            let mut empty = Room::new(s).unwrap();
            let mut wrong = grants(s, EAST);
            wrong[0].scope = other;
            assert_eq!(
                empty.invite(policy(s, &wrong), EAST),
                Err(Denial::NotAllowed)
            );
            assert_eq!(c.room.park(other, EAST), Err(Denial::InvalidBinding));
            assert_eq!(c.room.revoke(other, EAST), Err(Denial::InvalidBinding));
            c.scope = other;
            c.denied(Denial::InvalidBinding);
            c.scope = s;
            c.message.scope = other;
            c.denied(Denial::InvalidBinding);
            c.message.scope = s;
            c.current.as_mut().unwrap().scope = other;
            c.denied(Denial::UnauthorizedAuthor);
            assert_eq!(c.room.state(s, EAST), Ok(State::Active));
        }
    }

    #[test]
    fn only_authenticated_spokes_can_assert_their_own_origin_at_the_hub() {
        let mut c = Case::new(HUB, EAST);
        for (tenant, local, peer) in [(9, 11, 22), (1, 9, 22), (1, 11, 33)] {
            c.peer = PeerCursor::new(tenant, local, peer, 0).unwrap();
            c.denied(Denial::WrongPeer);
        }
        c.peer = PeerCursor::new(1, 11, 22, 0).unwrap();
        c.message.author.org_id = WEST.org_id;
        c.denied(Denial::WrongOrigin);
        c.message.author.org_id = EAST.org_id;
        c.message.recipient = WEST;
        c.denied(Denial::WrongRecipient);
        c.message.recipient = Member {
            generation: Generation(1),
            ..HUB
        };
        c.denied(Denial::StaleMembership);
        c.message.recipient = HUB;
        assert_eq!(c.verify(), Ok(()));
    }

    #[test]
    fn spoke_checks_hub_roster_sender_and_reflection() {
        let mut c = Case::new(WEST, EAST);
        c.peer = PeerCursor::new(1, 33, 22, 0).unwrap();
        c.denied(Denial::WrongPeer);
        c.peer = PeerCursor::new(1, 33, 11, 0).unwrap();
        c.message.author.org_id = HUB.org_id;
        c.denied(Denial::WrongOrigin);
        c.message.author.org_id = EAST.org_id;
        c.room = Room::new(c.scope).unwrap();
        c.room.invite(policy(c.scope, &c.grants), WEST).unwrap();
        c.denied(Denial::UnknownMember);
        c.room.invite(policy(c.scope, &c.grants), EAST).unwrap();
        assert_eq!(c.verify(), Ok(()));
        Case::new(WEST, WEST).denied(Denial::WrongOrigin);
        assert_eq!(Case::new(WEST, HUB).verify(), Ok(()));
    }

    #[test]
    fn only_the_hub_can_fan_out_and_only_to_eligible_other_members() {
        let mut c = Case::new(HUB, EAST);
        let other = Member {
            org_id: 55,
            generation: Generation(1),
        };
        c.grants.extend(grants(c.scope, other));
        c.room.invite(policy(c.scope, &c.grants), other).unwrap();
        c.room.park(c.scope, WEST).unwrap();
        {
            let mut accepted = c.accept().unwrap();
            assert_eq!(accepted.authorize_fanout(EAST), Err(Denial::WrongRecipient));
            assert_eq!(accepted.authorize_fanout(HUB), Err(Denial::WrongRecipient));
            assert_eq!(accepted.authorize_fanout(WEST), Err(Denial::Parked));
            let unknown = Member {
                org_id: 66,
                ..other
            };
            assert_eq!(
                accepted.authorize_fanout(unknown),
                Err(Denial::UnknownMember)
            );
            let stale = Member {
                generation: Generation(2),
                ..other
            };
            assert_eq!(
                accepted.authorize_fanout(stale),
                Err(Denial::StaleMembership)
            );
            assert_eq!(accepted.authorize_fanout(other), Ok(()));
        }
        c.message.peer_seq = 2;
        c.grants.retain(|grant| grant.from_org != other.org_id);
        let mut accepted = c.accept().unwrap();
        assert_eq!(accepted.authorize_fanout(other), Err(Denial::Revoked));
        assert_eq!(c.room.state(c.scope, other), Ok(State::Revoked));

        let mut spoke = Case::new(WEST, HUB);
        let mut accepted = spoke.accept().unwrap();
        assert_eq!(accepted.authorize_fanout(EAST), Err(Denial::WrongRecipient));
    }

    #[test]
    fn revoked_user_or_reused_actor_id_cannot_send() {
        let mut c = Case::new(WEST, EAST);
        let grant = c.current.unwrap();
        c.current = None;
        c.denied(Denial::UnauthorizedAuthor);
        for author in [
            Author {
                actor_id: ActorId::new(45).unwrap(),
                ..grant.author
            },
            Author {
                generation: Generation(9),
                ..grant.author
            },
        ] {
            c.current = Some(AuthorGrant { author, ..grant });
            c.denied(Denial::UnauthorizedAuthor);
        }
        c.message.author.generation = Generation(0);
        c.current = Some(AuthorGrant {
            author: c.message.author,
            ..grant
        });
        c.denied(Denial::UnauthorizedAuthor);
    }

    #[test]
    fn parking_preserves_origin_but_suspends_receipt_until_a_new_invitation() {
        let mut c = Case::new(WEST, EAST);
        c.room.park(c.scope, EAST).unwrap();
        assert_eq!(c.verify(), Ok(()));
        c.message.peer_seq = 2;
        let next = Member {
            generation: Generation(8),
            ..WEST
        };
        c.grants.extend(grants(c.scope, next));
        let live = policy(c.scope, &c.grants);
        assert_eq!(c.room.invite(live, next), Err(Denial::InvalidTransition));
        c.room.park(c.scope, WEST).unwrap();
        assert_eq!(c.room.state(c.scope, WEST), Ok(State::Parked));
        assert_eq!(c.room.invite(live, WEST), Err(Denial::StaleMembership));
        c.denied(Denial::Parked);
        c.room.invite(policy(c.scope, &c.grants), next).unwrap();
        c.denied(Denial::StaleMembership);
        c.message.recipient = next;
        assert_eq!(c.verify(), Ok(()));
    }

    #[test]
    fn scope_loss_revokes_even_parked_members_and_restoration_does_not_reactivate() {
        for index in 0..4 {
            let mut c = Case::new(WEST, EAST);
            let affected = if index < 2 { EAST } else { WEST };
            c.room.park(c.scope, affected).unwrap();
            let removed = c.grants.remove(index);
            c.denied(Denial::Revoked);
            assert_eq!(c.room.state(c.scope, affected), Ok(State::Revoked));
            c.grants.push(removed);
            c.denied(Denial::Revoked);
            assert_eq!(
                c.room.park(c.scope, affected),
                Err(Denial::InvalidTransition)
            );
        }
    }

    #[test]
    fn denied_invitation_records_withdrawal_for_the_stored_generation() {
        for enabled in [true, false] {
            let mut c = Case::new(HUB, EAST);
            if !enabled {
                c.room.park(c.scope, EAST).unwrap();
            }
            let stale = Member {
                generation: Generation(1),
                ..EAST
            };
            let withdrawn = Policy {
                enabled,
                ..policy(c.scope, &c.grants[1..])
            };
            let denial = if enabled {
                Denial::NotAllowed
            } else {
                Denial::Disabled
            };
            assert_eq!(c.room.invite(withdrawn, stale), Err(denial));
            assert_eq!(c.room.state(c.scope, EAST), Ok(State::Revoked));
            c.denied(Denial::Revoked);
        }
    }

    #[test]
    fn replacement_cannot_revoke_and_reinvite_an_active_member_in_one_step() {
        let mut c = Case::new(HUB, EAST);
        let next = Member {
            generation: Generation(9),
            ..EAST
        };
        let approvals = grants(c.scope, next);
        let live = policy(c.scope, &approvals);
        assert_eq!(c.room.invite(live, next), Err(Denial::InvalidTransition));
        assert_eq!(c.room.state(c.scope, EAST), Ok(State::Revoked));
        c.denied(Denial::Revoked);
        c.room.invite(live, next).unwrap();
    }

    #[test]
    fn stale_envelope_scope_preserves_live_withdrawals_without_consuming_sequence() {
        for (local, affected, index) in [(HUB, EAST, 0), (WEST, WEST, 2)] {
            let mut c = Case::new(local, EAST);
            let removed = c.grants.remove(index);
            c.message.scope.generation = Generation(1);
            c.denied(Denial::InvalidBinding);
            assert_eq!(c.room.state(c.scope, affected), Ok(State::Revoked));
            c.grants.push(removed);
            c.message.scope = c.scope;
            c.denied(Denial::Revoked);
        }
    }

    #[test]
    fn wrong_origin_cannot_mask_the_authenticated_spokes_withdrawal() {
        let mut c = Case::new(HUB, EAST);
        let removed = c.grants.remove(0);
        let original = c.message;
        c.message = Case::new(HUB, WEST).message;
        c.denied(Denial::WrongPeer);
        assert_eq!(c.room.state(c.scope, WEST), Ok(State::Active));
        c.grants.push(removed);
        c.message = original;
        c.denied(Denial::Revoked);
    }

    #[test]
    fn wrong_recipient_cannot_mask_local_withdrawal() {
        let mut c = Case::new(WEST, EAST);
        let removed = c.grants.remove(2);
        c.message.recipient = HUB;
        c.denied(Denial::WrongRecipient);
        assert_eq!(c.room.state(c.scope, WEST), Ok(State::Revoked));
        c.grants.push(removed);
        c.message.recipient = WEST;
        c.denied(Denial::Revoked);
    }

    #[test]
    fn stale_recipient_cannot_mask_a_live_grant_withdrawal() {
        let mut c = Case::new(WEST, EAST);
        c.message.recipient.generation = Generation(6);
        c.denied(Denial::StaleMembership);
        assert_eq!(c.room.state(c.scope, WEST), Ok(State::Active));

        let removed = c.grants.remove(2);
        c.denied(Denial::StaleMembership);
        assert_eq!(c.room.state(c.scope, WEST), Ok(State::Revoked));
        c.grants.push(removed);
        c.message.recipient = WEST;
        c.denied(Denial::Revoked);
    }

    #[test]
    fn denied_relay_records_both_withdrawals_without_consuming_sequence() {
        for reason in [
            Denial::Revoked,
            Denial::Disabled,
            Denial::UnauthorizedAuthor,
        ] {
            let mut c = Case::new(WEST, EAST);
            let withdrawn = Policy {
                enabled: reason != Denial::Disabled,
                ..policy(c.scope, &[])
            };
            if reason == Denial::UnauthorizedAuthor {
                c.current = None;
            }
            assert_eq!(
                c.room
                    .verify(withdrawn, &mut c.peer, c.current, c.message)
                    .map(|_| ()),
                Err(reason)
            );
            assert_eq!(c.peer.last_applied(), 0);
            assert_eq!(c.room.state(c.scope, EAST), Ok(State::Revoked));
            assert_eq!(c.room.state(c.scope, WEST), Ok(State::Revoked));
            let from_hub = Case::new(WEST, HUB);
            c.message = from_hub.message;
            c.current = from_hub.current;
            c.denied(Denial::Revoked);
        }
    }

    #[test]
    fn revocation_and_reentry_fence_in_flight_messages_and_stale_controls() {
        let mut c = Case::new(HUB, EAST);
        assert_eq!(c.verify(), Ok(()));
        c.room.revoke(c.scope, EAST).unwrap();
        c.message.peer_seq = 2;
        c.denied(Denial::Revoked);
        let new = Member {
            generation: Generation(u64::MAX),
            ..EAST
        };
        c.grants.extend(grants(c.scope, new));
        let live = policy(c.scope, &c.grants);
        assert_eq!(c.room.invite(live, EAST), Err(Denial::StaleMembership));
        c.room.invite(live, new).unwrap();
        assert_eq!(c.room.revoke(c.scope, EAST), Err(Denial::StaleMembership));
        c.denied(Denial::StaleMembership);
        c.message.origin = new;
        c.denied(Denial::UnauthorizedAuthor);
        c.current.as_mut().unwrap().member = new;
        c.message.peer_seq = 1;
        c.denied(Denial::Replay);
        c.message.peer_seq = 2;
        assert_eq!(c.verify(), Ok(()));
    }

    #[test]
    fn peer_sequence_is_gap_free_shared_across_rooms_and_independent_between_peers() {
        let mut c = Case::new(HUB, EAST);
        for seq in [i64::MIN, -1, 0] {
            c.message.peer_seq = seq;
            c.denied(Denial::Replay);
        }
        for seq in [2, i64::MAX] {
            c.message.peer_seq = seq;
            c.denied(Denial::Gap);
        }
        c.message.peer_seq = 1;
        assert_eq!(c.verify(), Ok(()));
        c.denied(Denial::Replay);
        assert_eq!(Case::new(HUB, WEST).verify(), Ok(()));

        c.scope.channel_id = 99;
        c.room = Room::new(c.scope).unwrap();
        c.grants = grants(c.scope, EAST).to_vec();
        c.room.invite(policy(c.scope, &c.grants), EAST).unwrap();
        c.current.as_mut().unwrap().scope = c.scope;
        c.message.scope = c.scope;
        c.denied(Denial::Replay);
        c.message.peer_seq = 2;
        assert_eq!(c.verify(), Ok(()));
        c.message.peer_seq = 1;
        c.denied(Denial::Replay);
    }

    #[test]
    fn changing_the_relay_origin_does_not_reset_the_hub_sequence() {
        let mut c = Case::new(WEST, EAST);
        assert_eq!(c.verify(), Ok(()));
        let from_hub = Case::new(WEST, HUB);
        c.message = from_hub.message;
        c.current = from_hub.current;
        c.denied(Denial::Replay);
        c.message.peer_seq = 2;
        assert_eq!(c.verify(), Ok(()));
    }

    #[test]
    fn last_sequence_is_usable_once_and_cannot_wrap() {
        let mut c = Case::new(WEST, HUB);
        c.peer = PeerCursor::new(1, 33, 11, i64::MAX - 1).unwrap();
        c.message.peer_seq = i64::MAX;
        assert_eq!(c.verify(), Ok(()));
        c.denied(Denial::Exhausted);
        c.message.peer_seq = 1;
        c.denied(Denial::Exhausted);
        assert_eq!(c.peer.last_applied(), i64::MAX);
    }

    #[test]
    fn debug_omits_identifiers_roster_and_sequence() {
        let c = Case::new(WEST, EAST);
        assert_eq!(format!("{:?}", c.room), "Room([redacted])");
        assert_eq!(format!("{:?}", c.message), "Envelope([redacted])");
    }
}
