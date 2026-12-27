//! Per-user DM preflight. Load complete server snapshots and serialize changes
//! with sends. Recheck both users' current authority and preferences in the
//! writing transaction and before queued delivery. Never substitute empty
//! lists on a read failure or expose notification decisions to the sender.
#![forbid(unsafe_code)]

pub use crate::reaction_pin_policy::Actor;
use std::collections::HashSet;

/// Separate per-owner budgets. Muting peers cannot exhaust the blocklist.
pub const MAX_BLOCKS_PER_USER: usize = 1_024;
pub const MAX_MUTES_PER_USER: usize = 1_024;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct User {
    pub tenant_id: i64,
    pub user_id: i64,
}

impl User {
    fn valid(self) -> bool {
        self.tenant_id > 0 && self.user_id > 0
    }
}

/// Verified principal and current effective grants from the same tenant.
/// Unknown external policy must be projected as false.
#[derive(Clone, Copy)]
pub struct Access {
    pub actor: Actor,
    pub active: bool,
    pub chat_entitled: bool,
    pub can_send: bool,
    pub tenant_allows_external_dms: bool,
}

impl Access {
    fn eligible_for(self, owner: User) -> bool {
        self.actor.tenant_id == owner.tenant_id
            && self.actor.user_id == owner.user_id
            && !self.actor.guest
            && self.active
            && self.chat_entitled
    }
}

/// Resolve the actual destination independently of any quoted author or
/// original conversation. Check each destination before fan-out.
#[derive(Clone, Copy)]
pub enum Intent {
    Direct(User),
    Reply(User),
    Forward(User),
    Mention(User),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change {
    Block,
    Unblock,
    Mute,
    Unmute,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Changed,
    Unchanged,
}

/// Internal notification disposition. Both outcomes deliver the message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery {
    Notify,
    Silent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Denied,
    Unavailable,
    AtCapacity,
}

/// Count all rows independently before pagination in the same snapshot.
pub struct List<'a> {
    pub peers: &'a [User],
    pub total: usize,
}

impl List<'_> {
    fn load(self, owner: User, limit: usize) -> Result<HashSet<User>, Denial> {
        if self.total > limit || self.total != self.peers.len() {
            return Err(Denial::Denied);
        }
        let mut users = HashSet::new();
        users
            .try_reserve(self.total)
            .map_err(|_| Denial::AtCapacity)?;
        for &peer in self.peers {
            if !peer.valid() || peer == owner || !users.insert(peer) {
                return Err(Denial::Denied);
            }
        }
        Ok(users)
    }
}

/// One bounded snapshot per (tenant, user), with no shared capacity pool.
pub struct DirectMsgBlockGuard {
    owner: User,
    blocked: HashSet<User>,
    muted: HashSet<User>,
}

impl DirectMsgBlockGuard {
    /// Seed from the verified owner's rows only. A peer can be on both lists.
    pub fn from_snapshot(owner: User, blocked: List<'_>, muted: List<'_>) -> Result<Self, Denial> {
        if !owner.valid() {
            return Err(Denial::Denied);
        }
        Ok(Self {
            owner,
            blocked: blocked.load(owner, MAX_BLOCKS_PER_USER)?,
            muted: muted.load(owner, MAX_MUTES_PER_USER)?,
        })
    }

    /// Apply an explicit owner preference even if the peer has disappeared
    /// or external messaging is disabled. Never probe the peer on a retry.
    pub fn change(
        &mut self,
        access: Access,
        peer: User,
        change: Change,
    ) -> Result<Decision, Denial> {
        if !access.eligible_for(self.owner) || !peer.valid() || peer == self.owner {
            return Err(Denial::Denied);
        }
        let (users, limit) = match change {
            Change::Block | Change::Unblock => (&mut self.blocked, MAX_BLOCKS_PER_USER),
            Change::Mute | Change::Unmute => (&mut self.muted, MAX_MUTES_PER_USER),
        };
        let adding = matches!(change, Change::Block | Change::Mute);
        if users.contains(&peer) == adding {
            return Ok(Decision::Unchanged);
        }
        if adding {
            if users.len() >= limit {
                return Err(Denial::AtCapacity);
            }
            users.try_reserve(1).map_err(|_| Denial::AtCapacity)?;
            users.insert(peer);
        } else {
            users.remove(&peer);
        }
        Ok(Decision::Changed)
    }

    /// Call on the sender's guard. Resolve the peer only after sender admission.
    /// Return None from the lookup for absent, inaccessible or failed reads.
    pub fn admit<'a>(
        &self,
        sender: Access,
        intent: Intent,
        lookup: impl FnOnce(User) -> Option<(&'a Self, Access)>,
    ) -> Result<Delivery, Denial> {
        if !sender.eligible_for(self.owner) || !sender.can_send {
            return Err(Denial::Denied);
        }
        let target = match intent {
            Intent::Direct(user)
            | Intent::Reply(user)
            | Intent::Forward(user)
            | Intent::Mention(user) => user,
        };
        let external = target.tenant_id != self.owner.tenant_id;
        if !target.valid()
            || target == self.owner
            || (external && !sender.tenant_allows_external_dms)
            || self.blocked.contains(&target)
        {
            return Err(Denial::Unavailable);
        }
        let (recipient, access) = lookup(target).ok_or(Denial::Unavailable)?;
        if recipient.owner != target
            || !access.eligible_for(target)
            || (external && !access.tenant_allows_external_dms)
            || recipient.blocked.contains(&self.owner)
        {
            return Err(Denial::Unavailable);
        }
        if recipient.muted.contains(&self.owner) {
            Ok(Delivery::Silent)
        } else {
            Ok(Delivery::Notify)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Change::{Block, Mute, Unblock, Unmute};
    use Decision::{Changed, Unchanged};
    use Delivery::{Notify, Silent};
    use Denial::{AtCapacity, Denied, Unavailable};

    const A: User = User {
        tenant_id: 1,
        user_id: 101,
    };
    const B: User = User { user_id: 202, ..A };
    const REMOTE: User = User { tenant_id: 2, ..B };
    const EMPTY: List<'static> = List {
        peers: &[],
        total: 0,
    };

    fn access(user: User) -> Access {
        Access {
            actor: Actor {
                tenant_id: user.tenant_id,
                user_id: user.user_id,
                guest: false,
            },
            active: true,
            chat_entitled: true,
            can_send: true,
            tenant_allows_external_dms: false,
        }
    }

    fn guard(owner: User) -> Result<DirectMsgBlockGuard, Denial> {
        DirectMsgBlockGuard::from_snapshot(owner, EMPTY, EMPTY)
    }

    fn intents(peer: User) -> [Intent; 4] {
        [
            Intent::Direct(peer),
            Intent::Reply(peer),
            Intent::Forward(peer),
            Intent::Mention(peer),
        ]
    }

    fn ineligible(user: User) -> [Access; 5] {
        let valid = access(user);
        [
            access(User {
                tenant_id: 9,
                ..user
            }),
            access(User { user_id: 9, ..user }),
            Access {
                actor: Actor {
                    guest: true,
                    ..valid.actor
                },
                ..valid
            },
            Access {
                active: false,
                ..valid
            },
            Access {
                chat_entitled: false,
                ..valid
            },
        ]
    }

    #[test]
    fn reject_bad_scope_and_ineligible_senders_before_lookup_or_replay() -> Result<(), Denial> {
        let mut sender = guard(A)?;
        let mut looked_up = false;
        let mut lookup = |_| {
            looked_up = true;
            None
        };
        for invalid in ineligible(A) {
            assert_eq!(
                sender.admit(invalid, Intent::Reply(B), &mut lookup),
                Err(Denied)
            );
            for change in [Block, Unblock, Mute, Unmute] {
                assert_eq!(sender.change(invalid, B, change), Err(Denied));
            }
        }
        let read_only = Access {
            can_send: false,
            ..access(A)
        };
        assert_eq!(
            sender.admit(read_only, Intent::Direct(B), &mut lookup),
            Err(Denied)
        );
        for peer in [A, User { tenant_id: 0, ..B }, User { user_id: -1, ..B }] {
            assert_eq!(sender.change(access(A), peer, Block), Err(Denied));
            assert_eq!(
                sender.admit(access(A), Intent::Forward(peer), &mut lookup),
                Err(Unavailable)
            );
        }
        assert_eq!(
            sender.admit(access(A), Intent::Mention(REMOTE), &mut lookup),
            Err(Unavailable)
        );
        assert!(sender.blocked.is_empty() && sender.muted.is_empty());
        sender.change(access(A), B, Block)?;
        assert_eq!(
            sender.admit(access(A), Intent::Direct(B), &mut lookup),
            Err(Unavailable)
        );
        assert!(!looked_up);
        Ok(())
    }

    #[test]
    fn both_tenants_must_opt_in_and_equal_numeric_ids_stay_separate() -> Result<(), Denial> {
        let mut sender = guard(A)?;
        let local = guard(B)?;
        let mut remote = guard(REMOTE)?;
        let outbound = Access {
            tenant_allows_external_dms: true,
            ..access(A)
        };
        let inbound = Access {
            tenant_allows_external_dms: true,
            ..access(REMOTE)
        };
        sender.change(access(A), B, Block)?;
        for intent in intents(REMOTE) {
            assert_eq!(
                sender.admit(access(A), intent, |_| Some((&remote, inbound))),
                Err(Unavailable)
            );
            assert_eq!(
                sender.admit(outbound, intent, |_| Some((&remote, access(REMOTE)))),
                Err(Unavailable)
            );
            assert_eq!(
                sender.admit(outbound, intent, |_| Some((&remote, inbound))),
                Ok(Notify)
            );
        }
        remote.change(inbound, A, Block)?;
        let reply = Intent::Reply(REMOTE);
        assert_eq!(
            sender.admit(outbound, reply, |_| Some((&remote, inbound))),
            Err(Unavailable)
        );
        assert_eq!(sender.change(access(A), REMOTE, Unblock), Ok(Unchanged));
        assert_eq!(
            sender.admit(access(A), Intent::Direct(B), |_| Some((&local, access(B)))),
            Err(Unavailable)
        );
        Ok(())
    }

    #[test]
    fn blocks_override_all_paths_and_unblock_preserves_recipient_mute() -> Result<(), Denial> {
        let mut sender = guard(A)?;
        let mut recipient = guard(B)?;
        let check = |sender: &DirectMsgBlockGuard, recipient: &DirectMsgBlockGuard, expected| {
            for intent in intents(B) {
                assert_eq!(
                    sender.admit(access(A), intent, |peer| {
                        assert!(peer == B);
                        Some((recipient, access(B)))
                    }),
                    expected
                );
            }
        };
        sender.change(access(A), B, Mute)?;
        check(&sender, &recipient, Ok(Notify));
        assert_eq!(recipient.change(access(B), A, Mute), Ok(Changed));
        assert_eq!(recipient.change(access(B), A, Mute), Ok(Unchanged));
        check(&sender, &recipient, Ok(Silent));
        recipient.change(access(B), A, Block)?;
        check(&sender, &recipient, Err(Unavailable));
        recipient.change(access(B), A, Unmute)?;
        check(&sender, &recipient, Err(Unavailable));
        recipient.change(access(B), A, Mute)?;
        sender.change(access(A), B, Block)?;
        assert_eq!(recipient.change(access(B), A, Unblock), Ok(Changed));
        assert_eq!(recipient.change(access(B), A, Unblock), Ok(Unchanged));
        check(&sender, &recipient, Err(Unavailable));
        sender.change(access(A), B, Unblock)?;
        check(&sender, &recipient, Ok(Silent));
        assert_eq!(recipient.change(access(B), A, Unmute), Ok(Changed));
        assert_eq!(recipient.change(access(B), A, Unmute), Ok(Unchanged));
        check(&sender, &recipient, Ok(Notify));
        Ok(())
    }

    #[test]
    fn blocked_missing_and_ineligible_peers_share_one_opaque_denial() -> Result<(), Denial> {
        let sender = guard(A)?;
        let blocked = DirectMsgBlockGuard::from_snapshot(
            B,
            List {
                peers: &[A],
                total: 1,
            },
            EMPTY,
        )?;
        let recipient = guard(B)?;
        let other = guard(REMOTE)?;
        let intent = Intent::Direct(B);
        let missing = sender.admit(access(A), intent, |_| None);
        assert_eq!(missing, Err(Unavailable));
        assert_eq!(format!("{missing:?}"), "Err(Unavailable)");
        for invalid in ineligible(B) {
            assert_eq!(
                sender.admit(access(A), intent, |_| Some((&recipient, invalid))),
                missing
            );
        }
        for peer in [&blocked, &other] {
            assert_eq!(
                sender.admit(access(A), intent, |_| Some((peer, access(B)))),
                missing
            );
        }
        Ok(())
    }

    #[test]
    fn full_lists_isolate_owners_and_allow_retries_and_cleanup() -> Result<(), Denial> {
        let mut owner = guard(A)?;
        for (add, remove, limit) in [
            (Mute, Unmute, MAX_MUTES_PER_USER),
            (Block, Unblock, MAX_BLOCKS_PER_USER),
        ] {
            for id in 1..=limit {
                let peer = User {
                    tenant_id: 3,
                    user_id: i64::try_from(id).map_err(|_| Denied)?,
                };
                assert_eq!(owner.change(access(A), peer, add), Ok(Changed));
            }
            let first = User {
                tenant_id: 3,
                user_id: 1,
            };
            assert_eq!(owner.change(access(A), B, add), Err(AtCapacity));
            assert_eq!(owner.change(access(A), first, add), Ok(Unchanged));
            assert_eq!(owner.change(access(A), B, remove), Ok(Unchanged));
            assert_eq!(owner.change(access(A), first, remove), Ok(Changed));
            assert_eq!(owner.change(access(A), first, remove), Ok(Unchanged));
            assert_eq!(owner.change(access(A), B, add), Ok(Changed));
        }
        for user in [B, REMOTE] {
            let mut independent = guard(user)?;
            assert_eq!(independent.change(access(user), A, Block), Ok(Changed));
        }
        Ok(())
    }

    #[test]
    fn malformed_or_partial_snapshots_never_become_empty_lists() {
        assert!(matches!(guard(User { user_id: 0, ..A }), Err(Denied)));
        for (peers, total) in [
            (&[B][..], 2),
            (&[B, B], 2),
            (&[B, A], 2),
            (&[User { tenant_id: -1, ..B }], 1),
            (&[], usize::MAX),
        ] {
            let list = || List { peers, total };
            assert!(matches!(
                DirectMsgBlockGuard::from_snapshot(A, list(), EMPTY),
                Err(Denied)
            ));
            assert!(matches!(
                DirectMsgBlockGuard::from_snapshot(A, EMPTY, list()),
                Err(Denied)
            ));
        }
    }
}
