//! Final ActiveSync ItemOperations and MoveItems check for one owner mailbox.
//! Serialize admission and execution of the same complete batch with device,
//! policy and grant changes. The host owns provisioning, per-item authorization,
//! and replay of committed terminal events before serving after a restart.
#![forbid(unsafe_code)]

pub use crate::eas_folder_sync_cap::Device;
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::eas_sync::{RemoteWipe, MAX_ITEM_OPERATIONS};
use setjoin_http_wire::wbxml::MAX_BODY_BYTES;

// Same upper bound as mail Sync, through 9999-12-31T23:59:59Z.
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Both commands share positive, inclusive limits. Apply the wire ceilings
/// while decoding too, before allocating or resolving any unbounded batch.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_items: usize,
    pub max_total_bytes: u64,
}

/// Trusted event target, independent of the requesting principal. The
/// authorization generation is distinct from the enrollment generation.
#[derive(Clone, Copy)]
pub struct Live {
    pub device: Device,
    pub mailbox_id: MailboxId,
    pub generation: Generation,
}

pub struct Access {
    domain_id: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    mailbox_id: MailboxId,
    direct_owner: bool,
}

impl Access {
    pub fn for_user(user: &UserPrincipal, mailbox: &MailboxPrincipal) -> Self {
        Self {
            domain_id: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            mailbox_id: mailbox.mailbox(),
            direct_owner: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.authority().is_owner(),
        }
    }

    fn require_direct_user(&self, live: Live) -> Result<(), Denial> {
        let binding = live.device.binding;
        if !self.direct_owner
            || self.domain_id != Some(binding.tenant_id)
            || self.user.1 == Generation(0)
            || self.user != (binding.enrollment.owner, live.generation)
            || self.mailbox_actor != self.user
            || self.mailbox_id != live.mailbox_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Resolve each endpoint from stored ownership, never from a client ID.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
}

/// Charge the server-measured bytes of each fetch or moved item, including
/// repeats. Missing sizes cannot be represented by a zero-byte placeholder.
#[derive(Clone, Copy)]
pub struct Item {
    pub source: Scope,
    pub bytes: u64,
}

#[derive(Clone, Copy)]
pub struct Move {
    pub item: Item,
    pub destination: Scope,
}

/// One entry per operation in wire order. A move always has a destination.
pub enum Batch<'a> {
    ItemOperations(&'a [Item]),
    MoveItems(&'a [Move]),
}

/// Only fixed denial codes are suitable for diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipeFenced,
    Revoked,
    Quarantined,
    DeviceNotAllowed,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    EmptyBatch,
    TooManyItems,
    ScopeMismatch,
    InvalidSize,
    TooManyBytes,
}

impl Policy {
    fn check(self, scope: Scope, batch: Batch<'_>) -> Result<(), Denial> {
        if self.tenant_id != scope.tenant_id
            || !(1..=MAX_ITEM_OPERATIONS).contains(&self.max_items)
            || !(1..=MAX_BODY_BYTES as u64).contains(&self.max_total_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        let count = match batch {
            Batch::ItemOperations(items) => items.len(),
            Batch::MoveItems(moves) => moves.len(),
        };
        if count == 0 {
            return Err(Denial::EmptyBatch);
        }
        if count > self.max_items {
            return Err(Denial::TooManyItems);
        }

        let mut total = 0_u64;
        let mut charge = |item: &Item| {
            if item.source != scope {
                return Err(Denial::ScopeMismatch);
            }
            if item.bytes == 0 {
                return Err(Denial::InvalidSize);
            }
            total = total.checked_add(item.bytes).ok_or(Denial::TooManyBytes)?;
            if total > self.max_total_bytes {
                return Err(Denial::TooManyBytes);
            }
            Ok(())
        };
        match batch {
            Batch::ItemOperations(items) => items.iter().try_for_each(charge),
            Batch::MoveItems(moves) => moves.iter().try_for_each(|entry| {
                if entry.destination != scope {
                    return Err(Denial::ScopeMismatch);
                }
                charge(&entry.item)
            }),
        }
    }
}

pub struct Guard {
    binding: Binding,
    mailbox_id: MailboxId,
    generation: Generation,
    closed: Option<Denial>,
    last_now: i64,
}

impl Guard {
    pub fn new(
        binding: Binding,
        mailbox_id: MailboxId,
        generation: Generation,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            mailbox_id,
            generation,
            closed: None,
            last_now: 0,
        })
    }

    /// Feed committed device events to every affected mailbox even without
    /// a request. Wipe supersedes revocation and neither can be cleared.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.device.binding != self.binding
            || live.mailbox_id != self.mailbox_id
            || live.generation != self.generation
        {
            return Err(Denial::BindingMismatch);
        }
        if live.device.remote_wipe != RemoteWipe::None
            || matches!(
                live.device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            )
        {
            self.closed = Some(Denial::WipeFenced);
        } else if live.device.state == Some(State::Revoked) && self.closed.is_none() {
            self.closed = Some(Denial::Revoked);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        match live.device.state {
            Some(State::Allowed) => Ok(()),
            Some(State::Quarantined) => Err(Denial::Quarantined),
            _ => Err(Denial::DeviceNotAllowed),
        }
    }

    /// Supply fresh evidence and nondecreasing server Unix seconds. Only
    /// complete admissions advance the clock. Never execute a denied prefix.
    pub fn admit(
        &mut self,
        live: Live,
        access: Access,
        policy: Policy,
        batch: Batch<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        access.require_direct_user(live)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let scope = Scope {
            tenant_id: self.binding.tenant_id,
            mailbox_id: self.mailbox_id,
        };
        policy.check(scope, batch)?;
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use Batch::{ItemOperations, MoveItems};

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_items: 2,
        max_total_bytes: 10,
    };

    fn live() -> Live {
        Live {
            device: Device {
                binding: Binding {
                    tenant_id: 1,
                    enrollment: Enrollment::new(ActorId::new(2).unwrap(), 3, 4).unwrap(),
                },
                state: Some(State::Allowed),
                remote_wipe: RemoteWipe::None,
            },
            mailbox_id: MailboxId::new(5).unwrap(),
            generation: Generation(6),
        }
    }

    fn guard() -> Guard {
        let l = live();
        Guard::new(l.device.binding, l.mailbox_id, l.generation).unwrap()
    }

    fn access() -> Access {
        let l = live();
        let user = (l.device.binding.enrollment.owner, l.generation);
        Access {
            domain_id: Some(l.device.binding.tenant_id),
            user,
            mailbox_actor: user,
            mailbox_id: l.mailbox_id,
            direct_owner: true,
        }
    }

    fn item(bytes: u64) -> Item {
        Item {
            source: Scope {
                tenant_id: POLICY.tenant_id,
                mailbox_id: live().mailbox_id,
            },
            bytes,
        }
    }

    fn moving(bytes: u64) -> Move {
        let item = item(bytes);
        Move {
            item,
            destination: item.source,
        }
    }

    fn admit(g: &mut Guard, batch: Batch<'_>, now: i64) -> Result<(), Denial> {
        g.admit(live(), access(), POLICY, batch, now)
    }

    #[test]
    fn both_commands_charge_every_entry_and_accept_inclusive_limits() {
        let mut g = guard();
        assert_eq!(admit(&mut g, ItemOperations(&[item(5); 2]), 0), Ok(()));
        assert_eq!(admit(&mut g, MoveItems(&[moving(5); 2]), 0), Ok(()));
        for (batch, reason) in [
            (ItemOperations(&[]), Denial::EmptyBatch),
            (MoveItems(&[]), Denial::EmptyBatch),
            (ItemOperations(&[item(1); 3]), Denial::TooManyItems),
            (MoveItems(&[moving(1); 3]), Denial::TooManyItems),
            (ItemOperations(&[item(1), item(0)]), Denial::InvalidSize),
            (MoveItems(&[moving(0)]), Denial::InvalidSize),
            (ItemOperations(&[item(5), item(6)]), Denial::TooManyBytes),
            (MoveItems(&[moving(6), moving(5)]), Denial::TooManyBytes),
            (
                ItemOperations(&[item(1), item(u64::MAX)]),
                Denial::TooManyBytes,
            ),
            (
                MoveItems(&[moving(1), moving(u64::MAX)]),
                Denial::TooManyBytes,
            ),
        ] {
            assert_eq!(admit(&mut g, batch, 9), Err(reason));
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn reject_foreign_sources_and_destinations_even_in_the_last_slot() {
        let mut g = guard();
        for foreign in [
            Scope {
                tenant_id: 2,
                ..item(1).source
            },
            Scope {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..item(1).source
            },
        ] {
            let other = Item {
                source: foreign,
                bytes: 1,
            };
            for batch in [
                ItemOperations(&[item(1), other]),
                MoveItems(&[
                    moving(1),
                    Move {
                        item: other,
                        ..moving(1)
                    },
                ]),
                MoveItems(&[
                    moving(1),
                    Move {
                        destination: foreign,
                        ..moving(1)
                    },
                ]),
                MoveItems(&[
                    moving(1),
                    Move {
                        item: other,
                        destination: foreign,
                    },
                ]),
            ] {
                assert_eq!(admit(&mut g, batch, 7), Err(Denial::ScopeMismatch));
            }
        }
        assert_eq!(admit(&mut g, MoveItems(&[moving(1)]), 1), Ok(()));
    }

    #[test]
    fn policy_is_never_clamped_and_denials_cannot_advance_the_clock() {
        let mut g = guard();
        let ceiling = Policy {
            max_items: MAX_ITEM_OPERATIONS,
            max_total_bytes: MAX_BODY_BYTES as u64,
            ..POLICY
        };
        for bad in [
            Policy {
                tenant_id: 2,
                ..POLICY
            },
            Policy {
                max_items: 0,
                ..POLICY
            },
            Policy {
                max_items: MAX_ITEM_OPERATIONS + 1,
                ..POLICY
            },
            Policy {
                max_total_bytes: 0,
                ..POLICY
            },
            Policy {
                max_total_bytes: ceiling.max_total_bytes + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.admit(
                    live(),
                    access(),
                    bad,
                    ItemOperations(&[item(1)]),
                    MAX_UNIX_SECONDS
                ),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                admit(&mut g, MoveItems(&[moving(1)]), now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(g.last_now, 0);
        assert_eq!(
            g.admit(
                live(),
                access(),
                ceiling,
                ItemOperations(&[item(1); MAX_ITEM_OPERATIONS]),
                1
            ),
            Ok(())
        );
        assert_eq!(
            g.admit(
                live(),
                access(),
                ceiling,
                MoveItems(&[moving(ceiling.max_total_bytes)]),
                1
            ),
            Ok(())
        );
        assert_eq!(
            admit(&mut g, ItemOperations(&[item(1)]), 0),
            Err(Denial::InvalidClock)
        );
    }

    #[test]
    fn requires_direct_owner_in_the_bound_tenant_mailbox_and_generation() {
        let mut g = guard();
        for a in [
            Access {
                domain_id: None,
                ..access()
            },
            Access {
                domain_id: Some(2),
                ..access()
            },
            Access {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..access()
            },
            Access {
                direct_owner: false,
                ..access()
            },
            Access {
                mailbox_actor: (access().user.0, Generation(7)),
                ..access()
            },
            Access {
                mailbox_actor: (ActorId::new(9).unwrap(), live().generation),
                ..access()
            },
        ] {
            assert_eq!(
                g.admit(live(), a, POLICY, ItemOperations(&[item(1)]), 7),
                Err(Denial::Forbidden)
            );
        }
        for user in [
            (access().user.0, Generation(0)),
            (access().user.0, Generation(7)),
            (ActorId::new(9).unwrap(), live().generation),
        ] {
            let a = Access {
                user,
                mailbox_actor: user,
                ..access()
            };
            assert_eq!(
                g.admit(live(), a, POLICY, MoveItems(&[moving(1)]), 7),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn only_exact_live_binding_can_set_or_see_a_fence() {
        let l = live();
        let binding = l.device.binding;
        assert!(matches!(
            Guard::new(binding, l.mailbox_id, Generation(0)),
            Err(Denial::BindingMismatch)
        ));
        assert!(matches!(
            Guard::new(
                Binding {
                    tenant_id: 0,
                    ..binding
                },
                l.mailbox_id,
                l.generation
            ),
            Err(Denial::BindingMismatch)
        ));
        let mut revoked = l;
        revoked.device.state = Some(State::Revoked);
        let mut foreign = l;
        foreign.device.remote_wipe = RemoteWipe::Pending;
        for (tenant, owner, device, enrollment, mailbox, generation) in [
            (9, 2, 3, 4, 5, 6),
            (1, 9, 3, 4, 5, 6),
            (1, 2, 9, 4, 5, 6),
            (1, 2, 3, 9, 5, 6),
            (1, 2, 3, 4, 9, 6),
            (1, 2, 3, 4, 5, 9),
            (1, 2, 3, 4, 5, 0),
        ] {
            let mut g = guard();
            foreign.device.binding = Binding {
                tenant_id: tenant,
                enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, enrollment)
                    .unwrap(),
            };
            foreign.mailbox_id = MailboxId::new(mailbox).unwrap();
            foreign.generation = Generation(generation);
            assert_eq!(g.observe(foreign), Err(Denial::BindingMismatch));
            assert_eq!(g.observe(l), Ok(()));
            assert_eq!(g.observe(revoked), Err(Denial::Revoked));
            assert_eq!(g.observe(foreign), Err(Denial::BindingMismatch));
            assert_eq!(g.observe(l), Err(Denial::Revoked));
        }
    }

    #[test]
    fn matching_terminal_events_survive_bad_actor_clock_policy_and_request() {
        use Denial::{Revoked, WipeFenced};
        use WipeLevel::{Account, Device};
        for (state, remote_wipe, reason) in [
            (Some(State::Revoked), RemoteWipe::None, Revoked),
            (Some(State::Revoked), RemoteWipe::Pending, WipeFenced),
            (None, RemoteWipe::Acked, WipeFenced),
            (Some(State::Quarantined), RemoteWipe::Wiped, WipeFenced),
            (
                Some(State::WipeRequested(None)),
                RemoteWipe::None,
                WipeFenced,
            ),
            (
                Some(State::WipeAcknowledged(Account)),
                RemoteWipe::None,
                WipeFenced,
            ),
            (
                Some(State::WipeExecuted(Device)),
                RemoteWipe::None,
                WipeFenced,
            ),
        ] {
            let mut g = guard();
            let mut event = live();
            event.device.state = state;
            event.device.remote_wipe = remote_wipe;
            let bad = Access {
                direct_owner: false,
                ..access()
            };
            let invalid = Policy {
                max_items: 0,
                ..POLICY
            };
            assert_eq!(
                g.admit(event, bad, invalid, MoveItems(&[]), -1),
                Err(reason)
            );
            assert_eq!(admit(&mut g, ItemOperations(&[item(1)]), 1), Err(reason));
            let mut unknown = live();
            unknown.device.state = None;
            assert_eq!(
                g.admit(unknown, access(), POLICY, MoveItems(&[]), -1),
                Err(reason)
            );
            assert_eq!(g.last_now, 0);
        }
    }

    #[test]
    fn clockless_wipe_upgrades_revocation_and_cannot_be_downgraded() {
        let mut g = guard();
        let mut revoked = live();
        revoked.device.state = Some(State::Revoked);
        let mut wipe = live();
        wipe.device.remote_wipe = RemoteWipe::Pending;
        assert_eq!(g.observe(revoked), Err(Denial::Revoked));
        assert_eq!(g.observe(wipe), Err(Denial::WipeFenced));
        assert_eq!(g.observe(revoked), Err(Denial::WipeFenced));
        assert_eq!(
            admit(&mut g, MoveItems(&[moving(1)]), 0),
            Err(Denial::WipeFenced)
        );
    }

    #[test]
    fn quarantine_block_and_unknown_deny_only_while_present() {
        let mut g = guard();
        for (state, reason) in [
            (Some(State::Quarantined), Denial::Quarantined),
            (Some(State::Blocked), Denial::DeviceNotAllowed),
            (None, Denial::DeviceNotAllowed),
        ] {
            let mut event = live();
            event.device.state = state;
            assert_eq!(
                g.admit(event, access(), POLICY, MoveItems(&[moving(1)]), 9),
                Err(reason)
            );
            assert_eq!(admit(&mut g, ItemOperations(&[item(1)]), 0), Ok(()));
        }
    }
}
