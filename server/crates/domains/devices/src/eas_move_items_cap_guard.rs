//! Final MoveItems admission for one provisioned device and owner mailbox.
//! Bound the batch during decoding. Resolve each message in its source folder
//! and both folders from storage, including ownership and current protection.
//! Never take scope or protection from the client. Serialize admission and
//! execution of the same complete batch with grant, device and folder changes.
//! Replay committed terminal events before serving requests after recovery.
#![forbid(unsafe_code)]

pub use crate::eas_folder_sync_cap_guard::{Binding, Device};
pub use crate::eas_itemops_move_cap_guard::Scope;
use crate::exchange_mobile_policy::State;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::eas_meeting_response::MAX_ID_BYTES;
use setjoin_http_wire::eas_sync::{RemoteWipe, MAX_ITEM_OPERATIONS};
use setjoin_http_wire::wbxml::MAX_NODES;
use std::collections::HashSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    /// Inclusive, from one through the wire ceiling.
    pub max_items: usize,
}

/// Fresh sealed principal evidence for a single admission.
pub struct Access {
    domain_id: Option<i64>,
    actor: ActorId,
    generation: Generation,
    mailbox_id: MailboxId,
    direct_owner: bool,
}

impl Access {
    pub fn for_user(user: &UserPrincipal, mailbox: &MailboxPrincipal) -> Self {
        Self {
            domain_id: user.domain_id(),
            actor: user.user(),
            generation: user.generation(),
            mailbox_id: mailbox.mailbox(),
            direct_owner: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.actor() == user.user()
                && mailbox.generation() == user.generation()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.authority().is_owner(),
        }
    }

    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.direct_owner
            || self.domain_id != Some(binding.tenant_id)
            || self.actor != binding.enrollment.owner
            || self.generation == Generation(0)
            || self.generation != binding.generation
            || self.mailbox_id != binding.mailbox_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Protection {
    Unknown,
    Clear,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy)]
pub struct Folder<'a> {
    pub scope: Scope,
    pub id: &'a str,
}

/// One resolved Move in wire order. Use canonical opaque IDs throughout.
#[derive(Clone, Copy)]
pub struct Move<'a> {
    pub src_msg_id: &'a str,
    pub source: Folder<'a>,
    pub source_protection: Protection,
    pub destination: Folder<'a>,
}

/// Only fixed codes may be exposed in diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipePending,
    LegalHold,
    Immutable,
    Revoked,
    Quarantined,
    DeviceNotAllowed,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    EmptyBatch,
    TooManyItems,
    ScopeMismatch,
    UnknownProtection,
    InvalidId,
    SameFolder,
    DuplicateSrcMsgId,
    Capacity,
}

pub struct Guard {
    binding: Binding,
    closed: Option<Denial>,
    last_now: i64,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            closed: None,
            last_now: 0,
        })
    }

    fn scope(&self) -> Scope {
        Scope {
            tenant_id: self.binding.tenant_id,
            mailbox_id: self.binding.mailbox_id,
        }
    }

    /// Feed committed evidence even without a clock or principal. Pass an
    /// empty slice for device-only events. A stronger fence always wins.
    pub fn observe(&mut self, device: Device, moves: &[Move<'_>]) -> Result<(), Denial> {
        self.observe_device(device, moves)?;
        if moves.len() > MAX_NODES {
            return Err(Denial::TooManyItems);
        }
        Ok(())
    }

    fn observe_device(&mut self, device: Device, moves: &[Move<'_>]) -> Result<(), Denial> {
        use Denial::{Immutable, LegalHold, Revoked, WipePending};
        if device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            )
        {
            self.closed = Some(WipePending);
        }
        if !matches!(self.closed, Some(WipePending | LegalHold)) {
            // Even a command over the item ceiling can carry committed holds.
            // Each Move consumes at least one node in the bounded WBXML tree.
            let scope = self.scope();
            for entry in moves.iter().take(MAX_NODES) {
                if entry.source.scope != scope {
                    continue;
                }
                match entry.source_protection {
                    Protection::LegalHold => {
                        self.closed = Some(LegalHold);
                        break;
                    }
                    Protection::Immutable => self.closed = Some(Immutable),
                    Protection::Clear | Protection::Unknown => {}
                }
            }
        }
        if self.closed.is_none() && device.state == Some(State::Revoked) {
            self.closed = Some(Revoked);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        match device.state {
            Some(State::Allowed) => Ok(()),
            Some(State::Quarantined) => Err(Denial::Quarantined),
            _ => Err(Denial::DeviceNotAllowed),
        }
    }

    /// Only a complete admission advances the nondecreasing Unix clock.
    pub fn admit(
        &mut self,
        device: Device,
        access: Access,
        policy: Policy,
        moves: &[Move<'_>],
        now: i64,
    ) -> Result<(), Denial> {
        self.observe_device(device, moves)?;
        access.require_direct_user(self.binding)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        if policy.tenant_id != self.binding.tenant_id
            || !(1..=MAX_ITEM_OPERATIONS).contains(&policy.max_items)
        {
            return Err(Denial::InvalidPolicy);
        }
        if moves.is_empty() {
            return Err(Denial::EmptyBatch);
        }
        if moves.len() > policy.max_items {
            return Err(Denial::TooManyItems);
        }

        let scope = self.scope();
        let mut seen = HashSet::new();
        seen.try_reserve(moves.len())
            .map_err(|_| Denial::Capacity)?;
        for entry in moves {
            if entry.source.scope != scope || entry.destination.scope != scope {
                return Err(Denial::ScopeMismatch);
            }
            if entry.source_protection != Protection::Clear {
                return Err(Denial::UnknownProtection);
            }
            if ![entry.src_msg_id, entry.source.id, entry.destination.id]
                .into_iter()
                .all(valid_id)
            {
                return Err(Denial::InvalidId);
            }
            if entry.source.id == entry.destination.id {
                return Err(Denial::SameFolder);
            }
            // SrcMsgId is unique across the entire command, even across folders.
            if !seen.insert(entry.src_msg_id) {
                return Err(Denial::DuplicateSrcMsgId);
            }
        }
        self.last_now = now;
        Ok(())
    }
}

// Match FolderSync and GetItemEstimate. Never trim, normalize or re-decode.
fn valid_id(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len()) && id != "0" && !id.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c,
                '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
                | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{fffe}' | '\u{ffff}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_items: 2,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: POLICY.tenant_id,
            enrollment: Enrollment::new(ActorId::new(2).unwrap(), 3, 4).unwrap(),
            mailbox_id: MailboxId::new(5).unwrap(),
            generation: Generation(6),
        }
    }

    fn device() -> Device {
        Device {
            binding: binding(),
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        }
    }

    fn access() -> Access {
        let b = binding();
        Access {
            domain_id: Some(b.tenant_id),
            actor: b.enrollment.owner,
            generation: b.generation,
            mailbox_id: b.mailbox_id,
            direct_owner: true,
        }
    }

    fn item(id: &str) -> Move<'_> {
        let scope = Scope {
            tenant_id: POLICY.tenant_id,
            mailbox_id: binding().mailbox_id,
        };
        Move {
            src_msg_id: id,
            source: Folder { scope, id: "inbox" },
            source_protection: Protection::Clear,
            destination: Folder {
                scope,
                id: "archive",
            },
        }
    }

    fn admit(g: &mut Guard, moves: &[Move<'_>], now: i64) -> Result<(), Denial> {
        g.admit(device(), access(), POLICY, moves, now)
    }

    #[test]
    fn inclusive_limits_and_batch_wide_exact_message_identity() {
        let mut g = Guard::new(binding()).unwrap();
        assert_eq!(admit(&mut g, &[], 9), Err(EmptyBatch));
        assert_eq!(admit(&mut g, &[item("a"); 3], 9), Err(TooManyItems));
        let mut duplicate = item("private-message");
        for different_folders in [false, true] {
            if different_folders {
                duplicate.source.id = "other-source";
                duplicate.destination.id = "other-target";
            }
            let result = admit(&mut g, &[item("private-message"), duplicate], 9);
            assert_eq!(result, Err(DuplicateSrcMsgId));
            assert_eq!(format!("{result:?}"), "Err(DuplicateSrcMsgId)");
        }
        assert_eq!(admit(&mut g, &[item("a"), item("A")], 0), Ok(()));
        assert_eq!(admit(&mut g, &[item("a")], 0), Ok(()));

        let ids: Vec<_> = (1..=MAX_ITEM_OPERATIONS).map(|i| i.to_string()).collect();
        let moves: Vec<_> = ids.iter().map(|id| item(id)).collect();
        let policy = Policy {
            max_items: MAX_ITEM_OPERATIONS,
            ..POLICY
        };
        assert_eq!(g.admit(device(), access(), policy, &moves, 1), Ok(()));
        let excess = [item("a"); MAX_ITEM_OPERATIONS + 1];
        assert_eq!(
            g.admit(device(), access(), policy, &excess, 2),
            Err(TooManyItems)
        );
        assert_eq!(g.last_now, 1);
    }

    #[test]
    fn policy_and_clock_failures_do_not_poison_the_floor() {
        let mut g = Guard::new(binding()).unwrap();
        let moves = [item("a")];
        assert_eq!(admit(&mut g, &moves, -1), Err(InvalidClock));
        assert_eq!(admit(&mut g, &moves, 2), Ok(()));
        for (tenant_id, max_items) in [
            (9, 1),
            (1, 0),
            (1, MAX_ITEM_OPERATIONS + 1),
            (1, usize::MAX),
        ] {
            let policy = Policy {
                tenant_id,
                max_items,
            };
            assert_eq!(
                g.admit(device(), access(), policy, &moves, MAX_UNIX_SECONDS),
                Err(InvalidPolicy)
            );
        }
        for now in [1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(admit(&mut g, &moves, now), Err(InvalidClock));
        }
        assert_eq!(g.last_now, 2);
        assert_eq!(admit(&mut g, &moves, 2), Ok(()));
        assert_eq!(admit(&mut g, &moves, MAX_UNIX_SECONDS), Ok(()));
    }

    #[test]
    fn every_endpoint_must_resolve_in_the_bound_mailbox() {
        let mut g = Guard::new(binding()).unwrap();
        let local = item("b").source.scope;
        for scope in [
            Scope {
                tenant_id: 9,
                ..local
            },
            Scope {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..local
            },
        ] {
            let mut foreign = item("b");
            foreign.destination.scope = scope;
            assert_eq!(admit(&mut g, &[item("a"), foreign], 7), Err(ScopeMismatch));
            foreign.source.scope = scope;
            foreign.source_protection = Protection::LegalHold;
            assert_eq!(admit(&mut g, &[item("a"), foreign], 7), Err(ScopeMismatch));
            foreign.destination.scope = local;
            assert_eq!(admit(&mut g, &[item("a"), foreign], 7), Err(ScopeMismatch));
        }
        let mut entry = item("a");
        entry.destination = entry.source;
        assert_eq!(admit(&mut g, &[entry], 7), Err(SameFolder));
        assert_eq!(admit(&mut g, &[item("a")], 0), Ok(()));
    }

    #[test]
    fn all_ids_are_bounded_visible_and_opaque() {
        let mut g = Guard::new(binding()).unwrap();
        let long = "x".repeat(MAX_ID_BYTES + 1);
        for id in [
            "",
            "0",
            &long,
            "a b",
            "a\n",
            "a\u{c}",
            "a\u{7f}",
            "a\u{9f}",
            "a\u{a0}",
            "a\u{034f}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{200d}",
            "a\u{202e}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{fe00}",
            "a\u{fe0f}",
            "a\u{e0100}",
            "a\u{e01ef}",
        ] {
            let mut src = item("private");
            src.source.id = id;
            let mut dst = item("private");
            dst.destination.id = id;
            for bad in [item(id), src, dst] {
                assert_eq!(admit(&mut g, &[bad], 7), Err(InvalidId));
            }
        }
        assert_eq!(
            admit(&mut g, &[item(&"x".repeat(MAX_ID_BYTES)), item("信件")], 0),
            Ok(())
        );
    }

    #[test]
    fn only_the_direct_owner_in_the_exact_domain_and_generation_may_move() {
        let mut g = Guard::new(binding()).unwrap();
        for bad in [
            Access {
                domain_id: None,
                ..access()
            },
            Access {
                domain_id: Some(9),
                ..access()
            },
            Access {
                actor: ActorId::new(9).unwrap(),
                ..access()
            },
            Access {
                generation: Generation(0),
                ..access()
            },
            Access {
                generation: Generation(9),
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
        ] {
            assert_eq!(
                g.admit(device(), bad, POLICY, &[item("a")], 7),
                Err(Forbidden)
            );
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn foreign_events_cannot_set_or_read_a_fence() {
        for bad in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert!(matches!(Guard::new(bad), Err(BindingMismatch)));
        }
        for (tenant_id, owner, id, enrollment, mailbox, generation) in [
            (9, 2, 3, 4, 5, 6),
            (1, 9, 3, 4, 5, 6),
            (1, 2, 9, 4, 5, 6),
            (1, 2, 3, 9, 5, 6),
            (1, 2, 3, 4, 9, 6),
            (1, 2, 3, 4, 5, 9),
            (1, 2, 3, 4, 5, 0),
        ] {
            let mut g = Guard::new(binding()).unwrap();
            let foreign = Device {
                binding: Binding {
                    tenant_id,
                    enrollment: Enrollment::new(ActorId::new(owner).unwrap(), id, enrollment)
                        .unwrap(),
                    mailbox_id: MailboxId::new(mailbox).unwrap(),
                    generation: Generation(generation),
                },
                remote_wipe: RemoteWipe::Pending,
                ..device()
            };
            assert_eq!(g.observe(foreign, &[]), Err(BindingMismatch));
            assert_eq!(g.observe(device(), &[]), Ok(()));
            let revoked = Device {
                state: Some(State::Revoked),
                ..device()
            };
            assert_eq!(g.observe(revoked, &[]), Err(Revoked));
            assert_eq!(g.observe(foreign, &[]), Err(BindingMismatch));
            assert_eq!(g.observe(device(), &[]), Err(Revoked));
        }
    }

    #[test]
    fn terminal_evidence_precedes_bad_actor_clock_policy_and_batch() {
        for (state, remote_wipe, source_protection, reason) in [
            (State::Revoked, RemoteWipe::None, Protection::Clear, Revoked),
            (
                State::Revoked,
                RemoteWipe::None,
                Protection::Immutable,
                Immutable,
            ),
            (
                State::Revoked,
                RemoteWipe::None,
                Protection::LegalHold,
                LegalHold,
            ),
            (
                State::Revoked,
                RemoteWipe::Pending,
                Protection::LegalHold,
                WipePending,
            ),
            (
                State::Allowed,
                RemoteWipe::Acked,
                Protection::Clear,
                WipePending,
            ),
            (
                State::Quarantined,
                RemoteWipe::Wiped,
                Protection::Immutable,
                WipePending,
            ),
            (
                State::WipeRequested(None),
                RemoteWipe::None,
                Protection::Clear,
                WipePending,
            ),
            (
                State::WipeAcknowledged(WipeLevel::Account),
                RemoteWipe::None,
                Protection::Clear,
                WipePending,
            ),
            (
                State::WipeExecuted(WipeLevel::Device),
                RemoteWipe::None,
                Protection::LegalHold,
                WipePending,
            ),
        ] {
            let mut g = Guard::new(binding()).unwrap();
            let event = Device {
                state: Some(state),
                remote_wipe,
                ..device()
            };
            let moves = [
                item(""),
                Move {
                    source_protection,
                    ..item("")
                },
            ];
            let bad = Access {
                direct_owner: false,
                ..access()
            };
            let policy = Policy {
                max_items: 0,
                ..POLICY
            };
            assert_eq!(g.admit(event, bad, policy, &moves, -1), Err(reason));
            let unknown = Device {
                state: None,
                ..device()
            };
            assert_eq!(
                g.admit(unknown, access(), POLICY, &[], i64::MAX),
                Err(reason)
            );
            assert_eq!(admit(&mut g, &[item("a")], 1), Err(reason));
            assert_eq!(g.last_now, 0);
        }
    }

    #[test]
    fn protected_source_beyond_the_item_ceiling_still_closes_admission() {
        for (source_protection, reason) in [
            (Protection::LegalHold, LegalHold),
            (Protection::Immutable, Immutable),
        ] {
            let mut g = Guard::new(binding()).unwrap();
            let mut moves = vec![item("a"); MAX_ITEM_OPERATIONS];
            moves.push(Move {
                source_protection,
                ..item("b")
            });
            assert_eq!(admit(&mut g, &moves, 7), Err(reason));
            assert_eq!(admit(&mut g, &[item("a")], 0), Err(reason));
            assert_eq!(g.last_now, 0);
        }
    }

    #[test]
    fn oversize_move_batch_does_not_bypass_device_state_or_authz() {
        let mut g = Guard::new(binding()).unwrap();
        let moves = vec![item("a"); MAX_NODES + 1];
        for (state, expected) in [
            (Some(State::Quarantined), Denial::Quarantined),
            (Some(State::Blocked), Denial::DeviceNotAllowed),
            (None, Denial::DeviceNotAllowed),
        ] {
            let dev = Device { state, ..device() };
            assert_eq!(g.observe(dev, &moves), Err(expected));
            assert_eq!(g.admit(dev, access(), POLICY, &moves, 1), Err(expected));
        }
        let bad_actor = Access {
            direct_owner: false,
            ..access()
        };
        assert_eq!(
            g.admit(device(), bad_actor, POLICY, &moves, 1),
            Err(Denial::Forbidden)
        );
        assert_eq!(g.observe(device(), &moves), Err(Denial::TooManyItems));
        assert_eq!(admit(&mut g, &moves, 1), Err(Denial::TooManyItems));
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn clockless_events_upgrade_but_never_downgrade() {
        let mut g = Guard::new(binding()).unwrap();
        let revoked = Device {
            state: Some(State::Revoked),
            ..device()
        };
        let wipe = Device {
            remote_wipe: RemoteWipe::Pending,
            ..device()
        };
        let immutable = Move {
            source_protection: Protection::Immutable,
            ..item("a")
        };
        let held = Move {
            source_protection: Protection::LegalHold,
            ..item("b")
        };
        assert_eq!(g.observe(revoked, &[]), Err(Revoked));
        assert_eq!(g.observe(device(), &[immutable]), Err(Immutable));
        assert_eq!(g.observe(revoked, &[immutable, held]), Err(LegalHold));
        assert_eq!(g.observe(revoked, &[immutable]), Err(LegalHold));
        assert_eq!(g.observe(wipe, &[held]), Err(WipePending));
        assert_eq!(g.observe(revoked, &[held]), Err(WipePending));
    }

    #[test]
    fn transient_denials_do_not_latch() {
        let mut g = Guard::new(binding()).unwrap();
        for (state, reason) in [
            (Some(State::Quarantined), Quarantined),
            (Some(State::Blocked), DeviceNotAllowed),
            (None, DeviceNotAllowed),
        ] {
            let event = Device { state, ..device() };
            assert_eq!(
                g.admit(event, access(), POLICY, &[item("a")], 7),
                Err(reason)
            );
            assert_eq!(admit(&mut g, &[item("a")], 0), Ok(()));
        }
        let unknown = Move {
            source_protection: Protection::Unknown,
            ..item("a")
        };
        assert_eq!(admit(&mut g, &[unknown], 7), Err(UnknownProtection));
        assert_eq!(admit(&mut g, &[item("a")], 0), Ok(()));
    }
}
