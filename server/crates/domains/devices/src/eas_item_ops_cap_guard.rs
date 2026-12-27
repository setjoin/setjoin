//! Final admission for a complete, decoded ActiveSync ItemOperations batch.
//! Keep one guard per binding and replay committed fences before serving after
//! recovery. Serialize admission and execution of the same batch with changes
//! to grants, policy and device state. Never execute a prefix on refusal.
//!
//! The host owns provisioning and per-target authorization. Bound the batch
//! during decoding too. Supply canonical mailbox-wide references, immutable
//! sizes and export decisions from the server, never client assertions.
#![forbid(unsafe_code)]

pub use crate::eas_folder_sync_cap_guard::{Binding, Device};
pub use crate::eas_itemops_move_cap_guard::Scope;
use crate::exchange_mobile_policy::State;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::eas_attachment_fetch::{
    MAX_ATTACHMENT_BYTES, MAX_REFERENCE_BYTES, MAX_TRANSFER_BYTES,
};
use setjoin_http_wire::eas_sync::{RemoteWipe, MAX_ITEM_OPERATIONS};
use std::collections::HashSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z

/// Positive, inclusive limits. The byte limits cover both ranged and whole
/// fetches. All fetches share the wire transfer budget for one response.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_operations: usize,
    pub max_fetches: usize,
    pub max_moves: usize,
    pub max_empty_folder_contents: usize,
    pub max_range_bytes: u64,
    pub max_total_bytes: u64,
    pub allow_unencrypted_protected_export: bool,
}

/// Fresh sealed principal evidence, independent of device event delivery.
pub struct Access {
    domain_id: Option<i64>,
    actor: ActorId,
    mailbox_id: MailboxId,
    generation: Generation,
    direct_owner: bool,
}

impl Access {
    pub fn for_user(user: &UserPrincipal, mailbox: &MailboxPrincipal) -> Self {
        Self {
            domain_id: user.domain_id(),
            actor: user.user(),
            mailbox_id: mailbox.mailbox(),
            generation: user.generation(),
            direct_owner: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.authority().is_owner()
                && mailbox.actor() == user.user()
                && mailbox.generation() == user.generation(),
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct_owner
            || self.domain_id != Some(binding.tenant_id)
            || self.actor != binding.enrollment.owner
            || self.mailbox_id != binding.mailbox_id
            || self.generation == Generation(0)
            || self.generation != binding.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Target<'a> {
    pub scope: Scope,
    pub reference: &'a str,
}

/// EAS Range uses zero-based inclusive offsets. Absence means the whole item.
#[derive(Clone, Copy)]
pub struct ByteRange {
    pub first: u64,
    pub last: u64,
}

/// Classify IRM and DRM alike. Encryption must protect the exported content
/// itself. Transport encryption alone still counts as a plaintext export.
#[derive(Clone, Copy)]
pub enum Export {
    Unknown,
    Unprotected,
    ProtectedEncrypted,
    ProtectedPlaintext,
}

#[derive(Clone, Copy)]
pub enum Operation<'a> {
    Fetch {
        item: Target<'a>,
        size_bytes: u64,
        range: Option<ByteRange>,
        export: Export,
    },
    Move {
        item: Target<'a>,
        destination: Target<'a>,
    },
    EmptyFolderContents {
        folder: Target<'a>,
    },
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
    TooManyOperations,
    Capacity,
    ScopeMismatch,
    InvalidReference,
    DuplicateReference,
    InvalidSize,
    InvalidRange,
    TooManyBytes,
    ExportForbidden,
}

impl Target<'_> {
    fn check(self, scope: Scope) -> Result<(), Denial> {
        if self.scope != scope {
            return Err(Denial::ScopeMismatch);
        }
        // Match opaque IDs exactly. Never trim, case-fold or decode again.
        if !(1..=MAX_REFERENCE_BYTES).contains(&self.reference.len())
            || self.reference.chars().any(forbidden)
        {
            return Err(Denial::InvalidReference);
        }
        Ok(())
    }
}

fn forbidden(c: char) -> bool {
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
}

fn fetch_length(size: u64, range: Option<ByteRange>) -> Result<u64, Denial> {
    if !(1..=MAX_ATTACHMENT_BYTES).contains(&size) {
        return Err(Denial::InvalidSize);
    }
    let Some(ByteRange { first, last }) = range else {
        return Ok(size);
    };
    if last >= size {
        return Err(Denial::InvalidRange);
    }
    last.checked_sub(first)
        .and_then(|span| span.checked_add(1))
        .ok_or(Denial::InvalidRange)
}

impl Policy {
    fn check(self, scope: Scope, operations: &[Operation<'_>]) -> Result<(), Denial> {
        if self.tenant_id != scope.tenant_id
            || ![
                self.max_operations,
                self.max_fetches,
                self.max_moves,
                self.max_empty_folder_contents,
            ]
            .into_iter()
            .all(|limit| (1..=MAX_ITEM_OPERATIONS).contains(&limit))
            || !(1..=MAX_TRANSFER_BYTES).contains(&self.max_range_bytes)
            || !(1..=MAX_TRANSFER_BYTES).contains(&self.max_total_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        if operations.is_empty() {
            return Err(Denial::EmptyBatch);
        }
        if operations.len() > self.max_operations {
            return Err(Denial::TooManyOperations);
        }

        let mut seen = HashSet::new();
        seen.try_reserve(operations.len())
            .map_err(|_| Denial::Capacity)?;
        let mut fetches = self.max_fetches;
        let mut moves = self.max_moves;
        let mut empties = self.max_empty_folder_contents;
        let mut bytes = self.max_total_bytes;
        for &operation in operations {
            let (target, remaining) = match operation {
                Operation::Fetch { item, .. } => (item, &mut fetches),
                Operation::Move { item, destination } => {
                    destination.check(scope)?;
                    (item, &mut moves)
                }
                Operation::EmptyFolderContents { folder } => (folder, &mut empties),
            };
            *remaining = remaining.checked_sub(1).ok_or(Denial::TooManyOperations)?;
            target.check(scope)?;
            // Multiple moves may share a destination, never a source.
            if !seen.insert(target.reference) {
                return Err(Denial::DuplicateReference);
            }
            if let Operation::Fetch {
                size_bytes,
                range,
                export,
                ..
            } = operation
            {
                match export {
                    Export::Unprotected | Export::ProtectedEncrypted => {}
                    Export::ProtectedPlaintext if self.allow_unencrypted_protected_export => {}
                    Export::Unknown | Export::ProtectedPlaintext => {
                        return Err(Denial::ExportForbidden)
                    }
                }
                let length = fetch_length(size_bytes, range)?;
                if length > self.max_range_bytes {
                    return Err(Denial::TooManyBytes);
                }
                bytes = bytes.checked_sub(length).ok_or(Denial::TooManyBytes)?;
            }
        }
        Ok(())
    }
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

    /// Deliver committed events even without a principal or usable clock.
    /// Wipe can upgrade an earlier revocation. Neither fence can be cleared.
    pub fn observe(&mut self, device: Device) -> Result<(), Denial> {
        if device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            )
        {
            self.closed = Some(Denial::WipeFenced);
        } else if device.state == Some(State::Revoked) && self.closed.is_none() {
            self.closed = Some(Denial::Revoked);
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
        operations: &[Operation<'_>],
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(device)?;
        access.require_direct_user(self.binding)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let scope = Scope {
            tenant_id: self.binding.tenant_id,
            mailbox_id: self.binding.mailbox_id,
        };
        policy.check(scope, operations)?;
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_operations: 5,
        max_fetches: 2,
        max_moves: 2,
        max_empty_folder_contents: 1,
        max_range_bytes: 4,
        max_total_bytes: 6,
        allow_unencrypted_protected_export: false,
    };

    fn live() -> Device {
        Device {
            binding: Binding {
                tenant_id: 1,
                enrollment: Enrollment::new(ActorId::new(2).unwrap(), 3, 4).unwrap(),
                mailbox_id: MailboxId::new(5).unwrap(),
                generation: Generation(6),
            },
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        }
    }

    fn guard() -> Guard {
        Guard::new(live().binding).unwrap()
    }

    fn access() -> Access {
        let binding = live().binding;
        Access {
            domain_id: Some(binding.tenant_id),
            actor: binding.enrollment.owner,
            mailbox_id: binding.mailbox_id,
            generation: binding.generation,
            direct_owner: true,
        }
    }

    fn target(reference: &str) -> Target<'_> {
        Target {
            scope: Scope {
                tenant_id: 1,
                mailbox_id: live().binding.mailbox_id,
            },
            reference,
        }
    }

    fn fetch(id: &str, size_bytes: u64, range: Option<ByteRange>, export: Export) -> Operation<'_> {
        Operation::Fetch {
            item: target(id),
            size_bytes,
            range,
            export,
        }
    }

    fn read(id: &str) -> Operation<'_> {
        fetch(id, 2, None, Export::Unprotected)
    }

    fn moving(id: &str) -> Operation<'_> {
        Operation::Move {
            item: target(id),
            destination: target("archive"),
        }
    }

    fn empty(id: &str) -> Operation<'_> {
        Operation::EmptyFolderContents { folder: target(id) }
    }

    fn admit(g: &mut Guard, ops: &[Operation<'_>], now: i64) -> Result<(), Denial> {
        g.admit(live(), access(), POLICY, ops, now)
    }

    #[test]
    fn mixed_request_obeys_each_count_and_the_combined_limit() {
        let mut g = guard();
        let batch = [read("a"), moving("b"), empty("c"), moving("d"), read("A")];
        assert_eq!(admit(&mut g, &batch, 0), Ok(()));
        assert_eq!(admit(&mut g, &[], 1), Err(EmptyBatch));
        for ops in [
            [read("a"), read("b"), read("c")],
            [moving("a"), moving("b"), moving("c")],
            [empty("a"), read("b"), empty("c")],
        ] {
            assert_eq!(admit(&mut g, &ops, 1), Err(TooManyOperations));
        }
        let smaller = Policy {
            max_operations: 4,
            ..POLICY
        };
        assert_eq!(
            g.admit(live(), access(), smaller, &batch, 1),
            Err(TooManyOperations)
        );
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn policy_limits_are_validated_even_for_unused_operations() {
        let mut g = guard();
        let ceiling = Policy {
            max_operations: MAX_ITEM_OPERATIONS,
            max_fetches: MAX_ITEM_OPERATIONS,
            max_moves: MAX_ITEM_OPERATIONS,
            max_empty_folder_contents: MAX_ITEM_OPERATIONS,
            max_range_bytes: MAX_TRANSFER_BYTES,
            max_total_bytes: MAX_TRANSFER_BYTES,
            ..POLICY
        };
        let ids: Vec<_> = (0..MAX_ITEM_OPERATIONS)
            .map(|i| format!("item-{i}"))
            .collect();
        let ops: Vec<_> = ids.iter().map(|id| read(id)).collect();
        assert_eq!(g.admit(live(), access(), ceiling, &ops, 1), Ok(()));
        let mut invalid = |policy| {
            assert_eq!(
                g.admit(live(), access(), policy, &[moving("a")], MAX_UNIX_SECONDS),
                Err(InvalidPolicy)
            );
        };
        invalid(Policy {
            tenant_id: 9,
            ..POLICY
        });
        for count in [0, MAX_ITEM_OPERATIONS + 1, usize::MAX] {
            invalid(Policy {
                max_operations: count,
                ..POLICY
            });
            invalid(Policy {
                max_fetches: count,
                ..POLICY
            });
            invalid(Policy {
                max_moves: count,
                ..POLICY
            });
            invalid(Policy {
                max_empty_folder_contents: count,
                ..POLICY
            });
        }
        for bytes in [0, MAX_TRANSFER_BYTES + 1, u64::MAX] {
            invalid(Policy {
                max_range_bytes: bytes,
                ..POLICY
            });
            invalid(Policy {
                max_total_bytes: bytes,
                ..POLICY
            });
        }
        assert_eq!(g.last_now, 1);
        for now in [i64::MIN, -1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(admit(&mut g, &[read("a")], now), Err(InvalidClock));
        }
        assert_eq!(admit(&mut g, &[read("a")], 1), Ok(()));
        assert_eq!(admit(&mut g, &[read("a")], MAX_UNIX_SECONDS), Ok(()));
    }

    #[test]
    fn inclusive_ranges_charge_only_transferred_bytes_and_never_wrap() {
        let mut g = guard();
        let ranged = |first, last| {
            fetch(
                "r",
                MAX_ATTACHMENT_BYTES,
                Some(ByteRange { first, last }),
                Export::Unprotected,
            )
        };
        let last = MAX_ATTACHMENT_BYTES - 1;
        assert_eq!(admit(&mut g, &[ranged(0, 0)], 0), Ok(()));
        assert_eq!(admit(&mut g, &[ranged(last, last)], 0), Ok(()));
        assert_eq!(
            admit(&mut g, &[read("a"), ranged(last - 3, last)], 0),
            Ok(())
        );
        for (first, end) in [
            (1, 0),
            (0, MAX_ATTACHMENT_BYTES),
            (0, u64::MAX),
            (u64::MAX, 0),
        ] {
            assert_eq!(admit(&mut g, &[ranged(first, end)], 1), Err(InvalidRange));
        }
        let whole = |size| fetch("whole", size, None, Export::Unprotected);
        for size in [0, MAX_ATTACHMENT_BYTES + 1, u64::MAX] {
            assert_eq!(admit(&mut g, &[whole(size)], 1), Err(InvalidSize));
        }
        assert_eq!(admit(&mut g, &[ranged(0, 4)], 1), Err(TooManyBytes));
        assert_eq!(admit(&mut g, &[whole(5)], 1), Err(TooManyBytes));
        assert_eq!(
            admit(&mut g, &[whole(4), ranged(1, 3)], 1),
            Err(TooManyBytes)
        );
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn protected_plaintext_requires_explicit_policy_even_for_one_byte() {
        let mut g = guard();
        let permit = Policy {
            allow_unencrypted_protected_export: true,
            ..POLICY
        };
        for range in [None, Some(ByteRange { first: 1, last: 1 })] {
            let batch = |export| [moving("a"), fetch("b", 2, range, export)];
            assert_eq!(admit(&mut g, &batch(Export::ProtectedEncrypted), 0), Ok(()));
            let plaintext = batch(Export::ProtectedPlaintext);
            assert_eq!(admit(&mut g, &plaintext, 1), Err(ExportForbidden));
            assert_eq!(
                g.admit(live(), access(), permit, &batch(Export::Unknown), 1),
                Err(ExportForbidden)
            );
            assert_eq!(g.admit(live(), access(), permit, &plaintext, 0), Ok(()));
        }
    }

    #[test]
    fn duplicate_references_are_rejected_across_kinds_and_ranges_per_request() {
        let mut g = guard();
        for ops in [
            [read("a"), moving("a")],
            [moving("a"), moving("a")],
            [empty("a"), read("a")],
            [
                read("a"),
                fetch(
                    "a",
                    2,
                    Some(ByteRange { first: 0, last: 0 }),
                    Export::Unprotected,
                ),
            ],
        ] {
            assert_eq!(admit(&mut g, &ops, 2), Err(DuplicateReference));
        }
        assert_eq!(admit(&mut g, &[read("a")], 0), Ok(()));
        assert_eq!(admit(&mut g, &[read("a")], 0), Ok(()));
    }

    #[test]
    fn validate_every_source_and_destination_without_echoing_identifiers() {
        let mut g = guard();
        let mut reject = |bad: Target<'_>, reason| {
            for op in [
                Operation::Fetch {
                    item: bad,
                    size_bytes: 1,
                    range: None,
                    export: Export::Unknown,
                },
                Operation::Move {
                    item: bad,
                    destination: target("b"),
                },
                Operation::Move {
                    item: target("b"),
                    destination: bad,
                },
                Operation::EmptyFolderContents { folder: bad },
            ] {
                assert_eq!(admit(&mut g, &[read("a"), op], 1), Err(reason));
            }
        };
        let mut foreign = target("opaque");
        foreign.scope.tenant_id = 7;
        reject(foreign, ScopeMismatch);
        foreign.scope = Scope {
            tenant_id: 1,
            mailbox_id: MailboxId::new(7).unwrap(),
        };
        reject(foreign, ScopeMismatch);
        reject(target(""), InvalidReference);
        reject(
            target(&"z".repeat(MAX_REFERENCE_BYTES + 1)),
            InvalidReference,
        );
        for c in ('\0'..='\u{20}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{a0}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            reject(target(&format!("left{c}right")), InvalidReference);
        }
        assert_eq!(
            admit(&mut g, &[read(&"a".repeat(MAX_REFERENCE_BYTES))], 0),
            Ok(())
        );
        let id = "private@example.invalid";
        assert_eq!(
            format!("{:?}", admit(&mut g, &[read(id), moving(id)], 1)),
            "Err(DuplicateReference)"
        );
    }

    #[test]
    fn only_direct_owner_in_bound_tenant_mailbox_and_generation_can_admit() {
        let mut g = guard();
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
                mailbox_id: MailboxId::new(9).unwrap(),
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
                direct_owner: false,
                ..access()
            },
        ] {
            assert_eq!(
                g.admit(live(), bad, POLICY, &[moving("a")], 1),
                Err(Forbidden)
            );
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn foreign_evidence_cannot_set_upgrade_or_read_a_fence() {
        let binding = live().binding;
        for invalid in [
            Binding {
                generation: Generation(0),
                ..binding
            },
            Binding {
                tenant_id: 0,
                ..binding
            },
        ] {
            assert!(matches!(Guard::new(invalid), Err(BindingMismatch)));
        }
        for (tenant_id, actor, device, enrollment, mailbox, generation) in [
            (9, 2, 3, 4, 5, 6),
            (1, 9, 3, 4, 5, 6),
            (1, 2, 9, 4, 5, 6),
            (1, 2, 3, 9, 5, 6),
            (1, 2, 3, 4, 9, 6),
            (1, 2, 3, 4, 5, 9),
            (1, 2, 3, 4, 5, 0),
        ] {
            let foreign = Device {
                binding: Binding {
                    tenant_id,
                    enrollment: Enrollment::new(ActorId::new(actor).unwrap(), device, enrollment)
                        .unwrap(),
                    mailbox_id: MailboxId::new(mailbox).unwrap(),
                    generation: Generation(generation),
                },
                remote_wipe: RemoteWipe::Pending,
                ..live()
            };
            let mut g = guard();
            assert_eq!(g.observe(foreign), Err(BindingMismatch));
            assert_eq!(admit(&mut g, &[read("a")], 0), Ok(()));
            assert_eq!(
                g.observe(Device {
                    state: Some(State::Revoked),
                    ..live()
                }),
                Err(Revoked)
            );
            assert_eq!(g.observe(foreign), Err(BindingMismatch));
            assert_eq!(g.observe(live()), Err(Revoked));
        }
    }

    #[test]
    fn terminal_evidence_precedes_actor_clock_policy_and_transient_state() {
        for (state, remote_wipe, reason) in [
            (Some(State::Revoked), RemoteWipe::None, Revoked),
            (Some(State::Revoked), RemoteWipe::Pending, WipeFenced),
            (Some(State::Quarantined), RemoteWipe::Acked, WipeFenced),
            (None, RemoteWipe::Wiped, WipeFenced),
            (
                Some(State::WipeRequested(None)),
                RemoteWipe::None,
                WipeFenced,
            ),
            (
                Some(State::WipeAcknowledged(WipeLevel::Account)),
                RemoteWipe::None,
                WipeFenced,
            ),
            (
                Some(State::WipeExecuted(WipeLevel::Device)),
                RemoteWipe::None,
                WipeFenced,
            ),
        ] {
            let mut g = guard();
            let event = Device {
                state,
                remote_wipe,
                ..live()
            };
            let invalid = Policy {
                max_operations: 0,
                ..POLICY
            };
            let bad = Access {
                direct_owner: false,
                ..access()
            };
            assert_eq!(g.admit(event, bad, invalid, &[], -1), Err(reason));
            let unknown = Device {
                state: None,
                ..live()
            };
            assert_eq!(
                g.admit(unknown, access(), POLICY, &[], i64::MAX),
                Err(reason)
            );
            assert_eq!(admit(&mut g, &[read("a")], 2), Err(reason));
            assert_eq!(g.last_now, 0);
        }
    }

    #[test]
    fn clockless_wipe_upgrades_revocation_and_never_downgrades() {
        let mut g = guard();
        let revoked = Device {
            state: Some(State::Revoked),
            ..live()
        };
        let wipe = Device {
            remote_wipe: RemoteWipe::Pending,
            ..live()
        };
        assert_eq!(g.observe(revoked), Err(Revoked));
        assert_eq!(g.observe(wipe), Err(WipeFenced));
        assert_eq!(g.observe(revoked), Err(WipeFenced));
        assert_eq!(admit(&mut g, &[read("a")], 0), Err(WipeFenced));
    }

    #[test]
    fn quarantine_block_and_unknown_are_transient() {
        let mut g = guard();
        for (state, reason) in [
            (Some(State::Quarantined), Quarantined),
            (Some(State::Blocked), DeviceNotAllowed),
            (None, DeviceNotAllowed),
        ] {
            let event = Device { state, ..live() };
            assert_eq!(
                g.admit(event, access(), POLICY, &[read("a")], 1),
                Err(reason)
            );
            assert_eq!(admit(&mut g, &[read("a")], 0), Ok(()));
        }
    }
}
