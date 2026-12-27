//! Final admission for a mail Sync response. Share one guard per partnership
//! across connections. Serialize admission and delivery with access changes.
//! Replay committed stops and restore the strongest policy floor on restart.
//! The host owns provisioning, collection grants and protocol version checks.
//! Supply original decoded preferences and the exact authorized wire plan.
#![forbid(unsafe_code)]

pub use crate::eas_folder_sync_cap::Device;
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::{
    eas_activesync_air_filter::{Body, BodyType, MimeSupport, PlannedChange},
    eas_folder_sync::MAX_FOLDERS,
    eas_sync::{RemoteWipe, MAX_WINDOW_SIZE},
    wbxml::{MAX_BODY_BYTES, MAX_NODES},
};

// The wire planner supports UTC dates through 9999-12-31.
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Stored server partnership. The authorization generation is independent
/// of the nonzero device enrollment generation carried by Binding.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Target {
    pub binding: Binding,
    pub mailbox_id: MailboxId,
    pub generation: Generation,
}

/// Refresh both sealed principals on each attempt.
pub struct Access {
    tenant: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    mailbox_id: MailboxId,
    direct: bool,
}

impl Access {
    pub fn for_user(user: &UserPrincipal, mailbox: &MailboxPrincipal) -> Self {
        Self {
            tenant: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            mailbox_id: mailbox.mailbox(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.authority().is_owner(),
        }
    }

    fn require_direct_user(&self, target: Target) -> Result<(), Denial> {
        if !self.direct
            || self.tenant != Some(target.binding.tenant_id)
            || self.user.1 == Generation(0)
            || self.user != (target.binding.enrollment.owner, target.generation)
            || self.mailbox_actor != self.user
            || self.mailbox_id != target.mailbox_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_item_bytes: usize,
    pub max_batch_bytes: usize,
    pub min_mime_support: MimeSupport,
    pub max_mime_support: MimeSupport,
}

/// Fresh server evidence, resolved independently of the client options.
#[derive(Clone, Copy)]
pub struct Live {
    pub target: Target,
    pub device: Device,
    pub policy: Policy,
}

/// One explicit preference. Keep numeric codes wide until allowlisted.
/// TruncationSize is a byte count, MIMETruncation is a legacy wire code.
#[derive(Clone, Copy)]
pub struct BodyPreference {
    pub body_type: u32,
    pub mime_support: u32,
    pub truncation_size: Option<u32>,
    pub mime_truncation: Option<u32>,
    pub all_or_none: bool,
}

/// Charge the actual prefix plus all item metadata and encoding overhead.
/// S/MIME classification comes from the original server message.
#[derive(Clone, Copy)]
pub struct Item<'a> {
    pub change: PlannedChange<'a>,
    pub is_smime: bool,
    pub overhead_bytes: usize,
}

pub struct Collection<'a> {
    pub preference: BodyPreference,
    pub items: &'a [Item<'a>],
}

pub struct Batch<'a> {
    pub collections: &'a [Collection<'a>],
    /// All remaining bytes, including the envelope and collection framing.
    pub reserved_bytes: usize,
}

/// Fixed codes only. Never expose the plan, identities or message metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipeFenced,
    Quarantined,
    Revoked,
    Forbidden,
    DeviceNotAllowed,
    InvalidClock,
    InvalidPolicy,
    InvalidMimeSupport,
    InvalidBodyType,
    InvalidTruncation,
    InvalidPlan,
    AllOrNone,
    ItemTooLarge,
    BatchTooLarge,
}

pub struct Guard {
    target: Target,
    closed: Option<Denial>,
    held_floor: MimeSupport,
    last_now: i64,
}

impl Guard {
    pub fn new(target: Target) -> Result<Self, Denial> {
        if target.binding.tenant_id <= 0 || target.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            target,
            closed: None,
            held_floor: MimeSupport::Never,
            last_now: 0,
        })
    }

    /// Deliver committed events even without a request. Only matching
    /// evidence can read or install the first permanent denial.
    pub fn observe(&mut self, target: Target, device: Device) -> Result<(), Denial> {
        if target != self.target || device.binding != target.binding {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        let reason = match device.state {
            _ if device.remote_wipe != RemoteWipe::None => Denial::WipeFenced,
            Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_)) => {
                Denial::WipeFenced
            }
            Some(State::Revoked) => Denial::Revoked,
            Some(State::Allowed | State::Blocked | State::Quarantined) | None => return Ok(()),
        };
        self.closed = Some(reason);
        Err(reason)
    }

    /// Check all collections together and return the total Sync response
    /// bytes. Dispatch only the checked plan under this same snapshot.
    pub fn admit(
        &mut self,
        access: Access,
        live: Live,
        batch: Batch<'_>,
        now: i64,
    ) -> Result<usize, Denial> {
        self.observe(live.target, live.device)?;
        access.require_direct_user(self.target)?;
        if live.device.state == Some(State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        if live.device.state != Some(State::Allowed) {
            return Err(Denial::DeviceNotAllowed);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let policy = live.policy;
        if policy.tenant_id != self.target.binding.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        if !(1..=MAX_BODY_BYTES).contains(&policy.max_batch_bytes)
            || !(1..=policy.max_batch_bytes).contains(&policy.max_item_bytes)
            || policy.min_mime_support as u8 > policy.max_mime_support as u8
            || (policy.min_mime_support as u8) < self.held_floor as u8
        {
            return Err(Denial::InvalidPolicy);
        }
        let bytes = policy.check(batch)?;
        // A rejected batch cannot ratchet either value.
        self.held_floor = policy.min_mime_support;
        self.last_now = now;
        Ok(bytes)
    }
}

impl Policy {
    fn check(self, batch: Batch<'_>) -> Result<usize, Denial> {
        let mut total = batch.reserved_bytes;
        if total > self.max_batch_bytes || !(1..=MAX_FOLDERS).contains(&batch.collections.len()) {
            return Err(Denial::BatchTooLarge);
        }
        let mut remaining = MAX_NODES;
        for collection in batch.collections {
            let count = collection.items.len();
            if !u32::try_from(count).is_ok_and(|n| n <= MAX_WINDOW_SIZE) {
                return Err(Denial::BatchTooLarge);
            }
            remaining = remaining.checked_sub(count).ok_or(Denial::BatchTooLarge)?;
            total = self.check_collection(collection, total)?;
        }
        Ok(total)
    }

    fn check_collection(
        self,
        collection: &Collection<'_>,
        mut total: usize,
    ) -> Result<usize, Denial> {
        let preference = collection.preference;
        let support = match preference.mime_support {
            0 => MimeSupport::Never,
            1 => MimeSupport::SmimeOnly,
            2 => MimeSupport::All,
            _ => return Err(Denial::InvalidMimeSupport),
        };
        if !(self.min_mime_support as u8..=self.max_mime_support as u8).contains(&(support as u8)) {
            return Err(Denial::InvalidMimeSupport);
        }
        let kind = match preference.body_type {
            1 => BodyType::PlainText,
            4 if support != MimeSupport::Never => BodyType::Mime,
            _ => return Err(Denial::InvalidBodyType),
        };
        let limit = preference.limit(kind, self.max_item_bytes)?;
        for item in collection.items {
            let bytes = match (kind, item.change.body) {
                (BodyType::PlainText, Body::PlainText(text)) => text.len(),
                (BodyType::Mime, Body::Mime(data)) if support.allows(item.is_smime) => data.len(),
                _ => return Err(Denial::InvalidBodyType),
            };
            let full = usize::try_from(item.change.estimated_data_size)
                .map_err(|_| Denial::InvalidPlan)?;
            if bytes > full || item.change.truncated != (bytes < full) {
                return Err(Denial::InvalidPlan);
            }
            if preference.all_or_none && bytes != full {
                return Err(Denial::AllOrNone);
            }
            if bytes > limit {
                return Err(Denial::InvalidTruncation);
            }
            let cost = bytes
                .checked_add(item.overhead_bytes)
                .filter(|&n| n <= self.max_item_bytes)
                .ok_or(Denial::ItemTooLarge)?;
            total = total
                .checked_add(cost)
                .filter(|&n| n <= self.max_batch_bytes)
                .ok_or(Denial::BatchTooLarge)?;
        }
        Ok(total)
    }
}

impl BodyPreference {
    fn limit(self, kind: BodyType, ceiling: usize) -> Result<usize, Denial> {
        let bytes = match (self.truncation_size, self.mime_truncation) {
            (None, None) => ceiling,
            (Some(size), None) => usize::try_from(size).map_err(|_| Denial::InvalidTruncation)?,
            (None, Some(code)) if kind == BodyType::Mime => match code {
                0 => 0,
                1 => 4096,
                2 => 5120,
                3 => 7168,
                4 => 10240,
                5 => 20480,
                6 => 51200,
                7 => 102400,
                // An explicit unlimited request cannot satisfy a finite cap.
                _ => return Err(Denial::InvalidTruncation),
            },
            // Reject conflicting forms instead of picking the smaller size.
            _ => return Err(Denial::InvalidTruncation),
        };
        if bytes > ceiling {
            return Err(Denial::InvalidTruncation);
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};

    const PLAIN: BodyPreference = BodyPreference {
        body_type: 1,
        mime_support: 0,
        truncation_size: Some(4),
        mime_truncation: None,
        all_or_none: false,
    };
    const MIME: BodyPreference = BodyPreference {
        body_type: 4,
        mime_support: 1,
        ..PLAIN
    };
    const TEXT: Item<'static> = Item {
        change: PlannedChange {
            index: 0,
            body: Body::PlainText("a界"),
            estimated_data_size: 4,
            truncated: false,
        },
        is_smime: false,
        overhead_bytes: 2,
    };
    const SIGNED: Item<'static> = Item {
        change: PlannedChange {
            body: Body::Mime(b"\xff\x00ab"),
            ..TEXT.change
        },
        is_smime: true,
        ..TEXT
    };

    fn target() -> Target {
        Target {
            binding: Binding {
                tenant_id: 1,
                enrollment: Enrollment::new(ActorId::new(2).unwrap(), 3, 4).unwrap(),
            },
            mailbox_id: MailboxId::new(5).unwrap(),
            generation: Generation(6),
        }
    }

    fn access() -> Access {
        let t = target();
        let user = (t.binding.enrollment.owner, t.generation);
        Access {
            tenant: Some(t.binding.tenant_id),
            user,
            mailbox_actor: user,
            mailbox_id: t.mailbox_id,
            direct: true,
        }
    }

    fn live() -> Live {
        Live {
            target: target(),
            device: Device {
                binding: target().binding,
                state: Some(State::Allowed),
                remote_wipe: RemoteWipe::None,
            },
            policy: Policy {
                tenant_id: 1,
                max_item_bytes: 6,
                max_batch_bytes: 14,
                min_mime_support: MimeSupport::Never,
                max_mime_support: MimeSupport::All,
            },
        }
    }

    fn batch() -> Batch<'static> {
        Batch {
            collections: &[Collection {
                preference: PLAIN,
                items: &[TEXT, TEXT],
            }],
            reserved_bytes: 2,
        }
    }

    fn admit(preference: BodyPreference, item: Item<'_>) -> Result<usize, Denial> {
        let batch = Batch {
            collections: &[Collection {
                preference,
                items: &[item],
            }],
            reserved_bytes: 0,
        };
        Guard::new(target())?.admit(access(), live(), batch, 0)
    }

    #[test]
    fn only_exact_evidence_can_install_or_read_a_stop() {
        let mut guard = Guard::new(target()).unwrap();
        let wipe = Device {
            remote_wipe: RemoteWipe::Pending,
            ..live().device
        };
        let t = target();
        for stopped in [false, true] {
            if stopped {
                assert_eq!(guard.observe(t, wipe), Err(Denial::WipeFenced));
            }
            for other in [
                Target {
                    generation: Generation(7),
                    ..t
                },
                Target {
                    mailbox_id: MailboxId::new(9).unwrap(),
                    ..t
                },
                Target {
                    binding: Binding {
                        tenant_id: 8,
                        ..t.binding
                    },
                    ..t
                },
            ] {
                let device = Device {
                    binding: other.binding,
                    ..wipe
                };
                assert_eq!(guard.observe(other, device), Err(Denial::BindingMismatch));
            }
            for (owner, id, generation) in [(7, 3, 4), (2, 7, 4), (2, 3, 7)] {
                let mut device = wipe;
                device.binding.enrollment =
                    Enrollment::new(ActorId::new(owner).unwrap(), id, generation).unwrap();
                assert_eq!(guard.observe(t, device), Err(Denial::BindingMismatch));
            }
            let expected = if stopped {
                Err(Denial::WipeFenced)
            } else {
                Ok(14)
            };
            assert_eq!(guard.admit(access(), live(), batch(), 1), expected);
        }
    }

    #[test]
    fn first_matching_stop_wins_even_without_authority_or_a_valid_clock_or_policy() {
        use Denial::{Quarantined, Revoked, WipeFenced};
        use RemoteWipe::{Acked, Pending, Wiped};
        for (state, wipe, reason) in [
            (None, Pending, WipeFenced),
            (Some(State::Revoked), Acked, WipeFenced),
            (Some(State::Quarantined), Wiped, WipeFenced),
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
            (Some(State::Revoked), RemoteWipe::None, Revoked),
        ] {
            let mut guard = Guard::new(target()).unwrap();
            let mut event = live();
            event.device.state = state;
            event.device.remote_wipe = wipe;
            event.policy.tenant_id = 0;
            let denied = Access {
                direct: false,
                ..access()
            };
            assert_eq!(guard.admit(denied, event, batch(), -1), Err(reason));
            let mut later = live();
            later.device.state = Some(State::Blocked);
            assert_eq!(guard.admit(access(), later, batch(), i64::MIN), Err(reason));
            later.device.remote_wipe = Pending;
            assert_eq!(guard.observe(target(), later.device), Err(reason));
            assert_eq!(guard.admit(access(), live(), batch(), 1), Err(reason));
        }
        // Quarantined is recoverable and must not permanently latch closed.
        let mut guard = Guard::new(target()).unwrap();
        let mut quarantined = live();
        quarantined.device.state = Some(State::Quarantined);
        assert_eq!(guard.observe(target(), quarantined.device), Ok(()));
        assert_eq!(
            guard.admit(access(), quarantined, batch(), 0),
            Err(Quarantined)
        );
        assert_eq!(guard.closed, None);
        assert_eq!(guard.admit(access(), live(), batch(), 1), Ok(14));
    }

    #[test]
    fn direct_owner_requires_both_sealed_identities_and_generations() {
        let mut invalid = target();
        invalid.generation = Generation(0);
        assert!(matches!(Guard::new(invalid), Err(Denial::BindingMismatch)));
        invalid = target();
        invalid.binding.tenant_id = 0;
        assert!(matches!(Guard::new(invalid), Err(Denial::BindingMismatch)));
        assert!(Enrollment::new(access().user.0, 3, 0).is_none());
        let mut guard = Guard::new(target()).unwrap();
        let other = (ActorId::new(7).unwrap(), target().generation);
        let zero = (access().user.0, Generation(0));
        for invalid in [
            Access {
                tenant: None,
                ..access()
            },
            Access {
                tenant: Some(7),
                ..access()
            },
            Access {
                direct: false,
                ..access()
            },
            Access {
                user: other,
                mailbox_actor: other,
                ..access()
            },
            Access {
                user: zero,
                mailbox_actor: zero,
                ..access()
            },
            Access {
                mailbox_actor: zero,
                ..access()
            },
            Access {
                mailbox_actor: other,
                ..access()
            },
            Access {
                mailbox_id: MailboxId::new(7).unwrap(),
                ..access()
            },
        ] {
            assert_eq!(
                guard.admit(invalid, live(), batch(), 10),
                Err(Denial::Forbidden)
            );
        }
        for state in [None, Some(State::Blocked)] {
            let mut blocked = live();
            blocked.device.state = state;
            assert_eq!(
                guard.admit(access(), blocked, batch(), 10),
                Err(Denial::DeviceNotAllowed)
            );
        }
        assert_eq!(guard.admit(access(), live(), batch(), 0), Ok(14));
    }

    #[test]
    fn support_type_and_smime_are_checked_against_the_actual_plan() {
        assert_eq!(admit(PLAIN, TEXT), Ok(6));
        assert_eq!(admit(MIME, SIGNED), Ok(6));
        let ordinary = Item {
            is_smime: false,
            ..SIGNED
        };
        let all = BodyPreference {
            mime_support: 2,
            ..MIME
        };
        assert_eq!(admit(all, ordinary), Ok(6));
        for (preference, item) in [(MIME, ordinary), (MIME, TEXT), (PLAIN, SIGNED)] {
            assert_eq!(admit(preference, item), Err(Denial::InvalidBodyType));
        }
        assert_eq!(
            admit(
                BodyPreference {
                    mime_support: 0,
                    ..MIME
                },
                SIGNED
            ),
            Err(Denial::InvalidBodyType)
        );
        for body_type in [0, 2, 3, 5, 257, u32::MAX] {
            assert_eq!(
                admit(BodyPreference { body_type, ..PLAIN }, TEXT),
                Err(Denial::InvalidBodyType)
            );
        }
        for mime_support in [3, 256, u32::MAX] {
            assert_eq!(
                admit(
                    BodyPreference {
                        mime_support,
                        ..PLAIN
                    },
                    TEXT
                ),
                Err(Denial::InvalidMimeSupport)
            );
        }
    }

    #[test]
    fn mime_truncation_codes_are_finite_unambiguous_and_never_clamped() {
        for (code, bytes) in [
            (0, 0),
            (1, 4096),
            (2, 5120),
            (3, 7168),
            (4, 10240),
            (5, 20480),
            (6, 51200),
            (7, 102400),
        ] {
            let request = BodyPreference {
                mime_truncation: Some(code),
                truncation_size: None,
                ..MIME
            };
            assert_eq!(request.limit(BodyType::Mime, MAX_BODY_BYTES), Ok(bytes));
            assert_eq!(admit(request, SIGNED), Err(Denial::InvalidTruncation));
            assert_eq!(
                request.limit(BodyType::PlainText, MAX_BODY_BYTES),
                Err(Denial::InvalidTruncation)
            );
            let mixed = BodyPreference {
                truncation_size: Some(1),
                ..request
            };
            assert_eq!(
                mixed.limit(BodyType::Mime, MAX_BODY_BYTES),
                Err(Denial::InvalidTruncation)
            );
        }
        for code in [8, 9, 256, u32::MAX] {
            let request = BodyPreference {
                mime_truncation: Some(code),
                truncation_size: None,
                ..MIME
            };
            assert_eq!(
                request.limit(BodyType::Mime, MAX_BODY_BYTES),
                Err(Denial::InvalidTruncation)
            );
        }
    }

    #[test]
    fn all_or_none_cannot_turn_a_prefix_into_permission_for_the_full_body() {
        let whole = BodyPreference {
            all_or_none: true,
            ..PLAIN
        };
        assert_eq!(admit(whole, TEXT), Ok(6));
        for size in [0, 3, 7, u32::MAX] {
            let request = BodyPreference {
                truncation_size: Some(size),
                ..whole
            };
            assert_eq!(admit(request, TEXT), Err(Denial::InvalidTruncation));
        }
        let mut prefix = TEXT;
        prefix.change.estimated_data_size = 100;
        assert_eq!(admit(PLAIN, prefix), Err(Denial::InvalidPlan));
        prefix.change.truncated = true;
        assert_eq!(admit(PLAIN, prefix), Ok(6));
        assert_eq!(admit(whole, prefix), Err(Denial::AllOrNone));
        prefix.change.body = Body::PlainText("");
        let empty = BodyPreference {
            truncation_size: Some(0),
            ..PLAIN
        };
        assert_eq!(admit(empty, prefix), Ok(2));
        let mut big = TEXT;
        big.change.body = Body::PlainText("1234567");
        big.change.estimated_data_size = 7;
        let omitted = BodyPreference {
            truncation_size: None,
            ..whole
        };
        assert_eq!(admit(omitted, big), Err(Denial::InvalidTruncation));
    }

    #[test]
    fn inclusive_item_and_sync_caps_charge_framing_and_every_item() {
        let mut guard = Guard::new(target()).unwrap();
        assert_eq!(guard.admit(access(), live(), batch(), 1), Ok(14));
        for overhead_bytes in [3, usize::MAX] {
            let item = Item {
                overhead_bytes,
                ..TEXT
            };
            assert_eq!(admit(PLAIN, item), Err(Denial::ItemTooLarge));
        }
        for reserved_bytes in [3, 15, usize::MAX] {
            let over = Batch {
                reserved_bytes,
                ..batch()
            };
            assert_eq!(
                guard.admit(access(), live(), over, 2),
                Err(Denial::BatchTooLarge)
            );
        }
        let many = [TEXT; MAX_WINDOW_SIZE as usize + 1];
        let over = Batch {
            collections: &[Collection {
                preference: PLAIN,
                items: &many,
            }],
            ..batch()
        };
        let mut generous = live();
        generous.policy.max_batch_bytes = MAX_BODY_BYTES;
        assert_eq!(
            guard.admit(access(), generous, over, 2),
            Err(Denial::BatchTooLarge)
        );
        assert_eq!(guard.admit(access(), live(), batch(), 1), Ok(14));
    }

    #[test]
    fn collections_share_one_budget_even_with_different_preferences() {
        let mut guard = Guard::new(target()).unwrap();
        let collections = [
            Collection {
                preference: PLAIN,
                items: &[TEXT],
            },
            Collection {
                preference: MIME,
                items: &[SIGNED],
            },
        ];
        let response = |reserved_bytes| Batch {
            collections: &collections,
            reserved_bytes,
        };
        assert_eq!(
            guard.admit(access(), live(), response(3), 4),
            Err(Denial::BatchTooLarge)
        );
        assert_eq!(guard.admit(access(), live(), response(2), 1), Ok(14));

        let mut evidence = live();
        evidence.policy.max_item_bytes = 4096;
        evidence.policy.max_batch_bytes = 4096;
        let legacy = BodyPreference {
            truncation_size: None,
            mime_truncation: Some(1),
            ..MIME
        };
        let mime = Batch {
            collections: &[Collection {
                preference: legacy,
                items: &[SIGNED],
            }],
            reserved_bytes: 0,
        };
        assert_eq!(guard.admit(access(), evidence, mime, 2), Ok(6));
    }

    #[test]
    fn denials_do_not_echo_plan_data() {
        let private = Item {
            change: PlannedChange {
                body: Body::Mime(b"Subject: private\r\nFrom: reader@example.test\r\n\r\nbody"),
                ..SIGNED.change
            },
            ..SIGNED
        };
        assert_eq!(format!("{:?}", admit(MIME, private)), "Err(InvalidPlan)");
    }

    #[test]
    fn only_valid_approvals_advance_the_clock_and_hold_the_policy_floor() {
        let mut guard = Guard::new(target()).unwrap();
        for now in [-1, i64::MIN, i64::MAX] {
            assert_eq!(
                guard.admit(access(), live(), batch(), now),
                Err(Denial::InvalidClock)
            );
        }
        for (item, total) in [(0, 10), (1, 0), (15, 14), (6, MAX_BODY_BYTES + 1)] {
            let mut bad = live();
            bad.policy.max_item_bytes = item;
            bad.policy.max_batch_bytes = total;
            bad.policy.min_mime_support = MimeSupport::All;
            assert_eq!(
                guard.admit(access(), bad, batch(), 99),
                Err(Denial::InvalidPolicy)
            );
        }
        let mut strict = live();
        strict.policy.min_mime_support = MimeSupport::SmimeOnly;
        strict.policy.max_mime_support = MimeSupport::Never;
        assert_eq!(
            guard.admit(access(), strict, batch(), 99),
            Err(Denial::InvalidPolicy)
        );
        strict.policy.max_mime_support = MimeSupport::SmimeOnly;
        for mime_support in [0, 2] {
            let preference = BodyPreference {
                mime_support,
                ..MIME
            };
            let denied = Batch {
                collections: &[Collection {
                    preference,
                    items: &[SIGNED],
                }],
                reserved_bytes: 0,
            };
            assert_eq!(
                guard.admit(access(), strict, denied, 99),
                Err(Denial::InvalidMimeSupport)
            );
        }
        assert_eq!(guard.admit(access(), live(), batch(), 1), Ok(14));
        let signed = Batch {
            collections: &[Collection {
                preference: MIME,
                items: &[SIGNED],
            }],
            reserved_bytes: 0,
        };
        assert_eq!(guard.admit(access(), strict, signed, 2), Ok(6));
        assert_eq!(
            guard.admit(access(), strict, batch(), 1),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            guard.admit(access(), live(), batch(), 3),
            Err(Denial::InvalidPolicy)
        );
    }
}
