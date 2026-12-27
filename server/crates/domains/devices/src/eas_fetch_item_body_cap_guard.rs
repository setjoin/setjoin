//! Final ItemOperations Fetch check for a provisioned owner mailbox. Serialize
//! one guard per binding and one rolling window per tenant/device across
//! connections. Restore committed fences, policy and recent charges on recovery.
//! Bound decoding too. Authorize the inventory and classify the original IRM
//! content on the server. Deliver only the admitted byte spans in request order
//! from that immutable snapshot, under the same grant and policy lock.
#![forbid(unsafe_code)]

pub use crate::eas_folder_sync_cap_guard::{Binding, Device};
pub use crate::eas_item_ops_cap_guard::ByteRange;
use crate::exchange_mobile_policy::State;
use setjoin_authz::principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::eas_attachment_fetch::{MAX_ATTACHMENT_BYTES, MAX_TRANSFER_BYTES};
use setjoin_http_wire::eas_sync::{RemoteWipe, MAX_ITEM_OPERATIONS};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{HashMap, VecDeque};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WINDOW_SECONDS: i64 = 60;
const MAX_ID_BYTES: usize = 256;
pub const MAX_ITEMS_PER_MINUTE: usize = 4096;

/// Only fixed denial codes may appear in diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipePending,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    DeviceNotAllowed,
    InvalidPolicy,
    InvalidClock,
    InvalidOperation,
    EmptyBatch,
    TooManyItems,
    InvalidSize,
    InvalidTruncation,
    InvalidRange,
    BatchTooLarge,
    IrmForbidden,
    Replay,
    RateLimited,
    Capacity,
}

/// Independent, committed facts for the same enrollment. Only terminal
/// evidence is retained. An ordinary ABQ block or quarantine is reversible.
#[derive(Clone, Copy)]
pub struct Evidence {
    pub device: Device,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub disabled: bool,
}

/// Refresh all principals on every attempt. An administrative session adds
/// restrictions and can never substitute for a direct mailbox owner.
pub struct Access<'a> {
    domain_id: Option<i64>,
    actor: ActorId,
    generation: Generation,
    mailbox_id: MailboxId,
    direct_owner: bool,
    admin: Option<&'a AdminPrincipal>,
}

impl<'a> Access<'a> {
    pub fn for_user(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        admin: Option<&'a AdminPrincipal>,
    ) -> Self {
        Self {
            domain_id: user.domain_id(),
            actor: user.user(),
            generation: user.generation(),
            mailbox_id: mailbox.mailbox(),
            direct_owner: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.authority().is_owner()
                && mailbox.actor() == user.user()
                && mailbox.generation() == user.generation(),
            admin,
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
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

    fn authorize(self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        if let Some(admin) = self.admin {
            let tenant = binding.tenant_id;
            let admin_scope = admin.enforced_domain_scope();
            // PERM_CLASSES assigns mam.read exclusively to audit. A union
            // of roles cannot prove that this permission has tenant reach.
            let classes = admin.active_sod_classes();
            if admin.actor() != self.actor
                || admin.generation() != self.generation
                || admin_scope.is_none()
                || admin_scope.is_some_and(|id| id != tenant)
                || admin.role_group_ids().len() != 1
                || !admin.is_unconfined()
                || !admin.has_permission("mam.read")
                || admin.has_permission("users.impersonate")
                || admin.global_any(&crate::MAM_READ)
                || !admin.sod_enforced()
                || classes.len() != 1
                || !classes.contains("audit")
            {
                return Err(Denial::Forbidden);
            }
        }
        Ok(())
    }
}

/// Positive inclusive caps. The truncation ceiling also bounds whole bodies.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_items: usize,
    pub max_truncation_bytes: u64,
    pub max_range_bytes: u64,
    pub max_batch_bytes: u64,
    pub max_items_per_minute: usize,
    pub require_irm_protection: bool,
}

impl Policy {
    fn validate(self, tenant: i64, held_floor: Option<Self>) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_ITEM_OPERATIONS).contains(&self.max_items)
            || !(self.max_items..=MAX_ITEMS_PER_MINUTE).contains(&self.max_items_per_minute)
            || !(1..=MAX_TRANSFER_BYTES).contains(&self.max_batch_bytes)
            || !(1..=self.max_batch_bytes).contains(&self.max_truncation_bytes)
            || !(1..=self.max_truncation_bytes).contains(&self.max_range_bytes)
            || held_floor.is_some_and(|held| {
                self.max_items > held.max_items
                    || self.max_truncation_bytes > held.max_truncation_bytes
                    || self.max_range_bytes > held.max_range_bytes
                    || self.max_batch_bytes > held.max_batch_bytes
                    || self.max_items_per_minute > held.max_items_per_minute
                    || (held.require_irm_protection && !self.require_irm_protection)
            })
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Opaque, case-sensitive identifiers. Never normalize or decode a second time.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct Item<'a> {
    pub collection_id: &'a str,
    pub server_id: &'a str,
}

impl Item<'_> {
    fn validate(self) -> Result<(), Denial> {
        for id in [self.collection_id, self.server_id] {
            if !(1..=MAX_ID_BYTES).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(Denial::Forbidden);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Fetch<'a> {
    pub item: Item<'a>,
    pub truncation_size: Option<u64>,
    pub range: Option<ByteRange>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub fetches: &'a [Fetch<'a>],
}

/// Encryption covers the payload itself, independently of transport security.
#[derive(Clone, Copy)]
pub enum Irm {
    Unknown,
    Unprotected,
    Protected { encrypted: bool, exportable: bool },
}

#[derive(Clone, Copy)]
pub struct Body<'a> {
    pub binding: Binding,
    pub item: Item<'a>,
    pub size_bytes: u64,
    pub irm: Irm,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub evidence: Evidence,
    pub policy: Policy,
    /// Server-issued operation identity, stable across retries of this batch.
    pub operation_sha256: [u8; 32],
    pub inventory: &'a [Body<'a>],
}

/// A byte plan contains no references, body content or operation keys.
#[must_use]
pub struct Span {
    pub first: u64,
    pub length: u64,
}

impl Fetch<'_> {
    fn plan(self, policy: Policy, body: &Body<'_>) -> Result<Span, Denial> {
        match body.irm {
            Irm::Unprotected => {}
            Irm::Protected {
                encrypted,
                exportable,
            } if !policy.require_irm_protection || (encrypted && !exportable) => {}
            _ => return Err(Denial::IrmForbidden),
        }
        if !(1..=MAX_ATTACHMENT_BYTES).contains(&body.size_bytes) {
            return Err(Denial::InvalidSize);
        }
        // A body read must request a positive byte count. Check the original
        // preference even when the actual body or range is much shorter.
        if self
            .truncation_size
            .is_some_and(|n| !(1..=policy.max_truncation_bytes).contains(&n))
        {
            return Err(Denial::InvalidTruncation);
        }
        if let Some(ByteRange { first, last }) = self.range {
            let length = last
                .checked_sub(first)
                .and_then(|n| n.checked_add(1))
                .ok_or(Denial::InvalidRange)?;
            if last >= body.size_bytes
                || length > policy.max_range_bytes
                || self.truncation_size.is_some_and(|n| length > n)
            {
                return Err(Denial::InvalidRange);
            }
            return Ok(Span { first, length });
        }
        // No preference requests the complete body. Only an explicit,
        // validated TruncationSize authorizes a shorter prefix.
        let length = match self.truncation_size {
            Some(n) if n < body.size_bytes => n,
            _ => body.size_bytes,
        };
        if length > policy.max_truncation_bytes {
            return Err(Denial::InvalidTruncation);
        }
        Ok(Span { first: 0, length })
    }
}

impl Request<'_> {
    fn plan(self, live: Live<'_>) -> Result<Vec<Span>, Denial> {
        let count = self.fetches.len();
        if count == 0 {
            return Err(Denial::EmptyBatch);
        }
        if count > live.policy.max_items {
            return Err(Denial::TooManyItems);
        }
        // Every requested key must be in the bounded authorized set exactly
        // once. Missing, duplicate and foreign keys have the same outcome.
        if count > live.inventory.len() || live.inventory.len() > MAX_ITEM_OPERATIONS {
            return Err(Denial::Forbidden);
        }
        let mut available = HashMap::new();
        available
            .try_reserve(live.inventory.len())
            .map_err(|_| Denial::Capacity)?;
        for body in live.inventory {
            body.item.validate()?;
            if body.binding != self.binding || available.insert(body.item, body).is_some() {
                return Err(Denial::Forbidden);
            }
        }
        let mut spans = Vec::new();
        spans.try_reserve(count).map_err(|_| Denial::Capacity)?;
        let mut remaining = live.policy.max_batch_bytes;
        for fetch in self.fetches {
            fetch.item.validate()?;
            let body = available.remove(&fetch.item).ok_or(Denial::Forbidden)?;
            let span = fetch.plan(live.policy, body)?;
            remaining = remaining
                .checked_sub(span.length)
                .ok_or(Denial::BatchTooLarge)?;
            spans.push(span);
        }
        Ok(spans)
    }
}

struct Charge {
    binding: Binding,
    key: CtOutput<Sha256>,
    expires_at: i64,
    items: usize,
}

/// Share across mailbox and generation changes. Only replay detection is
/// scoped to the exact binding. Every successful fetch spends device quota.
pub struct DeviceWindow {
    tenant_id: i64,
    device_id: i64,
    last_now: i64,
    charges: VecDeque<Charge>,
}

impl DeviceWindow {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        check_binding(binding)?;
        Ok(Self {
            tenant_id: binding.tenant_id,
            device_id: binding.enrollment.device_id(),
            last_now: 0,
            charges: VecDeque::new(),
        })
    }

    fn reserve(&mut self, request: Request<'_>, live: Live<'_>, now: i64) -> Result<(), Denial> {
        let expires_at = now
            .checked_add(WINDOW_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        let key = CtOutput::<Sha256>::new(live.operation_sha256.into());
        if key == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidOperation);
        }
        // Discard expired entries only on commit. Failed requests must
        // never advance time or evict a key on a future clock sample.
        let mut replay = false;
        let mut items = request.fetches.len();
        for charge in self.charges.iter().filter(|c| c.expires_at > now) {
            replay |= charge.binding == request.binding && charge.key == key;
            items = items.checked_add(charge.items).ok_or(Denial::RateLimited)?;
        }
        if replay {
            return Err(Denial::Replay);
        }
        if items > live.policy.max_items_per_minute {
            return Err(Denial::RateLimited);
        }
        // Each charge represents at least one item. Reuse expired slots
        // even when the queue is at capacity.
        if self.charges.front().is_none_or(|c| c.expires_at > now) {
            self.charges.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        while self.charges.front().is_some_and(|c| c.expires_at <= now) {
            self.charges.pop_front();
        }
        self.charges.push_back(Charge {
            binding: request.binding,
            key,
            expires_at,
            items: request.fetches.len(),
        });
        self.last_now = now;
        Ok(())
    }
}

fn check_binding(binding: Binding) -> Result<(), Denial> {
    if binding.tenant_id <= 0 || binding.generation == Generation(0) {
        return Err(Denial::BindingMismatch);
    }
    Ok(())
}

pub struct Guard {
    binding: Binding,
    closed: Option<Denial>,
    held_floor: Option<Policy>,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        check_binding(binding)?;
        Ok(Self {
            binding,
            closed: None,
            held_floor: None,
        })
    }

    /// Feed matching committed events even without a request or clock.
    /// Success here means only that there is no permanent stop.
    pub fn observe(&mut self, evidence: Evidence) -> Result<(), Denial> {
        let device = evidence.device;
        if device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        let wipe = device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            );
        // Rank the prior stop alongside all fresh facts in the same order.
        for (reason, present) in [
            (Denial::WipePending, wipe),
            (Denial::LegalHold, evidence.legal_hold),
            (Denial::Immutable, evidence.immutable),
            (Denial::Locked, evidence.locked),
            (Denial::Compromised, evidence.compromised),
            (Denial::Revoked, device.state == Some(State::Revoked)),
            (Denial::Disabled, evidence.disabled),
        ] {
            if present || self.closed == Some(reason) {
                self.closed = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use nondecreasing server Unix seconds. No partial admission, refund
    /// or re-use of an accepted plan after delivery or a change of snapshot.
    pub fn admit(
        &mut self,
        window: &mut DeviceWindow,
        access: Access<'_>,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Vec<Span>, Denial> {
        if request.binding != self.binding
            || window.tenant_id != self.binding.tenant_id
            || window.device_id != self.binding.enrollment.device_id()
        {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live.evidence)?;
        access.authorize(self.binding)?;
        match live.evidence.device.state {
            Some(State::Allowed) => {}
            Some(State::Quarantined) => return Err(Denial::Quarantined),
            _ => return Err(Denial::DeviceNotAllowed),
        }
        live.policy
            .validate(self.binding.tenant_id, self.held_floor)?;
        if now < 0 || now < window.last_now || now > MAX_UNIX_SECONDS {
            return Err(Denial::InvalidClock);
        }
        // A valid stricter policy applies even when this batch violates it.
        self.held_floor = Some(live.policy);
        let spans = request.plan(live)?;
        window.reserve(request, live, now)?;
        Ok(spans)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_items: 2,
        max_truncation_bytes: 5,
        max_range_bytes: 4,
        max_batch_bytes: 8,
        max_items_per_minute: 3,
        require_irm_protection: true,
    };
    const A: Item<'static> = Item {
        collection_id: "folder",
        server_id: "a",
    };
    const B: Item<'static> = Item {
        server_id: "b",
        ..A
    };
    const FETCH: Fetch<'static> = Fetch {
        item: A,
        truncation_size: Some(4),
        range: None,
    };
    const PAIR: [Fetch<'static>; 2] = [FETCH, Fetch { item: B, ..FETCH }];

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            enrollment: Enrollment::new(ActorId::new(2).unwrap(), 3, 4).unwrap(),
            mailbox_id: MailboxId::new(5).unwrap(),
            generation: Generation(6),
        }
    }

    fn access() -> Access<'static> {
        let b = binding();
        Access {
            domain_id: Some(b.tenant_id),
            actor: b.enrollment.owner,
            generation: b.generation,
            mailbox_id: b.mailbox_id,
            direct_owner: true,
            admin: None,
        }
    }

    fn evidence() -> Evidence {
        Evidence {
            device: Device {
                binding: binding(),
                state: Some(State::Allowed),
                remote_wipe: RemoteWipe::None,
            },
            legal_hold: false,
            immutable: false,
            locked: false,
            compromised: false,
            disabled: false,
        }
    }

    fn inventory() -> [Body<'static>; 2] {
        [B, A].map(|item| Body {
            binding: binding(),
            item,
            size_bytes: 10,
            irm: Irm::Unprotected,
        })
    }

    fn live<'a>(inventory: &'a [Body<'a>]) -> Live<'a> {
        Live {
            evidence: evidence(),
            policy: POLICY,
            operation_sha256: [1; 32],
            inventory,
        }
    }

    fn request<'a>(fetches: &'a [Fetch<'a>]) -> Request<'a> {
        Request {
            binding: binding(),
            fetches,
        }
    }

    fn setup() -> (Guard, DeviceWindow) {
        (
            Guard::new(binding()).unwrap(),
            DeviceWindow::new(binding()).unwrap(),
        )
    }

    #[test]
    fn foreign_bindings_cannot_install_or_disclose_stops() {
        let b = binding();
        assert!(matches!(
            Guard::new(Binding {
                generation: Generation(0),
                ..b
            }),
            Err(BindingMismatch)
        ));
        assert!(matches!(
            Guard::new(Binding { tenant_id: 0, ..b }),
            Err(BindingMismatch)
        ));
        let (mut guard, mut window) = setup();
        let bodies = inventory();
        let mut wipe = live(&bodies);
        wipe.evidence.device.remote_wipe = RemoteWipe::Pending;
        for foreign in [
            Binding { tenant_id: 2, ..b },
            Binding {
                generation: Generation(7),
                ..b
            },
            Binding {
                mailbox_id: MailboxId::new(7).unwrap(),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(b.enrollment.owner, 7, 4).unwrap(),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(b.enrollment.owner, 3, 7).unwrap(),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(ActorId::new(7).unwrap(), 3, 4).unwrap(),
                ..b
            },
        ] {
            let req = Request {
                binding: foreign,
                ..request(&[FETCH])
            };
            let mut other = wipe.evidence;
            other.device.binding = foreign;
            assert_eq!(guard.observe(other), Err(BindingMismatch));
            assert_eq!(
                guard.admit(&mut window, access(), wipe, req, 0).err(),
                Some(BindingMismatch)
            );
            let mut quarantined = live(&bodies);
            quarantined.evidence.device.state = Some(State::Quarantined);
            assert_eq!(
                guard
                    .admit(&mut window, access(), quarantined, req, 0)
                    .err(),
                Some(BindingMismatch)
            );
            assert_eq!(guard.observe(evidence()), Ok(()));
            let mut closed = Guard::new(b).unwrap();
            assert_eq!(closed.observe(wipe.evidence), Err(WipePending));
            assert_eq!(closed.observe(other), Err(BindingMismatch));
            assert_eq!(
                closed.admit(&mut window, access(), wipe, req, 0).err(),
                Some(BindingMismatch)
            );
        }
    }

    #[test]
    fn clockless_terminal_evidence_only_upgrades() {
        let (mut guard, mut window) = setup();
        let mut l = live(&[]);
        l.policy.max_items = 0;
        l.evidence.disabled = true;
        l.evidence.device.state = Some(State::Quarantined);
        let denied = Access {
            direct_owner: false,
            ..access()
        };
        assert_eq!(
            guard
                .admit(&mut window, denied, l, request(&[]), i64::MAX)
                .err(),
            Some(Disabled)
        );
        let mut e = l.evidence;
        e.device.state = Some(State::Revoked);
        assert_eq!(guard.observe(e), Err(Revoked));
        e.compromised = true;
        assert_eq!(guard.observe(e), Err(Compromised));
        e.locked = true;
        assert_eq!(guard.observe(e), Err(Locked));
        e.immutable = true;
        assert_eq!(guard.observe(e), Err(Immutable));
        e.legal_hold = true;
        assert_eq!(guard.observe(e), Err(LegalHold));
        assert_eq!(guard.observe(l.evidence), Err(LegalHold));
        e.device.state = Some(State::WipeRequested(None));
        assert_eq!(guard.observe(e), Err(WipePending));
        assert_eq!(guard.observe(evidence()), Err(WipePending));
        for state in [
            State::WipeAcknowledged(WipeLevel::Account),
            State::WipeExecuted(WipeLevel::Device),
        ] {
            let mut e = evidence();
            e.device.state = Some(state);
            assert_eq!(setup().0.observe(e), Err(WipePending));
        }
        for wipe in [RemoteWipe::Pending, RemoteWipe::Acked, RemoteWipe::Wiped] {
            let mut e = evidence();
            e.device.remote_wipe = wipe;
            assert_eq!(setup().0.observe(e), Err(WipePending));
        }
    }

    #[test]
    fn authorize_before_quarantine_and_all_untrusted_checks() {
        let (mut guard, mut window) = setup();
        let mut l = live(&[]);
        l.policy.tenant_id = 0;
        let denied = Access {
            domain_id: None,
            ..access()
        };
        assert_eq!(
            guard
                .admit(&mut window, denied, l, request(&[]), i64::MAX)
                .err(),
            Some(Forbidden)
        );
        l.evidence.device.state = Some(State::Quarantined);
        assert_eq!(guard.observe(l.evidence), Ok(()));
        for actor in [
            Access {
                domain_id: None,
                ..access()
            },
            Access {
                domain_id: Some(2),
                ..access()
            },
            Access {
                generation: Generation(0),
                ..access()
            },
            Access {
                generation: Generation(1),
                ..access()
            },
            Access {
                actor: ActorId::new(7).unwrap(),
                ..access()
            },
            Access {
                mailbox_id: MailboxId::new(7).unwrap(),
                ..access()
            },
            Access {
                direct_owner: false,
                ..access()
            },
        ] {
            assert_eq!(
                guard.admit(&mut window, actor, l, request(&[]), -1).err(),
                Some(Forbidden)
            );
        }
        assert_eq!(
            guard
                .admit(&mut window, access(), l, request(&[]), -1)
                .err(),
            Some(Quarantined)
        );
        for state in [None, Some(State::Blocked)] {
            l.evidence.device.state = state;
            assert_eq!(
                guard.admit(&mut window, access(), l, request(&[]), 0).err(),
                Some(DeviceNotAllowed)
            );
        }
        assert!(guard
            .admit(
                &mut window,
                access(),
                live(&inventory()),
                request(&[FETCH]),
                0
            )
            .is_ok());
    }

    #[test]
    fn original_truncation_and_inclusive_ranges_are_never_clamped() {
        let mut bodies = inventory();
        let [_, ref mut body] = bodies;
        body.size_bytes = 2;
        for n in [0, 6, u64::MAX] {
            let f = Fetch {
                truncation_size: Some(n),
                ..FETCH
            };
            assert_eq!(f.plan(POLICY, body).err(), Some(InvalidTruncation));
        }
        assert_eq!(FETCH.plan(POLICY, body).unwrap().length, 2);
        let whole = Fetch {
            truncation_size: None,
            ..FETCH
        };
        body.size_bytes = 5;
        assert_eq!(whole.plan(POLICY, body).unwrap().length, 5);
        body.size_bytes = 10;
        assert_eq!(whole.plan(POLICY, body).err(), Some(InvalidTruncation));
        let range = |first, last| Fetch {
            range: Some(ByteRange { first, last }),
            ..FETCH
        };
        for (first, last) in [(4, 3), (0, 4), (9, 10), (0, u64::MAX), (u64::MAX, 0)] {
            assert_eq!(
                range(first, last).plan(POLICY, body).err(),
                Some(InvalidRange)
            );
        }
        let shorter = Fetch {
            truncation_size: Some(3),
            ..range(6, 9)
        };
        assert_eq!(shorter.plan(POLICY, body).err(), Some(InvalidRange));
        let span = range(6, 9).plan(POLICY, body).unwrap();
        assert_eq!((span.first, span.length), (6, 4));
        assert_eq!(range(9, 9).plan(POLICY, body).unwrap().length, 1);
        for n in [0, MAX_ATTACHMENT_BYTES + 1, u64::MAX] {
            body.size_bytes = n;
            assert_eq!(range(0, 0).plan(POLICY, body).err(), Some(InvalidSize));
        }
    }

    #[test]
    fn exact_inventory_subset_and_bounded_opaque_ids() {
        let bodies = inventory();
        let l = live(&bodies);
        assert_eq!(request(&[]).plan(l).err(), Some(EmptyBatch));
        assert_eq!(request(&[FETCH; 3]).plan(l).err(), Some(TooManyItems));
        assert_eq!(request(&[FETCH; 2]).plan(l).err(), Some(Forbidden));
        assert_eq!(
            request(&PAIR).plan(live(&[bodies[0]])).err(),
            Some(Forbidden)
        );
        assert_eq!(
            request(&[FETCH]).plan(live(&[bodies[1]; 2])).err(),
            Some(Forbidden)
        );
        let mut foreign = bodies[1];
        foreign.binding.tenant_id = 2;
        assert_eq!(
            request(&[FETCH]).plan(live(&[foreign])).err(),
            Some(Forbidden)
        );
        let long = "x".repeat(MAX_ID_BYTES + 1);
        for id in [
            "",
            "a b",
            "a\u{c}",
            "a\u{a0}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe00}",
            "\u{fe0f}",
            "\u{e0100}",
            "\u{e01ef}",
            &long,
        ] {
            for item in [
                Item { server_id: id, ..A },
                Item {
                    collection_id: id,
                    ..A
                },
            ] {
                assert_eq!(item.validate(), Err(Forbidden));
            }
        }
        let other = Fetch {
            item: Item {
                server_id: "A",
                ..A
            },
            ..FETCH
        };
        assert_eq!(request(&[other]).plan(l).err(), Some(Forbidden));
    }

    #[test]
    fn irm_requires_protected_nonexportable_delivery_and_known_classification() {
        let mut body = inventory()[0];
        for encrypted in [false, true] {
            for exportable in [false, true] {
                body.irm = Irm::Protected {
                    encrypted,
                    exportable,
                };
                assert_eq!(
                    FETCH.plan(POLICY, &body).err(),
                    (!encrypted || exportable).then_some(IrmForbidden)
                );
            }
        }
        let relaxed = Policy {
            require_irm_protection: false,
            ..POLICY
        };
        body.irm = Irm::Protected {
            encrypted: false,
            exportable: true,
        };
        assert!(FETCH.plan(relaxed, &body).is_ok());
        body.irm = Irm::Unknown;
        assert_eq!(FETCH.plan(relaxed, &body).err(), Some(IrmForbidden));
    }

    #[test]
    fn invalid_snapshots_cannot_poison_floor_or_clock_and_caps_never_relax() {
        let (mut guard, mut window) = setup();
        let bodies = inventory();
        let mut l = live(&bodies);
        let req = request(&[FETCH]);
        for policy in [
            Policy {
                tenant_id: 2,
                ..POLICY
            },
            Policy {
                max_items: 0,
                ..POLICY
            },
            Policy {
                max_range_bytes: 0,
                ..POLICY
            },
            Policy {
                max_truncation_bytes: 0,
                ..POLICY
            },
            Policy {
                max_items_per_minute: MAX_ITEMS_PER_MINUTE + 1,
                ..POLICY
            },
            Policy {
                max_batch_bytes: u64::MAX,
                ..POLICY
            },
        ] {
            l.policy = policy;
            assert_eq!(
                guard.admit(&mut window, access(), l, req, 100).err(),
                Some(InvalidPolicy)
            );
        }
        l.policy = Policy {
            max_items: 1,
            ..POLICY
        };
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.admit(&mut window, access(), l, req, now).err(),
                Some(InvalidClock)
            );
        }
        assert!(guard.held_floor.is_none());
        assert_eq!(window.last_now, 0);
        l.policy = POLICY;
        assert!(guard.admit(&mut window, access(), l, req, 1).is_ok());
        assert_eq!(
            guard.admit(&mut window, access(), l, req, 0).err(),
            Some(InvalidClock)
        );
        for policy in [
            Policy {
                max_items: 3,
                ..POLICY
            },
            Policy {
                max_range_bytes: 5,
                ..POLICY
            },
            Policy {
                max_truncation_bytes: 6,
                ..POLICY
            },
            Policy {
                max_batch_bytes: 9,
                ..POLICY
            },
            Policy {
                max_items_per_minute: 4,
                ..POLICY
            },
            Policy {
                require_irm_protection: false,
                ..POLICY
            },
        ] {
            l.policy = policy;
            assert_eq!(
                guard.admit(&mut window, access(), l, req, 90).err(),
                Some(InvalidPolicy)
            );
        }
        l.policy = Policy {
            max_items: 1,
            ..POLICY
        };
        assert_eq!(
            guard
                .admit(&mut window, access(), l, request(&PAIR), 2)
                .err(),
            Some(TooManyItems)
        );
        assert_eq!(
            guard
                .admit(&mut window, access(), live(&bodies), req, 2)
                .err(),
            Some(InvalidPolicy)
        );
        assert_eq!(window.last_now, 1);
    }

    #[test]
    fn whole_batch_is_atomic_and_replay_and_rate_expire_independently() {
        let (mut guard, mut window) = setup();
        let mut bodies = inventory();
        let pair = request(&PAIR);
        let single = request(&[FETCH]);
        bodies[0].irm = Irm::Unknown;
        assert_eq!(
            guard
                .admit(&mut window, access(), live(&bodies), pair, 50)
                .err(),
            Some(IrmForbidden)
        );
        bodies[0].irm = Irm::Unprotected;
        let mut l = live(&bodies);
        let oversized = PAIR.map(|f| Fetch {
            truncation_size: Some(5),
            ..f
        });
        assert_eq!(
            guard
                .admit(&mut window, access(), l, request(&oversized), 50)
                .err(),
            Some(BatchTooLarge)
        );
        l.operation_sha256 = [0; 32];
        assert_eq!(
            guard.admit(&mut window, access(), l, pair, 50).err(),
            Some(InvalidOperation)
        );
        assert!(window.charges.is_empty());
        l.operation_sha256 = [1; 32];
        let spans = guard.admit(&mut window, access(), l, pair, 0).unwrap();
        assert_eq!(spans.iter().map(|s| s.length).collect::<Vec<_>>(), [4, 4]);
        assert_eq!(
            guard.admit(&mut window, access(), l, pair, 59).err(),
            Some(Replay)
        );
        l.operation_sha256 = [2; 32];
        assert_eq!(
            guard.admit(&mut window, access(), l, pair, 59).err(),
            Some(RateLimited)
        );
        assert!(guard.admit(&mut window, access(), l, single, 59).is_ok());
        assert!(guard
            .admit(&mut window, access(), live(&bodies), pair, 60)
            .is_ok());
        assert_eq!(window.charges.len(), 2);
        assert_eq!(
            guard.admit(&mut window, access(), l, single, 118).err(),
            Some(Replay)
        );
        assert!(guard.admit(&mut window, access(), l, single, 119).is_ok());
    }

    #[test]
    fn foreign_window_and_failed_future_samples_preserve_a_live_reservation() {
        let (mut guard, mut window) = setup();
        let mut other = DeviceWindow::new(Binding {
            enrollment: Enrollment::new(binding().enrollment.owner, 8, 4).unwrap(),
            ..binding()
        })
        .unwrap();
        let bodies = inventory();
        let l = live(&bodies);
        let req = request(&[FETCH]);
        assert!(guard.admit(&mut window, access(), l, req, 1).is_ok());
        assert_eq!(
            guard.admit(&mut other, access(), l, req, 61).err(),
            Some(BindingMismatch)
        );
        let invalid = Live {
            operation_sha256: [0; 32],
            ..l
        };
        assert_eq!(
            guard.admit(&mut window, access(), invalid, req, 61).err(),
            Some(InvalidOperation)
        );
        assert_eq!(
            guard.admit(&mut window, access(), l, req, 2).err(),
            Some(Replay)
        );
        assert!(other.charges.is_empty());
    }

    #[test]
    fn replay_is_binding_local_but_device_quota_survives_generation_change() {
        let (mut guard, mut window) = setup();
        let mut bodies = inventory();
        assert!(guard
            .admit(&mut window, access(), live(&bodies), request(&PAIR), 0)
            .is_ok());
        let generation = Generation(7);
        let next = Binding {
            generation,
            ..binding()
        };
        let mut replacement = Guard::new(next).unwrap();
        for body in &mut bodies {
            body.binding = next;
        }
        let mut l = live(&bodies);
        l.evidence.device.binding = next;
        let req = Request {
            binding: next,
            ..request(&[FETCH])
        };
        let actor = || Access {
            generation,
            ..access()
        };
        assert!(replacement.admit(&mut window, actor(), l, req, 1).is_ok());
        l.operation_sha256 = [2; 32];
        assert_eq!(
            replacement.admit(&mut window, actor(), l, req, 1).err(),
            Some(RateLimited)
        );
        assert!(replacement.admit(&mut window, actor(), l, req, 60).is_ok());
    }
}
