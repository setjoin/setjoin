//! Final admission of a complete ActiveSync ItemOperations batch. Keep one
//! guard per provisioned binding across connections. Serialize admission and
//! execution of the exact snapshot with grant, policy, hold and device changes.
//! Restore terminal evidence, policy floors and recent receipts on recovery.
//!
//! Bound decoding and resolution independently. The host authorizes every
//! source and destination, including all descendants affected by EmptyFolder.
//! Never execute a prefix or use a client-supplied size, hold or retry key.
#![forbid(unsafe_code)]

pub use crate::eas_fetch_item_body_cap_guard::{Binding, Device, Evidence, Item};
pub use crate::eas_item_ops_cap_guard::Export;
use crate::exchange_mobile_policy::State;
use setjoin_authz::principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::eas_attachment_fetch::MAX_TRANSFER_BYTES;
use setjoin_http_wire::eas_meeting_response::MAX_ID_BYTES;
use setjoin_http_wire::eas_sync::{RemoteWipe, MAX_ITEM_OPERATIONS};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashSet, VecDeque};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const REPLAY_SECONDS: i64 = 60;
const MAX_RECEIPTS: usize = 4096;

/// Only fixed codes are suitable for diagnostics.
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
    TooManyBytes,
    ExportForbidden,
    Replay,
    Capacity,
}

// Exact columns of admin-identity's private PERM_CLASSES, including shared reads.
const AUDIT: &[&str] = &[
    "users.read",
    "compliance.read",
    "audit.read",
    "audit.export",
    "mam.read",
    "exchange.assessment.read",
    "exchange.assessment.attest",
    "exchange.assessment.audit",
];
const SECURITY: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

struct Grant<'a> {
    principal: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    global: bool,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

/// Refresh from sealed principals on every attempt. Supply the active admin
/// principal for administrative sessions. It can only restrict owner access.
pub struct Access<'a> {
    domain_id: Option<i64>,
    actor: ActorId,
    generation: Generation,
    mailbox_id: MailboxId,
    direct_owner: bool,
    admin: Option<Grant<'a>>,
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
            admin: admin.map(|admin| Grant {
                principal: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                global: admin.global_any(&crate::MAM_READ) || admin.global_any(&crate::MAM_WRITE),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }),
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

    fn authorize(self, request: Request<'_>) -> Result<(), Denial> {
        self.require_direct_user(request.binding)?;
        let Some(admin) = self.admin else {
            return Ok(());
        };
        // A single SoD class cannot combine export and mutation grants.
        let read = admin.permissions.contains("mam.read");
        let (class, allowed) = if read {
            ("audit", AUDIT)
        } else {
            ("security", SECURITY)
        };
        if admin.principal != (self.actor, self.generation)
            || admin.admin_scope != Some(request.binding.tenant_id)
            || admin.roles != 1
            || admin.global
            || !admin.unconfined
            || !admin
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains(class))
            || admin.permissions.len() > allowed.len()
            || admin.permissions.contains("users.impersonate")
            || (!read && !admin.permissions.contains("mam.write"))
            || admin
                .permissions
                .iter()
                .any(|p| !allowed.contains(&p.as_str()))
            || request
                .operations
                .iter()
                .take(MAX_ITEM_OPERATIONS)
                .any(|op| matches!(op, Operation::Fetch(_)) != read)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Positive inclusive caps on all affected items, including moved and deleted
/// contents. At least one operation must remain enabled.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_items: usize,
    pub max_total_bytes: u64,
    pub allow_fetch: bool,
    pub allow_move: bool,
    pub allow_empty_folder: bool,
    pub allow_hard_delete: bool,
    pub allow_unencrypted_protected_export: bool,
}

impl Policy {
    fn intersect(self, tenant: i64, held: Option<Self>) -> Result<Self, Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_ITEM_OPERATIONS).contains(&self.max_items)
            || !(1..=MAX_TRANSFER_BYTES).contains(&self.max_total_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        let prior = held.unwrap_or(self);
        let policy = Self {
            tenant_id: tenant,
            max_items: self.max_items.min(prior.max_items),
            max_total_bytes: self.max_total_bytes.min(prior.max_total_bytes),
            allow_fetch: self.allow_fetch && prior.allow_fetch,
            allow_move: self.allow_move && prior.allow_move,
            allow_empty_folder: self.allow_empty_folder && prior.allow_empty_folder,
            allow_hard_delete: self.allow_hard_delete && prior.allow_hard_delete,
            allow_unencrypted_protected_export: self.allow_unencrypted_protected_export
                && prior.allow_unencrypted_protected_export,
        };
        if !(policy.allow_fetch
            || policy.allow_move
            || policy.allow_empty_folder
            || policy.allow_hard_delete)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(policy)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Operation<'a> {
    Fetch(Item<'a>),
    Move {
        item: Item<'a>,
        destination: &'a str,
    },
    EmptyFolder {
        collection_id: &'a str,
    },
    HardDelete(Item<'a>),
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub operations: &'a [Operation<'a>],
}

/// One server-authorized operation in wire order. For EmptyFolder supply
/// complete counts and byte totals from the frozen folder snapshot. All
/// other operations affect exactly one item. Classify Fetch before decryption.
#[derive(Clone, Copy)]
pub struct Resolved<'a> {
    pub binding: Binding,
    pub operation: Operation<'a>,
    pub item_count: usize,
    pub total_bytes: u64,
    pub export: Export,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub evidence: Evidence,
    pub policy: Policy,
    /// Server-issued digest stable across retries of this exact operation.
    pub operation_sha256: [u8; 32],
    pub inventory: &'a [Resolved<'a>],
}

fn valid_id(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic())
}

impl Request<'_> {
    fn check(self, inventory: &[Resolved<'_>], policy: Policy) -> Result<(), Denial> {
        let count = self.operations.len();
        if count == 0 {
            return Err(Denial::EmptyBatch);
        }
        if count > policy.max_items {
            return Err(Denial::TooManyItems);
        }
        if inventory.len() != count {
            return Err(Denial::Forbidden);
        }

        // An empty operation must not overlap another source or destination,
        // regardless of wire order. Multiple moves may share a destination.
        let mut emptied = HashSet::new();
        let mut sources = HashSet::new();
        emptied.try_reserve(count).map_err(|_| Denial::Capacity)?;
        sources.try_reserve(count).map_err(|_| Denial::Capacity)?;
        for &op in self.operations {
            if let Operation::EmptyFolder { collection_id } = op {
                if !policy.allow_empty_folder
                    || !valid_id(collection_id)
                    || !emptied.insert(collection_id)
                {
                    return Err(Denial::Forbidden);
                }
            }
        }

        let mut remaining_items = policy.max_items;
        let mut remaining_bytes = policy.max_total_bytes;
        for (&op, entry) in self.operations.iter().zip(inventory) {
            let source = match op {
                Operation::Fetch(item) if policy.allow_fetch => Some(item),
                Operation::HardDelete(item) if policy.allow_hard_delete => Some(item),
                Operation::Move { item, destination } if policy.allow_move => {
                    if !valid_id(destination)
                        || destination == item.collection_id
                        || emptied.contains(destination)
                    {
                        return Err(Denial::Forbidden);
                    }
                    Some(item)
                }
                Operation::EmptyFolder { .. } => None,
                _ => return Err(Denial::Forbidden),
            };
            if let Some(item) = source {
                if !valid_id(item.collection_id)
                    || !valid_id(item.server_id)
                    || emptied.contains(item.collection_id)
                    || !sources.insert(item)
                    || entry.item_count != 1
                {
                    return Err(Denial::Forbidden);
                }
            }
            if entry.binding != self.binding || entry.operation != op {
                return Err(Denial::Forbidden);
            }
            if matches!(op, Operation::Fetch(_)) {
                match entry.export {
                    Export::Unprotected | Export::ProtectedEncrypted => {}
                    Export::ProtectedPlaintext if policy.allow_unencrypted_protected_export => {}
                    _ => return Err(Denial::ExportForbidden),
                }
            }
            if entry.item_count == 0 || entry.total_bytes == 0 {
                return Err(Denial::InvalidSize);
            }
            remaining_items = remaining_items
                .checked_sub(entry.item_count)
                .ok_or(Denial::TooManyItems)?;
            remaining_bytes = remaining_bytes
                .checked_sub(entry.total_bytes)
                .ok_or(Denial::TooManyBytes)?;
        }
        Ok(())
    }
}

struct Receipt {
    key: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct Guard {
    binding: Binding,
    closed: Option<Denial>,
    held_floor: Option<Policy>,
    last_now: i64,
    receipts: VecDeque<Receipt>,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            closed: None,
            held_floor: None,
            last_now: 0,
            receipts: VecDeque::new(),
        })
    }

    /// Deliver committed evidence even without a request or usable clock.
    /// A binding-wide hold closes the entire batch, including destructive
    /// operations. Success here alone never authorizes a command.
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

    /// Use nondecreasing server Unix seconds. Only complete admissions advance
    /// the clock or consume a replay key. Tightening survives a refused batch.
    pub fn admit(
        &mut self,
        access: Access<'_>,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live.evidence)?;
        access.authorize(request)?;
        match live.evidence.device.state {
            Some(State::Allowed) => {}
            Some(State::Quarantined) => return Err(Denial::Quarantined),
            _ => return Err(Denial::DeviceNotAllowed),
        }
        let policy = live
            .policy
            .intersect(self.binding.tenant_id, self.held_floor)?;
        if now < 0 || now < self.last_now || now > MAX_UNIX_SECONDS {
            return Err(Denial::InvalidClock);
        }
        self.held_floor = Some(policy);
        request.check(live.inventory, policy)?;
        self.reserve(live.operation_sha256, now)
    }

    fn reserve(&mut self, digest: [u8; 32], now: i64) -> Result<(), Denial> {
        let key = CtOutput::<Sha256>::new(digest.into());
        if key == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidOperation);
        }
        let expires_at = now
            .checked_add(REPLAY_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        let mut replay = false;
        for receipt in &self.receipts {
            replay |= receipt.expires_at > now && receipt.key == key;
        }
        if replay {
            return Err(Denial::Replay);
        }
        // Fixed TTL and monotone admission keep expiry in queue order.
        // Reuse expired slots even at capacity, only after all checks pass.
        if self.receipts.front().is_none_or(|r| r.expires_at > now) {
            if self.receipts.len() >= MAX_RECEIPTS {
                return Err(Denial::Capacity);
            }
            self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        while self.receipts.front().is_some_and(|r| r.expires_at <= now) {
            self.receipts.pop_front();
        }
        self.receipts.push_back(Receipt { key, expires_at });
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
        max_items: 5,
        max_total_bytes: 10,
        allow_fetch: true,
        allow_move: true,
        allow_empty_folder: true,
        allow_hard_delete: true,
        allow_unencrypted_protected_export: true,
    };
    const ITEM: Item<'static> = Item {
        collection_id: "in",
        server_id: "one",
    };
    const FETCH: Operation<'static> = Operation::Fetch(ITEM);
    const MOVE: Operation<'static> = Operation::Move {
        item: Item {
            server_id: "two",
            ..ITEM
        },
        destination: "archive",
    };
    const EMPTY: Operation<'static> = Operation::EmptyFolder {
        collection_id: "trash",
    };
    const DELETE: Operation<'static> = Operation::HardDelete(Item {
        server_id: "three",
        ..ITEM
    });

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            enrollment: Enrollment::new(ActorId::new(2).unwrap(), 3, 4).unwrap(),
            mailbox_id: MailboxId::new(5).unwrap(),
            generation: Generation(6),
        }
    }

    fn guard() -> Guard {
        Guard::new(binding()).unwrap()
    }

    fn access<'a>() -> Access<'a> {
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

    fn request<'a>(operations: &'a [Operation<'a>]) -> Request<'a> {
        Request {
            binding: binding(),
            operations,
        }
    }

    fn resolved(operation: Operation<'_>) -> Resolved<'_> {
        Resolved {
            binding: binding(),
            operation,
            item_count: 1,
            total_bytes: 2,
            export: Export::Unprotected,
        }
    }

    fn live<'a>(inventory: &'a [Resolved<'a>]) -> Live<'a> {
        Live {
            evidence: Evidence {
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
            },
            policy: POLICY,
            operation_sha256: [1; 32],
            inventory,
        }
    }

    #[test]
    fn binding_precedes_all_fences_in_both_directions() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(Guard::new(invalid), Err(BindingMismatch)));
        }
        let mut g = guard();
        let mut l = live(&[]);
        l.evidence.device.state = Some(State::Quarantined);
        l.evidence.legal_hold = true;
        for foreign in [
            Binding { tenant_id: 9, ..b },
            Binding {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(9),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(b.enrollment.owner, 9, 4).unwrap(),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(b.enrollment.owner, 3, 9).unwrap(),
                ..b
            },
            Binding {
                enrollment: Enrollment::new(ActorId::new(9).unwrap(), 3, 4).unwrap(),
                ..b
            },
        ] {
            let req = Request {
                binding: foreign,
                ..request(&[])
            };
            let mut evidence = l.evidence;
            evidence.device.binding = foreign;
            assert_eq!(g.observe(evidence), Err(BindingMismatch));
            assert_eq!(g.admit(access(), l, req, -1), Err(BindingMismatch));
            assert_eq!(g.observe(live(&[]).evidence), Ok(()));
            let mut closed = guard();
            assert_eq!(closed.observe(l.evidence), Err(LegalHold));
            assert_eq!(closed.observe(evidence), Err(BindingMismatch));
            assert_eq!(closed.admit(access(), l, req, -1), Err(BindingMismatch));
        }
    }

    #[test]
    fn clockless_observation_only_upgrades_committed_stops() {
        let mut g = guard();
        let clear = live(&[]).evidence;
        let mut e = clear;
        e.disabled = true;
        assert_eq!(g.observe(e), Err(Disabled));
        e.device.state = Some(State::Revoked);
        assert_eq!(g.observe(e), Err(Revoked));
        e.compromised = true;
        assert_eq!(g.observe(e), Err(Compromised));
        e.locked = true;
        assert_eq!(g.observe(e), Err(Locked));
        e.immutable = true;
        assert_eq!(g.observe(e), Err(Immutable));
        e.legal_hold = true;
        assert_eq!(g.observe(e), Err(LegalHold));
        assert_eq!(g.observe(clear), Err(LegalHold));
        for state in [
            State::WipeRequested(None),
            State::WipeAcknowledged(WipeLevel::Account),
            State::WipeExecuted(WipeLevel::Device),
        ] {
            e.device.state = Some(state);
            assert_eq!(guard().observe(e), Err(WipePending));
        }
        for wipe in [RemoteWipe::Pending, RemoteWipe::Acked, RemoteWipe::Wiped] {
            e.device.state = Some(State::Revoked);
            e.device.remote_wipe = wipe;
            assert_eq!(g.observe(e), Err(WipePending));
            assert_eq!(g.observe(clear), Err(WipePending));
        }
    }

    #[test]
    fn hold_blocks_destructive_batches_before_authorization_or_clock() {
        for op in [EMPTY, DELETE] {
            let mut g = guard();
            let rows = [resolved(FETCH), resolved(op)];
            let ops = [FETCH, op];
            let req = request(&ops);
            let mut l = live(&rows);
            l.evidence.legal_hold = true;
            let denied = Access {
                direct_owner: false,
                ..access()
            };
            assert_eq!(g.admit(denied, l, req, i64::MAX), Err(LegalHold));
            assert_eq!(g.admit(access(), live(&rows), req, 0), Err(LegalHold));
            assert!(g.receipts.is_empty());
        }
    }

    #[test]
    fn only_direct_owners_can_see_quarantine_or_request_errors() {
        let mut g = guard();
        let mut l = live(&[]);
        l.policy.tenant_id = 0;
        let req = request(&[FETCH]);
        assert_eq!(
            g.admit(
                Access {
                    domain_id: None,
                    ..access()
                },
                l,
                req,
                -1
            ),
            Err(Forbidden)
        );
        l.evidence.device.state = Some(State::Quarantined);
        assert_eq!(g.observe(l.evidence), Ok(()));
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
                generation: Generation(0),
                ..access()
            },
            Access {
                generation: Generation(9),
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
                direct_owner: false,
                ..access()
            },
        ] {
            assert_eq!(g.admit(bad, l, req, -1), Err(Forbidden));
        }
        assert_eq!(g.admit(access(), l, req, -1), Err(Quarantined));
        for state in [None, Some(State::Blocked)] {
            l.evidence.device.state = state;
            assert_eq!(g.admit(access(), l, req, 0), Err(DeviceNotAllowed));
        }
        assert_eq!(g.admit(access(), live(&[resolved(FETCH)]), req, 0), Ok(()));
    }

    #[test]
    fn grant_subsets_match_the_authoritative_permission_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        for (class, expected) in [("\"audit\"", AUDIT), ("\"security\"", SECURITY)] {
            let actual: BTreeSet<_> = table
                .lines()
                .filter_map(|line| line.split_once(", &["))
                .filter(|(_, classes)| classes.contains(class))
                .map(|(key, _)| key.split('"').nth(1).unwrap())
                .collect();
            assert_eq!(actual, expected.iter().copied().collect());
        }
    }

    #[test]
    fn admin_requires_a_single_local_role_with_the_exact_class() {
        let audit = BTreeSet::from(["audit".into()]);
        let security = BTreeSet::from(["security".into()]);
        let both = BTreeSet::from(["audit".into(), "security".into()]);
        let read = BTreeSet::from(["mam.read".into(), "users.read".into()]);
        let write = BTreeSet::from(["mam.write".into()]);
        let extra = BTreeSet::from(["mam.read".into(), "mail.pipeline".into()]);
        let impersonate = BTreeSet::from(["mam.read".into(), "users.impersonate".into()]);
        let grant = || Grant {
            principal: (access().actor, access().generation),
            admin_scope: Some(1),
            roles: 1,
            global: false,
            unconfined: true,
            classes: Some(&audit),
            permissions: &read,
        };
        let admin = |grant| Access {
            admin: Some(grant),
            ..access()
        };
        let mut l = live(&[]);
        l.evidence.device.state = Some(State::Quarantined);
        let req = request(&[FETCH]);
        for bad in [
            Grant {
                principal: (access().actor, Generation(9)),
                ..grant()
            },
            Grant {
                admin_scope: None,
                ..grant()
            },
            Grant {
                admin_scope: Some(9),
                ..grant()
            },
            Grant {
                roles: 2,
                ..grant()
            },
            Grant {
                global: true,
                ..grant()
            },
            Grant {
                unconfined: false,
                ..grant()
            },
            Grant {
                classes: None,
                ..grant()
            },
            Grant {
                classes: Some(&security),
                ..grant()
            },
            Grant {
                classes: Some(&both),
                ..grant()
            },
            Grant {
                permissions: &extra,
                ..grant()
            },
            Grant {
                permissions: &impersonate,
                ..grant()
            },
        ] {
            assert_eq!(guard().admit(admin(bad), l, req, -1), Err(Forbidden));
        }
        assert_eq!(admin(grant()).authorize(req), Ok(()));
        assert_eq!(
            admin(grant()).authorize(request(&[FETCH, DELETE])),
            Err(Forbidden)
        );
        let writer = || Grant {
            classes: Some(&security),
            permissions: &write,
            ..grant()
        };
        assert_eq!(
            admin(writer()).authorize(request(&[MOVE, EMPTY, DELETE])),
            Ok(())
        );
        assert_eq!(admin(writer()).authorize(req), Err(Forbidden));
    }

    #[test]
    fn every_item_and_byte_of_a_mixed_batch_counts() {
        let ops = [FETCH, MOVE, EMPTY, DELETE];
        let mut rows = ops.map(resolved);
        rows[2].item_count = 2;
        rows[2].total_bytes = 4;
        let req = request(&ops);
        assert_eq!(guard().admit(access(), live(&rows), req, 0), Ok(()));
        for (items, bytes, reason) in [
            (3, 4, TooManyItems),
            (usize::MAX, 4, TooManyItems),
            (2, 5, TooManyBytes),
            (2, u64::MAX, TooManyBytes),
            (0, 4, InvalidSize),
            (2, 0, InvalidSize),
        ] {
            rows[2].item_count = items;
            rows[2].total_bytes = bytes;
            let mut g = guard();
            assert_eq!(g.admit(access(), live(&rows), req, 1), Err(reason));
            assert!(g.receipts.is_empty());
            assert_eq!(g.last_now, 0);
        }
        assert_eq!(request(&[]).check(&[], POLICY), Err(EmptyBatch));
        assert_eq!(
            request(&[FETCH; MAX_ITEM_OPERATIONS + 1]).check(&[], POLICY),
            Err(TooManyItems)
        );
    }

    #[test]
    fn exact_inventory_rejects_ambiguous_or_overlapping_operations() {
        let req = request(&[FETCH]);
        let mut foreign = resolved(FETCH);
        foreign.binding.tenant_id = 9;
        for row in [
            foreign,
            resolved(MOVE),
            Resolved {
                item_count: 2,
                ..resolved(FETCH)
            },
        ] {
            assert_eq!(req.check(&[row], POLICY), Err(Forbidden));
        }
        assert_eq!(req.check(&[], POLICY), Err(Forbidden));
        assert_eq!(req.check(&[resolved(FETCH); 2], POLICY), Err(Forbidden));
        let same = Operation::Move {
            item: ITEM,
            destination: ITEM.collection_id,
        };
        let overlap = Operation::EmptyFolder {
            collection_id: ITEM.collection_id,
        };
        let destination = Operation::EmptyFolder {
            collection_id: "archive",
        };
        for ops in [
            [FETCH, FETCH],
            [FETCH, Operation::HardDelete(ITEM)],
            [EMPTY, EMPTY],
            [same, EMPTY],
            [FETCH, overlap],
            [destination, MOVE],
        ] {
            assert_eq!(
                request(&ops).check(&ops.map(resolved), POLICY),
                Err(Forbidden)
            );
        }
        for (export, expected) in [
            (Export::Unknown, Err(ExportForbidden)),
            (Export::ProtectedEncrypted, Ok(())),
            (Export::ProtectedPlaintext, Ok(())),
        ] {
            assert_eq!(
                req.check(
                    &[Resolved {
                        export,
                        ..resolved(FETCH)
                    }],
                    POLICY
                ),
                expected
            );
        }
    }

    #[test]
    fn reject_invisible_and_oversized_references_before_hashing() {
        let long = "x".repeat(MAX_ID_BYTES + 1);
        for id in [
            "",
            &long,
            "a b",
            "a\u{c}",
            "a\u{a0}",
            "a\u{3000}",
            "a\u{034f}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{fe00}",
            "a\u{fe0f}",
            "a\u{e0100}",
            "a\u{e01ef}",
        ] {
            for op in [
                Operation::Fetch(Item {
                    server_id: id,
                    ..ITEM
                }),
                Operation::HardDelete(Item {
                    collection_id: id,
                    ..ITEM
                }),
                Operation::Move {
                    item: ITEM,
                    destination: id,
                },
                Operation::EmptyFolder { collection_id: id },
            ] {
                assert_eq!(
                    request(&[op]).check(&[resolved(op)], POLICY),
                    Err(Forbidden)
                );
            }
        }
    }

    #[test]
    fn stale_looser_policy_cannot_reopen_any_cap_or_permission() {
        let mut g = guard();
        let strict = Policy {
            max_items: 1,
            max_total_bytes: 2,
            allow_move: false,
            allow_empty_folder: false,
            allow_hard_delete: false,
            allow_unencrypted_protected_export: false,
            ..POLICY
        };
        let rows = [resolved(MOVE)];
        let mut l = live(&rows);
        l.policy = strict;
        // Even a rejected request commits the trusted tightening.
        assert_eq!(g.admit(access(), l, request(&[MOVE]), 5), Err(Forbidden));
        for op in [MOVE, EMPTY, DELETE] {
            assert_eq!(
                g.admit(access(), live(&[resolved(op)]), request(&[op]), 5),
                Err(Forbidden)
            );
        }
        let req = request(&[FETCH]);
        for (row, reason) in [
            (
                Resolved {
                    total_bytes: 3,
                    ..resolved(FETCH)
                },
                TooManyBytes,
            ),
            (
                Resolved {
                    export: Export::ProtectedPlaintext,
                    ..resolved(FETCH)
                },
                ExportForbidden,
            ),
        ] {
            assert_eq!(g.admit(access(), live(&[row]), req, 5), Err(reason));
        }
        assert_eq!(
            g.admit(access(), live(&[]), request(&[FETCH; 2]), 5),
            Err(TooManyItems)
        );
        assert_eq!(g.admit(access(), live(&[resolved(FETCH)]), req, 5), Ok(()));
        assert!(g.held_floor == Some(strict));

        let mut g = guard();
        l.policy = Policy {
            allow_fetch: false,
            ..POLICY
        };
        assert_eq!(g.admit(access(), l, request(&[MOVE]), 5), Ok(()));
        assert_eq!(
            g.admit(access(), live(&[resolved(FETCH)]), req, 6),
            Err(Forbidden)
        );
    }

    #[test]
    fn disjoint_or_invalid_policy_cannot_mutate_floor_clock_or_replay() {
        let mut g = guard();
        let rows = [resolved(FETCH)];
        let mut l = live(&rows);
        let req = request(&[FETCH]);
        let held = Policy {
            allow_move: false,
            allow_empty_folder: false,
            allow_hard_delete: false,
            ..POLICY
        };
        l.policy = held;
        assert_eq!(g.admit(access(), l, req, 1), Ok(()));
        let disjoint = Policy {
            max_items: 1,
            allow_fetch: false,
            ..POLICY
        };
        assert!(disjoint.intersect(1, None).is_ok());
        for invalid in [
            disjoint,
            Policy {
                tenant_id: 9,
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
                max_total_bytes: u64::MAX,
                ..POLICY
            },
            Policy {
                allow_fetch: false,
                ..held
            },
        ] {
            l.policy = invalid;
            assert_eq!(g.admit(access(), l, req, 100), Err(InvalidPolicy));
        }
        l.policy = Policy {
            max_items: 1,
            ..POLICY
        };
        for now in [-1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(g.admit(access(), l, req, now), Err(InvalidClock));
        }
        assert_eq!(g.last_now, 1);
        assert!(g.held_floor == Some(held));
        assert_eq!(g.receipts.len(), 1);
        l.policy = POLICY;
        assert_eq!(g.admit(access(), l, req, 2), Err(Replay));
    }

    #[test]
    fn replay_keys_are_independent_and_expire_only_on_success() {
        let mut g = guard();
        let rows = [resolved(FETCH)];
        let req = request(&[FETCH]);
        let mut l = live(&rows);
        assert_eq!(g.admit(access(), l, req, 0), Ok(()));
        assert_eq!(g.admit(access(), l, req, 1), Err(Replay));
        l.operation_sha256 = [0; 32];
        assert_eq!(g.admit(access(), l, req, 100), Err(InvalidOperation));
        assert_eq!(g.admit(access(), live(&rows), req, 1), Err(Replay));
        l.operation_sha256 = [2; 32];
        assert_eq!(g.admit(access(), l, req, 1), Ok(()));
        assert_eq!(g.admit(access(), live(&rows), req, REPLAY_SECONDS), Ok(()));
        assert_eq!(g.admit(access(), l, req, REPLAY_SECONDS), Err(Replay));
        assert_eq!(g.receipts.len(), 2);
    }

    #[test]
    fn full_cache_never_discards_a_live_key_to_make_room() {
        let mut g = guard();
        g.receipts.resize_with(MAX_RECEIPTS, || Receipt {
            key: CtOutput::<Sha256>::new([2; 32].into()),
            expires_at: REPLAY_SECONDS,
        });
        let rows = [resolved(FETCH)];
        let req = request(&[FETCH]);
        assert_eq!(g.admit(access(), live(&rows), req, 1), Err(Capacity));
        assert_eq!(g.admit(access(), live(&rows), req, REPLAY_SECONDS), Ok(()));
        assert_eq!(g.receipts.len(), 1);
    }
}
