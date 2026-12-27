//! Administrative admission of a complete, server-authorized FolderSync
//! snapshot. Serialize one guard per device generation with policy and device
//! changes. The host owns mailbox grants, provisioning, cursor checks and
//! encoding. Bound decoding separately and release only the checked snapshot.
//! Preserve stops and tightened limits across retries and recovery. If replay
//! history is lost, fence the binding for the full replay interval.
#![forbid(unsafe_code)]

use crate::eas_folder_sync_cap_guard::MAX_DISPLAY_NAME_BYTES;
pub use crate::eas_provision_wipe_ack_guard::Restrictions;
use crate::exchange_mobile_policy::State;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_http_wire::eas_folder_sync::{Folder, MAX_DEPTH, MAX_FOLDERS};
use setjoin_http_wire::eas_sync::RemoteWipe;
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashMap, VecDeque};

const ROOT: &str = "0";
const MAX_ID_BYTES: usize = 256;
const MAX_NAME_CHARS: usize = 256;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_RECEIPTS: usize = 4096;
pub const REPLAY_SECONDS: i64 = 60;
/// Bit n admits the corresponding MS-ASCMD folder Type n (1 through 19).
pub const ALL_TYPES: u32 = 0x000f_fffe;

/// Canonical devices.id and its enrollment generation, resolved by the host.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub device_id: i64,
    pub generation: Generation,
}

/// Committed evidence for one binding. Supply None for missing or stale state.
#[derive(Clone, Copy)]
pub struct Evidence {
    pub binding: Binding,
    pub state: Option<State>,
    pub remote_wipe: RemoteWipe,
    pub restrictions: Restrictions,
}

/// Only fixed denial codes are suitable for diagnostics.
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
    EmptyHierarchy,
    TooManyFolders,
    TooDeep,
    TooManyChildren,
    InvalidFolder,
    DuplicateServerId,
    MissingParent,
    Cycle,
    Replay,
    Capacity,
}

// Audit column of admin-identity's private PERM_CLASSES, including shared reads.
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

/// Rebuild from the two sealed principals on every attempt.
pub struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    direct: bool,
    domain_id: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Access<'a> {
    pub fn for_admin(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            domain_id: user.domain_id(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: admin.global_any(&crate::MAM_READ),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if !self.direct || self.domain_id != Some(tenant) || self.user.1 == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, tenant: i64) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        // The session generations must agree independently of the device epoch.
        let [read] = crate::MAM_READ;
        if self.admin != self.user
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("audit"))
            || self.permissions.len() > AUDIT.len()
            || !self.permissions.contains(read)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !AUDIT.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Inclusive ceilings. The synthetic root has depth zero and counts only
/// as a parent for fan-out. An empty snapshot needs explicit permission.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_depth: usize,
    pub max_folders: usize,
    pub max_fan_out: usize,
    pub max_display_name_bytes: usize,
    pub allowed_types: u32,
    pub allow_empty: bool,
}

impl Policy {
    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let allowed_types = self.allowed_types & live.allowed_types;
        if live.tenant_id != self.tenant_id
            || !(1..=MAX_DEPTH).contains(&live.max_depth)
            || !(1..=MAX_FOLDERS).contains(&live.max_folders)
            || !(1..=MAX_FOLDERS).contains(&live.max_fan_out)
            || !(1..=MAX_DISPLAY_NAME_BYTES).contains(&live.max_display_name_bytes)
            || live.allowed_types & !ALL_TYPES != 0
            || allowed_types == 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id: self.tenant_id,
            max_depth: self.max_depth.min(live.max_depth),
            max_folders: self.max_folders.min(live.max_folders),
            max_fan_out: self.max_fan_out.min(live.max_fan_out),
            max_display_name_bytes: self.max_display_name_bytes.min(live.max_display_name_bytes),
            allowed_types,
            allow_empty: self.allow_empty && live.allow_empty,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub evidence: Evidence,
    pub policy: Policy,
    /// All folders for this binding, including unchanged branches.
    pub inventory: &'a [Folder<'a>],
    /// Nonzero server-issued operation digest stable across retries.
    pub operation_sha256: [u8; 32],
}

struct Receipt {
    key: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct Guard {
    binding: Binding,
    closed: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    receipts: VecDeque<Receipt>,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.device_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            closed: None,
            held_floor: Policy {
                tenant_id: binding.tenant_id,
                max_depth: MAX_DEPTH,
                max_folders: MAX_FOLDERS,
                max_fan_out: MAX_FOLDERS,
                max_display_name_bytes: MAX_DISPLAY_NAME_BYTES,
                allowed_types: ALL_TYPES,
                allow_empty: true,
            },
            last_now: 0,
            receipts: VecDeque::new(),
        })
    }

    /// Feed terminal events even without a clock or principal. Success here
    /// grants no access. Later evidence may only raise the terminal priority.
    pub fn observe(&mut self, evidence: Evidence) -> Result<(), Denial> {
        if evidence.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        let wipe = evidence.remote_wipe != RemoteWipe::None
            || matches!(
                evidence.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            );
        let r = evidence.restrictions;
        for (reason, present) in [
            (Denial::WipePending, wipe),
            (Denial::LegalHold, r.legal_hold),
            (Denial::Immutable, r.immutable),
            (Denial::Locked, r.locked),
            (Denial::Compromised, r.compromised),
            (Denial::Revoked, evidence.state == Some(State::Revoked)),
            (Denial::Disabled, r.disabled),
        ] {
            if present || self.closed == Some(reason) {
                self.closed = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// A valid tightening survives inventory and replay denials. Only a
    /// complete admission advances the clock or changes replay history.
    pub fn admit(
        &mut self,
        access: Access<'_>,
        live: Live<'_>,
        request: Request,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live.evidence)?;
        access.authorize(self.binding.tenant_id)?;
        match live.evidence.state {
            Some(State::Allowed) => {}
            Some(State::Quarantined) => return Err(Denial::Quarantined),
            _ => return Err(Denial::DeviceNotAllowed),
        }
        let floor = self.held_floor.intersect(live.policy)?;
        if now < 0 || now < self.last_now || now > MAX_UNIX_SECONDS {
            return Err(Denial::InvalidClock);
        }
        let expires_at = now
            .checked_add(REPLAY_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        self.held_floor = floor;
        let key = CtOutput::<Sha256>::new(live.operation_sha256.into());
        if key == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidOperation);
        }
        floor.check_hierarchy(live.inventory)?;

        let mut replay = false;
        for receipt in &self.receipts {
            replay |= receipt.expires_at > now && receipt.key == key;
        }
        if replay {
            return Err(Denial::Replay);
        }
        // Fixed TTL and monotone admission keep expirations in FIFO order.
        // Reuse the first expired slot even if the queue is full.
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

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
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

fn valid_id(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len())
        && !id.contains(char::is_whitespace)
        && !id.contains(forbidden)
}

struct Node<'a> {
    parent: &'a str,
    children: usize,
    height: usize,
}

impl Policy {
    fn check_hierarchy(self, folders: &[Folder<'_>]) -> Result<(), Denial> {
        if folders.len() > self.max_folders {
            return Err(Denial::TooManyFolders);
        }
        if folders.is_empty() && !self.allow_empty {
            return Err(Denial::EmptyHierarchy);
        }
        let mut nodes = HashMap::new();
        nodes
            .try_reserve(folders.len())
            .map_err(|_| Denial::Capacity)?;
        for f in folders {
            let name = f.display_name;
            if f.server_id == ROOT
                || !valid_id(f.server_id)
                || !valid_id(f.parent_id)
                || name.is_empty()
                || name.len() > self.max_display_name_bytes
                || name.trim() != name
                || name.chars().count() > MAX_NAME_CHARS
                || name.contains(forbidden)
                || 1_u32
                    .checked_shl(u32::from(f.folder_type))
                    .is_none_or(|bit| self.allowed_types & bit == 0)
            {
                return Err(Denial::InvalidFolder);
            }
            let node = Node {
                parent: f.parent_id,
                children: 0,
                height: 1,
            };
            if nodes.insert(f.server_id, node).is_some() {
                return Err(Denial::DuplicateServerId);
            }
        }

        let mut roots = 0_usize;
        for f in folders {
            let children = if f.parent_id == ROOT {
                &mut roots
            } else {
                &mut nodes
                    .get_mut(f.parent_id)
                    .ok_or(Denial::MissingParent)?
                    .children
            };
            *children = children.checked_add(1).ok_or(Denial::TooManyChildren)?;
            if *children > self.max_fan_out {
                return Err(Denial::TooManyChildren);
            }
        }

        // Peel leaves, carrying the longest branch up to each parent. A
        // parent becomes eligible exactly once, when its last child leaves.
        // Any remaining component contains a cycle, even if disconnected.
        for f in folders {
            let mut id = f.server_id;
            while nodes.get(id).is_some_and(|node| node.children == 0) {
                let node = nodes.remove(id).ok_or(Denial::MissingParent)?;
                if node.height > self.max_depth {
                    return Err(Denial::TooDeep);
                }
                if node.parent == ROOT {
                    break;
                }
                id = node.parent;
                let parent = nodes.get_mut(id).ok_or(Denial::MissingParent)?;
                parent.children = parent.children.checked_sub(1).ok_or(Denial::Cycle)?;
                let height = node.height.checked_add(1).ok_or(Denial::TooDeep)?;
                parent.height = parent.height.max(height);
            }
        }
        if !nodes.is_empty() {
            return Err(Denial::Cycle);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::WipeLevel;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        device_id: 2,
        generation: Generation(3),
    };
    const REQUEST: Request = Request { binding: BINDING };
    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_depth: 3,
        max_folders: 5,
        max_fan_out: 2,
        max_display_name_bytes: 24,
        allowed_types: ALL_TYPES,
        allow_empty: true,
    };
    const A: Folder<'static> = folder("a", ROOT);
    const B: Folder<'static> = folder("b", "a");
    const C: Folder<'static> = folder("c", "b");

    const fn folder<'a>(server_id: &'a str, parent_id: &'a str) -> Folder<'a> {
        Folder {
            server_id,
            parent_id,
            display_name: "Mail",
            folder_type: 12,
        }
    }

    fn guard() -> Guard {
        Guard::new(BINDING).unwrap()
    }

    fn live() -> Live<'static> {
        Live {
            evidence: Evidence {
                binding: BINDING,
                state: Some(State::Allowed),
                remote_wipe: RemoteWipe::None,
                restrictions: Restrictions::default(),
            },
            policy: POLICY,
            inventory: &[A],
            operation_sha256: [1; 32],
        }
    }

    fn set(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|&v| v.to_owned()).collect()
    }

    fn access<'a>(classes: &'a BTreeSet<String>, permissions: &'a BTreeSet<String>) -> Access<'a> {
        let session = (ActorId::new(4).unwrap(), Generation(5));
        Access {
            user: session,
            admin: session,
            direct: true,
            domain_id: Some(1),
            admin_scope: Some(1),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(classes),
            permissions,
        }
    }

    fn admit(g: &mut Guard, live: Live<'_>, now: i64) -> Result<(), Denial> {
        g.admit(
            access(&set(&["audit"]), &set(&["mam.read"])),
            live,
            REQUEST,
            now,
        )
    }

    #[test]
    fn audit_permissions_match_the_canonical_sod_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let audit: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"audit\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(audit, AUDIT.iter().copied().collect());
    }

    #[test]
    fn direct_single_tenant_audit_session_is_independent_of_device_epoch() {
        let classes = set(&["audit"]);
        let permissions = set(AUDIT);
        let valid = || access(&classes, &permissions);
        assert_eq!(guard().admit(valid(), live(), REQUEST, 0), Ok(()));
        let (actor, generation) = valid().user;
        let zero = (actor, Generation(0));
        for denied in [
            Access {
                direct: false,
                ..valid()
            },
            Access {
                user: zero,
                admin: zero,
                ..valid()
            },
            Access {
                admin: (actor, BINDING.generation),
                ..valid()
            },
            Access {
                admin: (ActorId::new(6).unwrap(), generation),
                ..valid()
            },
            Access {
                domain_id: None,
                ..valid()
            },
            Access {
                domain_id: Some(2),
                ..valid()
            },
            Access {
                admin_scope: None,
                ..valid()
            },
            Access {
                admin_scope: Some(2),
                ..valid()
            },
            Access {
                unconfined: false,
                ..valid()
            },
            Access {
                roles: 0,
                ..valid()
            },
            Access {
                roles: 2,
                ..valid()
            },
            Access {
                global: true,
                ..valid()
            },
            Access {
                classes: None,
                ..valid()
            },
            access(&set(&[]), &permissions),
            access(&set(&["security"]), &permissions),
            access(&set(&["audit", "security"]), &permissions),
            access(&classes, &set(&["audit.read"])),
            access(&classes, &set(&["mam.read", "mam.write"])),
            access(&classes, &set(&["mam.read", "users.impersonate"])),
            access(&classes, &set(&["mam.read", "users.read.extra"])),
        ] {
            assert_eq!(denied.authorize(1), Err(Forbidden));
        }
    }

    #[test]
    fn both_bindings_precede_reading_or_changing_any_stop() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                device_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(Guard::new(binding), Err(BindingMismatch)));
        }
        let mut wipe = live();
        wipe.evidence.remote_wipe = RemoteWipe::Pending;
        let mut quarantined = live();
        quarantined.evidence.state = Some(State::Quarantined);
        for binding in [
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                device_id: 3,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Evidence {
                binding,
                ..wipe.evidence
            };
            let mut revoked = live().evidence;
            revoked.state = Some(State::Revoked);
            for expected in [Ok(()), Err(Revoked)] {
                for l in [quarantined, wipe] {
                    assert_eq!(
                        g.admit(
                            access(&set(&["audit"]), &set(&["mam.read"])),
                            l,
                            Request { binding },
                            0
                        ),
                        Err(BindingMismatch)
                    );
                }
                assert_eq!(g.observe(foreign), Err(BindingMismatch));
                assert_eq!(g.observe(live().evidence), expected);
                assert_eq!(g.observe(revoked), Err(Revoked));
            }
        }
    }

    #[test]
    fn terminal_priority_survives_missing_authority_clock_and_later_events() {
        let mut g = guard();
        let mut l = live();
        l.policy.max_depth = 0;
        for reason in [
            Disabled,
            Revoked,
            Compromised,
            Locked,
            Immutable,
            LegalHold,
            WipePending,
        ] {
            let r = &mut l.evidence.restrictions;
            match reason {
                Disabled => r.disabled = true,
                Revoked => l.evidence.state = Some(State::Revoked),
                Compromised => r.compromised = true,
                Locked => r.locked = true,
                Immutable => r.immutable = true,
                LegalHold => r.legal_hold = true,
                _ => l.evidence.remote_wipe = RemoteWipe::Pending,
            }
            assert_eq!(
                g.admit(access(&set(&[]), &set(&[])), l, REQUEST, i64::MAX),
                Err(reason)
            );
            assert_eq!(g.observe(live().evidence), Err(reason));
        }
        for state in [
            State::WipeRequested(None),
            State::WipeAcknowledged(WipeLevel::Account),
            State::WipeExecuted(WipeLevel::Device),
        ] {
            let evidence = Evidence {
                state: Some(state),
                ..live().evidence
            };
            assert_eq!(guard().observe(evidence), Err(WipePending));
        }
    }

    #[test]
    fn authorization_hides_reversible_state_policy_clock_and_inventory() {
        let mut g = guard();
        let floor = g.held_floor;
        let mut l = live();
        l.inventory = &[A, A];
        for (state, expected) in [
            (Some(State::Quarantined), Quarantined),
            (Some(State::Blocked), DeviceNotAllowed),
            (None, DeviceNotAllowed),
            (Some(State::Allowed), InvalidPolicy),
        ] {
            l.evidence.state = state;
            l.policy.max_depth = 0;
            assert_eq!(g.observe(l.evidence), Ok(()));
            assert_eq!(admit(&mut g, l, -1), Err(expected));
            for (depth, now) in [(0, -1), (1, -1), (1, 0)] {
                l.policy.max_depth = depth;
                assert_eq!(
                    g.admit(access(&set(&[]), &set(&[])), l, REQUEST, now),
                    Err(Forbidden)
                );
            }
        }
        assert!(g.held_floor == floor);
        assert_eq!(admit(&mut g, live(), 0), Ok(()));
    }

    #[test]
    fn longest_branch_count_and_fan_out_are_inclusive_and_order_independent() {
        let mut tree = [C, folder("d", "a"), B, A, folder("e", ROOT)];
        for _ in 0..tree.len() {
            assert_eq!(POLICY.check_hierarchy(&tree), Ok(()));
            assert_eq!(
                Policy {
                    max_depth: 2,
                    ..POLICY
                }
                .check_hierarchy(&tree),
                Err(TooDeep)
            );
            tree.rotate_left(1);
        }
        assert_eq!(POLICY.check_hierarchy(&[A; 6]), Err(TooManyFolders));
        assert_eq!(
            POLICY.check_hierarchy(&[A, folder("x", ROOT), folder("y", ROOT)]),
            Err(TooManyChildren)
        );
        assert_eq!(
            POLICY.check_hierarchy(&[A, B, folder("x", "a"), folder("y", "a")]),
            Err(TooManyChildren)
        );
        assert_eq!(POLICY.check_hierarchy(&[A, folder("A", "a")]), Ok(()));
    }

    #[test]
    fn wire_limits_hold_for_wide_and_deep_snapshots() {
        let ids: Vec<_> = (1..=MAX_FOLDERS).map(|n| n.to_string()).collect();
        let mut folders: Vec<_> = ids.iter().map(|id| folder(id, ROOT)).collect();
        let wire = guard().held_floor;
        assert_eq!(wire.check_hierarchy(&folders), Ok(()));
        for (child, parent) in folders.iter_mut().skip(1).zip(&ids) {
            child.parent_id = parent;
        }
        assert_eq!(wire.check_hierarchy(&folders), Err(TooDeep));
        folders.truncate(MAX_DEPTH);
        assert_eq!(wire.check_hierarchy(&folders), Ok(()));
    }

    #[test]
    fn duplicates_orphans_and_disconnected_cycles_fail_closed() {
        assert_eq!(
            POLICY.check_hierarchy(&[A, B, folder("b", ROOT)]),
            Err(DuplicateServerId)
        );
        assert_eq!(POLICY.check_hierarchy(&[A, C]), Err(MissingParent));
        assert_eq!(POLICY.check_hierarchy(&[folder("a", "a")]), Err(Cycle));
        let cycle = [A, folder("b", "c"), C, folder("d", "b")];
        assert_eq!(POLICY.check_hierarchy(&cycle), Err(Cycle));
    }

    #[test]
    fn ids_names_and_types_reject_ambiguous_or_overlong_fields() {
        for c in [
            '\0',
            '\u{000c}',
            '\u{001f}',
            '\u{007f}',
            '\u{0085}',
            '\u{009f}',
            '\u{00a0}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{200f}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let text = format!("a{c}b");
            for f in [
                folder(&text, ROOT),
                folder("x", &text),
                Folder {
                    display_name: &text,
                    ..A
                },
            ] {
                assert_eq!(POLICY.check_hierarchy(&[f]), Err(InvalidFolder));
            }
        }
        for id in ["", ROOT, "a b", &"a".repeat(MAX_ID_BYTES + 1)] {
            assert_eq!(
                POLICY.check_hierarchy(&[folder(id, ROOT)]),
                Err(InvalidFolder)
            );
        }
        let wire = guard().held_floor;
        for name in ["", " a", "a ", &"a".repeat(MAX_NAME_CHARS + 1)] {
            assert_eq!(
                wire.check_hierarchy(&[Folder {
                    display_name: name,
                    ..A
                }]),
                Err(InvalidFolder)
            );
        }
        for folder_type in [0, 20, 32, u8::MAX] {
            assert_eq!(
                wire.check_hierarchy(&[Folder { folder_type, ..A }]),
                Err(InvalidFolder)
            );
        }
        let valid = Folder {
            display_name: "收件 箱",
            folder_type: 19,
            ..A
        };
        assert_eq!(POLICY.check_hierarchy(&[valid]), Ok(()));
    }

    #[test]
    fn stale_policy_cannot_undo_any_tightening_even_after_denied_inventory() {
        let mut g = guard();
        let tight = Policy {
            max_depth: 2,
            max_folders: 3,
            max_fan_out: 1,
            max_display_name_bytes: 4,
            allowed_types: 1 << 12,
            allow_empty: false,
            ..POLICY
        };
        let mut l = live();
        l.policy = tight;
        l.inventory = &[C, A, B];
        assert_eq!(admit(&mut g, l, 50), Err(TooDeep));
        assert_eq!(g.last_now, 0);
        let cases: &[(&[Folder<'_>], Denial)] = &[
            (&[A, B, C], TooDeep),
            (&[A, B, C, A], TooManyFolders),
            (&[A, folder("x", ROOT)], TooManyChildren),
            (
                &[Folder {
                    display_name: "Inbox",
                    ..A
                }],
                InvalidFolder,
            ),
            (
                &[Folder {
                    folder_type: 1,
                    ..A
                }],
                InvalidFolder,
            ),
            (&[], EmptyHierarchy),
        ];
        for &(inventory, reason) in cases {
            assert_eq!(
                admit(
                    &mut g,
                    Live {
                        inventory,
                        ..live()
                    },
                    10
                ),
                Err(reason)
            );
            assert!(g.held_floor == tight);
        }
        assert_eq!(
            admit(
                &mut g,
                Live {
                    inventory: &[B, A],
                    ..live()
                },
                0
            ),
            Ok(())
        );
    }

    #[test]
    fn disjoint_or_malformed_policy_and_bad_clock_preserve_floor_time_and_receipts() {
        let mut g = guard();
        let mut l = live();
        l.policy.allowed_types = (1 << 12) | (1 << 1);
        assert_eq!(admit(&mut g, l, 5), Ok(()));
        l.policy.allowed_types = (1 << 12) | (1 << 2);
        l.operation_sha256 = [2; 32];
        assert_eq!(admit(&mut g, l, 6), Ok(()));
        let held = g.held_floor;
        assert_eq!(held.allowed_types, 1 << 12);
        let tight = Policy {
            max_folders: 1,
            ..POLICY
        };
        for policy in [
            Policy {
                allowed_types: (1 << 1) | (1 << 2),
                ..tight
            },
            Policy {
                allowed_types: 0,
                ..tight
            },
            Policy {
                allowed_types: ALL_TYPES | 1,
                ..tight
            },
            Policy {
                allowed_types: u32::MAX,
                ..tight
            },
            Policy {
                tenant_id: 2,
                ..tight
            },
            Policy {
                max_folders: 0,
                ..tight
            },
            Policy {
                max_folders: usize::MAX,
                ..tight
            },
            Policy {
                max_depth: 0,
                ..tight
            },
            Policy {
                max_depth: MAX_DEPTH + 1,
                ..tight
            },
            Policy {
                max_fan_out: 0,
                ..tight
            },
            Policy {
                max_fan_out: MAX_FOLDERS + 1,
                ..tight
            },
            Policy {
                max_display_name_bytes: 0,
                ..tight
            },
            Policy {
                max_display_name_bytes: MAX_DISPLAY_NAME_BYTES + 1,
                ..tight
            },
        ] {
            assert_eq!(admit(&mut g, Live { policy, ..l }, 100), Err(InvalidPolicy));
        }
        for now in [-1, 5, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                admit(&mut g, Live { policy: tight, ..l }, now),
                Err(InvalidClock)
            );
        }
        assert!(g.held_floor == held);
        assert_eq!(g.last_now, 6);
        assert_eq!(g.receipts.len(), 2);
        assert_eq!(admit(&mut g, live(), 6), Err(Replay));
        assert_eq!(admit(&mut g, l, 6), Err(Replay));
    }

    #[test]
    fn replay_keys_expire_independently_and_failed_attempts_never_evict() {
        let mut g = guard();
        let other = Live {
            operation_sha256: [2; 32],
            ..live()
        };
        assert_eq!(admit(&mut g, live(), 0), Ok(()));
        assert_eq!(admit(&mut g, other, 1), Ok(()));
        assert_eq!(
            admit(
                &mut g,
                Live {
                    operation_sha256: [0; 32],
                    ..live()
                },
                100
            ),
            Err(InvalidOperation)
        );
        assert_eq!(admit(&mut g, other, REPLAY_SECONDS), Err(Replay));
        assert_eq!(admit(&mut g, live(), 2), Err(Replay));
        assert_eq!(admit(&mut g, live(), REPLAY_SECONDS), Ok(()));
        assert_eq!(admit(&mut g, other, REPLAY_SECONDS + 1), Ok(()));
        assert_eq!(g.receipts.len(), 2);
    }

    #[test]
    fn full_replay_queue_reuses_expired_slots_only() {
        let mut g = guard();
        let key = CtOutput::<Sha256>::new([2; 32].into());
        g.receipts.resize_with(MAX_RECEIPTS, || Receipt {
            key: key.clone(),
            expires_at: REPLAY_SECONDS,
        });
        assert_eq!(admit(&mut g, live(), 0), Err(Capacity));
        assert_eq!(admit(&mut g, live(), REPLAY_SECONDS), Ok(()));
        assert_eq!(g.receipts.len(), 1);
    }
}
