//! One-shot compliance preflight for an audited PST or EML export. Retain one
//! guard per server-issued binding and share one slot pool across all cases in
//! a tenant. Serialize admission with the job and tenant locks. Persist fences,
//! the encryption floor and consumption even across retries and restarts.
//!
//! The caller owns route authorization (mail.export), case/search membership,
//! the committed audit and storage attestations. Supply fresh server evidence,
//! stop delivery on a fence or lease expiry and release only after I/O stops.
//! This module performs no I/O. Only aggregate receipts and denials are loggable.
#![forbid(unsafe_code)]

use crate::discovery_scope_cap::{Location, MAX_MAILBOXES};
use crate::ediscovery_bundle_verify::{
    BundleManifest, BundleScope, Format, MAX_CHUNKS, MAX_CHUNK_BYTES,
};
use crate::ediscovery_export_cap_guard::MAX_TTL_SECONDS;
use crate::ediscovery_export_manifest::{
    ExportObject, MAX_EXPORT_BYTES, MAX_ITEMS, MAX_ITEM_BYTES,
};
use crate::ediscovery_hold::HoldManager;
use crate::export_throttle_plan::MAX_JOBS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashSet};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_LABEL_BYTES: usize = 256;
const WRITE: &str = "compliance.write";

// Exact security column of admin-identity's private roles::PERM_CLASSES.
// The catalog parity test covers shared reads and exclusive grants.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    WRITE,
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub case_id: i64,
    pub export_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_items: usize,
    pub max_bytes: u64,
    pub max_concurrent: usize,
    pub slot_seconds: i64,
}

impl Policy {
    pub const MAX: Self = Self {
        max_items: MAX_ITEMS,
        max_bytes: MAX_EXPORT_BYTES,
        max_concurrent: MAX_JOBS,
        slot_seconds: MAX_TTL_SECONDS,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_items).contains(&self.max_items)
            || !(1..=ceiling.max_bytes).contains(&self.max_bytes)
            || !(1..=ceiling.max_concurrent).contains(&self.max_concurrent)
            || !(1..=ceiling.slot_seconds).contains(&self.slot_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Independently authenticated audit record. The final BundleManifest digest
/// covers the format, tenant, case, source inventory and ordered delivered bytes.
#[derive(Clone, Copy)]
pub struct Audit {
    pub binding: Binding,
    pub actor_id: ActorId,
    pub format: Format,
    pub manifest_digest: Digest,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    /// Includes confirmed credential cloning or wipe.
    Revoked,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    /// An export prohibition, distinct from preservation of collected items.
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub replayed: bool,
    pub policy: Option<Policy>,
    /// Valid policy requires encrypted storage for preserved evidence.
    pub held: bool,
    pub encrypted_at_rest: bool,
    pub audit: Option<Audit>,
    pub granted_mailboxes: Option<&'a [Location]>,
    pub holds: Option<&'a HoldManager>,
}

#[derive(Clone, Copy)]
pub struct Export<'a> {
    pub binding: Binding,
    pub label: &'a str,
    pub manifest: &'a BundleManifest,
    pub objects: &'a [ExportObject<'a>],
    pub chunks: &'a [&'a [u8]],
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Admission {
    pub items: usize,
    pub logical_bytes: u64,
    pub bundle_bytes: u64,
    pub expires_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Replay,
    Quarantined,
    InvalidTime,
    InvalidPolicy,
    Forbidden,
    EncryptionRequired,
    InvalidLabel,
    AuditMismatch,
    InvalidBundle,
    ItemLimit,
    ByteLimit,
    ConcurrentLimit,
    AllocationFailed,
}

struct Authority<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Authority<'_> {
    fn require_direct_user(
        self,
        binding: Binding,
        actor: ActorId,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        let expected = "security";
        if !self.direct
            || self.user != self.admin
            || self.user != (actor, binding.generation)
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        // eDiscovery is organization-wide even for a matching domain. Another
        // unconfined role cannot broaden an OU-limited compliance grant.
        if self.admin_scope.is_some() || !global_any(&[WRITE]) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Slot {
    binding: Binding,
    expires_at: i64,
}

/// Only active leases consume capacity. No terminal records accumulate here.
pub struct TenantSlots {
    tenant_id: i64,
    ceiling: Policy,
    slots: Vec<Slot>,
    last_now: i64,
}

impl TenantSlots {
    pub fn new(tenant_id: i64, ceiling: Policy) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            tenant_id,
            ceiling,
            slots: Vec::new(),
            last_now: 0,
        })
    }

    // Admission holds exclusive access through verification and insertion.
    // Ignore expired leases here and reclaim their storage on successful use.
    fn check_capacity(&self, binding: Binding, limit: usize, now: i64) -> Result<(), Denial> {
        let active = self.slots.iter().filter(|s| s.expires_at > now);
        if active.clone().any(|s| s.binding == binding) {
            return Err(Denial::Replay);
        }
        if active.count() >= limit {
            return Err(Denial::ConcurrentLimit);
        }
        Ok(())
    }

    fn reserve(&mut self, slot: Slot, now: i64) -> Result<(), Denial> {
        self.slots.retain(|s| s.expires_at > now);
        self.last_now = now;
        self.slots
            .try_reserve(1)
            .map_err(|_| Denial::AllocationFailed)?;
        self.slots.push(slot);
        Ok(())
    }
}

pub struct ExportCapGuard {
    binding: Binding,
    actor: ActorId,
    terminal: Option<Denial>,
    held_floor: bool,
    last_now: i64,
    consumed: bool,
    lease: Option<i64>,
}

impl ExportCapGuard {
    /// Restore the durable encryption floor and replay terminal evidence with
    /// observe before use. Never reuse a consumed binding.
    pub fn new(binding: Binding, actor: ActorId, held_floor: bool) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.case_id <= 0
            || binding.export_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            actor,
            terminal: None,
            held_floor,
            last_now: 0,
            consumed: false,
            lease: None,
        })
    }

    pub fn held_floor(&self) -> bool {
        self.held_floor
    }

    /// Clockless and independent of admission. Matching observations can only
    /// strengthen the terminal reason. Quarantine is transient.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.state == State::Revoked, Denial::Revoked),
            (live.replayed, Denial::Replay),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Supply UTC Unix seconds and sealed principals from the same session.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        export: Export<'_>,
        slots: &mut TenantSlots,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.admit_with(live, export, slots, now, |binding, actor| {
            Authority {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(binding, actor, |keys| admin.global_any(keys))
        })
    }

    fn admit_with(
        &mut self,
        live: Live<'_>,
        export: Export<'_>,
        slots: &mut TenantSlots,
        now: i64,
        authorize: impl FnOnce(Binding, ActorId) -> Result<(), Denial>,
    ) -> Result<Admission, Denial> {
        // A stale proposal cannot hide matching evidence or learn another
        // binding's terminal reason.
        let matches = export.binding == self.binding && slots.tenant_id == self.binding.tenant_id;
        let observed = self.observe(live);
        if !matches {
            return Err(Denial::BindingMismatch);
        }
        observed?;
        // A clean observation during delivery is fine. A second admission
        // attempt with the same binding is terminal, even after completion.
        if self.consumed {
            self.terminal = Some(Denial::Replay);
            return Err(Denial::Replay);
        }
        if now < 0 || now < self.last_now || now < slots.last_now || now > MAX_UNIX_SECONDS {
            return Err(Denial::InvalidTime);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(slots.ceiling)?;
        let expires_at = now
            .checked_add(policy.slot_seconds)
            .filter(|&end| end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        authorize(self.binding, self.actor)?;
        // Preserve a valid floor even on a refused plaintext attempt.
        if live.held {
            self.held_floor = true;
            self.last_now = now;
        }
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        export.preflight(live, self.actor, policy)?;
        if self.held_floor && !live.encrypted_at_rest {
            return Err(Denial::EncryptionRequired);
        }
        if let Err(reason) = slots.check_capacity(self.binding, policy.max_concurrent, now) {
            // A refused retry must not move the clock for other jobs.
            self.last_now = now;
            if reason == Denial::Replay {
                self.terminal = Some(reason);
            }
            return Err(reason);
        }
        // Recompute the presented digest. Only preflight's constant-time
        // comparison ever receives the independently authenticated audit pin.
        let summary = export
            .manifest
            .verify(
                export.manifest.scope,
                export.manifest.digest,
                live.holds.ok_or(Denial::InvalidBundle)?,
                export.objects,
                export.chunks,
            )
            .map_err(|_| Denial::InvalidBundle)?;
        slots.reserve(
            Slot {
                binding: self.binding,
                expires_at,
            },
            now,
        )?;
        self.last_now = now;
        self.lease = Some(expires_at);
        self.consumed = true;
        Ok(Admission {
            items: summary.inventory.item_count,
            logical_bytes: summary.inventory.logical_bytes,
            bundle_bytes: summary.bundle_bytes,
            expires_at,
        })
    }

    /// Release only this admission, never a replacement after expiry.
    /// Consumption and terminal reasons survive completion.
    pub fn finish(&mut self, slots: &mut TenantSlots) -> Result<(), Denial> {
        if slots.tenant_id != self.binding.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        if let Some(end) = self.lease.take() {
            slots
                .slots
                .retain(|s| s.binding != self.binding || s.expires_at != end);
        }
        Ok(())
    }
}

fn pin(digest: Digest) -> CtOutput<Sha256> {
    CtOutput::new(digest.0.into())
}

impl Export<'_> {
    fn preflight(self, live: Live<'_>, actor: ActorId, policy: Policy) -> Result<(), Denial> {
        if self.label.len() > MAX_LABEL_BYTES
            || self.label.trim().is_empty()
            || self.label.chars().any(forbidden_char)
        {
            return Err(Denial::InvalidLabel);
        }
        let audit = live.audit.ok_or(Denial::AuditMismatch)?;
        let scope = BundleScope {
            tenant_id: self.binding.tenant_id,
            case_id: self.binding.case_id,
            format: audit.format,
        };
        if audit.binding != self.binding || audit.actor_id != actor || self.manifest.scope != scope
        {
            return Err(Denial::AuditMismatch);
        }
        let expected = pin(audit.manifest_digest);
        if (expected == pin(Digest([0; 32]))) | (expected != pin(self.manifest.digest)) {
            return Err(Denial::AuditMismatch);
        }

        let entries = &self.manifest.export.entries;
        if !(1..=policy.max_items).contains(&entries.len()) {
            return Err(Denial::ItemLimit);
        }
        // Charge every source before deduplication and the complete delivered
        // container independently, before hold lookups or content hashing.
        let logical = entries.iter().try_fold(0u64, |total, row| {
            if row.binding.scope.case_id != scope.case_id {
                return Err(Denial::BindingMismatch);
            }
            let size = row.content.byte_count;
            total
                .checked_add(size)
                .filter(|&n| size <= MAX_ITEM_BYTES && n <= policy.max_bytes)
                .ok_or(Denial::ByteLimit)
        })?;
        if logical == 0 || !(1..=MAX_CHUNKS).contains(&self.chunks.len()) {
            return Err(Denial::ByteLimit);
        }
        self.chunks.iter().try_fold(0u64, |total, chunk| {
            let size = u64::try_from(chunk.len()).map_err(|_| Denial::ByteLimit)?;
            total
                .checked_add(size)
                .filter(|&n| (1..=MAX_CHUNK_BYTES).contains(&size) && n <= policy.max_bytes)
                .ok_or(Denial::ByteLimit)
        })?;

        let grants = live.granted_mailboxes.ok_or(Denial::Forbidden)?;
        if !(1..=MAX_MAILBOXES).contains(&grants.len()) {
            return Err(Denial::Forbidden);
        }
        let mut allowed = HashSet::new();
        allowed
            .try_reserve(grants.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for grant in grants {
            if grant.tenant_id != scope.tenant_id
                || grant.mailbox_id <= 0
                || !allowed.insert(grant.mailbox_id)
            {
                return Err(Denial::Forbidden);
            }
        }
        if entries
            .iter()
            .any(|e| !allowed.contains(&e.binding.scope.mailbox_id))
        {
            return Err(Denial::Forbidden);
        }

        Ok(())
    }
}

fn forbidden_char(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061c}'
                | '\u{06dd}'
                | '\u{070f}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08e2}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}'
                | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custodian_bundle::HoldSnapshot;
    use crate::ediscovery_export_manifest::ExportItem;
    use crate::ediscovery_hold::{HoldBinding, HoldScope};
    use Denial::*;

    const KEY: Binding = Binding {
        tenant_id: 7,
        case_id: 9_007_199_254_740_993,
        export_id: 123456789,
        generation: Generation(3),
    };
    const LIMITS: Policy = Policy {
        max_items: 2,
        max_bytes: 6,
        max_concurrent: 2,
        slot_seconds: 15,
    };
    const GRANT: Location = Location {
        tenant_id: KEY.tenant_id,
        mailbox_id: 8,
    };
    const CHUNKS: &[&[u8]] = &[b"abc"];

    fn actor() -> ActorId {
        ActorId::new(987654321).unwrap()
    }

    fn guard(key: Binding) -> ExportCapGuard {
        ExportCapGuard::new(key, actor(), false).unwrap()
    }

    fn pool() -> TenantSlots {
        TenantSlots::new(KEY.tenant_id, LIMITS).unwrap()
    }

    struct Fixture {
        key: Binding,
        holds: HoldManager,
        manifest: BundleManifest,
        objects: [ExportObject<'static>; 1],
        chunks: &'static [&'static [u8]],
    }

    impl Fixture {
        fn new(key: Binding, format: Format) -> Self {
            let scope = BundleScope {
                tenant_id: key.tenant_id,
                case_id: key.case_id,
                format,
            };
            let binding = HoldBinding {
                hold_id: 55,
                scope: HoldScope {
                    case_id: key.case_id,
                    custodian_id: 3,
                    mailbox_id: GRANT.mailbox_id,
                    search_id: Some(15),
                },
                placed_at_unix_seconds: 0,
            };
            let mut holds = HoldManager::default();
            holds.place(binding).unwrap();
            let item = ExportItem {
                binding,
                snapshot: HoldSnapshot {
                    case_id: key.case_id,
                    custodian_id: 3,
                    hold_epoch: 1,
                    max_indexable_bytes: 64,
                },
                item_id: 1,
                bytes: b"abc",
            };
            let chunks: &'static [&'static [u8]] = match format {
                Format::Pst => &[b"abcdef"],
                Format::Eml => CHUNKS,
            };
            let items = [item, ExportItem { item_id: 2, ..item }];
            let manifest = BundleManifest::build(scope, &holds, &items, &[], chunks).unwrap();
            let objects = [ExportObject {
                sha256: manifest.export.entries[0].content.sha256,
                bytes: item.bytes,
            }];
            Self {
                key,
                holds,
                manifest,
                objects,
                chunks,
            }
        }

        fn live(&self) -> Live<'_> {
            Live {
                binding: self.key,
                state: State::Active,
                legal_hold: false,
                immutable: false,
                locked: false,
                replayed: false,
                policy: Some(LIMITS),
                held: false,
                encrypted_at_rest: false,
                audit: Some(Audit {
                    binding: self.key,
                    actor_id: actor(),
                    format: self.manifest.scope.format,
                    manifest_digest: self.manifest.digest,
                }),
                granted_mailboxes: Some(&[GRANT]),
                holds: Some(&self.holds),
            }
        }

        fn export(&self) -> Export<'_> {
            Export {
                binding: self.key,
                label: "Subject private-query",
                manifest: &self.manifest,
                objects: &self.objects,
                chunks: self.chunks,
            }
        }

        fn admit(
            &self,
            guard: &mut ExportCapGuard,
            slots: &mut TenantSlots,
            now: i64,
        ) -> Result<Admission, Denial> {
            guard.admit_with(self.live(), self.export(), slots, now, allow)
        }
    }

    fn allow(_: Binding, _: ActorId) -> Result<(), Denial> {
        Ok(())
    }

    fn check(live: Live<'_>, export: Export<'_>) -> Result<Admission, Denial> {
        guard(KEY).admit_with(live, export, &mut pool(), 0, allow)
    }

    #[test]
    fn security_permissions_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn only_a_direct_same_tenant_security_writer_with_a_global_grant_qualifies() {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["compliance.read".into(), WRITE.into()]);
        let valid = || Authority {
            user: (actor(), KEY.generation),
            admin: (actor(), KEY.generation),
            domain: Some(KEY.tenant_id),
            direct: true,
            roles: 2,
            unconfined: true,
            admin_scope: None,
            classes: Some(&classes),
            permissions: &permissions,
        };
        let other = ActorId::new(1).unwrap();
        assert_eq!(
            valid().require_direct_user(KEY, actor(), |p| p == ["compliance.write"]),
            Ok(())
        );
        assert_eq!(
            valid().require_direct_user(KEY, actor(), |p| p.contains(&"users.read")),
            Err(Forbidden)
        );
        assert_eq!(
            valid().require_direct_user(KEY, other, |_| true),
            Err(Forbidden)
        );
        for invalid in [
            Authority {
                domain: None,
                ..valid()
            },
            Authority {
                domain: Some(9),
                ..valid()
            },
            Authority {
                direct: false,
                ..valid()
            },
            Authority {
                admin: (other, KEY.generation),
                ..valid()
            },
            Authority {
                admin: (actor(), Generation(0)),
                ..valid()
            },
            Authority {
                user: (actor(), Generation(4)),
                admin: (actor(), Generation(4)),
                ..valid()
            },
            Authority {
                admin_scope: Some(9),
                ..valid()
            },
            Authority {
                admin_scope: Some(KEY.tenant_id),
                ..valid()
            },
            Authority {
                unconfined: false,
                ..valid()
            },
            Authority {
                roles: 0,
                ..valid()
            },
            Authority {
                classes: None,
                ..valid()
            },
            Authority {
                classes: Some(&BTreeSet::new()),
                ..valid()
            },
            Authority {
                classes: Some(&BTreeSet::from(["security.extra".into()])),
                ..valid()
            },
            Authority {
                classes: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..valid()
            },
            Authority {
                permissions: &BTreeSet::from(["compliance.read".into()]),
                ..valid()
            },
        ] {
            assert_eq!(
                invalid.require_direct_user(KEY, actor(), |_| panic!("ineligible grant lookup")),
                Err(Forbidden)
            );
        }
        for extra in [
            "users.impersonate",
            "compliance.write.extra",
            "audit.export",
            "mail.export",
            "users.create",
            "*",
        ] {
            let grants = BTreeSet::from([WRITE.into(), extra.into()]);
            let invalid = Authority {
                permissions: &grants,
                ..valid()
            };
            assert_eq!(
                invalid.require_direct_user(KEY, actor(), |_| true),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn binding_precedes_latches_and_stale_requests_cannot_hide_matching_evidence() {
        let f = Fixture::new(KEY, Format::Pst);
        for binding in [
            Binding {
                tenant_id: 0,
                ..KEY
            },
            Binding { case_id: -1, ..KEY },
            Binding {
                export_id: 0,
                ..KEY
            },
            Binding {
                generation: Generation(0),
                ..KEY
            },
        ] {
            assert_eq!(
                ExportCapGuard::new(binding, actor(), false).err(),
                Some(BindingMismatch)
            );
        }
        assert_eq!(TenantSlots::new(0, LIMITS).err(), Some(BindingMismatch));
        for binding in [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding {
                case_id: KEY.case_id - 1,
                ..KEY
            },
            Binding {
                export_id: 1,
                ..KEY
            },
            Binding {
                generation: Generation(4),
                ..KEY
            },
        ] {
            let mut g = guard(KEY);
            let foreign = Live {
                binding,
                legal_hold: true,
                ..f.live()
            };
            assert_eq!(g.observe(foreign), Err(BindingMismatch));
            assert_eq!(g.observe(f.live()), Ok(()));
            let stale = Export {
                binding,
                ..f.export()
            };
            let revoked = Live {
                state: State::Revoked,
                ..f.live()
            };
            assert_eq!(
                g.admit_with(revoked, stale, &mut pool(), -1, allow),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(foreign), Err(BindingMismatch));
            assert_eq!(g.observe(f.live()), Err(Revoked));
            assert_eq!(
                g.admit_with(f.live(), stale, &mut pool(), 0, allow),
                Err(BindingMismatch)
            );
        }
    }

    #[test]
    fn clockless_fences_precede_auth_policy_time_and_quarantine_and_only_strengthen() {
        let f = Fixture::new(KEY, Format::Pst);
        let mut g = guard(KEY);
        let mut live = Live {
            replayed: true,
            held: true,
            policy: None,
            ..f.live()
        };
        for denial in [Replay, Revoked, Locked, Immutable, LegalHold] {
            match denial {
                Revoked => live.state = State::Revoked,
                Locked => live.locked = true,
                Immutable => live.immutable = true,
                LegalHold => live.legal_hold = true,
                _ => {}
            }
            for evidence in [
                live,
                Live {
                    state: State::Quarantined,
                    ..f.live()
                },
            ] {
                assert_eq!(
                    g.admit_with(evidence, f.export(), &mut pool(), i64::MAX, |_, _| panic!(
                        "auth before fence"
                    )),
                    Err(denial)
                );
            }
            assert_eq!(g.observe(f.live()), Err(denial));
            assert_eq!((g.last_now, g.held_floor()), (0, false));
        }
        assert_eq!(guard(KEY).observe(live), Err(LegalHold));
        let mut g = guard(KEY);
        let quarantine = Live {
            state: State::Quarantined,
            ..f.live()
        };
        assert_eq!(
            g.admit_with(quarantine, f.export(), &mut pool(), 0, allow),
            Err(Quarantined)
        );
        assert!(f.admit(&mut g, &mut pool(), 0).is_ok());
    }

    #[test]
    fn invalid_policy_and_clocks_cannot_poison_the_floor_or_reap_leases() {
        let f = Fixture::new(KEY, Format::Pst);
        let mut g = guard(KEY);
        let mut slots = pool();
        let held = Live {
            held: true,
            ..f.live()
        };
        let other = Fixture::new(
            Binding {
                export_id: 1,
                ..KEY
            },
            Format::Eml,
        );
        assert!(other.admit(&mut guard(other.key), &mut slots, 0).is_ok());
        for max in [LIMITS, Policy::MAX] {
            for invalid in [
                Policy {
                    max_items: 0,
                    ..max
                },
                Policy {
                    max_items: max.max_items + 1,
                    ..max
                },
                Policy {
                    max_bytes: 0,
                    ..max
                },
                Policy {
                    max_bytes: max.max_bytes + 1,
                    ..max
                },
                Policy {
                    max_concurrent: 0,
                    ..max
                },
                Policy {
                    max_concurrent: max.max_concurrent + 1,
                    ..max
                },
                Policy {
                    slot_seconds: 0,
                    ..max
                },
                Policy {
                    slot_seconds: max.slot_seconds + 1,
                    ..max
                },
            ] {
                if max.max_items == MAX_ITEMS {
                    assert_eq!(TenantSlots::new(7, invalid).err(), Some(InvalidPolicy));
                }
                let bad = Live {
                    policy: Some(invalid),
                    ..held
                };
                assert_eq!(
                    g.admit_with(bad, f.export(), &mut slots, 100, allow),
                    Err(InvalidPolicy)
                );
            }
        }
        let missing = Live {
            policy: None,
            ..held
        };
        assert_eq!(
            g.admit_with(missing, f.export(), &mut slots, 100, allow),
            Err(InvalidPolicy)
        );
        for now in [
            i64::MIN,
            -1,
            MAX_UNIX_SECONDS - LIMITS.slot_seconds + 1,
            i64::MAX,
        ] {
            assert_eq!(
                g.admit_with(held, f.export(), &mut slots, now, |_, _| panic!("clock")),
                Err(InvalidTime)
            );
        }
        assert_eq!(
            g.admit_with(held, f.export(), &mut slots, 100, |_, _| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(
            (
                g.last_now,
                g.held_floor(),
                slots.last_now,
                slots.slots.len()
            ),
            (0, false, 0, 1)
        );
        assert!(f.admit(&mut g, &mut slots, 0).is_ok());
    }

    #[test]
    fn quarantine_preserves_the_held_storage_floor_without_consuming_a_slot() {
        let f = Fixture::new(KEY, Format::Eml);
        let mut g = guard(KEY);
        let mut slots = pool();
        let held = Live {
            state: State::Quarantined,
            held: true,
            ..f.live()
        };
        assert_eq!(
            g.admit_with(held, f.export(), &mut slots, 2, allow),
            Err(Quarantined)
        );
        assert_eq!(f.admit(&mut g, &mut slots, 1), Err(InvalidTime));
        assert_eq!(f.admit(&mut g, &mut slots, 3), Err(EncryptionRequired));
        assert!(slots.slots.is_empty());
        let encrypted = Live {
            encrypted_at_rest: true,
            ..f.live()
        };
        assert!(g
            .admit_with(encrypted, f.export(), &mut slots, 3, allow)
            .is_ok());
    }

    #[test]
    fn rejected_export_label_cannot_discard_the_held_storage_floor() {
        let f = Fixture::new(KEY, Format::Eml);
        let mut g = guard(KEY);
        let mut slots = pool();
        let held = Live {
            held: true,
            ..f.live()
        };
        let invalid = Export {
            label: "",
            ..f.export()
        };
        assert_eq!(
            g.admit_with(held, invalid, &mut slots, 2, allow),
            Err(InvalidLabel)
        );
        assert_eq!(f.admit(&mut g, &mut slots, 3), Err(EncryptionRequired));
        assert!(slots.slots.is_empty());
    }

    #[test]
    fn held_storage_floor_survives_downgrade_and_restart() {
        let f = Fixture::new(KEY, Format::Eml);
        let mut g = guard(KEY);
        let mut slots = pool();
        let held = Live {
            held: true,
            ..f.live()
        };
        assert_eq!(
            g.admit_with(held, f.export(), &mut slots, 2, allow),
            Err(EncryptionRequired)
        );
        assert!(g.held_floor());
        assert_eq!(f.admit(&mut g, &mut slots, 1), Err(InvalidTime));
        assert_eq!(f.admit(&mut g, &mut slots, 3), Err(EncryptionRequired));
        let mut restored = ExportCapGuard::new(KEY, actor(), g.held_floor()).unwrap();
        assert_eq!(
            f.admit(&mut restored, &mut slots, 4),
            Err(EncryptionRequired)
        );
        assert!(slots.slots.is_empty());
        let encrypted = Live {
            encrypted_at_rest: true,
            ..f.live()
        };
        assert!(restored
            .admit_with(encrypted, f.export(), &mut slots, 4, allow)
            .is_ok());
    }

    #[test]
    fn inclusive_limits_charge_duplicates_and_archive_overhead_and_log_only_counts() {
        for (format, bundle_bytes) in [(Format::Pst, 6), (Format::Eml, 3)] {
            let f = Fixture::new(KEY, format);
            let admission = check(f.live(), f.export()).unwrap();
            assert_eq!(
                admission,
                Admission {
                    items: 2,
                    logical_bytes: 6,
                    bundle_bytes,
                    expires_at: 15
                }
            );
            assert_eq!(
                format!("{admission:?}"),
                format!("Admission {{ items: 2, logical_bytes: 6, bundle_bytes: {bundle_bytes}, expires_at: 15 }}")
            );
            for (policy, error) in [
                (
                    Policy {
                        max_items: 1,
                        ..LIMITS
                    },
                    ItemLimit,
                ),
                (
                    Policy {
                        max_bytes: 5,
                        ..LIMITS
                    },
                    ByteLimit,
                ),
            ] {
                assert_eq!(
                    check(
                        Live {
                            policy: Some(policy),
                            ..f.live()
                        },
                        f.export()
                    ),
                    Err(error)
                );
            }
            let oversized = Export {
                chunks: &[b"abcdef", b"x"],
                ..f.export()
            };
            assert_eq!(check(f.live(), oversized), Err(ByteLimit));
            let mut manifest = f.manifest.clone();
            manifest.export.entries[1].content.byte_count = u64::MAX;
            assert_eq!(
                check(
                    f.live(),
                    Export {
                        manifest: &manifest,
                        ..f.export()
                    }
                ),
                Err(ByteLimit)
            );
            manifest.export.entries.clear();
            assert_eq!(
                check(
                    f.live(),
                    Export {
                        manifest: &manifest,
                        ..f.export()
                    }
                ),
                Err(ItemLimit)
            );
        }
    }

    #[test]
    fn audit_must_authenticate_the_job_actor_format_and_actual_bytes() {
        let f = Fixture::new(KEY, Format::Pst);
        let live = f.live();
        let audit = live.audit.unwrap();
        for audit in [
            None,
            Some(Audit {
                actor_id: ActorId::new(1).unwrap(),
                ..audit
            }),
            Some(Audit {
                binding: Binding {
                    export_id: 1,
                    ..KEY
                },
                ..audit
            }),
            Some(Audit {
                format: Format::Eml,
                ..audit
            }),
            Some(Audit {
                manifest_digest: Digest([0; 32]),
                ..audit
            }),
            Some(Audit {
                manifest_digest: Digest([1; 32]),
                ..audit
            }),
        ] {
            assert_eq!(
                check(Live { audit, ..live }, f.export()),
                Err(AuditMismatch)
            );
        }
        let mut manifest = f.manifest.clone();
        manifest.digest = Digest([0; 32]);
        let zero = Audit {
            manifest_digest: manifest.digest,
            ..audit
        };
        assert_eq!(
            check(
                Live {
                    audit: Some(zero),
                    ..live
                },
                Export {
                    manifest: &manifest,
                    ..f.export()
                }
            ),
            Err(AuditMismatch)
        );
        let mut g = guard(KEY);
        let mut slots = pool();
        for export in [
            Export {
                chunks: &[b"abcdeg"],
                ..f.export()
            },
            Export {
                objects: &[],
                ..f.export()
            },
        ] {
            assert_eq!(
                g.admit_with(live, export, &mut slots, 10, allow),
                Err(InvalidBundle)
            );
        }
        assert_eq!(
            check(
                Live {
                    holds: None,
                    ..live
                },
                f.export()
            ),
            Err(InvalidBundle)
        );
        assert!(slots.slots.is_empty());
        assert!(f.admit(&mut g, &mut slots, 0).is_ok());
        assert_eq!(format!("{AuditMismatch:?}"), "AuditMismatch");
    }

    #[test]
    fn exact_or_wider_grants_cover_repeated_sources_but_foreign_and_ambiguous_grants_fail() {
        let f = Fixture::new(KEY, Format::Eml);
        let other = Location {
            mailbox_id: 12,
            ..GRANT
        };
        let valid = [other, GRANT];
        assert!(check(
            Live {
                granted_mailboxes: Some(&valid),
                ..f.live()
            },
            f.export()
        )
        .is_ok());
        for granted_mailboxes in [
            None,
            Some(&[][..]),
            Some(&[other]),
            Some(&[GRANT, GRANT]),
            Some(&[
                GRANT,
                Location {
                    tenant_id: 8,
                    ..other
                },
            ]),
            Some(&[
                GRANT,
                Location {
                    mailbox_id: 0,
                    ..other
                },
            ]),
            Some(&[GRANT; MAX_MAILBOXES + 1]),
        ] {
            assert_eq!(
                check(
                    Live {
                        granted_mailboxes,
                        ..f.live()
                    },
                    f.export()
                ),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn single_line_labels_are_bounded_in_bytes_and_never_echoed() {
        let f = Fixture::new(KEY, Format::Pst);
        let attempt = |label: &str| {
            check(
                f.live(),
                Export {
                    label,
                    ..f.export()
                },
            )
        };
        assert!(attempt("案件 23").is_ok());
        assert!(attempt(&"a".repeat(MAX_LABEL_BYTES)).is_ok());
        for invalid in ["", "   ", &"é".repeat(MAX_LABEL_BYTES / 2 + 1)] {
            assert_eq!(attempt(invalid), Err(InvalidLabel));
        }
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}',
                '\u{ad}',
                '\u{34f}',
                '\u{61c}',
                '\u{115f}',
                '\u{1160}',
                '\u{180e}',
                '\u{2007}',
                '\u{200b}',
                '\u{200d}',
                '\u{2028}',
                '\u{2029}',
                '\u{202e}',
                '\u{2066}',
                '\u{2069}',
                '\u{2800}',
                '\u{3000}',
                '\u{3164}',
                '\u{feff}',
                '\u{ffa0}',
                '\u{e0001}',
            ])
        {
            assert_eq!(attempt(&format!("private{c}subject")), Err(InvalidLabel));
        }
        assert_eq!(format!("{InvalidLabel:?}"), "InvalidLabel");
    }

    #[test]
    fn concurrent_limit_spans_cases_and_expiry_reclaims_slots_without_reopening_replay() {
        let mut slots = pool();
        let first = Fixture::new(KEY, Format::Pst);
        let second = Fixture::new(
            Binding {
                case_id: 4,
                export_id: 2,
                ..KEY
            },
            Format::Eml,
        );
        let third = Fixture::new(
            Binding {
                export_id: 3,
                ..KEY
            },
            Format::Pst,
        );
        let mut a = guard(first.key);
        let mut b = guard(second.key);
        let mut c = guard(third.key);
        assert_eq!(first.admit(&mut a, &mut slots, 0).unwrap().expires_at, 15);
        assert_eq!(a.observe(first.live()), Ok(()));
        assert_eq!(first.admit(&mut a, &mut slots, -1), Err(Replay));
        let mut duplicate = guard(KEY);
        assert_eq!(first.admit(&mut duplicate, &mut slots, 1), Err(Replay));
        let strict = Live {
            policy: Some(Policy {
                max_concurrent: 1,
                ..LIMITS
            }),
            ..second.live()
        };
        assert_eq!(
            b.admit_with(strict, second.export(), &mut slots, 2, allow),
            Err(ConcurrentLimit)
        );
        assert!(second.admit(&mut b, &mut slots, 2).is_ok());
        // A corrupt archive of the correct size would fail verification.
        // The full pool must refuse it before hashing or consulting holds.
        let altered = Export {
            chunks: &[b"abcdeg"],
            ..third.export()
        };
        assert_eq!(
            c.admit_with(third.live(), altered, &mut slots, 14, allow),
            Err(ConcurrentLimit)
        );
        assert_eq!(slots.last_now, 2);
        assert_eq!(third.admit(&mut c, &mut slots, 14), Err(ConcurrentLimit));
        assert_eq!(third.admit(&mut c, &mut slots, 13), Err(InvalidTime));
        assert!(third.admit(&mut c, &mut slots, 15).is_ok());
        assert_eq!(slots.slots.len(), 2);
        a.finish(&mut slots).unwrap();
        assert_eq!(slots.slots.len(), 2);
        b.finish(&mut slots).unwrap();
        b.finish(&mut slots).unwrap();
        assert_eq!(slots.slots.len(), 1);
        assert_eq!(first.admit(&mut duplicate, &mut slots, 16), Err(Replay));
        assert_eq!(first.admit(&mut a, &mut slots, 16), Err(Replay));
        assert_eq!(second.admit(&mut b, &mut slots, 16), Err(Replay));
    }

    #[test]
    fn tenant_pools_reject_foreign_jobs_before_lookups_or_slot_mutations() {
        let f = Fixture::new(KEY, Format::Eml);
        let mut g = guard(KEY);
        let mut foreign = TenantSlots::new(8, LIMITS).unwrap();
        let mut slots = pool();
        assert_eq!(
            g.admit_with(f.live(), f.export(), &mut foreign, 90, |_, _| panic!(
                "foreign"
            )),
            Err(BindingMismatch)
        );
        assert_eq!(foreign.last_now, 0);
        assert!(foreign.slots.is_empty());
        assert!(f.admit(&mut g, &mut slots, 0).is_ok());
        assert_eq!(g.finish(&mut foreign), Err(BindingMismatch));
        assert_eq!(slots.slots.len(), 1);
        g.finish(&mut slots).unwrap();
        assert!(slots.slots.is_empty());
    }
}
