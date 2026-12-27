//! Final GetAttachment admission for an owner using a tenant-scoped admin
//! session. Share one guard across connections for the resource generation.
//! Serialize admissions and device events. Restore fences, floors, charges
//! and replay history before resuming after state loss.
//!
//! Resolve only authorized, immutable objects. The host must pin that snapshot
//! through delivery, cancel transfers on loss of access and release the handle
//! only when the stream stops. Never log a reference, filename or principal.
#![forbid(unsafe_code)]

pub use crate::eas_attach_policy::Classification;
pub use crate::eas_fetch_item_body_cap_guard::{Binding, Device, Evidence};
pub use crate::eas_item_ops_cap_guard::Export;
use crate::exchange_mobile_policy::State;
use setjoin_authz::principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::eas_attachment_fetch::{
    self as wire, Attachment, FetchPlan, FetchRequest, MAX_ATTACHMENT_BYTES, MAX_REFERENCE_BYTES,
    MAX_TRANSFER_BYTES,
};
use setjoin_http_wire::eas_sync::{DeviceState, PolicyKey, RemoteWipe, MIN_HEARTBEAT_SECONDS};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const REPLAY_SECONDS: i64 = 60;
const MAX_RECEIPTS: usize = 4096;
// A completion may outlive its guard, including a replacement for the same binding.
static NEXT_DOWNLOAD: AtomicU64 = AtomicU64::new(1);

/// Internal reasons only. Return a uniform refusal to the client.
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
    InvalidReference,
    InvalidSize,
    InvalidRange,
    TooLarge,
    ContentBlocked,
    Replay,
    ConcurrentLimit,
    SessionQuota,
    Capacity,
}

impl Denial {
    fn from_wire(error: wire::Error) -> Self {
        match error {
            wire::Error::InvalidReference => Self::InvalidReference,
            wire::Error::InvalidRange => Self::InvalidRange,
            wire::Error::TransferTooLarge => Self::TooLarge,
            _ => Self::ContentBlocked,
        }
    }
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

/// Fresh sealed authority for a single attempt. The read grant alone never
/// confers mailbox access. Require direct ownership of this exact mailbox.
pub struct Access<'a> {
    domain_id: Option<i64>,
    actor: ActorId,
    generation: Generation,
    mailbox_id: MailboxId,
    direct_owner: bool,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    global: bool,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Access<'a> {
    pub fn for_user(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        admin: &'a AdminPrincipal,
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
            admin: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            global: admin.global_any(&crate::MAM_READ),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct_owner
            || self.domain_id != Some(binding.tenant_id)
            || self.actor != binding.enrollment.owner
            || self.mailbox_id != binding.mailbox_id
            || self.generation == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        // Match the session generation across principals. The resource has
        // its own independent generation, checked on every binding comparison.
        let tenant = binding.tenant_id;
        if self.admin != (self.actor, self.generation)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || self.global
            || !self.unconfined
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("audit"))
            || self.permissions.len() > AUDIT.len()
            || !self.permissions.contains("mam.read")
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

pub const PDF: u8 = 1;
pub const TEXT: u8 = 2;
pub const PNG: u8 = 4;
pub const JPEG: u8 = 8;
pub const GIF: u8 = 16;
const ALL_TYPES: u8 = PDF | TEXT | PNG | JPEG | GIF;

/// Independent inclusive ceilings. Offset zero permits a prefix. The transfer
/// limit applies to both ranges and whole files. Only inspected types qualify.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_attachment_bytes: u64,
    pub max_range_bytes: u64,
    pub max_offset: u64,
    pub max_session_bytes: u64,
    pub max_concurrent: usize,
    pub allow_ranges: bool,
    pub allow_unencrypted_protected_export: bool,
    /// Nonempty union of PDF, TEXT, PNG, JPEG and GIF bits.
    pub allowed_content_types: u8,
}

impl Policy {
    fn intersect(self, tenant: i64, held: Option<Self>) -> Result<Self, Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_ATTACHMENT_BYTES).contains(&self.max_attachment_bytes)
            || !(1..=MAX_TRANSFER_BYTES).contains(&self.max_range_bytes)
            || self.max_offset >= MAX_ATTACHMENT_BYTES
            || !(1..=i64::MAX as u64).contains(&self.max_session_bytes)
            || !(1..=MAX_RECEIPTS).contains(&self.max_concurrent)
            || self.allowed_content_types & !ALL_TYPES != 0
        {
            return Err(Denial::InvalidPolicy);
        }
        let prior = held.unwrap_or(self);
        let allowed_content_types = self.allowed_content_types & prior.allowed_content_types;
        if allowed_content_types == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id: tenant,
            max_attachment_bytes: self.max_attachment_bytes.min(prior.max_attachment_bytes),
            max_range_bytes: self.max_range_bytes.min(prior.max_range_bytes),
            max_offset: self.max_offset.min(prior.max_offset),
            max_session_bytes: self.max_session_bytes.min(prior.max_session_bytes),
            max_concurrent: self.max_concurrent.min(prior.max_concurrent),
            allow_ranges: self.allow_ranges && prior.allow_ranges,
            allow_unencrypted_protected_export: self.allow_unencrypted_protected_export
                && prior.allow_unencrypted_protected_export,
            allowed_content_types,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub evidence: Evidence,
    pub sync: &'a DeviceState,
    pub policy: Policy,
    /// Server-issued operation identity, stable across retries.
    pub operation_sha256: [u8; 32],
}

/// Decode AttachmentName once and reject duplicate Range headers upstream.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub reference: &'a str,
    pub range: Option<&'a str>,
    pub policy_key: PolicyKey,
}

/// Supply the original prefix and export verdict even for a late range.
pub struct Resolved<'a> {
    pub binding: Binding,
    pub attachment: Attachment<'a>,
    pub classification: Classification,
    pub export: Export,
}

impl Request<'_> {
    fn plan<'a>(
        self,
        sync: &DeviceState,
        policy: Policy,
        resolve: impl FnOnce(Binding, &str) -> Option<Resolved<'a>>,
    ) -> Result<FetchPlan, Denial> {
        // One opaque ASCII segment. No path syntax, escaping, invisible
        // characters, normalization or secondary decoding at lookup.
        if !(1..=MAX_REFERENCE_BYTES).contains(&self.reference.len())
            || !self
                .reference
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Denial::InvalidReference);
        }
        if self.range.is_some() && !policy.allow_ranges {
            return Err(Denial::InvalidRange);
        }
        let fetch =
            FetchRequest::get_attachment(self.reference, self.range).map_err(Denial::from_wire)?;
        let file = resolve(self.binding, self.reference).ok_or(Denial::InvalidReference)?;
        let attachment = file.attachment;
        if file.binding != self.binding
            || attachment.mailbox_id != self.binding.mailbox_id.get()
            || attachment.file_reference != self.reference
        {
            return Err(Denial::InvalidReference);
        }
        if file.classification != Classification::MobileAllowed {
            return Err(Denial::ContentBlocked);
        }
        match file.export {
            Export::Unprotected | Export::ProtectedEncrypted => {}
            Export::ProtectedPlaintext if policy.allow_unencrypted_protected_export => {}
            _ => return Err(Denial::ContentBlocked),
        }
        if !(1..=MAX_ATTACHMENT_BYTES).contains(&attachment.size_bytes) {
            return Err(Denial::InvalidSize);
        }
        if attachment.size_bytes > policy.max_attachment_bytes {
            return Err(Denial::TooLarge);
        }
        // The wire planner checks inclusive endpoints and detected MIME
        // against the original object, independently of the requested span.
        let plan = fetch
            .plan(
                sync,
                self.policy_key,
                attachment.mailbox_id,
                &attachment,
                policy.max_range_bytes,
            )
            .map_err(Denial::from_wire)?;
        if plan.offset > policy.max_offset
            || plan.length == 0
            || plan
                .offset
                .checked_add(plan.length)
                .is_none_or(|end| end > attachment.size_bytes)
        {
            return Err(Denial::InvalidRange);
        }
        let content_type = match plan.content_type {
            "application/pdf" => PDF,
            "text/plain" => TEXT,
            "image/png" => PNG,
            "image/jpeg" => JPEG,
            "image/gif" => GIF,
            _ => return Err(Denial::ContentBlocked),
        };
        if policy.allowed_content_types & content_type == 0 {
            return Err(Denial::ContentBlocked);
        }
        Ok(plan)
    }
}

/// A single stream reservation. Only the inspected byte plan is public.
#[must_use]
pub struct Download {
    binding: Binding,
    id: u64,
    plan: FetchPlan,
}

impl Download {
    pub fn plan(&self) -> &FetchPlan {
        &self.plan
    }
}

struct Receipt {
    key: CtOutput<Sha256>,
    expires_at: i64,
    active_id: Option<u64>,
}

impl Receipt {
    fn retained(&self, now: i64) -> bool {
        self.active_id.is_some() || self.expires_at > now
    }
}

pub struct Guard {
    binding: Binding,
    closed: Option<Denial>,
    held_floor: Option<Policy>,
    last_now: i64,
    session_bytes: u64,
    receipts: Vec<Receipt>,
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
            session_bytes: 0,
            receipts: Vec::new(),
        })
    }

    /// Apply committed events without a principal or clock. Success means
    /// only that there is no terminal fence. Quarantine is reversible.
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

    /// Sample server Unix seconds under the session lock. Resolve exactly
    /// one reference in this binding after authorization and provisioning.
    pub fn admit<'a>(
        &mut self,
        access: Access<'_>,
        mut live: Live<'_>,
        request: Request<'_>,
        now: i64,
        resolve: impl FnOnce(Binding, &str) -> Option<Resolved<'a>>,
    ) -> Result<Download, Denial> {
        if request.binding != self.binding || live.evidence.device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if live.evidence.device.remote_wipe == RemoteWipe::None {
            live.evidence.device.remote_wipe = live.sync.remote_wipe();
        }
        self.observe(live.evidence)?;
        access.authorize(self.binding)?;
        match live.evidence.device.state {
            Some(State::Allowed) => {}
            Some(State::Quarantined) => return Err(Denial::Quarantined),
            _ => return Err(Denial::DeviceNotAllowed),
        }
        let policy = live
            .policy
            .intersect(self.binding.tenant_id, self.held_floor)?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let expires_at = now
            .checked_add(REPLAY_SECONDS)
            .filter(|&end| end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        // An authenticated tightening survives refusal of this transfer.
        self.held_floor = Some(policy);
        live.sync
            .ping(request.policy_key, MIN_HEARTBEAT_SECONDS)
            .map_err(|_| Denial::DeviceNotAllowed)?;
        let key = CtOutput::<Sha256>::new(live.operation_sha256.into());
        if key == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidOperation);
        }
        self.check_slot(&key, now, policy.max_concurrent)?;
        let plan = request.plan(live.sync, policy, resolve)?;
        let total = self
            .session_bytes
            .checked_add(plan.length)
            .filter(|&n| n <= policy.max_session_bytes)
            .ok_or(Denial::SessionQuota)?;
        let id = NEXT_DOWNLOAD
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Denial::Capacity)?;
        self.receipts.retain(|r| r.retained(now));
        self.receipts.push(Receipt {
            key,
            expires_at,
            active_id: Some(id),
        });
        self.session_bytes = total;
        self.last_now = now;
        Ok(Download {
            binding: self.binding,
            id,
            plan,
        })
    }

    /// Ensure space for one new receipt before resolving the reference.
    /// Do not evict expired entries until the admission commits.
    fn check_slot(
        &mut self,
        key: &CtOutput<Sha256>,
        now: i64,
        max_concurrent: usize,
    ) -> Result<(), Denial> {
        let mut active = 0usize;
        let mut replay = false;
        let mut expired = false;
        for receipt in &self.receipts {
            if !receipt.retained(now) {
                expired = true;
                continue;
            }
            replay |= &receipt.key == key;
            if receipt.active_id.is_some() {
                active = active.checked_add(1).ok_or(Denial::Capacity)?;
            }
        }
        if replay {
            return Err(Denial::Replay);
        }
        if active >= max_concurrent {
            return Err(Denial::ConcurrentLimit);
        }
        if !expired {
            if self.receipts.len() >= MAX_RECEIPTS {
                return Err(Denial::Capacity);
            }
            self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        Ok(())
    }

    /// Completion or disconnect frees only the stream slot. Neither a
    /// disconnect nor expiry of its replay key refunds the byte charge.
    pub fn release(&mut self, download: Download) {
        if download.binding != self.binding {
            return;
        }
        if let Some(receipt) = self
            .receipts
            .iter_mut()
            .find(|r| r.active_id == Some(download.id))
        {
            receipt.active_id = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_http_wire::eas_sync::Provision;
    use std::sync::LazyLock;
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_attachment_bytes: 8,
        max_range_bytes: 6,
        max_offset: 5,
        max_session_bytes: 12,
        max_concurrent: 2,
        allow_ranges: true,
        allow_unencrypted_protected_export: true,
        allowed_content_types: PDF | TEXT,
    };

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

    fn set(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|s| s.to_string()).collect()
    }

    fn access<'a>() -> Access<'a> {
        static CLASSES: LazyLock<BTreeSet<String>> = LazyLock::new(|| set(&["audit"]));
        static PERMS: LazyLock<BTreeSet<String>> = LazyLock::new(|| set(&["mam.read"]));
        let b = binding();
        let generation = Generation(7);
        Access {
            domain_id: Some(b.tenant_id),
            actor: b.enrollment.owner,
            generation,
            mailbox_id: b.mailbox_id,
            direct_owner: true,
            admin: (b.enrollment.owner, generation),
            admin_scope: Some(b.tenant_id),
            roles: 1,
            global: false,
            unconfined: true,
            classes: Some(&CLASSES),
            permissions: &PERMS,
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

    fn provisioned() -> DeviceState {
        let mut sync = DeviceState::default();
        sync.provision(Provision::RequestPolicy).unwrap();
        sync.provision(Provision::AckPolicy(PolicyKey(1))).unwrap();
        sync
    }

    fn live(sync: &DeviceState, key: u8) -> Live<'_> {
        Live {
            evidence: evidence(),
            sync,
            policy: POLICY,
            operation_sha256: [key; 32],
        }
    }

    fn request() -> Request<'static> {
        Request {
            binding: binding(),
            reference: "Part_1-a",
            range: None,
            policy_key: PolicyKey(2),
        }
    }

    fn file() -> Resolved<'static> {
        Resolved {
            binding: binding(),
            attachment: Attachment {
                mailbox_id: binding().mailbox_id.get(),
                file_reference: request().reference,
                size_bytes: 6,
                mime_type: "Text/Plain",
                prefix: b"sample",
                zip: None,
            },
            classification: Classification::MobileAllowed,
            export: Export::Unprotected,
        }
    }

    fn fetch(
        guard: &mut Guard,
        live: Live<'_>,
        range: Option<&str>,
        now: i64,
    ) -> Result<Download, Denial> {
        guard.admit(
            access(),
            live,
            Request { range, ..request() },
            now,
            |b, reference| {
                assert!(b == binding() && reference == request().reference);
                Some(file())
            },
        )
    }

    #[test]
    fn foreign_requests_and_events_cannot_install_or_read_stops() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(Guard::new(invalid).err(), Some(BindingMismatch));
        }
        let sync = provisioned();
        for foreign in [
            Binding { tenant_id: 2, ..b },
            Binding {
                enrollment: Enrollment::new(b.enrollment.owner, 9, 4).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(8),
                ..b
            },
            Binding {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..b
            },
        ] {
            let mut g = guard();
            let mut facts = live(&sync, 1);
            facts.evidence.device.remote_wipe = RemoteWipe::Wiped;
            for closed in [false, true] {
                let other = Request {
                    binding: foreign,
                    ..request()
                };
                assert_eq!(
                    g.admit(access(), facts, other, 0, |_, _| unreachable!())
                        .err(),
                    Some(BindingMismatch)
                );
                let mut event = facts.evidence;
                event.device.binding = foreign;
                assert_eq!(g.observe(event), Err(BindingMismatch));
                assert_eq!(
                    g.admit(
                        access(),
                        Live {
                            evidence: event,
                            ..facts
                        },
                        request(),
                        0,
                        |_, _| unreachable!()
                    )
                    .err(),
                    Some(BindingMismatch)
                );
                assert_eq!(g.closed.is_some(), closed);
                assert_eq!(g.observe(facts.evidence), Err(WipePending));
            }
        }
    }

    #[test]
    fn clockless_stops_only_upgrade_and_wipe_preempts_bad_credentials() {
        let mut g = guard();
        let mut event = evidence();
        event.disabled = true;
        assert_eq!(g.observe(event), Err(Disabled));
        event.device.state = Some(State::Revoked);
        assert_eq!(g.observe(event), Err(Revoked));
        event.compromised = true;
        assert_eq!(g.observe(event), Err(Compromised));
        event.locked = true;
        assert_eq!(g.observe(event), Err(Locked));
        event.immutable = true;
        assert_eq!(g.observe(event), Err(Immutable));
        event.legal_hold = true;
        assert_eq!(g.observe(event), Err(LegalHold));
        assert_eq!(g.observe(evidence()), Err(LegalHold));
        let mut sync = provisioned();
        sync.request_wipe().unwrap();
        let bad = Access {
            roles: 2,
            ..access()
        };
        assert_eq!(
            g.admit(
                bad,
                live(&sync, 0),
                request(),
                i64::MAX,
                |_, _| unreachable!()
            )
            .err(),
            Some(WipePending)
        );
        assert_eq!(g.observe(event), Err(WipePending));
        for state in [
            State::WipeRequested(None),
            State::WipeAcknowledged(WipeLevel::Account),
            State::WipeExecuted(WipeLevel::Device),
        ] {
            event.device.state = Some(state);
            assert_eq!(guard().observe(event), Err(WipePending));
        }
    }

    #[test]
    fn direct_tenant_authority_precedes_quarantine_policy_clock_and_lookup() {
        let sync = provisioned();
        let mut g = guard();
        let mut facts = live(&sync, 0);
        facts.evidence.device.state = Some(State::Quarantined);
        facts.policy.max_concurrent = 0;
        let owner = binding().enrollment.owner;
        let other = ActorId::new(9).unwrap();
        let mixed = set(&["audit", "security"]);
        let wrong = set(&["security"]);
        let impersonate = set(&["mam.read", "users.impersonate"]);
        let spliced = set(&["mam.read", "mam.write"]);
        let missing = set(&["audit.read"]);
        let unknown = set(&["mam.read", "audit.other"]);
        for bad in [
            Access {
                direct_owner: false,
                ..access()
            },
            Access {
                domain_id: None,
                ..access()
            },
            Access {
                domain_id: Some(2),
                ..access()
            },
            Access {
                actor: other,
                admin: (other, Generation(7)),
                ..access()
            },
            Access {
                mailbox_id: MailboxId::new(9).unwrap(),
                ..access()
            },
            Access {
                generation: Generation(0),
                admin: (owner, Generation(0)),
                ..access()
            },
            Access {
                admin: (owner, binding().generation),
                ..access()
            },
            Access {
                admin: (other, Generation(7)),
                ..access()
            },
            Access {
                roles: 0,
                ..access()
            },
            Access {
                roles: 2,
                ..access()
            },
            Access {
                admin_scope: None,
                ..access()
            },
            Access {
                admin_scope: Some(9),
                ..access()
            },
            Access {
                global: true,
                ..access()
            },
            Access {
                unconfined: false,
                ..access()
            },
            Access {
                classes: None,
                ..access()
            },
            Access {
                classes: Some(&mixed),
                ..access()
            },
            Access {
                classes: Some(&wrong),
                ..access()
            },
            Access {
                permissions: &impersonate,
                ..access()
            },
            Access {
                permissions: &spliced,
                ..access()
            },
            Access {
                permissions: &missing,
                ..access()
            },
            Access {
                permissions: &unknown,
                ..access()
            },
        ] {
            assert_eq!(
                g.admit(bad, facts, request(), -1, |_, _| unreachable!())
                    .err(),
                Some(Forbidden)
            );
        }
        assert_eq!(fetch(&mut g, facts, None, -1).err(), Some(Quarantined));
        assert!(g.held_floor.is_none());
        assert_ne!(access().generation, binding().generation);
        let all = set(AUDIT);
        assert!(Access {
            permissions: &all,
            ..access()
        }
        .authorize(binding())
        .is_ok());
        assert!(fetch(&mut g, live(&sync, 1), None, 0).is_ok());
    }

    #[test]
    fn only_allowed_provisioned_devices_can_reach_the_resolver() {
        let sync = provisioned();
        let mut g = guard();
        let mut facts = live(&sync, 1);
        for state in [None, Some(State::Blocked), Some(State::Quarantined)] {
            facts.evidence.device.state = state;
            let reason = if state == Some(State::Quarantined) {
                Quarantined
            } else {
                DeviceNotAllowed
            };
            assert_eq!(
                g.admit(access(), facts, request(), 30, |_, _| unreachable!())
                    .err(),
                Some(reason)
            );
        }
        let missing = DeviceState::default();
        assert_eq!(
            g.admit(
                access(),
                live(&missing, 1),
                request(),
                30,
                |_, _| unreachable!()
            )
            .err(),
            Some(DeviceNotAllowed)
        );
        assert!(g.receipts.is_empty());
        assert!(fetch(&mut g, live(&sync, 1), None, 0).is_ok());
    }

    #[test]
    fn opaque_reference_and_exact_authorized_object_only() {
        let sync = provisioned();
        let mut g = guard();
        let facts = live(&sync, 1);
        let overlong = "a".repeat(MAX_REFERENCE_BYTES + 1);
        for reference in [
            "",
            "../part",
            r"..\part",
            "a/b",
            "a%2fb",
            "part.txt",
            "a:b",
            "a b",
            "a\u{c}b",
            "a\u{a0}",
            "a\u{034f}",
            "a\u{200b}",
            "a\u{3000}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{fe00}",
            "a\u{fe0f}",
            "a\u{e0100}",
            "a\u{e01ef}",
            &overlong,
        ] {
            let req = Request {
                reference,
                ..request()
            };
            assert_eq!(
                g.admit(access(), facts, req, 0, |_, _| unreachable!())
                    .err(),
                Some(InvalidReference)
            );
        }
        let stale = Request {
            policy_key: PolicyKey(1),
            ..request()
        };
        assert_eq!(
            g.admit(access(), facts, stale, 0, |_, _| unreachable!())
                .err(),
            Some(DeviceNotAllowed)
        );
        let mut foreign = file();
        foreign.binding.generation = Generation(9);
        let mut wrong_mailbox = file();
        wrong_mailbox.attachment.mailbox_id = 9;
        let mut wrong_ref = file();
        wrong_ref.attachment.file_reference = "part_1-a";
        for result in [None, Some(foreign), Some(wrong_mailbox), Some(wrong_ref)] {
            assert_eq!(
                g.admit(access(), facts, request(), 0, |_, _| result).err(),
                Some(InvalidReference)
            );
        }
        assert_eq!(g.session_bytes, 0);
        assert!(g.receipts.is_empty());
    }

    #[test]
    fn inclusive_ranges_respect_offset_length_and_original_size() {
        let sync = provisioned();
        let mut g = guard();
        let mut facts = live(&sync, 1);
        let oversized = format!("bytes=0-{MAX_TRANSFER_BYTES}");
        let req = Request {
            range: Some(&oversized),
            ..request()
        };
        assert_eq!(
            g.admit(access(), facts, req, 1, |_, _| unreachable!())
                .err(),
            Some(TooLarge)
        );
        for range in [
            "bytes=0-6",
            "bytes=6-6",
            "bytes=4-2",
            "bytes=1-",
            "bytes=-1",
            "bytes=00-1",
            "bytes=0-1,3-4",
            "bytes=0-18446744073709551615",
            "bytes=18446744073709551615-18446744073709551615",
        ] {
            assert_eq!(
                fetch(&mut g, facts, Some(range), 1).err(),
                Some(InvalidRange)
            );
        }
        for size in [0, MAX_ATTACHMENT_BYTES + 1, u64::MAX] {
            let mut object = file();
            object.attachment.size_bytes = size;
            assert_eq!(
                g.admit(access(), facts, request(), 1, |_, _| Some(object))
                    .err(),
                Some(InvalidSize)
            );
        }
        let last = fetch(&mut g, facts, Some("bytes=5-5"), 1).unwrap();
        assert_eq!(
            (last.plan().offset, last.plan().length, last.plan().total),
            (5, 1, 6)
        );
        g.release(last);
        facts.operation_sha256 = [2; 32];
        facts.policy.max_offset = 3;
        facts.policy.max_range_bytes = 3;
        assert_eq!(
            fetch(&mut g, facts, Some("bytes=4-4"), 2).err(),
            Some(InvalidRange)
        );
        assert_eq!(
            fetch(&mut g, facts, Some("bytes=1-4"), 2).err(),
            Some(TooLarge)
        );
        assert_eq!(fetch(&mut g, facts, None, 2).err(), Some(TooLarge));
        let exact = fetch(&mut g, facts, Some("bytes=3-5"), 2).unwrap();
        assert_eq!((exact.plan().offset, exact.plan().length), (3, 3));
        facts.policy.max_attachment_bytes = 5;
        facts.operation_sha256 = [3; 32];
        assert_eq!(
            fetch(&mut g, facts, Some("bytes=0-0"), 3).err(),
            Some(TooLarge)
        );
        assert_eq!(g.session_bytes, 4);
    }

    #[test]
    fn stale_policy_cannot_relax_any_ceiling_or_allow_bit_even_after_denial() {
        let sync = provisioned();
        let mut g = guard();
        let mut facts = live(&sync, 1);
        let first = fetch(&mut g, facts, None, 1).unwrap();
        let tight = Policy {
            max_attachment_bytes: 6,
            max_range_bytes: 5,
            max_offset: 1,
            max_session_bytes: 9,
            max_concurrent: 1,
            allow_ranges: false,
            allow_unencrypted_protected_export: false,
            allowed_content_types: TEXT | PNG,
            ..POLICY
        };
        facts.policy = tight;
        facts.operation_sha256 = [2; 32];
        assert_eq!(fetch(&mut g, facts, None, 2).err(), Some(ConcurrentLimit));
        facts.policy = POLICY;
        assert_eq!(fetch(&mut g, facts, None, 2).err(), Some(ConcurrentLimit));
        g.release(first);
        assert_eq!(
            fetch(&mut g, facts, Some("bytes=0-0"), 2).err(),
            Some(InvalidRange)
        );
        assert_eq!(fetch(&mut g, facts, None, 2).err(), Some(TooLarge));
        assert!(
            g.held_floor
                == Some(Policy {
                    allowed_content_types: TEXT,
                    ..tight
                })
        );
        assert_eq!((g.last_now, g.session_bytes), (1, 6));
    }

    #[test]
    fn invalid_or_disjoint_policy_and_bad_clocks_preserve_floor_clock_and_receipts() {
        let sync = provisioned();
        let mut g = guard();
        let facts = live(&sync, 1);
        let first = fetch(&mut g, facts, None, 5).unwrap();
        g.release(first);
        let tight = Policy {
            max_session_bytes: 1,
            ..POLICY
        };
        for policy in [
            Policy {
                tenant_id: 2,
                ..tight
            },
            Policy {
                max_attachment_bytes: 0,
                ..tight
            },
            Policy {
                max_range_bytes: MAX_TRANSFER_BYTES + 1,
                ..tight
            },
            Policy {
                max_offset: u64::MAX,
                ..tight
            },
            Policy {
                max_session_bytes: 0,
                ..tight
            },
            Policy {
                max_concurrent: MAX_RECEIPTS + 1,
                ..tight
            },
            Policy {
                allowed_content_types: 0,
                ..tight
            },
            Policy {
                allowed_content_types: TEXT | 128,
                ..tight
            },
            Policy {
                allowed_content_types: PNG,
                ..tight
            },
        ] {
            assert_eq!(
                fetch(&mut g, Live { policy, ..facts }, None, 100).err(),
                Some(InvalidPolicy)
            );
        }
        for now in [-1, 4, MAX_UNIX_SECONDS, i64::MAX] {
            assert_eq!(
                fetch(
                    &mut g,
                    Live {
                        policy: tight,
                        ..facts
                    },
                    None,
                    now
                )
                .err(),
                Some(InvalidClock)
            );
        }
        assert!(g.held_floor == Some(POLICY));
        assert_eq!((g.last_now, g.session_bytes, g.receipts.len()), (5, 6, 1));
        assert_eq!(fetch(&mut g, facts, None, 6).err(), Some(Replay));
        assert!(fetch(&mut g, live(&sync, 2), None, 6).is_ok());
    }

    #[test]
    fn inspected_type_classification_and_export_apply_to_late_ranges() {
        let sync = provisioned();
        let mut g = guard();
        let mut facts = live(&sync, 1);
        facts.policy.allowed_content_types = TEXT;
        facts.policy.allow_unencrypted_protected_export = false;
        let mut pdf = file();
        pdf.attachment.prefix = b"%PDF-1";
        pdf.attachment.mime_type = "application/pdf";
        let mut mismatch = file();
        mismatch.attachment.mime_type = "image/png";
        let mut blocked = file();
        blocked.classification = Classification::MobileRestricted;
        let mut plaintext = file();
        plaintext.export = Export::ProtectedPlaintext;
        let req = Request {
            range: Some("bytes=5-5"),
            ..request()
        };
        for object in [pdf, mismatch, blocked, plaintext] {
            assert_eq!(
                g.admit(access(), facts, req, 1, |_, _| Some(object)).err(),
                Some(ContentBlocked)
            );
            facts.policy = POLICY;
        }
        assert!(fetch(&mut g, facts, req.range, 1).is_ok());
        assert_eq!(g.session_bytes, 1);
    }

    #[test]
    fn active_slots_outlive_replay_ttl_and_release_never_refunds_quota() {
        let sync = provisioned();
        let mut g = guard();
        let a = live(&sync, 1);
        let b = live(&sync, 2);
        let c = live(&sync, 3);
        let first = fetch(&mut g, a, None, 0).unwrap();
        let second = fetch(&mut g, b, Some("bytes=0-1"), 1).unwrap();
        assert_eq!(fetch(&mut g, a, None, 90).err(), Some(Replay));
        assert_eq!(fetch(&mut g, c, None, 90).err(), Some(ConcurrentLimit));
        g.release(first);
        assert_eq!(fetch(&mut g, c, None, 90).err(), Some(SessionQuota));
        assert_eq!(fetch(&mut g, a, Some("bytes=0-0"), 2).err(), Some(Replay));
        assert_eq!((g.session_bytes, g.last_now), (8, 1));
        let third = fetch(&mut g, c, Some("bytes=1-4"), 2).unwrap();
        g.release(second);
        g.release(third);
        assert_eq!(g.session_bytes, POLICY.max_session_bytes);
        assert_eq!(
            fetch(&mut g, a, Some("bytes=0-0"), 90).err(),
            Some(SessionQuota)
        );
    }

    #[test]
    fn replay_is_per_key_and_expired_slots_are_reclaimed_even_at_capacity() {
        let sync = provisioned();
        let mut g = guard();
        assert_eq!(
            fetch(&mut g, live(&sync, 0), None, 1).err(),
            Some(InvalidOperation)
        );
        let a = live(&sync, 1);
        let b = live(&sync, 2);
        let first = fetch(&mut g, a, Some("bytes=0-0"), 0).unwrap();
        g.release(first);
        let second = fetch(&mut g, b, Some("bytes=0-0"), 1).unwrap();
        g.release(second);
        g.receipts.resize_with(MAX_RECEIPTS, || Receipt {
            key: CtOutput::new([9; 32].into()),
            expires_at: REPLAY_SECONDS,
            active_id: None,
        });
        assert_eq!(fetch(&mut g, live(&sync, 3), None, 2).err(), Some(Capacity));
        assert_eq!(
            fetch(&mut g, a, None, REPLAY_SECONDS - 1).err(),
            Some(Replay)
        );
        let next = fetch(&mut g, a, None, REPLAY_SECONDS).unwrap();
        assert_eq!(g.receipts.len(), 2);
        assert_eq!(fetch(&mut g, b, None, REPLAY_SECONDS).err(), Some(Replay));
        g.release(next);
        assert_eq!(g.session_bytes, 8);
    }

    #[test]
    fn late_completion_cannot_release_replacement_stream() {
        let sync = provisioned();
        let mut a = live(&sync, 1);
        a.policy.max_concurrent = 1;
        let old = fetch(&mut guard(), a, None, 0).unwrap();
        let mut g = guard();
        let current = fetch(&mut g, a, None, 0).unwrap();
        g.release(old);
        // Even a matching internal ID cannot cross a resource generation.
        let mut foreign = fetch(&mut guard(), a, None, 0).unwrap();
        foreign.binding.generation = Generation(8);
        foreign.id = current.id;
        g.release(foreign);
        assert_eq!(
            fetch(&mut g, live(&sync, 2), None, 1).err(),
            Some(ConcurrentLimit)
        );
        g.release(current);
        assert!(fetch(&mut g, live(&sync, 2), None, 1).is_ok());
    }
}
