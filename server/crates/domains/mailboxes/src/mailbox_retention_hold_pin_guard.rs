//! Administrative Recoverable Items preflight for one mailbox generation.
//! Serialize with the writer and reuse across actors and retries. The reducer
//! must recheck the live inventory, consume approvals and audit atomically.
//! Restore durable fences, policy minima and spent receipts before serving
//! after restart. Rotate the generation after release. Every refusal preserves
//! the original. Internal preservation moves are outside this interface.
#![forbid(unsafe_code)]

use crate::mailbox_quota_warn_guard::MAX_QUOTA_BYTES;
pub use crate::recoverable_items::{Folder, QuotaStatus, Usage};
use crate::recoverable_items::{Item, Quota};
use crate::retention_tag_assign::MAX_RETENTION_DAYS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId, MessageId};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.
const MAX_RETENTION_SECS: u64 = MAX_RETENTION_DAYS as u64 * 86_400;
const MAX_RECEIPTS: usize = 1024;

// Exact columns of admin-identity's private roles::PERM_CLASSES, including
// shared reads. The parity test checks both against the source catalog.
const SYSTEM: &[&str] = &[
    "users.read",
    "users.create",
    "users.delete",
    "domains.read",
    "domains.write",
    "queue.read",
    "queue.write",
    "backup.read",
    "backup.write",
    "system.config",
    "system.upgrade",
    "mail.pipeline",
    "mail.offline_policy",
    "reports.read",
    "exchange.assessment.read",
    "exchange.assessment.run",
    "exchange.assessment.delete",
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    /// Mailbox epoch, independent of the signers' session generations.
    pub generation: Generation,
}

pub const DELETIONS: u8 = 1;
pub const VERSIONS: u8 = 2;
pub const PURGES: u8 = 4;
const ALL_FOLDERS: u8 = DELETIONS | VERSIONS | PURGES;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    pub min_retention_secs: u64,
    pub require_hold_pin: bool,
    pub block_purge: bool,
    pub warning_bytes: u64,
    pub quota_bytes: u64,
    /// Nonempty union of DELETIONS, VERSIONS and PURGES.
    pub allowed_folders: u8,
}

impl Policy {
    fn validate(self, binding: Binding) -> Result<Self, Denial> {
        if self.binding != binding
            || !(1..=MAX_RETENTION_SECS).contains(&self.min_retention_secs)
            || !(1..self.quota_bytes).contains(&self.warning_bytes)
            || self.quota_bytes > MAX_QUOTA_BYTES
            || self.allowed_folders == 0
            || self.allowed_folders & !ALL_FOLDERS != 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        let live = live.validate(self.binding)?;
        Self {
            binding: self.binding,
            min_retention_secs: self.min_retention_secs.max(live.min_retention_secs),
            require_hold_pin: self.require_hold_pin || live.require_hold_pin,
            block_purge: self.block_purge || live.block_purge,
            warning_bytes: self.warning_bytes.min(live.warning_bytes),
            quota_bytes: self.quota_bytes.min(live.quota_bytes),
            allowed_folders: self.allowed_folders & live.allowed_folders,
        }
        .validate(self.binding)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Compromised,
    Revoked,
    Disabled,
    Unavailable,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum HoldPin {
    Clear,
    Held { pin_id: i64, since: i64 },
}

/// Server-resolved facts. Capture the original retention start across moves.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Operation {
    Copy {
        folder: Folder,
        bytes: u64,
    },
    HardPurge {
        item_id: MessageId,
        folder: Folder,
        bytes: u64,
        deleted_at: i64,
    },
    RemoveHold {
        pin_id: i64,
    },
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub operation: Operation,
    pub proof_digest: Option<[u8; 32]>,
}

/// Independently authenticated, immutable approval record from the server.
/// The unique receipt digest covers the exact operation, binding, both
/// sessions and validity interval. Never populate this from request fields.
#[derive(Clone, Copy)]
pub struct QuorumProof {
    pub binding: Binding,
    pub operation: Operation,
    pub writer: (ActorId, Generation),
    pub approver: (ActorId, Generation),
    pub approved_at: i64,
    pub expires_at: i64,
    pub digest: [u8; 32],
}

/// Trusted reads under the mailbox lock. Legal holds include litigation and
/// discovery orders independent of the releasable in-place pin. Missing
/// evidence never establishes clearance. Resolve the exact operation from
/// storage independently of the request, including item identity and age.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub state: State,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub pin: Option<HoldPin>,
    pub policy: Option<Policy>,
    pub usage: Option<Usage>,
    pub operation: Option<Operation>,
    pub quorum: Option<QuorumProof>,
}

/// Only fieldless reasons and aggregate outcomes are suitable for diagnostics.
/// Return a uniform refusal outside the trusted boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    Unavailable,
    InvalidPolicy,
    InvalidTime,
    InvalidSize,
    RestrictedFolder,
    QuotaReached,
    Overflow,
    HoldPinned,
    PurgeBlocked,
    RetentionActive,
    InvalidQuorum,
    Replay,
    Capacity,
}

#[derive(Debug, Eq, PartialEq)]
#[must_use]
pub enum Decision {
    AdmitCopy(QuotaStatus),
    PurgeEligible,
    ReleaseEligible,
}

pub struct Signer<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    tenant_only: bool,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> From<Signer<'a>> for Access<'a> {
    fn from(Signer { user, admin }: Signer<'a>) -> Self {
        Self {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin_scope: admin.enforced_domain_scope(),
            tenant_only: admin.broadest_scope().is_some() && admin.global_permissions().is_empty(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }
}

impl Access<'_> {
    fn require_direct_user(
        self,
        tenant: i64,
        permission: &str,
        class: &str,
        allowed: &[&str],
    ) -> Result<(), Denial> {
        if !self.direct
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.admin_scope != Some(tenant)
            || !self.tenant_only
            || self.roles != 1
            || !self.unconfined
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains(class))
            || self.permissions.len() > allowed.len()
            || !self.permissions.contains(permission)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !allowed.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn authorize(
    tenant: i64,
    operation: Operation,
    writer: Access<'_>,
    approver: Option<Access<'_>>,
) -> Result<(), Denial> {
    if matches!(operation, Operation::Copy { .. }) {
        let [permission] = crate::USERS_CREATE;
        return writer.require_direct_user(tenant, permission, "system", SYSTEM);
    }
    let [permission] = crate::USERS_DELETE;
    writer.require_direct_user(tenant, permission, "system", SYSTEM)?;
    let second = approver.ok_or(Denial::Forbidden)?;
    second.require_direct_user(tenant, "compliance.write", "security", SECURITY)?;
    if writer.user.0 == second.user.0 {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

pub struct MailboxRetentionHoldPinGuard {
    binding: Binding,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
    pinned: Option<HoldPin>,
    spent: Vec<(CtOutput<Sha256>, i64)>,
}

impl MailboxRetentionHoldPinGuard {
    /// Seed with independently provisioned limits for this generation.
    pub fn new(binding: Binding, floor: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            held_floor: floor.validate(binding)?,
            last_now: 0,
            terminal: None,
            pinned: None,
            spent: Vec::new(),
        })
    }

    /// Feed protection evidence even on partial reads without a clock or login.
    /// A clear observation never grants access or releases a fence. A pin is
    /// releasable only against the same record in this generation.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        for (present, reason) in [
            (live.legal_hold == Some(true), Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == State::Compromised, Denial::Compromised),
            (live.state == State::Revoked, Denial::Revoked),
            (live.state == State::Disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        // Record positive evidence only. Check the pin and its age after
        // authorization, even for a release following a partial read.
        if let Some(pin @ HoldPin::Held { .. }) = live.pin {
            self.pinned.get_or_insert(pin);
        }
        Ok(())
    }

    /// Supply fresh sealed principals for each signer. A copy needs only
    /// the writer. Neither destructive operation grants quota credit.
    pub fn evaluate(
        &mut self,
        writer: Signer<'_>,
        approver: Option<Signer<'_>>,
        live: &Snapshot,
        request: Request,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.check(
            writer.into(),
            approver.map(Access::from),
            live,
            request,
            now,
        )
    }

    fn check(
        &mut self,
        writer: Access<'_>,
        approver: Option<Access<'_>>,
        live: &Snapshot,
        request: Request,
        now: i64,
    ) -> Result<Decision, Denial> {
        if request.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id, request.operation, writer, approver)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        if live.state != State::Active
            || live.legal_hold != Some(false)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }

        // An authorized tightening survives even when the requested write
        // fails. Advance the clock before reclaiming expired receipts.
        self.held_floor = policy;
        self.last_now = now;
        self.spent.retain(|(_, expires)| now < *expires);

        let pin = live.pin.ok_or(Denial::Unavailable)?;
        if self.pinned.is_some_and(|held| pin != held) {
            return Err(Denial::HoldPinned);
        }
        match pin {
            HoldPin::Held { pin_id, since } => {
                if pin_id <= 0 || !(0..=now).contains(&since) {
                    return Err(Denial::Unavailable);
                }
            }
            HoldPin::Clear if policy.require_hold_pin => return Err(Denial::HoldPinned),
            HoldPin::Clear => {}
        }
        if live.operation != Some(request.operation) {
            return Err(Denial::Unavailable);
        }
        let usage = live.usage.ok_or(Denial::Unavailable)?;
        let decision = match request.operation {
            Operation::Copy { folder, bytes } => {
                policy.check_folder(folder, bytes, usage)?;
                let quota = Quota::new(policy.warning_bytes, policy.quota_bytes)
                    .map_err(|_| Denial::InvalidPolicy)?;
                let status = quota.evaluate(usage, bytes).map_err(|_| Denial::Overflow)?;
                return match status {
                    QuotaStatus::QuotaReached => Err(Denial::QuotaReached),
                    _ => Ok(Decision::AdmitCopy(status)),
                };
            }
            Operation::HardPurge {
                folder,
                bytes,
                deleted_at,
                ..
            } => {
                if pin != HoldPin::Clear {
                    return Err(Denial::HoldPinned);
                }
                if policy.block_purge {
                    return Err(Denial::PurgeBlocked);
                }
                if bytes > policy.check_folder(folder, bytes, usage)? {
                    return Err(Denial::InvalidSize);
                }
                if !(0..=now).contains(&deleted_at) {
                    return Err(Denial::InvalidTime);
                }
                let item = Item { folder, deleted_at };
                if !item.expired(now, policy.min_retention_secs) {
                    return Err(Denial::RetentionActive);
                }
                Decision::PurgeEligible
            }
            Operation::RemoveHold { pin_id } => {
                let HoldPin::Held {
                    pin_id: held,
                    since,
                } = pin
                else {
                    return Err(Denial::Unavailable);
                };
                if policy.require_hold_pin || held != pin_id {
                    return Err(Denial::HoldPinned);
                }
                if since
                    .checked_add_unsigned(policy.min_retention_secs)
                    .is_none_or(|end| end > now)
                {
                    return Err(Denial::RetentionActive);
                }
                Decision::ReleaseEligible
            }
        };
        if usage.total_bytes().map_err(|_| Denial::Overflow)? > MAX_QUOTA_BYTES {
            return Err(Denial::InvalidSize);
        }
        self.consume(live.quorum, request, writer, approver)?;
        if decision == Decision::ReleaseEligible {
            // Reconcile the release under a fresh generation before reuse.
            self.terminal = Some(Denial::Revoked);
        }
        Ok(decision)
    }

    fn consume(
        &mut self,
        proof: Option<QuorumProof>,
        request: Request,
        writer: Access<'_>,
        approver: Option<Access<'_>>,
    ) -> Result<(), Denial> {
        let proof = proof.ok_or(Denial::InvalidQuorum)?;
        let presented = request.proof_digest.ok_or(Denial::InvalidQuorum)?;
        let digest = CtOutput::<Sha256>::new(proof.digest.into());
        if proof.binding != self.binding
            || proof.operation != request.operation
            || proof.writer != writer.user
            || Some(proof.approver) != approver.map(|a| a.user)
            || !(0..=self.last_now).contains(&proof.approved_at)
            || proof.expires_at <= self.last_now
            || proof.expires_at > MAX_TIME
            || digest == CtOutput::new([0; 32].into())
            || digest != CtOutput::new(presented.into())
        {
            return Err(Denial::InvalidQuorum);
        }
        if self.spent.iter().any(|(key, _)| key == &digest) {
            return Err(Denial::Replay);
        }
        if self.spent.len() >= MAX_RECEIPTS {
            return Err(Denial::Capacity);
        }
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.spent.push((digest, proof.expires_at));
        Ok(())
    }
}

impl Policy {
    fn check_folder(self, folder: Folder, bytes: u64, usage: Usage) -> Result<u64, Denial> {
        let (mask, stored) = match folder {
            Folder::Deletions => (DELETIONS, usage.deletions),
            Folder::Versions => (VERSIONS, usage.versions),
            Folder::Purges => (PURGES, usage.purges),
            Folder::DiscoveryHolds | Folder::SubstrateHolds => {
                return Err(Denial::RestrictedFolder)
            }
        };
        if self.allowed_folders & mask == 0 {
            return Err(Denial::RestrictedFolder);
        }
        if !(1..=MAX_QUOTA_BYTES).contains(&bytes) {
            return Err(Denial::InvalidSize);
        }
        Ok(stored)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::LazyLock;
    use Denial::*;

    type Guard = MailboxRetentionHoldPinGuard;
    const COPY: Operation = Operation::Copy {
        folder: Folder::Purges,
        bytes: 1,
    };
    const REMOVE: Operation = Operation::RemoveHold { pin_id: 7 };
    const PIN: HoldPin = HoldPin::Held {
        pin_id: 7,
        since: 10,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            mailbox_id: MailboxId::new(2).unwrap(),
            generation: Generation(3),
        }
    }

    fn policy() -> Policy {
        Policy {
            binding: binding(),
            min_retention_secs: 10,
            require_hold_pin: false,
            block_purge: false,
            warning_bytes: 80,
            quota_bytes: 100,
            allowed_folders: ALL_FOLDERS,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), policy()).unwrap()
    }

    fn purge() -> Operation {
        Operation::HardPurge {
            item_id: MessageId::new(6).unwrap(),
            folder: Folder::Purges,
            bytes: 10,
            deleted_at: 10,
        }
    }

    fn set(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|key| key.to_string()).collect()
    }

    fn writer() -> Access<'static> {
        static CLASSES: LazyLock<BTreeSet<String>> = LazyLock::new(|| set(&["system"]));
        static GRANTS: LazyLock<BTreeSet<String>> = LazyLock::new(|| set(SYSTEM));
        let session = (ActorId::new(4).unwrap(), Generation(1));
        Access {
            user: session,
            admin: session,
            domain: Some(1),
            direct: true,
            admin_scope: Some(1),
            tenant_only: true,
            roles: 1,
            unconfined: true,
            classes: Some(&CLASSES),
            permissions: &GRANTS,
        }
    }

    fn approver() -> Access<'static> {
        static CLASSES: LazyLock<BTreeSet<String>> = LazyLock::new(|| set(&["security"]));
        static GRANTS: LazyLock<BTreeSet<String>> = LazyLock::new(|| set(SECURITY));
        let session = (ActorId::new(5).unwrap(), Generation(2));
        Access {
            user: session,
            admin: session,
            classes: Some(&CLASSES),
            permissions: &GRANTS,
            ..writer()
        }
    }

    fn request(operation: Operation) -> Request {
        Request {
            binding: binding(),
            operation,
            proof_digest: Some([1; 32]),
        }
    }

    fn live(operation: Operation) -> Snapshot {
        Snapshot {
            binding: binding(),
            state: State::Active,
            legal_hold: Some(false),
            immutable: Some(false),
            locked: Some(false),
            pin: Some(if operation == REMOVE {
                PIN
            } else {
                HoldPin::Clear
            }),
            policy: Some(policy()),
            usage: Some(Usage {
                purges: 10,
                ..Usage::default()
            }),
            operation: Some(operation),
            quorum: Some(QuorumProof {
                binding: binding(),
                operation,
                writer: writer().user,
                approver: approver().user,
                approved_at: 10,
                expires_at: 100,
                digest: [1; 32],
            }),
        }
    }

    fn run(g: &mut Guard, snapshot: Snapshot, now: i64) -> Result<Decision, Denial> {
        let req = request(snapshot.operation.unwrap_or(COPY));
        g.check(writer(), Some(approver()), &snapshot, req, now)
    }

    fn foreign() -> [Binding; 3] {
        let b = binding();
        [
            Binding { tenant_id: 9, ..b },
            Binding {
                mailbox_id: MailboxId::new(8).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ]
    }

    #[test]
    fn binding_precedes_observation_and_every_latch() {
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
            assert_eq!(Guard::new(bad, policy()).err(), Some(Forbidden));
        }
        for other in foreign() {
            let mut g = guard();
            let held = Snapshot {
                legal_hold: Some(true),
                ..live(COPY)
            };
            let wrong = Request {
                binding: other,
                ..request(COPY)
            };
            let evidence = Snapshot {
                binding: other,
                ..held
            };
            assert_eq!(g.observe(&evidence), Err(Forbidden));
            assert_eq!(g.check(writer(), None, &held, wrong, 0), Err(Forbidden));
            assert_eq!(g.observe(&live(COPY)), Ok(()));
            let quarantine = Snapshot {
                state: State::Quarantined,
                ..live(COPY)
            };
            assert_eq!(
                g.check(writer(), None, &quarantine, wrong, 0),
                Err(Forbidden)
            );
            assert_eq!(g.observe(&held), Err(LegalHold));
            assert_eq!(g.observe(&evidence), Err(Forbidden));
            assert_eq!(
                g.check(writer(), None, &live(COPY), wrong, 0),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn clockless_fences_only_strengthen_even_on_unauthorized_partial_reads() {
        let mut g = guard();
        let mut s = Snapshot {
            policy: None,
            usage: None,
            ..live(purge())
        };
        for (state, reason) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Compromised, Compromised),
            (State::Compromised, Locked),
            (State::Compromised, Immutable),
            (State::Compromised, LegalHold),
        ] {
            s.state = state;
            s.locked = Some(matches!(reason, Locked | Immutable | LegalHold));
            s.immutable = Some(matches!(reason, Immutable | LegalHold));
            s.legal_hold = Some(reason == LegalHold);
            assert_eq!(guard().observe(&s), Err(reason));
            assert_eq!(
                g.check(writer(), None, &s, request(purge()), -1),
                Err(reason)
            );
            assert_eq!(g.observe(&live(COPY)), Err(reason));
        }
        assert_eq!(
            g.observe(&Snapshot {
                state: State::Revoked,
                ..live(COPY)
            }),
            Err(LegalHold)
        );
    }

    #[test]
    fn authorization_precedes_quarantine_clock_policy_and_inventory() {
        let mut g = guard();
        let mut s = Snapshot {
            state: State::Quarantined,
            policy: None,
            usage: None,
            ..live(purge())
        };
        assert_eq!(
            g.check(writer(), None, &s, request(purge()), -1),
            Err(Forbidden)
        );
        assert_eq!(run(&mut g, s, -1), Err(Quarantined));
        s.state = State::Active;
        assert_eq!(
            g.check(writer(), None, &s, request(purge()), -1),
            Err(Forbidden)
        );
        assert_eq!(run(&mut g, s, 1), Err(InvalidPolicy));
        for partial in [
            Snapshot {
                legal_hold: None,
                ..live(COPY)
            },
            Snapshot {
                immutable: None,
                ..live(COPY)
            },
            Snapshot {
                locked: None,
                ..live(COPY)
            },
            Snapshot {
                pin: None,
                ..live(COPY)
            },
            Snapshot {
                usage: None,
                ..live(COPY)
            },
            Snapshot {
                operation: None,
                ..live(COPY)
            },
            Snapshot {
                state: State::Unavailable,
                ..live(COPY)
            },
        ] {
            assert_eq!(run(&mut g, partial, 0), Err(Unavailable));
        }
        assert_eq!(
            run(&mut g, live(COPY), 0),
            Ok(Decision::AdmitCopy(QuotaStatus::BelowWarning))
        );
    }

    #[test]
    fn exact_sod_catalog_includes_shared_reads() {
        let source = include_str!("../../admin-identity/src/roles.rs");
        let (_, source) = source.split_once("const PERM_CLASSES:").unwrap();
        let (catalog, _) = source.split_once("];").unwrap();
        for (class, permissions) in [("system", SYSTEM), ("security", SECURITY)] {
            let canonical: BTreeSet<_> = catalog
                .lines()
                .filter_map(|line| line.split_once(", &["))
                .filter(|(_, classes)| classes.split('"').any(|key| key == class))
                .map(|(key, _)| key.split('"').nth(1).unwrap())
                .collect();
            assert_eq!(canonical, permissions.iter().copied().collect());
        }
    }

    #[test]
    fn both_signers_need_direct_single_role_tenant_authority() {
        let w = writer();
        let a = approver();
        assert_eq!(authorize(1, COPY, w, None), Ok(()));
        assert_eq!(authorize(1, purge(), w, Some(a)), Ok(()));
        assert_eq!(authorize(1, REMOVE, w, None), Err(Forbidden));
        let same_actor = (w.user.0, Generation(2));
        assert_eq!(
            authorize(
                1,
                REMOVE,
                w,
                Some(Access {
                    user: same_actor,
                    admin: same_actor,
                    ..a
                })
            ),
            Err(Forbidden)
        );
        for valid in [w, a] {
            let zero = (valid.user.0, Generation(0));
            let required = if valid.user == w.user {
                "users.delete"
            } else {
                "compliance.write"
            };
            for bad in [
                Access {
                    direct: false,
                    ..valid
                },
                Access {
                    admin: zero,
                    ..valid
                },
                Access {
                    user: zero,
                    admin: zero,
                    ..valid
                },
                Access {
                    domain: None,
                    ..valid
                },
                Access {
                    domain: Some(2),
                    ..valid
                },
                Access {
                    admin_scope: None,
                    ..valid
                },
                Access {
                    admin_scope: Some(2),
                    ..valid
                },
                Access {
                    tenant_only: false,
                    ..valid
                },
                Access { roles: 0, ..valid },
                Access { roles: 2, ..valid },
                Access {
                    unconfined: false,
                    ..valid
                },
                Access {
                    classes: None,
                    ..valid
                },
                Access {
                    classes: Some(&set(&["audit"])),
                    ..valid
                },
                Access {
                    classes: Some(&set(&["system", "security"])),
                    ..valid
                },
                Access {
                    permissions: &set(&["users.read"]),
                    ..valid
                },
                Access {
                    permissions: &set(&[required, "users.impersonate"]),
                    ..valid
                },
                Access {
                    permissions: &set(&[required, "audit.read"]),
                    ..valid
                },
                Access {
                    permissions: &set(&[required, "unknown"]),
                    ..valid
                },
            ] {
                let (first, second) = if valid.user == w.user {
                    (bad, a)
                } else {
                    (w, bad)
                };
                assert_eq!(authorize(1, purge(), first, Some(second)), Err(Forbidden));
            }
        }
    }

    // Policy and quota regressions.
    #[test]
    fn stale_looser_reads_cannot_undo_any_tightening_even_after_denial() {
        let mut g = guard();
        let tight = Policy {
            min_retention_secs: 30,
            warning_bytes: 11,
            quota_bytes: 12,
            allowed_folders: PURGES,
            ..policy()
        };
        assert_eq!(
            run(
                &mut g,
                Snapshot {
                    policy: Some(tight),
                    ..live(purge())
                },
                20
            ),
            Err(RetentionActive)
        );
        assert_eq!(run(&mut g, live(purge()), 39), Err(RetentionActive));
        assert_eq!(
            run(&mut g, live(COPY), 39),
            Ok(Decision::AdmitCopy(QuotaStatus::Warning))
        );
        let copy = |folder, bytes| live(Operation::Copy { folder, bytes });
        assert_eq!(run(&mut g, copy(Folder::Purges, 2), 39), Err(QuotaReached));
        assert_eq!(
            run(&mut g, copy(Folder::Versions, 1), 39),
            Err(RestrictedFolder)
        );
        assert!(g.held_floor == tight);
        assert_eq!(run(&mut g, live(purge()), 40), Ok(Decision::PurgeEligible));

        let mut g = guard();
        let blocked = Policy {
            block_purge: true,
            ..policy()
        };
        assert_eq!(
            run(
                &mut g,
                Snapshot {
                    policy: Some(blocked),
                    ..live(purge())
                },
                20
            ),
            Err(PurgeBlocked)
        );
        assert_eq!(run(&mut g, live(purge()), 21), Err(PurgeBlocked));
        let pin = Policy {
            require_hold_pin: true,
            ..policy()
        };
        assert_eq!(
            run(
                &mut g,
                Snapshot {
                    policy: Some(pin),
                    ..live(COPY)
                },
                22
            ),
            Err(HoldPinned)
        );
        assert_eq!(run(&mut g, live(COPY), 23), Err(HoldPinned));
        assert_eq!(run(&mut g, live(REMOVE), 24), Err(HoldPinned));
        assert!(g.held_floor.require_hold_pin && g.held_floor.block_purge);
    }

    #[test]
    fn disjoint_intersection_bad_policy_and_bad_time_preserve_floors_clock_and_receipts() {
        let mut g = guard();
        let floor = Policy {
            allowed_folders: PURGES,
            ..policy()
        };
        assert_eq!(
            run(
                &mut g,
                Snapshot {
                    policy: Some(floor),
                    ..live(purge())
                },
                20
            ),
            Ok(Decision::PurgeEligible)
        );
        let tighter = Policy {
            block_purge: true,
            ..policy()
        };
        let disjoint = Policy {
            allowed_folders: VERSIONS,
            ..tighter
        };
        assert!(disjoint.validate(binding()).is_ok());
        for p in [
            None,
            Some(disjoint),
            Some(Policy {
                allowed_folders: 0,
                ..tighter
            }),
            Some(Policy {
                allowed_folders: u8::MAX,
                ..tighter
            }),
            Some(Policy {
                binding: foreign()[0],
                ..tighter
            }),
            Some(Policy {
                min_retention_secs: 0,
                ..tighter
            }),
            Some(Policy {
                min_retention_secs: u64::MAX,
                ..tighter
            }),
            Some(Policy {
                warning_bytes: 0,
                ..tighter
            }),
            Some(Policy {
                quota_bytes: 80,
                ..tighter
            }),
            Some(Policy {
                quota_bytes: u64::MAX,
                ..tighter
            }),
        ] {
            assert_eq!(
                run(
                    &mut g,
                    Snapshot {
                        policy: p,
                        ..live(COPY)
                    },
                    101
                ),
                Err(InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, 19, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                run(
                    &mut g,
                    Snapshot {
                        policy: Some(tighter),
                        ..live(COPY)
                    },
                    now
                ),
                Err(InvalidTime)
            );
        }
        assert!(g.held_floor == floor);
        assert_eq!(g.last_now, 20);
        assert_eq!(run(&mut g, live(purge()), 21), Err(Replay));
    }

    #[test]
    fn quota_counts_every_folder_including_protected_copies_without_purge_credit() {
        let usage = Usage {
            deletions: 5,
            versions: 10,
            purges: 10,
            discovery_holds: 25,
            substrate_holds: 29,
        };
        let copy = |folder, bytes| Snapshot {
            usage: Some(usage),
            ..live(Operation::Copy { folder, bytes })
        };
        let mut g = guard();
        assert_eq!(
            run(&mut g, copy(Folder::Purges, 1), 0),
            Ok(Decision::AdmitCopy(QuotaStatus::Warning))
        );
        assert_eq!(
            run(&mut g, copy(Folder::Versions, 21), 0),
            Err(QuotaReached)
        );
        for bytes in [0, u64::MAX] {
            assert_eq!(
                run(&mut g, copy(Folder::Purges, bytes), 0),
                Err(InvalidSize)
            );
        }
        for folder in [Folder::DiscoveryHolds, Folder::SubstrateHolds] {
            assert_eq!(run(&mut g, copy(folder, 1), 0), Err(RestrictedFolder));
        }
        let huge = Usage {
            purges: u64::MAX,
            ..Usage::default()
        };
        assert_eq!(
            run(
                &mut g,
                Snapshot {
                    usage: Some(huge),
                    ..live(COPY)
                },
                0
            ),
            Err(Overflow)
        );
        let short = Usage { purges: 9, ..usage };
        assert_eq!(
            run(
                &mut g,
                Snapshot {
                    usage: Some(short),
                    ..live(purge())
                },
                20
            ),
            Err(InvalidSize)
        );
        assert_eq!(
            run(
                &mut g,
                Snapshot {
                    usage: Some(usage),
                    ..live(purge())
                },
                20
            ),
            Ok(Decision::PurgeEligible)
        );
        assert_eq!(
            run(&mut g, copy(Folder::Deletions, 21), 20),
            Err(QuotaReached)
        );
    }

    #[test]
    fn clockless_pin_survives_partial_reads_and_cannot_be_swapped_for_release() {
        let mut g = guard();
        let partial = Snapshot {
            pin: Some(PIN),
            policy: None,
            usage: None,
            ..live(COPY)
        };
        assert_eq!(g.observe(&partial), Ok(()));
        assert_eq!(run(&mut g, live(purge()), 20), Err(HoldPinned));
        let backdated = Snapshot {
            pin: Some(HoldPin::Held {
                pin_id: 7,
                since: 0,
            }),
            ..live(REMOVE)
        };
        assert_eq!(run(&mut g, backdated, 20), Err(HoldPinned));
        assert_eq!(run(&mut g, live(REMOVE), 20), Ok(Decision::ReleaseEligible));
    }

    #[test]
    fn pin_blocks_purge_and_disappearing_pin_requires_a_new_generation() {
        let mut g = guard();
        assert_eq!(
            run(
                &mut g,
                Snapshot {
                    pin: Some(PIN),
                    ..live(purge())
                },
                19
            ),
            Err(HoldPinned)
        );
        assert_eq!(run(&mut g, live(purge()), 20), Err(HoldPinned));
        assert_eq!(run(&mut g, live(REMOVE), 20), Ok(Decision::ReleaseEligible));
        assert_eq!(run(&mut g, live(purge()), 21), Err(Revoked));
        assert_eq!(run(&mut guard(), live(REMOVE), 19), Err(RetentionActive));
        assert_eq!(
            run(
                &mut guard(),
                Snapshot {
                    pin: Some(HoldPin::Clear),
                    ..live(REMOVE)
                },
                20
            ),
            Err(Unavailable)
        );
    }

    #[test]
    fn exact_nonzero_authenticated_quorum_is_required_for_each_destructive_action() {
        for op in [purge(), REMOVE] {
            let mut g = guard();
            let s = live(op);
            let proof = s.quorum.unwrap();
            assert_eq!(
                run(&mut g, Snapshot { quorum: None, ..s }, 20),
                Err(InvalidQuorum)
            );
            for invalid in [
                QuorumProof {
                    writer: proof.approver,
                    ..proof
                },
                QuorumProof {
                    approver: proof.writer,
                    ..proof
                },
                QuorumProof {
                    operation: COPY,
                    ..proof
                },
                QuorumProof {
                    binding: foreign()[1],
                    ..proof
                },
                QuorumProof {
                    approved_at: -1,
                    ..proof
                },
                QuorumProof {
                    approved_at: 21,
                    ..proof
                },
                QuorumProof {
                    expires_at: 20,
                    ..proof
                },
                QuorumProof {
                    expires_at: i64::MAX,
                    ..proof
                },
                QuorumProof {
                    digest: [2; 32],
                    ..proof
                },
            ] {
                assert_eq!(
                    run(
                        &mut g,
                        Snapshot {
                            quorum: Some(invalid),
                            ..s
                        },
                        20
                    ),
                    Err(InvalidQuorum)
                );
            }
            for digest in [None, Some([0; 32])] {
                let zero = Snapshot {
                    quorum: Some(QuorumProof {
                        digest: [0; 32],
                        ..proof
                    }),
                    ..s
                };
                let req = Request {
                    proof_digest: digest,
                    ..request(op)
                };
                assert_eq!(
                    g.check(writer(), Some(approver()), &zero, req, 20),
                    Err(InvalidQuorum)
                );
            }
            assert!(g.spent.is_empty());
            assert!(run(&mut g, s, 20).is_ok());
        }
    }

    #[test]
    fn replay_is_per_receipt_and_expiry_frees_capacity_without_clock_rollback() {
        let mut g = guard();
        let s = live(purge());
        let use_key = |g: &mut Guard, id: usize, now| {
            use sha2::Digest as _;
            let digest = Sha256::digest(id.to_be_bytes());
            let digest: [u8; 32] = digest.into();
            let proof = QuorumProof {
                digest,
                expires_at: if id == 0 { 30 } else { 100 },
                ..s.quorum.unwrap()
            };
            let req = Request {
                proof_digest: Some(digest),
                ..request(purge())
            };
            g.check(
                writer(),
                Some(approver()),
                &Snapshot {
                    quorum: Some(proof),
                    ..s
                },
                req,
                now,
            )
        };
        for key in 0..MAX_RECEIPTS {
            assert_eq!(use_key(&mut g, key, 20), Ok(Decision::PurgeEligible));
        }
        assert_eq!(use_key(&mut g, 0, 21), Err(Replay));
        assert_eq!(use_key(&mut g, MAX_RECEIPTS, 21), Err(Capacity));
        assert_eq!(
            use_key(&mut g, MAX_RECEIPTS, 30),
            Ok(Decision::PurgeEligible)
        );
        assert_eq!(use_key(&mut g, 1, 30), Err(Replay));
        assert_eq!(use_key(&mut g, 0, 29), Err(InvalidTime));
        assert_eq!(use_key(&mut g, 0, 30), Err(InvalidQuorum));
    }
}
