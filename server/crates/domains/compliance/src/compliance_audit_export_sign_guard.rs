//! One audit export under the job lock. Load the approved snapshot and a
//! dedicated random signing key independently of the chunks. The approval
//! service signs only after the second custodian approves that exact snapshot.
//! Re-resolve both principals for every chunk. Keep verified bytes private
//! until Complete and the mandatory audit commit, then release only those bytes.
//! Persist terminal evidence even on denial and never reopen a spent binding.
//! No I/O. Only fieldless outcomes are suitable for diagnostics.
#![forbid(unsafe_code)]

use crate::audit_hash_chain_guard::{self as chain, Link};
pub use crate::audit_hash_chain_guard::{AuditEntry, Checkpoint, MAX_ENTRIES, MAX_EXPORT_BYTES};
pub use crate::mailbox_audit_query::MAX_WINDOW_US;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{
    digest::{self, CtOutput, Mac},
    Digest as _, Sha256,
};
use std::collections::BTreeSet;

const MAX_UNIX_US: i64 = 253_402_300_799_999_999;
const ZERO: Digest = Digest([0; 32]);
const EXPORT: &str = "audit.export";
const APPROVE: &str = "compliance.write";

// Audit and security columns of admin-identity's private PERM_CLASSES.
// Test parity with the catalog, including permissions shared across classes.
const AUDIT: &[&str] = &[
    "users.read",
    "compliance.read",
    "audit.read",
    EXPORT,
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
    APPROVE,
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
    pub export_id: i64,
    pub actor_id: ActorId,
    pub generation: Generation,
}

/// Inclusive UTC Unix microseconds. The sequence interval is (before, head].
/// Only the implicit genesis predecessor (None) has an all-zero digest.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub approver_id: ActorId,
    pub approver_generation: Generation,
    pub start_us: i64,
    pub end_us: i64,
    pub before: Option<Checkpoint>,
    pub head: Checkpoint,
    /// Exact total UTF-8 action and payload bytes, as in audit_export_hmac_guard.
    pub bytes: usize,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_span_us: i64,
    pub max_rows: usize,
    pub max_bytes: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
    Wiped,
    Cloned,
    Replayed,
}

/// Server-owned evidence. Supply fences even when policy resolution failed.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub state: State,
    pub policy: Option<Policy>,
}

pub struct Signer<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

/// The predecessor is derived from the verified cursor, never from the row.
#[derive(Clone, Copy)]
pub struct Record<'a> {
    pub entry: AuditEntry<'a>,
    pub digest: Digest,
}

#[derive(Clone, Copy)]
pub struct Chunk<'a> {
    pub binding: Binding,
    pub chain_head: Digest,
    pub records: &'a [Record<'a>],
    pub final_chunk: bool,
    /// Full HMAC-SHA256 from the approval service. V1 authenticates
    /// `setjoin/compliance/audit-export-sign/v1\0`, tenant, export, requester
    /// and generation, approver and generation, start, end, total bytes,
    /// both snapshot checkpoints (sequence, time, digest), chunk predecessor
    /// and tail digests, then one finality byte (0 or 1). Integers occupy
    /// eight big-endian bytes. Digests are raw. Genesis fields are zero.
    pub signature: Option<&'a [u8]>,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub enum Progress {
    Pending,
    Complete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Quarantined,
    Forbidden,
    InvalidTime,
    InvalidPolicy,
    InvalidRange,
    InvalidDigest,
    InvalidSignature,
    InvalidChain,
    RowLimit,
    ByteLimit,
    Incomplete,
    AllocationFailed,
}

type Session = (ActorId, Generation);

struct Authority<'a> {
    user: Session,
    admin: Session,
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

#[derive(Clone, Copy)]
enum Role {
    Requester,
    Approver,
}

impl Authority<'_> {
    fn require_direct_user(&self, tenant: i64, expected: Session) -> Result<(), Denial> {
        if self.user != expected
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        &self,
        snapshot: &Snapshot,
        role: Role,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let b = snapshot.binding;
        let (session, permission, expected, allowed) = match role {
            Role::Requester => ((b.actor_id, b.generation), EXPORT, "audit", AUDIT),
            Role::Approver => (
                (snapshot.approver_id, snapshot.approver_generation),
                APPROVE,
                "security",
                SECURITY,
            ),
        };
        self.require_direct_user(b.tenant_id, session)?;
        // Both votes on a global audit export require an unrestricted grant
        // for the exact operation, even if another role is unrestricted.
        if self.admin_scope.is_some()
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > allowed.len()
            || !self.permissions.contains(permission)
            || self
                .permissions
                .iter()
                .any(|p| !allowed.contains(&p.as_str()))
            || !global_any(&[permission])
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl Signer<'_> {
    fn verify(self, snapshot: &Snapshot, role: Role) -> Result<(), Denial> {
        let Self { user, admin } = self;
        Authority {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
        .authorize(snapshot, role, |wanted| admin.global_any(wanted))
    }
}

fn pin(digest: Digest) -> CtOutput<Sha256> {
    CtOutput::new(digest.0.into())
}

fn nonzero(digest: Digest) -> Result<(), Denial> {
    if pin(digest) == pin(ZERO) {
        return Err(Denial::InvalidDigest);
    }
    Ok(())
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if self.tenant_id != ceiling.tenant_id
            || !(1..=ceiling.max_span_us).contains(&self.max_span_us)
            || !(1..=ceiling.max_rows).contains(&self.max_rows)
            || !(1..=ceiling.max_bytes).contains(&self.max_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

impl Snapshot {
    fn predecessor(&self) -> Checkpoint {
        self.before.unwrap_or(Checkpoint {
            tenant_id: self.binding.tenant_id,
            sequence: 0,
            occurred_at_us: 0,
            digest: ZERO,
        })
    }

    fn check_limits(&self, policy: Policy) -> Result<(), Denial> {
        let span = self
            .end_us
            .checked_sub(self.start_us)
            .ok_or(Denial::InvalidRange)?;
        if !(0..=policy.max_span_us).contains(&span) {
            return Err(Denial::InvalidRange);
        }
        let rows = self
            .head
            .sequence
            .checked_sub(self.predecessor().sequence)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(Denial::RowLimit)?;
        if !(1..=policy.max_rows).contains(&rows) {
            return Err(Denial::RowLimit);
        }
        if !(1..=policy.max_bytes).contains(&self.bytes) {
            return Err(Denial::ByteLimit);
        }
        Ok(())
    }

    fn validate(&self, ceiling: Policy) -> Result<(), Denial> {
        let b = self.binding;
        if b.tenant_id <= 0
            || b.export_id <= 0
            || b.generation == Generation(0)
            || self.approver_generation == Generation(0)
            || b.actor_id == self.approver_id
            || self.head.tenant_id != b.tenant_id
            || self.before.is_some_and(|p| p.tenant_id != b.tenant_id)
        {
            return Err(Denial::BindingMismatch);
        }
        ceiling.validate(Policy {
            tenant_id: b.tenant_id,
            max_span_us: MAX_WINDOW_US,
            max_rows: MAX_ENTRIES,
            max_bytes: MAX_EXPORT_BYTES,
        })?;
        if self.start_us < 0
            || self.end_us > MAX_UNIX_US
            || !(self.start_us..=self.end_us).contains(&self.head.occurred_at_us)
        {
            return Err(Denial::InvalidRange);
        }
        nonzero(self.head.digest)?;
        if let Some(before) = self.before {
            nonzero(before.digest)?;
            if before.sequence <= 0
                || !(0..=self.head.occurred_at_us).contains(&before.occurred_at_us)
            {
                return Err(Denial::InvalidRange);
            }
        }
        self.check_limits(ceiling)
    }
}

// Fixed 32-byte RFC 2104 key, as in audit_export_hmac_guard. Keep only the
// keyed SHA-256 states. The sibling's HMAC type is private to that module.
#[derive(Clone)]
struct ApprovalMac {
    inner: Sha256,
    outer: Sha256,
}

impl ApprovalMac {
    fn new(snapshot: &Snapshot, key: &[u8; 32]) -> Result<Self, Denial> {
        nonzero(Digest(*key))?;
        let pad = |byte| {
            let mut block = [byte; 64];
            for (slot, k) in block.iter_mut().zip(key) {
                *slot ^= k;
            }
            Sha256::new().chain_update(block)
        };
        let b = snapshot.binding;
        let bytes = u64::try_from(snapshot.bytes).map_err(|_| Denial::ByteLimit)?;
        let mut inner = pad(0x36)
            .chain_update(b"setjoin/compliance/audit-export-sign/v1\0")
            .chain_update(b.tenant_id.to_be_bytes())
            .chain_update(b.export_id.to_be_bytes())
            .chain_update(b.actor_id.get().to_be_bytes())
            .chain_update(b.generation.0.to_be_bytes())
            .chain_update(snapshot.approver_id.get().to_be_bytes())
            .chain_update(snapshot.approver_generation.0.to_be_bytes())
            .chain_update(snapshot.start_us.to_be_bytes())
            .chain_update(snapshot.end_us.to_be_bytes())
            .chain_update(bytes.to_be_bytes());
        for checkpoint in [snapshot.predecessor(), snapshot.head] {
            inner.update(checkpoint.sequence.to_be_bytes());
            inner.update(checkpoint.occurred_at_us.to_be_bytes());
            inner.update(checkpoint.digest.0);
        }
        Ok(Self {
            inner,
            outer: pad(0x5c),
        })
    }

    fn verify_chunk(
        &self,
        parent: Digest,
        tail: Digest,
        final_chunk: bool,
        tag: &[u8],
    ) -> Result<(), Denial> {
        let supplied = Digest(tag.try_into().map_err(|_| Denial::InvalidSignature)?);
        nonzero(supplied).map_err(|_| Denial::InvalidSignature)?;
        self.clone()
            .chain_update(parent.0)
            .chain_update(tail.0)
            .chain_update([u8::from(final_chunk)])
            .verify_slice(tag)
            .map_err(|_| Denial::InvalidSignature)
    }
}

// Use RustCrypto's full-width, constant-time Mac::verify_slice.
impl digest::MacMarker for ApprovalMac {}

impl digest::OutputSizeUser for ApprovalMac {
    type OutputSize = <Sha256 as digest::OutputSizeUser>::OutputSize;
}

impl digest::Update for ApprovalMac {
    fn update(&mut self, data: &[u8]) {
        digest::Update::update(&mut self.inner, data);
    }
}

impl digest::FixedOutput for ApprovalMac {
    fn finalize_into(self, out: &mut digest::Output<Self>) {
        *out = self.outer.chain_update(self.inner.finalize()).finalize();
    }
}

pub struct AuditExportSignGuard {
    snapshot: Snapshot,
    ceiling: Policy,
    mac: ApprovalMac,
    cursor: Checkpoint,
    bytes: usize,
    last_now: i64,
    legal_hold: bool,
    immutable: bool,
    locked: bool,
    revoked: bool,
}

impl AuditExportSignGuard {
    /// Construct only for a fresh job, with independently trusted checkpoints.
    pub fn new(snapshot: Snapshot, ceiling: Policy, key: &[u8; 32]) -> Result<Self, Denial> {
        snapshot.validate(ceiling)?;
        Ok(Self {
            snapshot,
            ceiling,
            mac: ApprovalMac::new(&snapshot, key)?,
            cursor: snapshot.predecessor(),
            bytes: 0,
            last_now: 0,
            legal_hold: false,
            immutable: false,
            locked: false,
            revoked: false,
        })
    }

    /// Record every matching terminal fact, even when a stronger one already
    /// blocks delivery. No clock, principal, signature or policy is needed.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.snapshot.binding {
            return Err(Denial::BindingMismatch);
        }
        self.legal_hold |= live.legal_hold;
        self.immutable |= live.immutable;
        self.locked |= live.locked;
        self.revoked |= matches!(
            live.state,
            State::Revoked | State::Wiped | State::Cloned | State::Replayed
        );
        if self.legal_hold {
            return Err(Denial::LegalHold);
        }
        if self.immutable {
            return Err(Denial::Immutable);
        }
        if self.locked {
            return Err(Denial::Locked);
        }
        if self.revoked {
            return Err(Denial::Revoked);
        }
        Ok(())
    }

    pub fn check(
        &mut self,
        requester: Signer<'_>,
        approver: Signer<'_>,
        live: Live,
        chunk: Chunk<'_>,
        now_us: i64,
    ) -> Result<Progress, Denial> {
        self.check_with(live, chunk, now_us, |snapshot| {
            requester.verify(snapshot, Role::Requester)?;
            approver.verify(snapshot, Role::Approver)
        })
    }

    fn check_with(
        &mut self,
        live: Live,
        chunk: Chunk<'_>,
        now_us: i64,
        authorize: impl FnOnce(&Snapshot) -> Result<(), Denial>,
    ) -> Result<Progress, Denial> {
        // Stale input cannot hide a matching fence or probe a different job.
        let matches = chunk.binding == self.snapshot.binding;
        let observed = self.observe(live);
        if !matches {
            return Err(Denial::BindingMismatch);
        }
        observed?;
        if !(self.last_now..=MAX_UNIX_US).contains(&now_us) || now_us < self.snapshot.end_us {
            return Err(Denial::InvalidTime);
        }
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        self.snapshot.check_limits(policy)?;
        let count = i64::try_from(chunk.records.len()).map_err(|_| Denial::RowLimit)?;
        let end = self
            .cursor
            .sequence
            .checked_add(count)
            .ok_or(Denial::RowLimit)?;
        let head = self.snapshot.head;
        if count == 0 || end > head.sequence || chunk.final_chunk != (end == head.sequence) {
            return Err(Denial::Incomplete);
        }
        authorize(&self.snapshot)?;
        nonzero(chunk.chain_head)?;
        if pin(chunk.chain_head) != pin(head.digest) {
            return Err(Denial::InvalidDigest);
        }
        let last = chunk.records.last().ok_or(Denial::Incomplete)?;
        nonzero(last.digest)?;
        self.mac.verify_chunk(
            self.cursor.digest,
            last.digest,
            chunk.final_chunk,
            chunk.signature.ok_or(Denial::InvalidSignature)?,
        )?;
        let tail = if chunk.final_chunk {
            head
        } else {
            Checkpoint {
                tenant_id: live.binding.tenant_id,
                sequence: end,
                occurred_at_us: last.entry.occurred_at_us,
                digest: last.digest,
            }
        };
        let bytes = self.verify_records(chunk, tail)?;
        self.cursor = tail;
        self.bytes = bytes;
        self.last_now = now_us;
        if chunk.final_chunk {
            self.revoked = true;
            Ok(Progress::Complete)
        } else {
            Ok(Progress::Pending)
        }
    }

    fn verify_records(&self, chunk: Chunk<'_>, tail: Checkpoint) -> Result<usize, Denial> {
        // The checked sequence delta bounds this scratch space. Borrow text
        // in place and let the canonical verifier replay each SHA-256 link.
        let mut links = Vec::new();
        links
            .try_reserve(chunk.records.len())
            .map_err(|_| Denial::AllocationFailed)?;
        let mut parent_digest = self.cursor.digest;
        let mut bytes = self.bytes;
        for &Record { entry, digest } in chunk.records {
            if entry.tenant_id != self.snapshot.binding.tenant_id {
                return Err(Denial::BindingMismatch);
            }
            if !(self.snapshot.start_us..=self.snapshot.head.occurred_at_us)
                .contains(&entry.occurred_at_us)
            {
                return Err(Denial::InvalidRange);
            }
            nonzero(digest)?;
            bytes = bytes
                .checked_add(entry.action.len())
                .and_then(|n| n.checked_add(entry.payload.len()))
                .filter(|n| *n <= self.snapshot.bytes)
                .ok_or(Denial::ByteLimit)?;
            links.push(Link {
                entry,
                parent_digest,
                digest,
            });
            parent_digest = digest;
        }
        if chunk.final_chunk != (bytes == self.snapshot.bytes) {
            return Err(Denial::Incomplete);
        }
        chain::verify(self.snapshot.binding.tenant_id, self.cursor, tail, &links)
            .map_err(|_| Denial::InvalidChain)?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Guard = AuditExportSignGuard;
    const KEY: [u8; 32] = [7; 32];
    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_span_us: 15,
        max_rows: 2,
        max_bytes: 34,
    };
    // Independent .NET HMACSHA256 vectors over the two canonical links
    // from audit_hash_chain_guard. Test both chunking choices.
    const FIRST: &str = "100eff34147da2f9c34dee6609be1880de36828814c5103c17749bcfa537e193";
    const LAST: &str = "25fe36f256f2c189d0982cf23e4e97347a9d1f162372b4ed6f5a1dec132200d6";
    const WHOLE: &str = "7e75fb0c0fb683f788a20bb079e60a3f278e5ea6422baf190d8500f6d4175523";

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn records() -> [Record<'static>; 2] {
        let first = Record {
            entry: AuditEntry {
                tenant_id: 7,
                sequence: 1,
                occurred_at_us: 0,
                action: "audit.read",
                payload: "first",
            },
            digest: Digest::from_hex(
                "b6476a91f7bcf9de136ce8c92c37877365a60d17e460d2be94d06fe0a837f2ac",
            )
            .unwrap(),
        };
        let last = Record {
            entry: AuditEntry {
                tenant_id: 7,
                sequence: 2,
                occurred_at_us: 15,
                action: "audit.export",
                payload: "A\tB\r\n\u{e9}",
            },
            digest: Digest::from_hex(
                "869d308611395ef3502947d49acbd3e47ec48a14c4ab1e0f618e086855bfb8f5",
            )
            .unwrap(),
        };
        [first, last]
    }

    fn snapshot() -> Snapshot {
        Snapshot {
            binding: Binding {
                tenant_id: 7,
                export_id: 9,
                actor_id: actor(11),
                generation: Generation(3),
            },
            approver_id: actor(12),
            approver_generation: Generation(4),
            start_us: 0,
            end_us: 15,
            before: None,
            head: Checkpoint {
                tenant_id: 7,
                sequence: 2,
                occurred_at_us: 15,
                digest: records()[1].digest,
            },
            bytes: 34,
        }
    }

    fn live() -> Live {
        Live {
            binding: snapshot().binding,
            legal_hold: false,
            immutable: false,
            locked: false,
            state: State::Active,
            policy: Some(POLICY),
        }
    }

    fn chunk<'a>(rows: &'a [Record<'a>], tag: &'a Digest, final_chunk: bool) -> Chunk<'a> {
        Chunk {
            binding: snapshot().binding,
            chain_head: snapshot().head.digest,
            records: rows,
            final_chunk,
            signature: Some(&tag.0),
        }
    }

    fn guard() -> Guard {
        Guard::new(snapshot(), POLICY, &KEY).unwrap()
    }

    fn check(g: &mut Guard, c: Chunk<'_>) -> Result<Progress, Denial> {
        g.check_with(live(), c, 15, |_| Ok(()))
    }

    #[test]
    fn full_snapshot_or_two_signed_chunks_release_once() {
        let rows = records();
        let whole = Digest::from_hex(WHOLE).unwrap();
        let first = Digest::from_hex(FIRST).unwrap();
        let last = Digest::from_hex(LAST).unwrap();
        let a = chunk(&rows[..1], &first, false);
        let b = chunk(&rows[1..], &last, true);
        let mut g = guard();
        assert_eq!(check(&mut g, a), Ok(Progress::Pending));
        assert_eq!(check(&mut g, a), Err(Denial::Incomplete));
        assert_eq!(
            check(
                &mut g,
                Chunk {
                    chain_head: rows[0].digest,
                    ..b
                }
            ),
            Err(Denial::InvalidDigest)
        );
        assert_eq!(
            check(
                &mut g,
                Chunk {
                    signature: Some(&first.0),
                    ..b
                }
            ),
            Err(Denial::InvalidSignature)
        );
        assert_eq!(g.cursor.sequence, 1);
        assert_eq!(g.bytes, 15);
        assert_eq!(check(&mut g, b), Ok(Progress::Complete));
        assert_eq!(check(&mut g, b), Err(Denial::Revoked));
        assert_eq!(
            check(&mut guard(), chunk(&rows, &whole, true)),
            Ok(Progress::Complete)
        );
    }

    #[test]
    fn retained_range_can_be_a_single_instant() {
        let rows = records();
        let plan = Snapshot {
            before: Some(Checkpoint {
                tenant_id: 7,
                sequence: 1,
                occurred_at_us: 0,
                digest: rows[0].digest,
            }),
            start_us: 15,
            bytes: 19,
            ..snapshot()
        };
        let tag =
            Digest::from_hex("1faec0550bc2947d85bd220250c94cdd5c505ae90d172a323128bd987f7bdcbc")
                .unwrap();
        let mut g = Guard::new(plan, POLICY, &KEY).unwrap();
        assert_eq!(
            check(&mut g, chunk(&rows[1..], &tag, true)),
            Ok(Progress::Complete)
        );
    }

    #[test]
    fn refuses_truncation_unsigned_or_substituted_approval_without_advancing() {
        let rows = records();
        let tag = Digest::from_hex(WHOLE).unwrap();
        let c = chunk(&rows, &tag, true);
        let mut g = guard();
        for signature in [
            None,
            Some(&tag.0[..31]),
            Some(&[0; 32][..]),
            Some(&[1; 33][..]),
        ] {
            assert_eq!(
                check(&mut g, Chunk { signature, ..c }),
                Err(Denial::InvalidSignature)
            );
        }
        for i in 0..32 {
            let mut changed = tag;
            changed.0[i] ^= 1;
            assert_eq!(
                check(&mut g, chunk(&rows, &changed, true)),
                Err(Denial::InvalidSignature)
            );
        }
        for bad in [
            Chunk { records: &[], ..c },
            Chunk {
                records: &rows[..1],
                ..c
            },
            Chunk {
                final_chunk: false,
                ..c
            },
            Chunk {
                records: &[rows[0], rows[1], rows[1]],
                ..c
            },
        ] {
            assert_eq!(check(&mut g, bad), Err(Denial::Incomplete));
        }
        assert_eq!(
            check(
                &mut g,
                Chunk {
                    chain_head: ZERO,
                    ..c
                }
            ),
            Err(Denial::InvalidDigest)
        );
        assert_eq!(g.cursor.sequence, 0);
        assert_eq!((g.bytes, g.last_now), (0, 0));
        let mut wrong_key = Guard::new(snapshot(), POLICY, &[8; 32]).unwrap();
        assert_eq!(check(&mut wrong_key, c), Err(Denial::InvalidSignature));
        let s = snapshot();
        for plan in [
            Snapshot {
                binding: Binding {
                    export_id: 8,
                    ..s.binding
                },
                ..s
            },
            Snapshot {
                binding: Binding {
                    actor_id: actor(17),
                    ..s.binding
                },
                ..s
            },
            Snapshot {
                binding: Binding {
                    generation: Generation(5),
                    ..s.binding
                },
                ..s
            },
            Snapshot {
                approver_id: actor(18),
                ..s
            },
            Snapshot {
                approver_generation: Generation(7),
                ..s
            },
            Snapshot { start_us: 1, ..s },
        ] {
            let mut other = Guard::new(plan, POLICY, &KEY).unwrap();
            let changed = Live {
                binding: plan.binding,
                ..live()
            };
            let input = Chunk {
                binding: plan.binding,
                ..c
            };
            assert_eq!(
                other.check_with(changed, input, 15, |_| Ok(())),
                Err(Denial::InvalidSignature)
            );
        }
    }

    #[test]
    fn signature_cannot_replace_chain_or_exact_byte_checks() {
        let tag = Digest::from_hex(WHOLE).unwrap();
        let mut g = guard();
        let mut rows = records();
        rows[0].entry.payload = "First";
        let error = check(&mut g, chunk(&rows, &tag, true)).unwrap_err();
        assert_eq!(format!("{error:?}"), "InvalidChain");
        rows[0].entry = records()[0].entry;
        rows[0].entry.sequence = 2;
        assert_eq!(
            check(&mut g, chunk(&rows, &tag, true)),
            Err(Denial::InvalidChain)
        );
        rows[0].entry.sequence = 1;
        rows[0].entry.occurred_at_us = -1;
        assert_eq!(
            check(&mut g, chunk(&rows, &tag, true)),
            Err(Denial::InvalidRange)
        );
        rows[0].entry.occurred_at_us = 0;
        rows[0].entry.tenant_id = 8;
        assert_eq!(
            check(&mut g, chunk(&rows, &tag, true)),
            Err(Denial::BindingMismatch)
        );
        rows[0].entry.tenant_id = 7;
        rows[0].entry.payload = "longer";
        assert_eq!(
            check(&mut g, chunk(&rows, &tag, true)),
            Err(Denial::ByteLimit)
        );
        rows[0].entry.payload = "less";
        assert_eq!(
            check(&mut g, chunk(&rows, &tag, true)),
            Err(Denial::Incomplete)
        );
        rows[0].digest = ZERO;
        assert_eq!(
            check(&mut g, chunk(&rows, &tag, true)),
            Err(Denial::InvalidDigest)
        );
        assert_eq!((g.bytes, g.last_now), (0, 0));
    }

    #[test]
    fn validates_binding_range_and_absolute_caps_before_use() {
        let s = snapshot();
        let b = s.binding;
        for plan in [
            Snapshot {
                binding: Binding { tenant_id: 0, ..b },
                ..s
            },
            Snapshot {
                binding: Binding { export_id: -1, ..b },
                ..s
            },
            Snapshot {
                binding: Binding {
                    generation: Generation(0),
                    ..b
                },
                ..s
            },
            Snapshot {
                approver_id: b.actor_id,
                ..s
            },
            Snapshot {
                approver_generation: Generation(0),
                ..s
            },
            Snapshot {
                head: Checkpoint {
                    tenant_id: 9,
                    ..s.head
                },
                ..s
            },
        ] {
            assert_eq!(
                Guard::new(plan, POLICY, &KEY).err(),
                Some(Denial::BindingMismatch)
            );
        }
        for (start_us, end_us) in [
            (16, 15),
            (-1, 15),
            (0, 16),
            (0, i64::MAX),
            (i64::MIN, i64::MAX),
        ] {
            let plan = Snapshot {
                start_us,
                end_us,
                ..s
            };
            assert_eq!(
                Guard::new(plan, POLICY, &KEY).err(),
                Some(Denial::InvalidRange)
            );
        }
        for policy in [
            Policy {
                tenant_id: 8,
                ..POLICY
            },
            Policy {
                max_rows: MAX_ENTRIES + 1,
                ..POLICY
            },
            Policy {
                max_bytes: MAX_EXPORT_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_span_us: MAX_WINDOW_US + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                Guard::new(s, policy, &KEY).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        let zero = Checkpoint {
            digest: ZERO,
            ..s.head
        };
        for plan in [
            Snapshot { head: zero, ..s },
            Snapshot {
                before: Some(zero),
                ..s
            },
        ] {
            assert_eq!(
                Guard::new(plan, POLICY, &KEY).err(),
                Some(Denial::InvalidDigest)
            );
        }
        assert_eq!(
            Guard::new(s, POLICY, &[0; 32]).err(),
            Some(Denial::InvalidDigest)
        );
        let near_wrap = Snapshot {
            before: Some(Checkpoint {
                sequence: i64::MAX - 1,
                ..s.head
            }),
            head: Checkpoint {
                sequence: i64::MAX,
                ..s.head
            },
            ..s
        };
        let mut g = Guard::new(near_wrap, POLICY, &KEY).unwrap();
        assert_eq!(
            check(&mut g, chunk(&records(), &ZERO, true)),
            Err(Denial::RowLimit)
        );
    }

    #[test]
    fn trusted_revocations_are_terminal_and_local_to_one_export() {
        for state in [State::Revoked, State::Wiped, State::Cloned, State::Replayed] {
            let mut g = guard();
            let evidence = Live {
                state,
                policy: None,
                ..live()
            };
            let mut other = snapshot();
            other.binding.export_id = 10;
            let mut independent = Guard::new(other, POLICY, &KEY).unwrap();
            assert_eq!(independent.observe(evidence), Err(Denial::BindingMismatch));
            assert_eq!(g.observe(evidence), Err(Denial::Revoked));
            assert_eq!(g.observe(live()), Err(Denial::Revoked));
            assert_eq!(
                independent.observe(Live {
                    binding: other.binding,
                    ..live()
                }),
                Ok(())
            );
        }
    }

    #[test]
    fn binding_first_and_clockless_terminal_priority_even_on_failed_requests() {
        let mut g = guard();
        let rows = records();
        let c = chunk(&rows, &ZERO, true);
        let foreign = Binding {
            export_id: 33,
            ..c.binding
        };
        let all = Live {
            legal_hold: true,
            immutable: true,
            locked: true,
            state: State::Revoked,
            policy: None,
            ..live()
        };
        let other = Live {
            binding: foreign,
            ..all
        };
        assert_eq!(g.observe(other), Err(Denial::BindingMismatch));
        assert_eq!(g.observe(live()), Ok(()));
        let stale = Chunk {
            binding: foreign,
            ..c
        };
        let revoked = Live {
            state: State::Revoked,
            ..live()
        };
        assert_eq!(
            g.check_with(revoked, stale, -1, |_| unreachable!()),
            Err(Denial::BindingMismatch)
        );
        for (evidence, denial) in [
            (live(), Denial::Revoked),
            (
                Live {
                    legal_hold: false,
                    immutable: false,
                    ..all
                },
                Denial::Locked,
            ),
            (
                Live {
                    legal_hold: false,
                    ..all
                },
                Denial::Immutable,
            ),
            (all, Denial::LegalHold),
        ] {
            assert_eq!(
                g.check_with(evidence, c, i64::MAX, |_| unreachable!()),
                Err(denial)
            );
            let transient = Live {
                state: State::Quarantined,
                ..live()
            };
            assert_eq!(
                g.check_with(transient, c, -1, |_| unreachable!()),
                Err(denial)
            );
            assert_eq!(g.observe(other), Err(Denial::BindingMismatch));
            assert_eq!(
                g.check_with(live(), stale, 15, |_| unreachable!()),
                Err(Denial::BindingMismatch)
            );
        }
        assert_eq!(g.last_now, 0);
        assert_eq!(guard().observe(all), Err(Denial::LegalHold));
    }

    #[test]
    fn rejected_policy_clock_quarantine_and_auth_leave_progress_intact() {
        let mut g = guard();
        let rows = records();
        let first = Digest::from_hex(FIRST).unwrap();
        let last = Digest::from_hex(LAST).unwrap();
        let c = chunk(&rows[1..], &last, true);
        assert_eq!(
            g.check_with(live(), chunk(&rows[..1], &first, false), 20, |_| Ok(())),
            Ok(Progress::Pending)
        );
        for now in [-1, 14, 19, i64::MAX] {
            assert_eq!(
                g.check_with(live(), c, now, |_| unreachable!()),
                Err(Denial::InvalidTime)
            );
        }
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..POLICY
            }),
            Some(Policy {
                max_rows: 0,
                ..POLICY
            }),
            Some(Policy {
                max_rows: 3,
                ..POLICY
            }),
            Some(Policy {
                max_bytes: 0,
                ..POLICY
            }),
            Some(Policy {
                max_bytes: 35,
                ..POLICY
            }),
            Some(Policy {
                max_span_us: 0,
                ..POLICY
            }),
            Some(Policy {
                max_span_us: i64::MAX,
                ..POLICY
            }),
        ] {
            assert_eq!(
                g.check_with(Live { policy, ..live() }, c, 99, |_| unreachable!()),
                Err(Denial::InvalidPolicy)
            );
        }
        for (policy, denial) in [
            (
                Policy {
                    max_span_us: 14,
                    ..POLICY
                },
                Denial::InvalidRange,
            ),
            (
                Policy {
                    max_rows: 1,
                    ..POLICY
                },
                Denial::RowLimit,
            ),
            (
                Policy {
                    max_bytes: 33,
                    ..POLICY
                },
                Denial::ByteLimit,
            ),
        ] {
            let changed = Live {
                policy: Some(policy),
                ..live()
            };
            assert_eq!(
                g.check_with(changed, c, 99, |_| unreachable!()),
                Err(denial)
            );
        }
        let held = Live {
            state: State::Quarantined,
            ..live()
        };
        assert_eq!(
            g.check_with(held, c, 99, |_| unreachable!()),
            Err(Denial::Quarantined)
        );
        assert_eq!(
            g.check_with(live(), c, 99, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!((g.last_now, g.bytes), (20, 15));
        assert_eq!(
            g.check_with(live(), c, 20, |_| Ok(())),
            Ok(Progress::Complete)
        );
    }

    #[test]
    fn grants_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        for (class, allowed) in [("audit", AUDIT), ("security", SECURITY)] {
            let grants: BTreeSet<_> = table
                .lines()
                .filter_map(|line| line.split_once(", &["))
                .filter(|(_, classes)| classes.split('"').any(|part| part == class))
                .map(|(key, _)| key.split('"').nth(1).unwrap())
                .collect();
            assert_eq!(grants, allowed.iter().copied().collect());
        }
    }

    #[test]
    fn both_custodians_need_direct_matching_sessions_and_exact_unconfined_grants() {
        let s = snapshot();
        for (role, session, expected, required) in [
            (
                Role::Requester,
                (s.binding.actor_id, s.binding.generation),
                "audit",
                EXPORT,
            ),
            (
                Role::Approver,
                (s.approver_id, s.approver_generation),
                "security",
                APPROVE,
            ),
        ] {
            let classes = BTreeSet::from([expected.to_string()]);
            let permissions = BTreeSet::from([required.to_string(), "compliance.read".into()]);
            let a = Authority {
                user: session,
                admin: session,
                domain: Some(7),
                guest: false,
                impersonated: false,
                agent: false,
                admin_scope: None,
                roles: 2,
                unconfined: true,
                classes: Some(&classes),
                permissions: &permissions,
            };
            let global = |wanted: &[&str]| wanted == [required];
            assert_eq!(a.authorize(&s, role, global), Ok(()));
            assert_eq!(a.authorize(&s, role, |_| false), Err(Denial::Forbidden));
            let empty = BTreeSet::new();
            let mixed = BTreeSet::from(["security".into(), "audit".into()]);
            let suffix = BTreeSet::from([format!("{expected}.extra")]);
            for bad in [
                Authority {
                    user: (actor(20), session.1),
                    ..a
                },
                Authority {
                    admin: (session.0, Generation(0)),
                    ..a
                },
                Authority { domain: None, ..a },
                Authority {
                    domain: Some(8),
                    ..a
                },
                Authority { guest: true, ..a },
                Authority {
                    impersonated: true,
                    ..a
                },
                Authority { agent: true, ..a },
                Authority { roles: 0, ..a },
                Authority {
                    unconfined: false,
                    ..a
                },
                Authority {
                    admin_scope: Some(7),
                    ..a
                },
                Authority {
                    admin_scope: Some(8),
                    ..a
                },
                Authority { classes: None, ..a },
                Authority {
                    classes: Some(&empty),
                    ..a
                },
                Authority {
                    classes: Some(&mixed),
                    ..a
                },
                Authority {
                    classes: Some(&suffix),
                    ..a
                },
                Authority {
                    permissions: &empty,
                    ..a
                },
            ] {
                assert_eq!(bad.authorize(&s, role, global), Err(Denial::Forbidden));
            }
            for extra in [
                "users.impersonate",
                "audit.export.extra",
                "compliance.write.other",
                "system.config",
            ] {
                let grants = BTreeSet::from([required.to_owned(), extra.to_owned()]);
                let bad = Authority {
                    permissions: &grants,
                    ..a
                };
                assert_eq!(bad.authorize(&s, role, global), Err(Denial::Forbidden));
            }
        }
    }
}
