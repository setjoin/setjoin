//! One guard per case generation, shared by all approvers under the case lock.
//! The custody service authenticates the custodian and signs the exact export.
//! A different, direct compliance writer must present that receipt. This
//! preflight neither grants mail.export nor releases a hold.
//!
//! Persist fences, policy and time even on denial. Commit consumption with the
//! custody audit, retain it across restarts and never reissue an export ID or
//! change its original window. Only fieldless outcomes are loggable.
#![forbid(unsafe_code)]

pub use crate::compliance_export_watermark_guard::{Binding, State};
pub use crate::ediscovery_bundle_verify::Format;
use crate::ediscovery_export_cap_guard::MAX_TTL_SECONDS;
use crate::ediscovery_export_manifest::MAX_EXPORT_BYTES;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::{BTreeSet, HashMap};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_REPLAYS: usize = 4096;
const WRITE: &str = "compliance.write";

// Exact security column of admin-identity's private roles::PERM_CLASSES.
// The parity test includes shared permissions.
const PERM_CLASSES: &[&str] = &[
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
pub struct Policy {
    pub max_bytes: u64,
    pub max_ack_seconds: i64,
    pub allow_eml: bool,
    pub allow_pst: bool,
}

impl Policy {
    pub const MAX: Self = Self {
        max_bytes: MAX_EXPORT_BYTES,
        max_ack_seconds: MAX_TTL_SECONDS,
        allow_eml: true,
        allow_pst: true,
    };

    fn validate(self) -> Result<Self, Denial> {
        if !(1..=MAX_EXPORT_BYTES).contains(&self.max_bytes)
            || !(1..=MAX_TTL_SECONDS).contains(&self.max_ack_seconds)
            || !(self.allow_eml || self.allow_pst)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_bytes: self.max_bytes.min(live.max_bytes),
            max_ack_seconds: self.max_ack_seconds.min(live.max_ack_seconds),
            allow_eml: self.allow_eml && live.allow_eml,
            allow_pst: self.allow_pst && live.allow_pst,
        }
        .validate()
    }

    fn check_export(self, export: &Export, now: i64) -> Result<(), Denial> {
        let allowed = match export.format {
            Format::Eml => self.allow_eml,
            Format::Pst => self.allow_pst,
        };
        if !allowed {
            return Err(Denial::FormatDenied);
        }
        if !(1..=self.max_bytes).contains(&export.total_bytes) {
            return Err(Denial::ByteLimit);
        }
        let ttl = export
            .ack_deadline
            .checked_sub(export.issued_at)
            .ok_or(Denial::InvalidDeadline)?;
        if export.issued_at < 0
            || export.ack_deadline > MAX_UNIX_SECONDS
            || !(1..=self.max_ack_seconds).contains(&ttl)
            || !(export.issued_at..export.ack_deadline).contains(&now)
        {
            return Err(Denial::InvalidDeadline);
        }
        Ok(())
    }
}

/// Immutable server record from the verified bundle and case assignments.
/// The digest commits to the ordered chunks. Count all delivered bytes,
/// including container overhead. Times are UTC Unix seconds.
#[derive(Clone, Copy)]
pub struct Export {
    pub binding: Binding,
    pub export_id: i64,
    pub custodian_id: ActorId,
    pub approver_id: ActorId,
    pub format: Format,
    pub total_bytes: u64,
    pub issued_at: i64,
    pub ack_deadline: i64,
    pub manifest_digest: Digest,
}

/// Supply positive case fences even on a partial read. Legal hold here
/// denotes an independent freeze on the custody transition.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: Option<State>,
    pub policy: Option<Policy>,
    pub export: Option<Export>,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub export_id: i64,
    pub manifest_digest: Digest,
    /// HMAC-SHA256 over `setjoin/compliance/litigation-export-ack/v1\0`,
    /// tenant, case, generation, export, custodian, approver, format (one byte,
    /// EML = 1, PST = 2), total bytes, issue time, exclusive deadline and raw
    /// manifest digest. All other integers occupy eight big-endian bytes.
    pub receipt_signature: Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    IncompleteEvidence,
    InvalidPolicy,
    InvalidClock,
    InvalidKey,
    InvalidDeadline,
    FormatDenied,
    ByteLimit,
    ManifestMismatch,
    InvalidSignature,
    Replay,
    Capacity,
}

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    direct: bool,
    domain: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<ActorId, Denial> {
        // Both principals must represent the same session. One unconfined
        // tenant role prevents combining an OU grant with unrelated reach.
        if !self.direct
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > PERM_CLASSES.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !PERM_CLASSES.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(self.user.0)
    }
}

fn authorize(tenant: i64, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<ActorId, Denial> {
    Access {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        domain: user.domain_id(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        global: !admin.global_permissions().is_empty(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant)
}

fn nonzero(digest: Digest, error: Denial) -> Result<CtOutput<Sha256>, Denial> {
    let pin = CtOutput::<Sha256>::new(digest.0.into());
    if pin == CtOutput::new([0; 32].into()) {
        return Err(error);
    }
    Ok(pin)
}

// Fixed-width RFC 2104 key as in compliance_audit_export_sign_guard.
// Store only the two seeded SHA-256 states.
struct ReceiptMac {
    inner: Sha256,
    outer: Sha256,
}

impl ReceiptMac {
    fn new(key: &[u8; 32]) -> Result<Self, Denial> {
        nonzero(Digest(*key), Denial::InvalidKey)?;
        let pad = |byte| {
            let mut block = [byte; 64];
            for (slot, k) in block.iter_mut().zip(key) {
                *slot ^= k;
            }
            Sha256::new().chain_update(block)
        };
        Ok(Self {
            inner: pad(0x36),
            outer: pad(0x5c),
        })
    }

    fn signature(&self, export: Export) -> CtOutput<Sha256> {
        let format = match export.format {
            Format::Eml => 1_u8,
            Format::Pst => 2,
        };
        let b = export.binding;
        let inner = self
            .inner
            .clone()
            .chain_update(b"setjoin/compliance/litigation-export-ack/v1\0")
            .chain_update(b.tenant_id.to_be_bytes())
            .chain_update(b.case_id.to_be_bytes())
            .chain_update(b.generation.0.to_be_bytes())
            .chain_update(export.export_id.to_be_bytes())
            .chain_update(export.custodian_id.get().to_be_bytes())
            .chain_update(export.approver_id.get().to_be_bytes())
            .chain_update([format])
            .chain_update(export.total_bytes.to_be_bytes())
            .chain_update(export.issued_at.to_be_bytes())
            .chain_update(export.ack_deadline.to_be_bytes())
            .chain_update(export.manifest_digest.0)
            .finalize();
        CtOutput::new(self.outer.clone().chain_update(inner).finalize())
    }
}

pub struct ComplianceLitigationExportAckGuard {
    binding: Binding,
    mac: ReceiptMac,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    consumed: HashMap<i64, i64>,
}

impl ComplianceLitigationExportAckGuard {
    /// Start a fresh generation with a dedicated random custody service key.
    pub fn new(binding: Binding, initial: Policy, key: &[u8; 32]) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.case_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            mac: ReceiptMac::new(key)?,
            terminal: None,
            held_floor: initial.validate()?,
            last_now: 0,
            consumed: HashMap::new(),
        })
    }

    /// Clockless, session-independent observation. Only a stronger matching
    /// fence replaces a terminal reason. Quarantine is transient.
    pub fn observe(&mut self, live: &Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold == Some(true), Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == Some(State::Compromised), Denial::Compromised),
            (live.state == Some(State::Revoked), Denial::Revoked),
            (live.state == Some(State::Disabled), Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Check and consume one receipt using fresh principals and trusted time.
    pub fn acknowledge(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live,
        request: Request,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, |tenant| authorize(tenant, user, admin))
    }

    fn check(
        &mut self,
        live: &Live,
        request: Request,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<ActorId, Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        let approver = authorize(self.binding.tenant_id)?;
        let export = live.export.ok_or(Denial::IncompleteEvidence)?;
        if export.binding != self.binding
            || export.export_id <= 0
            || export.export_id != request.export_id
        {
            return Err(Denial::BindingMismatch);
        }
        if export.approver_id != approver || export.custodian_id == approver {
            return Err(Denial::Forbidden);
        }
        if live.state == Some(State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        if live.state != Some(State::Active)
            || live.legal_hold != Some(false)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::IncompleteEvidence);
        }
        let floor = self
            .held_floor
            .intersect(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        // Retain tightenings on refused receipts. Advancing time before
        // eviction prevents rollback from reviving a spent receipt.
        self.held_floor = floor;
        self.last_now = now;
        self.consumed.retain(|_, deadline| *deadline > now);

        floor.check_export(&export, now)?;
        if nonzero(request.manifest_digest, Denial::ManifestMismatch)?
            != nonzero(export.manifest_digest, Denial::ManifestMismatch)?
        {
            return Err(Denial::ManifestMismatch);
        }
        if nonzero(request.receipt_signature, Denial::InvalidSignature)?
            != self.mac.signature(export)
        {
            return Err(Denial::InvalidSignature);
        }
        if self.consumed.contains_key(&export.export_id) {
            return Err(Denial::Replay);
        }
        if self.consumed.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.consumed.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.consumed.insert(export.export_id, export.ack_deadline);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const CASE: Binding = Binding {
        tenant_id: 7,
        case_id: 9,
        generation: Generation(11),
    };
    const KEY: [u8; 32] = [0x3c; 32];
    const ZERO: Digest = Digest([0; 32]);
    const STRICT: Policy = Policy {
        max_bytes: 100,
        max_ack_seconds: 10,
        allow_eml: true,
        allow_pst: false,
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn guard() -> ComplianceLitigationExportAckGuard {
        ComplianceLitigationExportAckGuard::new(CASE, Policy::MAX, &KEY).unwrap()
    }

    fn export() -> Export {
        Export {
            binding: CASE,
            export_id: 13,
            custodian_id: actor(17),
            approver_id: actor(19),
            format: Format::Eml,
            total_bytes: 100,
            issued_at: 10,
            ack_deadline: 20,
            manifest_digest: Digest([0x5a; 32]),
        }
    }

    fn live() -> Live {
        Live {
            binding: CASE,
            legal_hold: Some(false),
            immutable: Some(false),
            locked: Some(false),
            state: Some(State::Active),
            policy: Some(Policy::MAX),
            export: Some(export()),
        }
    }

    fn signed(e: Export) -> Request {
        Request {
            binding: e.binding,
            export_id: e.export_id,
            manifest_digest: e.manifest_digest,
            receipt_signature: Digest(
                ReceiptMac::new(&KEY)
                    .unwrap()
                    .signature(e)
                    .into_bytes()
                    .into(),
            ),
        }
    }

    fn allow(tenant: i64) -> Result<ActorId, Denial> {
        assert_eq!(tenant, CASE.tenant_id);
        Ok(actor(19))
    }

    fn unexpected(_: i64) -> Result<ActorId, Denial> {
        panic!("authorization reached before binding or terminal checks")
    }

    #[test]
    fn custody_signature_binds_the_full_record_and_manifest() {
        let e = export();
        let request = Request {
            // Independent HMAC-SHA256 vector for the V1 record.
            receipt_signature: Digest::from_hex(
                "1d2e3b4ffe07a0eadb414394e55db9b339f582a35a433d0f3dd907fc794df551",
            )
            .unwrap(),
            ..signed(e)
        };
        let mut g = guard();
        for altered in [
            Export { export_id: 14, ..e },
            Export {
                custodian_id: actor(18),
                ..e
            },
            Export {
                approver_id: actor(20),
                ..e
            },
            Export {
                format: Format::Pst,
                ..e
            },
            Export {
                total_bytes: 99,
                ..e
            },
            Export { issued_at: 9, ..e },
            Export {
                ack_deadline: 19,
                ..e
            },
            Export {
                manifest_digest: Digest([7; 32]),
                ..e
            },
            Export {
                binding: Binding {
                    generation: Generation(12),
                    ..CASE
                },
                ..e
            },
        ] {
            let l = Live {
                binding: altered.binding,
                export: Some(altered),
                ..live()
            };
            let swapped = Request {
                receipt_signature: request.receipt_signature,
                ..signed(altered)
            };
            let mut other =
                ComplianceLitigationExportAckGuard::new(altered.binding, Policy::MAX, &KEY)
                    .unwrap();
            assert_eq!(
                other.check(&l, swapped, 10, |_| Ok(altered.approver_id)),
                Err(InvalidSignature)
            );
        }
        for manifest_digest in [ZERO, Digest([1; 32])] {
            assert_eq!(
                g.check(
                    &live(),
                    Request {
                        manifest_digest,
                        ..request
                    },
                    10,
                    allow
                ),
                Err(ManifestMismatch)
            );
        }
        let empty = Export {
            manifest_digest: ZERO,
            ..e
        };
        assert_eq!(
            g.check(
                &Live {
                    export: Some(empty),
                    ..live()
                },
                signed(empty),
                10,
                allow
            ),
            Err(ManifestMismatch)
        );
        for receipt_signature in [ZERO, Digest([1; 32])] {
            assert_eq!(
                g.check(
                    &live(),
                    Request {
                        receipt_signature,
                        ..request
                    },
                    10,
                    allow
                ),
                Err(InvalidSignature)
            );
        }
        assert!(g.consumed.is_empty());
        assert_eq!(g.check(&live(), request, 10, allow), Ok(()));
        assert_eq!(format!("{InvalidSignature:?}"), "InvalidSignature");
    }

    #[test]
    fn distinct_verified_custodian_and_designated_approver_are_mandatory() {
        let e = export();
        let same = Export {
            custodian_id: e.approver_id,
            ..e
        };
        let mut g = guard();
        assert_eq!(
            g.check(
                &Live {
                    export: Some(same),
                    ..live()
                },
                signed(same),
                10,
                allow
            ),
            Err(Forbidden)
        );
        for id in [17, 20] {
            assert_eq!(
                g.check(&live(), signed(e), 10, |_| Ok(actor(id))),
                Err(Forbidden)
            );
        }
        let foreign = Request {
            export_id: 14,
            ..signed(e)
        };
        assert_eq!(g.check(&live(), foreign, 10, allow), Err(BindingMismatch));
        assert_eq!(g.check(&live(), signed(e), 10, allow), Ok(()));
    }

    #[test]
    fn stale_policy_cannot_undo_any_tightening_even_after_refusal() {
        let mut g = guard();
        let e = export();
        let strict = Live {
            policy: Some(STRICT),
            ..live()
        };
        let bad = Request {
            receipt_signature: ZERO,
            ..signed(e)
        };
        assert_eq!(g.check(&strict, bad, 10, allow), Err(InvalidSignature));
        for (changed, reason) in [
            (
                Export {
                    format: Format::Pst,
                    ..e
                },
                FormatDenied,
            ),
            (
                Export {
                    total_bytes: 101,
                    ..e
                },
                ByteLimit,
            ),
            (
                Export {
                    ack_deadline: 21,
                    ..e
                },
                InvalidDeadline,
            ),
        ] {
            let stale = Live {
                export: Some(changed),
                ..live()
            };
            assert_eq!(g.check(&stale, signed(changed), 10, allow), Err(reason));
            assert!(g.held_floor == STRICT);
        }
        assert_eq!(g.check(&live(), signed(e), 19, allow), Ok(()));
    }

    #[test]
    fn disjoint_or_invalid_policy_and_bad_clocks_cannot_poison_state() {
        let mut g = guard();
        let request = signed(export());
        let strict = Live {
            policy: Some(STRICT),
            ..live()
        };
        assert_eq!(g.check(&strict, request, 10, allow), Ok(()));
        let tighter = Policy {
            max_bytes: 1,
            max_ack_seconds: 1,
            ..STRICT
        };
        let disjoint = Policy {
            allow_eml: false,
            allow_pst: true,
            ..tighter
        };
        assert!(disjoint.validate().is_ok());
        for policy in [
            None,
            Some(disjoint),
            Some(Policy {
                allow_eml: false,
                ..tighter
            }),
            Some(Policy {
                max_bytes: 0,
                ..tighter
            }),
            Some(Policy {
                max_bytes: u64::MAX,
                ..tighter
            }),
            Some(Policy {
                max_ack_seconds: 0,
                ..tighter
            }),
            Some(Policy {
                max_ack_seconds: i64::MAX,
                ..tighter
            }),
        ] {
            assert_eq!(
                g.check(&Live { policy, ..live() }, request, 21, allow),
                Err(InvalidPolicy)
            );
        }
        let l = Live {
            policy: Some(tighter),
            ..live()
        };
        for now in [-1, 9, i64::MAX] {
            assert_eq!(g.check(&l, request, now, allow), Err(InvalidClock));
        }
        assert!(g.held_floor == STRICT);
        assert_eq!(g.last_now, 10);
        assert_eq!(g.consumed.len(), 1);
        assert_eq!(g.check(&live(), request, 10, allow), Err(Replay));
    }

    #[test]
    fn export_size_and_exclusive_deadline_are_bounded() {
        let e = export();
        for total_bytes in [0, MAX_EXPORT_BYTES + 1, u64::MAX] {
            let changed = Export { total_bytes, ..e };
            assert_eq!(
                guard().check(
                    &Live {
                        export: Some(changed),
                        ..live()
                    },
                    signed(changed),
                    10,
                    allow
                ),
                Err(ByteLimit)
            );
        }
        for (issued_at, ack_deadline, now) in [
            (-1, 10, 0),
            (0, 0, 0),
            (1, 0, 1),
            (1, 10, 0),
            (0, 10, 10),
            (i64::MIN, i64::MAX, 0),
            (MAX_UNIX_SECONDS, MAX_UNIX_SECONDS + 1, MAX_UNIX_SECONDS),
        ] {
            let changed = Export {
                issued_at,
                ack_deadline,
                ..e
            };
            assert_eq!(
                guard().check(
                    &Live {
                        export: Some(changed),
                        ..live()
                    },
                    signed(changed),
                    now,
                    allow
                ),
                Err(InvalidDeadline)
            );
        }
        let max = Export {
            format: Format::Pst,
            total_bytes: MAX_EXPORT_BYTES,
            issued_at: 0,
            ack_deadline: MAX_TTL_SECONDS,
            ..e
        };
        assert_eq!(
            guard().check(
                &Live {
                    export: Some(max),
                    ..live()
                },
                signed(max),
                0,
                allow
            ),
            Ok(())
        );
    }

    #[test]
    fn replay_is_per_export_and_expiry_never_reopens_the_window() {
        let mut g = guard();
        let first = signed(export());
        let second = Export {
            export_id: 14,
            ack_deadline: 21,
            ..export()
        };
        let other = Live {
            export: Some(second),
            ..live()
        };
        assert_eq!(g.check(&live(), first, 10, allow), Ok(()));
        assert_eq!(g.check(&live(), first, 11, allow), Err(Replay));
        assert_eq!(g.check(&other, signed(second), 11, allow), Ok(()));
        assert_eq!(g.check(&live(), first, 20, allow), Err(InvalidDeadline));
        assert_eq!(g.consumed.len(), 1);
        assert_eq!(g.check(&other, signed(second), 20, allow), Err(Replay));
        assert_eq!(g.check(&live(), first, 19, allow), Err(InvalidClock));
        assert_eq!(
            g.check(&other, signed(second), 21, allow),
            Err(InvalidDeadline)
        );
        assert!(g.consumed.is_empty());
    }

    #[test]
    fn capacity_denial_does_not_evict_live_receipts() {
        let mut g = guard();
        for id in 1..=MAX_REPLAYS {
            g.consumed.insert(i64::try_from(id).unwrap(), 12);
        }
        let e = Export {
            export_id: i64::MAX,
            ..export()
        };
        let l = Live {
            export: Some(e),
            ..live()
        };
        assert_eq!(g.check(&l, signed(e), 10, allow), Err(Capacity));
        assert_eq!(g.check(&live(), signed(export()), 11, allow), Err(Replay));
        assert_eq!(g.check(&l, signed(e), 12, allow), Ok(()));
        assert_eq!(g.consumed.len(), 1);
    }

    #[test]
    fn refuses_invalid_bindings_and_zero_key() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..CASE
            },
            Binding {
                case_id: -1,
                ..CASE
            },
            Binding {
                generation: Generation(0),
                ..CASE
            },
        ] {
            assert!(matches!(
                ComplianceLitigationExportAckGuard::new(binding, STRICT, &KEY),
                Err(BindingMismatch)
            ));
        }
        assert!(matches!(
            ComplianceLitigationExportAckGuard::new(CASE, STRICT, &[0; 32]),
            Err(InvalidKey)
        ));
    }

    #[test]
    fn foreign_requests_cannot_observe_or_establish_fences() {
        let request = signed(export());
        let held = Live {
            legal_hold: Some(true),
            ..live()
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..CASE
            },
            Binding {
                case_id: 10,
                ..CASE
            },
            Binding {
                generation: Generation(12),
                ..CASE
            },
        ] {
            let mut g = guard();
            let foreign = Request { binding, ..request };
            let other = Live { binding, ..held };
            assert_eq!(g.check(&held, foreign, 0, unexpected), Err(BindingMismatch));
            assert_eq!(g.observe(&other), Err(BindingMismatch));
            assert_eq!(g.observe(&live()), Ok(()));
            let quarantine = Live {
                state: Some(State::Quarantined),
                ..live()
            };
            assert_eq!(
                g.check(&quarantine, foreign, 0, unexpected),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(&held), Err(LegalHold));
            assert_eq!(
                g.check(&live(), foreign, 0, unexpected),
                Err(BindingMismatch)
            );
            assert_eq!(
                g.check(&other, request, 0, unexpected),
                Err(BindingMismatch)
            );
        }
    }

    #[test]
    fn matching_terminal_evidence_only_strengthens_even_on_partial_reads() {
        let mut g = guard();
        let mut evidence = Live {
            state: Some(State::Disabled),
            policy: None,
            export: None,
            ..live()
        };
        for (state, denial) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Compromised, Compromised),
        ] {
            evidence.state = Some(state);
            assert_eq!(
                g.check(&evidence, signed(export()), -1, unexpected),
                Err(denial)
            );
            assert_eq!(g.observe(&live()), Err(denial));
        }
        evidence.locked = Some(true);
        assert_eq!(g.observe(&evidence), Err(Locked));
        evidence.immutable = Some(true);
        assert_eq!(g.observe(&evidence), Err(Immutable));
        evidence.legal_hold = Some(true);
        assert_eq!(g.observe(&evidence), Err(LegalHold));
        assert_eq!(g.observe(&live()), Err(LegalHold));
    }

    #[test]
    fn authorize_before_quarantine_policy_clock_and_inventory() {
        let mut g = guard();
        let request = signed(export());
        let quarantine = Live {
            state: Some(State::Quarantined),
            ..live()
        };
        for l in [
            quarantine,
            Live {
                policy: None,
                ..live()
            },
            Live {
                export: None,
                ..live()
            },
            Live {
                policy: Some(STRICT),
                ..live()
            },
        ] {
            assert_eq!(
                g.check(&l, request, i64::MAX, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(g.check(&quarantine, request, 10, allow), Err(Quarantined));
        assert_eq!(
            g.check(&quarantine, request, 10, |_| Ok(actor(20))),
            Err(Forbidden)
        );
        assert_eq!(
            g.check(&live(), request, i64::MAX, |_| Ok(actor(17))),
            Err(Forbidden)
        );
        for l in [
            Live {
                state: None,
                ..live()
            },
            Live {
                immutable: None,
                ..live()
            },
            Live {
                locked: None,
                ..live()
            },
            Live {
                legal_hold: None,
                ..live()
            },
            Live {
                export: None,
                ..live()
            },
        ] {
            assert_eq!(g.check(&l, request, 10, allow), Err(IncompleteEvidence));
        }
        assert_eq!(g.check(&live(), request, 10, allow), Ok(()));
    }

    #[test]
    fn security_permissions_match_the_catalog_including_shared_reads() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let expected: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|name| name == "security"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected.len(), PERM_CLASSES.len());
        assert_eq!(expected, PERM_CLASSES.iter().copied().collect());
    }

    #[test]
    fn direct_single_tenant_writer_with_independent_session_generation() {
        let session = (actor(19), Generation(42));
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = PERM_CLASSES.iter().map(|p| p.to_string()).collect();
        let a = Access {
            user: session,
            admin: session,
            direct: true,
            domain: Some(7),
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(
            guard().check(&live(), signed(export()), 10, |t| a.require_direct_user(t)),
            Ok(())
        );
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let zero = (actor(19), Generation(0));
        for invalid in [
            Access { direct: false, ..a },
            Access {
                admin: (actor(17), session.1),
                ..a
            },
            Access {
                admin: (actor(19), CASE.generation),
                ..a
            },
            Access {
                user: zero,
                admin: zero,
                ..a
            },
            Access { domain: None, ..a },
            Access {
                domain: Some(8),
                ..a
            },
            Access {
                admin_scope: None,
                ..a
            },
            Access {
                admin_scope: Some(8),
                ..a
            },
            Access { roles: 0, ..a },
            Access { roles: 2, ..a },
            Access {
                unconfined: false,
                ..a
            },
            Access { global: true, ..a },
            Access { classes: None, ..a },
            Access {
                classes: Some(&mixed),
                ..a
            },
        ] {
            assert_eq!(invalid.require_direct_user(7), Err(Forbidden));
        }
        for keys in [
            vec!["compliance.read"],
            vec![WRITE, "users.impersonate"],
            vec![WRITE, "audit.export"],
            vec![WRITE, "unknown"],
        ] {
            let permissions = keys.into_iter().map(String::from).collect();
            assert_eq!(
                Access {
                    permissions: &permissions,
                    ..a
                }
                .require_direct_user(7),
                Err(Forbidden)
            );
        }
    }
}
