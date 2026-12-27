//! Admission for one journal rule generation. Serialize checks and publication
//! with rule changes. Restore the durable floor, pins and fences before reuse.
//! A refusal stops publication, including retries on a different transport.
//!
//! Supply authoritative snapshots and evidence for the actual encrypted report
//! and socket. Routing and certificate verification belong to the caller. No
//! addresses, rule names, certificate bytes or message content cross this API.
#![forbid(unsafe_code)]

pub use crate::journal_recipient_cap_guard::{Binding, State};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WRITE: &str = "compliance.write";

// Security column of admin-identity's private roles::PERM_CLASSES. The
// catalog parity test covers shared permissions as well as exclusive grants.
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

/// Only Optional permits plaintext. Either requires at least one pinned layer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Floor {
    Optional,
    Either,
    Smime,
    MandatoryTls,
    Both,
}

impl Floor {
    // S/MIME and TLS protect different layers. Changing from one to the
    // other within a generation preserves both requirements.
    fn combine(self, other: Self) -> Self {
        use Floor::*;
        match (self, other) {
            (Optional, f) | (f, Optional) => f,
            (Either, f) | (f, Either) => f,
            (Smime, Smime) => Smime,
            (MandatoryTls, MandatoryTls) => MandatoryTls,
            _ => Both,
        }
    }

    fn satisfies(self, floor: Self) -> bool {
        self.combine(floor) == self
    }
}

/// Trusted effective tenant and rule policy. Pin each permitted mechanism
/// independently using SHA-256 of the leaf's DER SubjectPublicKeyInfo.
/// A key change requires a new generation.
#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    pub floor: Floor,
    pub smime_recipient_spki_sha256: Option<[u8; 32]>,
    pub tls_peer_spki_sha256: Option<[u8; 32]>,
}

/// Supply known fences even on partial reads. Missing facts cannot admit mail.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: Option<State>,
    pub policy: Option<Policy>,
}

/// The verifier must check chain, identity, key usage and revocation for
/// the corresponding recipient or peer. Times are UTC Unix seconds.
#[derive(Clone, Copy)]
pub struct Certificate {
    pub verified: bool,
    pub spki_sha256: [u8; 32],
    pub not_before: i64,
    pub not_after: i64,
}

/// S/MIME means the entire journal report was encrypted for the archive.
/// Mandatory TLS means an authenticated, policy-compliant session with
/// plaintext fallback disabled. Signing and opportunistic TLS do not count.
#[derive(Clone, Copy)]
pub enum Action {
    DisableEncryption,
    Plaintext,
    Smime(Certificate),
    MandatoryTls(Certificate),
    Both {
        recipient: Certificate,
        peer: Certificate,
    },
}

#[derive(Clone, Copy)]
pub struct Attempt {
    pub binding: Binding,
    pub action: Action,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Quarantined,
    IncompleteEvidence,
    InvalidClock,
    Forbidden,
    InvalidPolicy,
    EncryptionRequired,
    InvalidCertificate,
    PinMismatch,
}

type Pin = CtOutput<Sha256>;

struct Pins {
    recipient: Option<Pin>,
    peer: Option<Pin>,
}

impl Policy {
    fn pins(self) -> Result<Pins, Denial> {
        fn pin(bytes: [u8; 32]) -> Result<Pin, Denial> {
            let pin = Pin::new(bytes.into());
            if pin == Pin::new([0; 32].into()) {
                return Err(Denial::InvalidPolicy);
            }
            Ok(pin)
        }

        let recipient = self.smime_recipient_spki_sha256.map(pin).transpose()?;
        let peer = self.tls_peer_spki_sha256.map(pin).transpose()?;
        let available = match (recipient.is_some(), peer.is_some()) {
            (true, true) => Floor::Both,
            (true, false) => Floor::Smime,
            (false, true) => Floor::MandatoryTls,
            (false, false) => Floor::Optional,
        };
        if !available.satisfies(self.floor) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Pins { recipient, peer })
    }
}

impl Certificate {
    fn check(self, expected: Option<&Pin>, now: i64) -> Result<(), Denial> {
        if !self.verified
            || self.not_before < 0
            || self.not_after > MAX_UNIX_SECONDS
            || !(self.not_before..self.not_after).contains(&now)
        {
            return Err(Denial::InvalidCertificate);
        }
        let actual = Pin::new(self.spki_sha256.into());
        // Approved pins have already been checked for zero.
        if Some(&actual) != expected {
            return Err(Denial::PinMismatch);
        }
        Ok(())
    }
}

impl Action {
    fn check(self, floor: Floor, pins: &Pins, now: i64) -> Result<(), Denial> {
        let protection = match self {
            Self::DisableEncryption | Self::Plaintext => Floor::Optional,
            Self::Smime(recipient) => {
                recipient.check(pins.recipient.as_ref(), now)?;
                Floor::Smime
            }
            Self::MandatoryTls(peer) => {
                peer.check(pins.peer.as_ref(), now)?;
                Floor::MandatoryTls
            }
            Self::Both { recipient, peer } => {
                recipient.check(pins.recipient.as_ref(), now)?;
                peer.check(pins.peer.as_ref(), now)?;
                Floor::Both
            }
        };
        if !protection.satisfies(floor) {
            return Err(Denial::EncryptionRequired);
        }
        Ok(())
    }
}

struct Writer<'a> {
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

impl Writer<'_> {
    fn require_direct_user(
        &self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        let expected = "security";
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != (binding.actor_id, binding.generation)
            || self.user != self.admin
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            // An unrelated unconfined role cannot widen an OU-limited write.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[WRITE]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct ComplianceJournalEncryptGuard {
    binding: Binding,
    pins: Pins,
    terminal: Option<Denial>,
    held_floor: Floor,
    last_now: i64,
}

impl ComplianceJournalEncryptGuard {
    /// Load the independently approved baseline, never the attempted delivery.
    pub fn new(approved: Policy) -> Result<Self, Denial> {
        let binding = approved.binding;
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            pins: approved.pins()?,
            terminal: None,
            held_floor: approved.floor,
            last_now: 0,
        })
    }

    /// Clockless. Later evidence can strengthen a fence but never release it.
    pub fn observe(&mut self, live: Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold == Some(true), Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == Some(State::Revoked), Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Supply fresh sealed principals from the same request on every check.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Snapshot,
        attempt: Attempt,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, attempt, now, |binding| {
            Writer {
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
            .require_direct_user(binding, |wanted| admin.global_any(wanted))
        })
    }

    fn check_with(
        &mut self,
        live: Snapshot,
        attempt: Attempt,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        // Even a misbound attempt cannot discard matching server evidence.
        let matches = attempt.binding == self.binding;
        let observed = self.observe(live);
        if !matches {
            return Err(Denial::BindingMismatch);
        }
        observed?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        authorize(self.binding)?;
        if live.state == Some(State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        if live.state != Some(State::Active)
            || live.legal_hold.is_none()
            || live.immutable.is_none()
            || live.locked.is_none()
        {
            return Err(Denial::IncompleteEvidence);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.binding {
            return Err(Denial::InvalidPolicy);
        }
        let pins = policy.pins()?;
        if pins.recipient != self.pins.recipient || pins.peer != self.pins.peer {
            return Err(Denial::InvalidPolicy);
        }

        // A valid tightening survives a failed attempt. Never learn a floor
        // or key from what the sender actually managed to negotiate.
        self.held_floor = self.held_floor.combine(policy.floor);
        self.last_now = now;
        attempt.action.check(self.held_floor, &self.pins, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ComplianceJournalEncryptGuard as Guard;
    use Denial::*;

    const RECIPIENT: Certificate = Certificate {
        verified: true,
        spki_sha256: [17; 32],
        not_before: 10,
        not_after: 20,
    };
    const PEER: Certificate = Certificate {
        spki_sha256: [41; 32],
        ..RECIPIENT
    };
    const BOTH: Action = Action::Both {
        recipient: RECIPIENT,
        peer: PEER,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            rule_id: 11,
            actor_id: ActorId::new(13).unwrap(),
            generation: Generation(5),
        }
    }

    fn policy(floor: Floor) -> Policy {
        Policy {
            binding: binding(),
            floor,
            smime_recipient_spki_sha256: Some(RECIPIENT.spki_sha256),
            tls_peer_spki_sha256: Some(PEER.spki_sha256),
        }
    }

    fn snapshot(floor: Floor) -> Snapshot {
        Snapshot {
            binding: binding(),
            legal_hold: Some(false),
            immutable: Some(false),
            locked: Some(false),
            state: Some(State::Active),
            policy: Some(policy(floor)),
        }
    }

    fn attempt(action: Action) -> Attempt {
        Attempt {
            binding: binding(),
            action,
        }
    }

    fn check(g: &mut Guard, live: Snapshot, action: Action, now: i64) -> Result<(), Denial> {
        g.check_with(live, attempt(action), now, |_| Ok(()))
    }

    #[test]
    fn each_floor_requires_the_right_layers_even_on_a_stale_snapshot() {
        let actions = [
            Action::DisableEncryption,
            Action::Plaintext,
            Action::Smime(RECIPIENT),
            Action::MandatoryTls(PEER),
            BOTH,
        ];
        for (floor, permitted) in [
            (Floor::Optional, [true, true, true, true, true]),
            (Floor::Either, [false, false, true, true, true]),
            (Floor::Smime, [false, false, true, false, true]),
            (Floor::MandatoryTls, [false, false, false, true, true]),
            (Floor::Both, [false, false, false, false, true]),
        ] {
            let mut g = Guard::new(policy(floor)).unwrap();
            for (action, allowed) in actions.into_iter().zip(permitted) {
                let expected = if allowed {
                    Ok(())
                } else {
                    Err(EncryptionRequired)
                };
                assert_eq!(
                    check(&mut g, snapshot(Floor::Optional), action, 10),
                    expected
                );
            }
        }
    }

    #[test]
    fn a_single_pin_only_authorizes_its_own_layer() {
        for (approved, allowed, unpinned) in [
            (
                Policy {
                    tls_peer_spki_sha256: None,
                    ..policy(Floor::Either)
                },
                Action::Smime(RECIPIENT),
                Action::MandatoryTls(RECIPIENT),
            ),
            (
                Policy {
                    smime_recipient_spki_sha256: None,
                    ..policy(Floor::Either)
                },
                Action::MandatoryTls(PEER),
                Action::Smime(PEER),
            ),
        ] {
            let mut g = Guard::new(approved).unwrap();
            let live = Snapshot {
                policy: Some(approved),
                ..snapshot(Floor::Either)
            };
            assert_eq!(check(&mut g, live, allowed, 10), Ok(()));
            assert_eq!(check(&mut g, live, unpinned, 10), Err(PinMismatch));
            let unsupported = Policy {
                floor: Floor::Both,
                ..approved
            };
            let invalid = Snapshot {
                policy: Some(unsupported),
                ..live
            };
            assert_eq!(check(&mut g, invalid, BOTH, 11), Err(InvalidPolicy));
            assert_eq!((g.held_floor, g.last_now), (Floor::Either, 10));
        }
        let missing = Policy {
            smime_recipient_spki_sha256: None,
            tls_peer_spki_sha256: None,
            ..policy(Floor::Either)
        };
        assert!(matches!(Guard::new(missing), Err(InvalidPolicy)));
    }

    #[test]
    fn verified_tightening_survives_failed_delivery_without_layer_substitution() {
        let mut g = Guard::new(policy(Floor::Optional)).unwrap();
        let stale = snapshot(Floor::Optional);
        assert_eq!(check(&mut g, stale, BOTH, 10), Ok(()));
        assert_eq!(check(&mut g, stale, Action::Plaintext, 10), Ok(()));
        assert_eq!(
            check(&mut g, snapshot(Floor::Smime), Action::Plaintext, 11),
            Err(EncryptionRequired)
        );
        assert_eq!(
            check(&mut g, stale, Action::DisableEncryption, 11),
            Err(EncryptionRequired)
        );
        assert_eq!(check(&mut g, stale, Action::Smime(RECIPIENT), 11), Ok(()));
        assert_eq!(
            check(
                &mut g,
                snapshot(Floor::MandatoryTls),
                Action::MandatoryTls(PEER),
                12
            ),
            Err(EncryptionRequired)
        );
        assert_eq!(
            check(&mut g, stale, Action::Smime(RECIPIENT), 12),
            Err(EncryptionRequired)
        );
        assert_eq!(check(&mut g, stale, BOTH, 12), Ok(()));
        assert_eq!(g.held_floor, Floor::Both);
    }

    #[test]
    fn both_certificates_must_be_verified_current_and_independently_pinned() {
        let mut g = Guard::new(policy(Floor::Both)).unwrap();
        let live = snapshot(Floor::Both);
        assert_eq!(check(&mut g, live, BOTH, 9), Err(InvalidCertificate));
        assert_eq!(check(&mut g, live, BOTH, 10), Ok(()));
        for bad in [
            Certificate {
                verified: false,
                ..RECIPIENT
            },
            Certificate {
                not_before: -1,
                ..RECIPIENT
            },
            Certificate {
                not_after: i64::MAX,
                ..RECIPIENT
            },
        ] {
            assert_eq!(
                check(
                    &mut g,
                    live,
                    Action::Both {
                        recipient: bad,
                        peer: PEER
                    },
                    10
                ),
                Err(InvalidCertificate)
            );
        }
        for spki_sha256 in [[0; 32], PEER.spki_sha256] {
            let recipient = Certificate {
                spki_sha256,
                ..RECIPIENT
            };
            assert_eq!(
                check(
                    &mut g,
                    live,
                    Action::Both {
                        recipient,
                        peer: PEER
                    },
                    10
                ),
                Err(PinMismatch)
            );
        }
        for i in 0..32 {
            let mut peer = PEER;
            peer.spki_sha256[i] ^= 1;
            assert_eq!(
                check(
                    &mut g,
                    live,
                    Action::Both {
                        recipient: RECIPIENT,
                        peer
                    },
                    10
                ),
                Err(PinMismatch)
            );
        }
        assert_eq!(check(&mut g, live, BOTH, 19), Ok(()));
        assert_eq!(check(&mut g, live, BOTH, 20), Err(InvalidCertificate));
    }

    #[test]
    fn absent_zero_or_replaced_pins_cannot_provision_or_poison_a_floor() {
        let both = policy(Floor::Both);
        let mut g = Guard::new(policy(Floor::Optional)).unwrap();
        let live = snapshot(Floor::Both);
        for invalid in [
            Policy {
                smime_recipient_spki_sha256: None,
                ..both
            },
            Policy {
                smime_recipient_spki_sha256: Some([0; 32]),
                ..both
            },
            Policy {
                tls_peer_spki_sha256: None,
                ..both
            },
            Policy {
                tls_peer_spki_sha256: Some([0; 32]),
                ..both
            },
        ] {
            assert!(matches!(Guard::new(invalid), Err(InvalidPolicy)));
            assert_eq!(
                check(
                    &mut g,
                    Snapshot {
                        policy: Some(invalid),
                        ..live
                    },
                    BOTH,
                    12
                ),
                Err(InvalidPolicy)
            );
        }
        for policy in [
            None,
            Some(Policy {
                binding: Binding {
                    rule_id: 22,
                    ..binding()
                },
                ..both
            }),
            Some(Policy {
                smime_recipient_spki_sha256: Some([1; 32]),
                ..both
            }),
            Some(Policy {
                tls_peer_spki_sha256: Some([2; 32]),
                ..both
            }),
        ] {
            assert_eq!(
                check(&mut g, Snapshot { policy, ..live }, BOTH, 12),
                Err(InvalidPolicy)
            );
        }
        assert_eq!((g.held_floor, g.last_now), (Floor::Optional, 0));
        assert_eq!(
            check(&mut g, snapshot(Floor::Optional), Action::Plaintext, 0),
            Ok(())
        );
    }

    #[test]
    fn invalid_time_auth_and_partial_reads_leave_floor_and_clock_unchanged() {
        let mut g = Guard::new(policy(Floor::Optional)).unwrap();
        let live = snapshot(Floor::Both);
        assert_eq!(
            check(&mut g, snapshot(Floor::Optional), Action::Plaintext, 3),
            Ok(())
        );
        for now in [-1, 2, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.check_with(live, attempt(BOTH), now, |_| panic!()),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            g.check_with(live, attempt(BOTH), 11, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        for missing in [
            Snapshot {
                state: None,
                ..live
            },
            Snapshot {
                immutable: None,
                ..live
            },
            Snapshot {
                legal_hold: None,
                ..live
            },
            Snapshot {
                locked: None,
                ..live
            },
        ] {
            assert_eq!(check(&mut g, missing, BOTH, 11), Err(IncompleteEvidence));
        }
        let quarantine = Snapshot {
            state: Some(State::Quarantined),
            ..live
        };
        assert_eq!(check(&mut g, quarantine, BOTH, 11), Err(Quarantined));
        assert_eq!((g.held_floor, g.last_now), (Floor::Optional, 3));
        assert_eq!(check(&mut g, live, BOTH, 10), Ok(()));
    }

    #[test]
    fn terminal_evidence_precedes_auth_clock_policy_and_quarantine() {
        let clear = snapshot(Floor::Optional);
        let revoked = Snapshot {
            state: Some(State::Revoked),
            policy: None,
            ..clear
        };
        let locked = Snapshot {
            locked: Some(true),
            ..revoked
        };
        let immutable = Snapshot {
            immutable: Some(true),
            ..locked
        };
        let held = Snapshot {
            legal_hold: Some(true),
            ..immutable
        };
        let mut escalating = Guard::new(policy(Floor::Optional)).unwrap();
        for (live, reason) in [
            (revoked, Revoked),
            (locked, Locked),
            (immutable, Immutable),
            (held, LegalHold),
        ] {
            let mut g = Guard::new(policy(Floor::Optional)).unwrap();
            assert_eq!(
                g.check_with(live, attempt(Action::DisableEncryption), -1, |_| panic!()),
                Err(reason)
            );
            let quarantine = Snapshot {
                state: Some(State::Quarantined),
                ..clear
            };
            assert_eq!(check(&mut g, quarantine, BOTH, i64::MAX), Err(reason));
            assert_eq!(
                check(&mut g, clear, Action::DisableEncryption, 0),
                Err(reason)
            );
            assert_eq!(escalating.observe(live), Err(reason));
            assert_eq!(escalating.observe(revoked), Err(reason));
        }
    }

    #[test]
    fn wrong_binding_cannot_install_or_read_fences_or_suppress_matching_evidence() {
        let b = binding();
        let clear = snapshot(Floor::Optional);
        let held = Snapshot {
            legal_hold: Some(true),
            ..clear
        };
        for binding in [
            Binding { tenant_id: 0, ..b },
            Binding { rule_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                Guard::new(Policy {
                    binding,
                    ..policy(Floor::Optional)
                }),
                Err(BindingMismatch)
            ));
        }
        for binding in [
            Binding { tenant_id: 8, ..b },
            Binding { rule_id: 15, ..b },
            Binding {
                generation: Generation(6),
                ..b
            },
            Binding {
                actor_id: ActorId::new(4).unwrap(),
                ..b
            },
        ] {
            let mut g = Guard::new(policy(Floor::Optional)).unwrap();
            let foreign = Snapshot { binding, ..held };
            assert_eq!(g.observe(foreign), Err(BindingMismatch));
            assert_eq!(g.observe(clear), Ok(()));
            let wrong = Attempt {
                binding,
                action: BOTH,
            };
            assert_eq!(
                g.check_with(held, wrong, -1, |_| panic!()),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(clear), Err(LegalHold));
            assert_eq!(g.observe(foreign), Err(BindingMismatch));
            assert_eq!(
                g.check_with(clear, wrong, 10, |_| panic!()),
                Err(BindingMismatch)
            );
        }
    }

    #[test]
    fn security_permissions_match_canonical_catalog() {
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
    fn direct_tenant_writer_needs_enforced_exact_security_grants() {
        let b = binding();
        let session = (b.actor_id, b.generation);
        let writer = Writer {
            user: session,
            admin: session,
            domain: Some(b.tenant_id),
            direct: true,
            admin_scope: Some(b.tenant_id),
            roles: 1,
            unconfined: true,
            classes: Some(&BTreeSet::from(["security".into()])),
            permissions: &BTreeSet::from([WRITE.into(), "users.read".into()]),
        };
        assert_eq!(writer.require_direct_user(b, |_| false), Ok(()));
        for invalid in [
            Writer {
                domain: None,
                ..writer
            },
            Writer {
                domain: Some(8),
                ..writer
            },
            Writer {
                user: (b.actor_id, Generation(0)),
                ..writer
            },
            Writer {
                user: (ActorId::new(4).unwrap(), b.generation),
                ..writer
            },
            Writer {
                admin: (b.actor_id, Generation(6)),
                ..writer
            },
            Writer {
                direct: false,
                ..writer
            },
            Writer {
                admin_scope: Some(8),
                ..writer
            },
            Writer { roles: 0, ..writer },
            Writer {
                unconfined: false,
                ..writer
            },
            Writer {
                classes: None,
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::new()),
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::from(["security.extra".into()])),
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..writer
            },
            Writer {
                permissions: &BTreeSet::from(["compliance.read".into()]),
                ..writer
            },
        ] {
            assert_eq!(invalid.require_direct_user(b, |_| panic!()), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "compliance.write.extra",
            "audit.read",
            "*",
        ] {
            let permissions = &BTreeSet::from([WRITE.into(), extra.into()]);
            assert_eq!(
                Writer {
                    permissions,
                    ..writer
                }
                .require_direct_user(b, |_| true),
                Err(Forbidden)
            );
        }
        for scoped in [
            Writer { roles: 2, ..writer },
            Writer {
                admin_scope: None,
                ..writer
            },
        ] {
            assert_eq!(scoped.require_direct_user(b, |_| false), Err(Forbidden));
            assert_eq!(
                scoped.require_direct_user(b, |keys| keys == [WRITE]),
                Ok(())
            );
        }
    }
}
