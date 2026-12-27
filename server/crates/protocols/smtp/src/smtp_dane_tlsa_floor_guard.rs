//! RFC 7672 admission before outbound MAIL, including retries and pool reuse.
//! Serialize one guard per trusted listener generation. Supply fresh principals,
//! the complete validating resolver answer and the actual handshake for the
//! same attempt. Defer on any denial. Never retry a denial in a weaker mode.
//! The caller owns durable fences and replay coordination across processes.
#![forbid(unsafe_code)]

use crate::outbound::{
    dane::Trust,
    transport::{TlsaAnswer, TlsaRecord},
};
use crate::tls_dane_policy_guard::{self as dane, MatchingPolicy};
pub use dane::{Attempt, Decision, Transport};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256, Sha512};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

pub const MAX_RECORDS: usize = 32;
const MAX_FULL_BYTES: usize = 16_384;
const MAX_ATTEMPTS: usize = 4096;
const MAX_TTL_SECS: u32 = 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub listener_id: u64,
    pub generation: Generation,
}

/// Bit n admits wire value n. Full associations require explicit opt-in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub mandatory_dane: bool,
    pub usages: u8,
    pub selectors: u8,
    pub matching_types: u8,
    pub max_records: usize,
}

pub const DANE_TA: u8 = 1 << 2;
pub const DANE_EE: u8 = 1 << 3;
pub const CERTIFICATE: u8 = 1;
pub const SPKI: u8 = 1 << 1;
pub const FULL: u8 = 1;
pub const SHA256: u8 = 1 << 1;
pub const SHA512: u8 = 1 << 2;

impl Default for Policy {
    fn default() -> Self {
        Self {
            mandatory_dane: true,
            usages: DANE_TA | DANE_EE,
            selectors: CERTIFICATE | SPKI,
            matching_types: SHA256 | SHA512,
            max_records: MAX_RECORDS,
        }
    }
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        if self.usages == 0
            || self.usages & !(DANE_TA | DANE_EE) != 0
            || self.selectors == 0
            || self.selectors & !(CERTIFICATE | SPKI) != 0
            || self.matching_types == 0
            || self.matching_types & !(FULL | SHA256 | SHA512) != 0
            || !(1..=MAX_RECORDS).contains(&self.max_records)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, other: Self) -> Self {
        Self {
            mandatory_dane: self.mandatory_dane || other.mandatory_dane,
            usages: self.usages & other.usages,
            selectors: self.selectors & other.selectors,
            matching_types: self.matching_types & other.matching_types,
            max_records: self.max_records.min(other.max_records),
        }
    }
}

/// Only listener-wide terminal evidence belongs here. Quarantine is reversible.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub policy: Policy,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub aborted: bool,
    pub quarantined: bool,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Server-issued, unique within the generation. Once a fresh attempt
    /// reaches verification, even a denial consumes its ID until expiry.
    pub attempt_id: u64,
    pub attempt: Attempt<'a>,
    pub peer_ip: IpAddr,
    /// True even after successful TLS if the route permits plaintext retry.
    pub opportunistic: bool,
    /// None on timeout, truncation, bogus DNSSEC or any incomplete lookup.
    pub answer: Option<&'a TlsaAnswer>,
    /// Unix seconds and shortest remaining lifetime of route and TLSA proofs.
    pub observed_at: i64,
    pub ttl_secs: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Aborted,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidEvidence,
    Replay,
    Capacity,
    Downgrade,
    InvalidRecord,
    Dane(dane::Rejection),
}

// Security column of admin-identity's private PERM_CLASSES, including shared
// reads. The parity test keeps this exact even when the catalog changes.
const SECURITY_PERMISSIONS: &[&str] = &[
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

// Private projection of two sealed principals from the same live request.
#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Access<'a> {
    fn from_principals(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, tenant: i64) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        // A second role could splice an OU-only grant with unrelated scope.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains("mail.security")
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct SmtpDaneTlsaFloorGuard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    used: HashMap<u64, i64>,
}

impl SmtpDaneTlsaFloorGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.listener_id == 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            ceiling: ceiling.validate()?,
            held_floor: ceiling,
            terminal: None,
            last_now: 0,
            used: HashMap::new(),
        })
    }

    /// Feed terminal events even without a usable clock or policy. Later
    /// higher-priority evidence supersedes a weaker latch.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
            (live.revoked, Denial::Revoked),
            (live.disabled, Denial::Disabled),
            (live.aborted, Denial::Aborted),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Only Verified authenticates the peer. AuthenticatedAbsence requires
    /// separate connector and MTA-STS decisions and never clears a held floor.
    pub fn verify(
        &mut self,
        live: Live,
        request: Request<'_>,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        trust: &Trust,
    ) -> Result<Decision, Denial> {
        self.check(
            live,
            request,
            || Access::from_principals(user, admin),
            trust,
        )
    }

    fn check<'a>(
        &mut self,
        live: Live,
        request: Request<'_>,
        access: impl FnOnce() -> Access<'a>,
        trust: &Trust,
    ) -> Result<Decision, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        access().authorize(self.binding.tenant_id)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live.policy.validate()?;
        if policy.intersect(self.ceiling) != policy {
            return Err(Denial::InvalidPolicy);
        }
        let floor = self.held_floor.intersect(policy).validate()?;
        let now = request.attempt.now_unix;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        // Valid tightening survives a failed handshake. No invalid policy,
        // disjoint intersection or bad clock can change any of these fields.
        self.held_floor = floor;
        self.last_now = now;
        self.used.retain(|_, expiry| *expiry > now);
        let expiry = request.expiry(now)?;
        if self.used.contains_key(&request.attempt_id) {
            return Err(Denial::Replay);
        }
        if self.used.len() >= MAX_ATTEMPTS {
            return Err(Denial::Capacity);
        }
        // A failed pin or handshake must not be retried under the same ID
        // with a substituted negative answer or weaker transport.
        self.used.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.used.insert(request.attempt_id, expiry);
        request.verify(floor, trust)
    }
}

impl Request<'_> {
    fn expiry(self, now: i64) -> Result<i64, Denial> {
        if self.attempt_id == 0
            || !(0..=now).contains(&self.observed_at)
            || !(1..=MAX_TTL_SECS).contains(&self.ttl_secs)
        {
            return Err(Denial::InvalidEvidence);
        }
        self.observed_at
            .checked_add(i64::from(self.ttl_secs))
            .filter(|&expiry| now < expiry)
            .ok_or(Denial::InvalidEvidence)
    }

    fn verify(self, floor: Policy, trust: &Trust) -> Result<Decision, Denial> {
        // Canonicalize mapped peers first. The shared verifier checks the
        // ASCII DNS names with url::Host::parse semantics via reqwest::Url
        // and binds the owner to _25._tcp.<actual MX>.
        if setjoin_authz::ssrf::blocked(self.peer_ip.to_canonical())
            || [
                self.attempt.mx,
                self.attempt.recipient_domain,
                self.attempt.tlsa_owner,
            ]
            .iter()
            .any(|s| s.len() > 254 || !s.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err(Denial::InvalidEvidence);
        }
        let answer = self
            .answer
            .ok_or(Denial::Dane(dane::Rejection::LookupFailed))?;
        if !self.attempt.mx_authenticated || !answer.authenticated {
            return Err(Denial::Dane(dane::Rejection::DnssecRequired));
        }
        if answer.rcode != 0 && !(answer.rcode == 3 && answer.records.is_empty()) {
            return Err(Denial::Dane(dane::Rejection::LookupFailed));
        }
        if (floor.mandatory_dane && answer.records.is_empty())
            || (self.opportunistic && !answer.records.is_empty())
        {
            return Err(Denial::Downgrade);
        }
        let matching = if floor.matching_types & FULL == 0 {
            MatchingPolicy::RequireHash
        } else {
            MatchingPolicy::AllowFull
        };
        // The shared verifier checks TLS 1.2/1.3, complete DER, digest
        // agility, constant-time association matching and DANE-TA linkage.
        dane::verify(
            self.attempt,
            Some(checked_answer(answer, floor)?),
            matching,
            trust,
        )
        .map_err(Denial::Dane)
    }
}

fn permitted(mask: u8, value: u8) -> bool {
    1u8.checked_shl(u32::from(value))
        .is_some_and(|bit| mask & bit != 0)
}

fn validate_association(record: &TlsaRecord) -> Result<(), Denial> {
    let bytes = record.association.as_slice();
    let valid = match record.matching {
        0 => (1..=MAX_FULL_BYTES).contains(&bytes.len()),
        1 => {
            let pin: [u8; 32] = bytes.try_into().map_err(|_| Denial::InvalidRecord)?;
            CtOutput::<Sha256>::new(pin.into()) != CtOutput::new([0; 32].into())
        }
        2 => {
            let pin: [u8; 64] = bytes.try_into().map_err(|_| Denial::InvalidRecord)?;
            CtOutput::<Sha512>::new(pin.into()) != CtOutput::new([0; 64].into())
        }
        _ => false,
    };
    if !valid {
        return Err(Denial::InvalidRecord);
    }
    Ok(())
}

// The verifier consumes an owned answer. Preserve the caller's resolver
// snapshot for pool selection without cloning unbounded records or payloads.
fn checked_answer(answer: &TlsaAnswer, floor: Policy) -> Result<TlsaAnswer, Denial> {
    if answer.records.len() > floor.max_records {
        return Err(Denial::Dane(dane::Rejection::TooManyRecords));
    }
    let mut records = Vec::new();
    records
        .try_reserve_exact(answer.records.len())
        .map_err(|_| Denial::Capacity)?;
    let mut remaining = usize::from(u16::MAX);
    for r in &answer.records {
        if !permitted(floor.usages, r.usage)
            || !permitted(floor.selectors, r.selector)
            || !permitted(floor.matching_types, r.matching)
        {
            return Err(Denial::InvalidRecord);
        }
        remaining = remaining
            .checked_sub(3)
            .and_then(|n| n.checked_sub(r.association.len()))
            .ok_or(Denial::InvalidRecord)?;
        validate_association(r)?;
        let mut association = Vec::new();
        association
            .try_reserve_exact(r.association.len())
            .map_err(|_| Denial::Capacity)?;
        association.extend_from_slice(&r.association);
        records.push(TlsaRecord {
            usage: r.usage,
            selector: r.selector,
            matching: r.matching,
            association,
        });
    }
    Ok(TlsaAnswer {
        authenticated: answer.authenticated,
        rcode: answer.rcode,
        records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use dane::Rejection;
    use rcgen::{CertificateParams, KeyPair, PublicKeyData};
    use rustls_pki_types::CertificateDer;
    use sha2::Digest;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        listener_id: 11,
        generation: Generation(3),
    };
    const CEILING: Policy = Policy {
        mandatory_dane: false,
        usages: DANE_TA | DANE_EE,
        selectors: CERTIFICATE | SPKI,
        matching_types: FULL | SHA256 | SHA512,
        max_records: MAX_RECORDS,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        policy: CEILING,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        revoked: false,
        disabled: false,
        aborted: false,
        quarantined: false,
    };
    const NOW: i64 = 1_800_000_000;
    const BASE: Attempt<'static> = Attempt {
        recipient_domain: "recipient.test",
        mx: "MX.provider.test.",
        mx_authenticated: true,
        tlsa_owner: "_25._tcp.mx.provider.test",
        now_unix: NOW,
        transport: Transport::StartTlsUnavailable,
    };

    fn request(answer: &TlsaAnswer) -> Request<'_> {
        Request {
            binding: BINDING,
            attempt_id: 1,
            attempt: BASE,
            peer_ip: IpAddr::from([1, 2, 3, 4]),
            opportunistic: false,
            answer: Some(answer),
            observed_at: NOW,
            ttl_secs: 60,
        }
    }

    fn answer(records: Vec<TlsaRecord>) -> TlsaAnswer {
        TlsaAnswer {
            authenticated: true,
            rcode: 0,
            records,
        }
    }

    fn pin(usage: u8, selector: u8, matching: u8, association: Vec<u8>) -> TlsaRecord {
        TlsaRecord {
            usage,
            selector,
            matching,
            association,
        }
    }

    struct Fixture {
        trust: Trust,
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                trust: Trust::new(vec![]),
                classes: BTreeSet::from(["security".into()]),
                permissions: BTreeSet::from(["mail.security".into()]),
            }
        }

        fn access(&self) -> Access<'_> {
            let identity = (ActorId::new(9).unwrap(), Generation(2));
            Access {
                user: identity,
                admin: identity,
                domain: Some(BINDING.tenant_id),
                direct: true,
                admin_scope: Some(BINDING.tenant_id),
                roles: 1,
                unconfined: true,
                global: false,
                classes: Some(&self.classes),
                permissions: &self.permissions,
            }
        }

        fn run(
            &self,
            guard: &mut SmtpDaneTlsaFloorGuard,
            live: Live,
            request: Request<'_>,
        ) -> Result<Decision, Denial> {
            guard.check(live, request, || self.access(), &self.trust)
        }
    }

    #[test]
    fn binding_precedes_latches_and_terminal_evidence_needs_no_clock_or_authority(
    ) -> Result<(), Denial> {
        let f = Fixture::new();
        let empty = answer(vec![]);
        let mut g = SmtpDaneTlsaFloorGuard::new(BINDING, CEILING)?;
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                listener_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                SmtpDaneTlsaFloorGuard::new(binding, CEILING),
                Err(Denial::InvalidBinding)
            ));
        }
        let foreign = [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                listener_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ];
        let mut live = Live {
            aborted: true,
            quarantined: true,
            ..LIVE
        };
        live.policy.max_records = 0;
        for binding in foreign {
            assert_eq!(
                g.observe(Live { binding, ..live }),
                Err(Denial::InvalidBinding)
            );
            let req = Request {
                binding,
                ..request(&empty)
            };
            assert_eq!(f.run(&mut g, live, req), Err(Denial::InvalidBinding));
        }
        assert_eq!(g.observe(LIVE), Ok(()));
        let mut bad = request(&empty);
        bad.attempt.now_unix = -1;
        assert_eq!(
            g.check(live, bad, || unreachable!(), &f.trust),
            Err(Denial::Aborted)
        );
        for (flag, reason) in [
            (
                Live {
                    disabled: true,
                    ..live
                },
                Denial::Disabled,
            ),
            (
                Live {
                    revoked: true,
                    ..live
                },
                Denial::Revoked,
            ),
            (
                Live {
                    compromised: true,
                    ..live
                },
                Denial::Compromised,
            ),
            (
                Live {
                    locked: true,
                    ..live
                },
                Denial::Locked,
            ),
            (
                Live {
                    immutable: true,
                    ..live
                },
                Denial::Immutable,
            ),
            (
                Live {
                    legal_hold: true,
                    ..live
                },
                Denial::LegalHold,
            ),
        ] {
            assert_eq!(g.observe(flag), Err(reason));
            assert_eq!(g.observe(LIVE), Err(reason));
        }
        for binding in foreign {
            assert_eq!(
                g.observe(Live { binding, ..LIVE }),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(
                f.run(&mut g, LIVE, Request { binding, ..bad }),
                Err(Denial::InvalidBinding)
            );
        }
        Ok(())
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_records() -> Result<(), Denial> {
        let f = Fixture::new();
        let mut g = SmtpDaneTlsaFloorGuard::new(BINDING, CEILING)?;
        let access = f.access();
        let empty = answer(vec![]);
        let mut bad = request(&empty);
        bad.attempt.now_unix = i64::MAX;
        bad.answer = None;
        let mut live = Live {
            quarantined: true,
            ..LIVE
        };
        live.policy.usages = 0;
        let invalid_generation = (access.user.0, Generation(0));
        let mixed = BTreeSet::from(["security".into(), "system".into()]);
        for denied in [
            Access {
                domain: None,
                ..access
            },
            Access {
                domain: Some(8),
                ..access
            },
            Access {
                direct: false,
                ..access
            },
            Access {
                admin: (ActorId::new(10).unwrap(), access.user.1),
                ..access
            },
            Access {
                admin: (access.user.0, Generation(3)),
                ..access
            },
            Access {
                user: invalid_generation,
                admin: invalid_generation,
                ..access
            },
            Access {
                admin_scope: None,
                ..access
            },
            Access {
                admin_scope: Some(8),
                ..access
            },
            Access { roles: 0, ..access },
            Access { roles: 2, ..access },
            Access {
                unconfined: false,
                ..access
            },
            Access {
                global: true,
                ..access
            },
            Access {
                classes: None,
                ..access
            },
            Access {
                classes: Some(&mixed),
                ..access
            },
        ] {
            for snapshot in [
                live,
                Live {
                    quarantined: false,
                    ..live
                },
                LIVE,
            ] {
                assert_eq!(
                    g.check(snapshot, bad, || denied, &f.trust),
                    Err(Denial::Forbidden)
                );
            }
        }
        assert_eq!(f.run(&mut g, live, bad), Err(Denial::Quarantined));
        assert_eq!(
            f.run(&mut g, LIVE, request(&empty)),
            Ok(Decision::AuthenticatedAbsence)
        );
        Ok(())
    }

    #[test]
    fn exact_security_permission_subset_tracks_perm_classes() {
        let f = Fixture::new();
        let tenant = BINDING.tenant_id;
        let table = include_str!("../../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap()
            .1
            .split_once("];")
            .unwrap()
            .0;
        let expected: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SECURITY_PERMISSIONS.iter().copied().collect());
        let all = expected.into_iter().map(String::from).collect();
        assert_eq!(
            Access {
                permissions: &all,
                ..f.access()
            }
            .authorize(tenant),
            Ok(())
        );
        for permissions in [
            BTreeSet::from(["security.write".into()]),
            BTreeSet::from(["mail.security.extra".into()]),
            BTreeSet::from(["mail.security".into(), "users.impersonate".into()]),
            BTreeSet::from(["mail.security".into(), "mail.pipeline".into()]),
            BTreeSet::from(["mail.security".into(), "other".into()]),
        ] {
            assert_eq!(
                Access {
                    permissions: &permissions,
                    ..f.access()
                }
                .authorize(tenant),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn disjoint_live_sets_do_not_wedge_the_floor_advance_time_or_clear_replay() -> Result<(), Denial>
    {
        let f = Fixture::new();
        let empty = answer(vec![]);
        let held = Policy {
            usages: DANE_EE,
            selectors: SPKI,
            matching_types: SHA256,
            max_records: 2,
            ..CEILING
        };
        for policy in [
            Policy {
                usages: DANE_TA,
                ..CEILING
            },
            Policy {
                selectors: CERTIFICATE,
                ..CEILING
            },
            Policy {
                matching_types: SHA512,
                ..CEILING
            },
            Policy {
                matching_types: FULL,
                ..CEILING
            },
        ] {
            let mut g = SmtpDaneTlsaFloorGuard::new(BINDING, CEILING)?;
            let req = request(&empty);
            let first = Live {
                policy: held,
                ..LIVE
            };
            assert_eq!(
                f.run(&mut g, first, req),
                Ok(Decision::AuthenticatedAbsence)
            );
            let mut later = req;
            later.attempt.now_unix = NOW + 120;
            let disjoint = Live {
                policy: Policy {
                    mandatory_dane: true,
                    max_records: 1,
                    ..policy
                },
                ..LIVE
            };
            assert_eq!(f.run(&mut g, disjoint, later), Err(Denial::InvalidPolicy));
            assert_eq!(g.held_floor, held);
            assert_eq!(g.last_now, NOW);
            assert_eq!(f.run(&mut g, LIVE, req), Err(Denial::Replay));
            assert_eq!(
                f.run(
                    &mut g,
                    LIVE,
                    Request {
                        attempt_id: 2,
                        ..req
                    }
                ),
                Ok(Decision::AuthenticatedAbsence)
            );
            assert_eq!(g.held_floor, held);
        }
        Ok(())
    }

    #[test]
    fn invalid_policy_and_clock_are_atomic_and_time_may_repeat() -> Result<(), Denial> {
        let f = Fixture::new();
        let empty = answer(vec![]);
        let mut req = request(&empty);
        let ceiling = Policy {
            max_records: 2,
            matching_types: SHA256 | SHA512,
            ..CEILING
        };
        let mut g = SmtpDaneTlsaFloorGuard::new(BINDING, ceiling)?;
        for policy in [
            Policy {
                max_records: 0,
                ..ceiling
            },
            Policy {
                max_records: 3,
                ..ceiling
            },
            Policy {
                usages: 0,
                ..ceiling
            },
            Policy {
                usages: u8::MAX,
                ..ceiling
            },
            Policy {
                selectors: 4,
                ..ceiling
            },
            Policy {
                matching_types: FULL,
                ..ceiling
            },
            Policy {
                matching_types: SHA256 | 8,
                ..ceiling
            },
        ] {
            assert_eq!(
                f.run(&mut g, Live { policy, ..LIVE }, req),
                Err(Denial::InvalidPolicy)
            );
        }
        let tight = Live {
            policy: Policy {
                mandatory_dane: true,
                ..ceiling
            },
            ..LIVE
        };
        for now in [i64::MAX, -1, MAX_UNIX_SECONDS + 1] {
            req.attempt.now_unix = now;
            assert_eq!(f.run(&mut g, tight, req), Err(Denial::InvalidClock));
        }
        assert_eq!(g.held_floor, ceiling);
        assert_eq!(g.last_now, 0);
        assert!(g.used.is_empty());
        let live = Live {
            policy: ceiling,
            ..LIVE
        };
        req.attempt.now_unix = 0;
        req.observed_at = 0;
        assert_eq!(f.run(&mut g, live, req), Ok(Decision::AuthenticatedAbsence));
        assert_eq!(
            f.run(&mut g, live, request(&empty)),
            Ok(Decision::AuthenticatedAbsence)
        );
        assert_eq!(f.run(&mut g, tight, req), Err(Denial::InvalidClock));
        assert_eq!(g.held_floor, ceiling);
        Ok(())
    }

    #[test]
    fn replay_is_per_attempt_bounded_and_reclaimed_at_expiry() -> Result<(), Denial> {
        let f = Fixture::new();
        let empty = answer(vec![]);
        let req = request(&empty);
        let mut g = SmtpDaneTlsaFloorGuard::new(BINDING, CEILING)?;
        for invalid in [
            Request {
                attempt_id: 0,
                ..req
            },
            Request {
                observed_at: NOW + 1,
                ..req
            },
            Request {
                observed_at: NOW - 60,
                ..req
            },
            Request { ttl_secs: 0, ..req },
            Request {
                ttl_secs: MAX_TTL_SECS + 1,
                ..req
            },
        ] {
            assert_eq!(f.run(&mut g, LIVE, invalid), Err(Denial::InvalidEvidence));
        }
        assert_eq!(f.run(&mut g, LIVE, req), Ok(Decision::AuthenticatedAbsence));
        assert_eq!(f.run(&mut g, LIVE, req), Err(Denial::Replay));
        let other = Request {
            attempt_id: 2,
            ttl_secs: 90,
            ..req
        };
        assert_eq!(
            f.run(&mut g, LIVE, other),
            Ok(Decision::AuthenticatedAbsence)
        );
        for id in 3..=MAX_ATTEMPTS {
            g.used.insert(id as u64, NOW + 90);
        }
        let mut next = Request {
            attempt_id: u64::MAX,
            ..other
        };
        assert_eq!(f.run(&mut g, LIVE, next), Err(Denial::Capacity));
        next.attempt.now_unix = NOW + 60;
        assert_eq!(
            f.run(&mut g, LIVE, next),
            Ok(Decision::AuthenticatedAbsence)
        );
        assert_eq!(g.used.len(), MAX_ATTEMPTS);
        assert!(!g.used.contains_key(&1));
        assert_eq!(
            f.run(
                &mut g,
                LIVE,
                Request {
                    attempt: next.attempt,
                    ..other
                }
            ),
            Err(Denial::Replay)
        );
        Ok(())
    }

    #[test]
    fn failed_upgrade_cannot_be_replayed_as_absence_on_an_optional_route() -> Result<(), Denial> {
        let f = Fixture::new();
        let mut g = SmtpDaneTlsaFloorGuard::new(BINDING, CEILING)?;
        let pins = answer(vec![pin(3, 1, 1, vec![1; 32])]);
        let empty = answer(vec![]);
        let mut failed = request(&pins);
        failed.attempt.transport = Transport::UpgradeFailed;
        assert_eq!(
            f.run(&mut g, LIVE, failed),
            Err(Denial::Dane(Rejection::UpgradeFailed))
        );
        assert_eq!(f.run(&mut g, LIVE, request(&empty)), Err(Denial::Replay));
        let independent = Request {
            attempt_id: 2,
            ..request(&empty)
        };
        assert_eq!(
            f.run(&mut g, LIVE, independent),
            Ok(Decision::AuthenticatedAbsence)
        );
        Ok(())
    }

    #[test]
    fn mandatory_floor_survives_lookup_failure_and_blocks_every_fallback() -> Result<(), Denial> {
        let f = Fixture::new();
        let mut g = SmtpDaneTlsaFloorGuard::new(BINDING, CEILING)?;
        let empty = answer(vec![]);
        let strict = Live {
            policy: Policy::default(),
            ..LIVE
        };
        let missing = Request {
            answer: None,
            ..request(&empty)
        };
        assert_eq!(
            f.run(&mut g, strict, missing),
            Err(Denial::Dane(Rejection::LookupFailed))
        );
        let positive = answer(vec![pin(3, 1, 1, vec![1; 32])]);
        for (rcode, id) in [(0, 2), (3, 4)] {
            let negative = TlsaAnswer {
                rcode,
                ..answer(vec![])
            };
            assert_eq!(
                f.run(
                    &mut g,
                    LIVE,
                    Request {
                        attempt_id: id,
                        ..request(&negative)
                    }
                ),
                Err(Denial::Downgrade)
            );
            let insecure = TlsaAnswer {
                authenticated: false,
                ..negative
            };
            assert_eq!(
                f.run(
                    &mut g,
                    LIVE,
                    Request {
                        attempt_id: id + 1,
                        ..request(&insecure)
                    }
                ),
                Err(Denial::Dane(Rejection::DnssecRequired))
            );
        }
        let mut req = request(&positive);
        req.attempt_id = 6;
        assert_eq!(
            f.run(&mut g, LIVE, req),
            Err(Denial::Dane(Rejection::StartTlsRequired))
        );
        req.attempt_id = 7;
        req.attempt.transport = Transport::UpgradeFailed;
        assert_eq!(
            f.run(&mut g, LIVE, req),
            Err(Denial::Dane(Rejection::UpgradeFailed))
        );
        req.attempt_id = 8;
        req.opportunistic = true;
        assert_eq!(f.run(&mut g, LIVE, req), Err(Denial::Downgrade));
        req.attempt_id = 9;
        req.attempt.mx_authenticated = false;
        assert_eq!(
            f.run(&mut g, LIVE, req),
            Err(Denial::Dane(Rejection::DnssecRequired))
        );
        assert_eq!(g.held_floor, Policy::default());
        Ok(())
    }

    #[test]
    fn names_and_peer_are_bounded_and_do_not_appear_in_errors() {
        let f = Fixture::new();
        let empty = answer(vec![]);
        for c in [
            '\u{c}',
            '\u{a0}',
            '\u{2003}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let name = format!("mx{c}.test");
            for attempt in [
                Attempt { mx: &name, ..BASE },
                Attempt {
                    recipient_domain: &name,
                    ..BASE
                },
                Attempt {
                    tlsa_owner: &name,
                    ..BASE
                },
            ] {
                assert_eq!(
                    Request {
                        attempt,
                        ..request(&empty)
                    }
                    .verify(CEILING, &f.trust),
                    Err(Denial::InvalidEvidence)
                );
            }
        }
        let mut req = request(&empty);
        req.peer_ip = std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped().into();
        assert_eq!(req.verify(CEILING, &f.trust), Err(Denial::InvalidEvidence));
        let mut req = request(&empty);
        req.attempt.mx = "0x7f.1";
        assert_eq!(
            req.verify(CEILING, &f.trust),
            Err(Denial::Dane(Rejection::InvalidDestination))
        );
        req.attempt.mx = "foreign.test";
        assert_eq!(
            format!("{:?}", req.verify(CEILING, &f.trust)),
            "Err(Dane(WrongOwner))"
        );
    }

    #[test]
    fn every_record_must_meet_the_floor_even_beside_a_usable_pin() {
        let good = pin(3, 1, 1, vec![1; 32]);
        let strict = Policy {
            usages: DANE_EE,
            selectors: SPKI,
            ..Policy::default()
        };
        for bad in [
            pin(2, 1, 1, vec![1; 32]),
            pin(3, 0, 1, vec![1; 32]),
            pin(3, 1, 0, vec![1; 32]),
            pin(255, 1, 1, vec![1; 32]),
            pin(3, 255, 1, vec![1; 32]),
            pin(3, 1, 255, vec![1; 32]),
            pin(3, 1, 1, vec![0; 32]),
            pin(3, 1, 2, vec![0; 64]),
            pin(3, 1, 1, vec![1; 31]),
            pin(3, 1, 1, vec![1; 33]),
            pin(3, 1, 2, vec![1; 63]),
            pin(3, 1, 2, vec![1; 65]),
        ] {
            assert!(matches!(
                checked_answer(&answer(vec![good.clone(), bad]), strict),
                Err(Denial::InvalidRecord)
            ));
        }
        assert!(checked_answer(&answer(vec![good.clone(); MAX_RECORDS]), strict).is_ok());
        assert!(matches!(
            checked_answer(&answer(vec![good; MAX_RECORDS + 1]), strict),
            Err(Denial::Dane(Rejection::TooManyRecords))
        ));
        for records in [
            vec![pin(3, 1, 0, vec![])],
            vec![pin(3, 1, 0, vec![1; MAX_FULL_BYTES + 1])],
            vec![pin(3, 1, 0, vec![1; MAX_FULL_BYTES]); 4],
        ] {
            assert!(matches!(
                checked_answer(&answer(records), CEILING),
                Err(Denial::InvalidRecord)
            ));
        }
    }

    #[test]
    fn actual_handshake_must_match_pinned_selector_and_strongest_digest() -> Result<(), Denial> {
        let f = Fixture::new();
        let mut g = SmtpDaneTlsaFloorGuard::new(BINDING, CEILING)?;
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["mx.provider.test".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let chain = [CertificateDer::from(leaf.der().to_vec())];
        let attempt = Attempt {
            transport: Transport::Negotiated {
                version: 0x0304,
                chain: &chain,
            },
            ..BASE
        };
        let spki = key.subject_public_key_info();
        let full = answer(vec![pin(3, 1, 0, spki.clone())]);
        let req = Request {
            attempt,
            ..request(&full)
        };
        assert_eq!(f.run(&mut g, LIVE, req), Ok(Decision::Verified));
        let req = Request {
            attempt_id: 2,
            ..req
        };
        let strict = Live {
            policy: Policy {
                selectors: SPKI,
                usages: DANE_EE,
                ..Policy::default()
            },
            ..LIVE
        };
        assert_eq!(f.run(&mut g, strict, req), Err(Denial::InvalidRecord));
        assert_eq!(
            f.run(
                &mut g,
                LIVE,
                Request {
                    attempt_id: 3,
                    ..req
                }
            ),
            Err(Denial::InvalidRecord)
        );
        let cert = answer(vec![pin(
            3,
            0,
            1,
            Sha256::digest(leaf.der().as_ref()).to_vec(),
        )]);
        assert_eq!(
            f.run(
                &mut g,
                LIVE,
                Request {
                    attempt_id: 4,
                    answer: Some(&cert),
                    ..req
                }
            ),
            Err(Denial::InvalidRecord)
        );
        let sha256 = pin(3, 1, 1, Sha256::digest(&spki).to_vec());
        let wrong = pin(3, 1, 2, vec![1; 64]);
        let mismatch = answer(vec![sha256.clone(), wrong.clone()]);
        assert_eq!(
            f.run(
                &mut g,
                LIVE,
                Request {
                    attempt_id: 5,
                    answer: Some(&mismatch),
                    ..req
                }
            ),
            Err(Denial::Dane(Rejection::AssociationMismatch))
        );
        let rollover = answer(vec![
            sha256,
            wrong,
            pin(3, 1, 2, Sha512::digest(&spki).to_vec()),
        ]);
        let valid = Request {
            attempt_id: 6,
            answer: Some(&rollover),
            ..req
        };
        assert_eq!(
            f.run(
                &mut g,
                LIVE,
                Request {
                    attempt_id: 7,
                    opportunistic: true,
                    ..valid
                }
            ),
            Err(Denial::Downgrade)
        );
        assert_eq!(f.run(&mut g, LIVE, valid), Ok(Decision::Verified));
        assert_eq!(f.run(&mut g, LIVE, valid), Err(Denial::Replay));
        Ok(())
    }
}
