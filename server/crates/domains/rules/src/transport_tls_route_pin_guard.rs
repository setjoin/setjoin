//! Forced TLS for one outbound connector generation. Serialize approval, lifecycle
//! events and every delivery (including retries) through the same guard. Restore
//! durable fences and clock state before reuse. Changing the approved host or key
//! requires a new generation. No denial permits plaintext or a different route.
//!
//! The caller owns authenticated routing, safe resolution before connecting,
//! chain, EKU and revocation verification, and binding all TLS evidence to the
//! actual socket before releasing mail. Times are UTC Unix seconds.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
use crate::connector_tls_pin_guard::MAX_CONNECTOR_BYTES;
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy, MAX_DOMAINS};
use crate::transport_actions::{matches_scope, ConnectorScope, Direction};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;
use std::net::IpAddr;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_DNS_SANS: usize = MAX_DOMAINS;
pub const TLS_1_2: u16 = 0x0303;
pub const TLS_1_3: u16 = 0x0304;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub connector_id: &'a str,
    pub generation: Generation,
}

/// Independently resolved policy. Never learn the reference name or key from
/// the connection. The minimum may tighten within a generation.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding<'a>,
    pub force_tls: bool,
    pub minimum_version: u16,
    pub host: &'a str,
    /// SHA-256 of the leaf's DER SubjectPublicKeyInfo.
    pub spki_sha256: [u8; 32],
}

/// Confirmed connector state. A failed handshake alone is not a durable
/// downgrade event. Only quarantine is reversible within this generation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Enabled,
    Disabled,
    Revoked,
    Downgraded,
    Quarantined,
}

/// Report known fences even when the rest of the snapshot is unavailable.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding<'a>,
    pub state: Option<State>,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub policy: Option<Policy<'a>>,
}

/// Evidence from the verified leaf and negotiated session. Supply the actual
/// protocol version (not legacy_version), IANA suite and complete dNSName list.
#[derive(Clone, Copy)]
pub struct VerifiedTls<'a> {
    pub version: u16,
    pub cipher_suite: u16,
    pub dns_sans: &'a [&'a str],
    pub spki_sha256: [u8; 32],
    pub not_before: i64,
    pub not_after: i64,
}

#[derive(Clone, Copy)]
pub enum Transport<'a> {
    /// Mandatory TLS with plaintext retries disabled.
    Forced(VerifiedTls<'a>),
    /// Includes a successful handshake on a fallback-capable route.
    Opportunistic,
    Plaintext,
    Unverified,
}

#[derive(Clone, Copy)]
pub struct Attempt<'a> {
    pub binding: Binding<'a>,
    pub direction: Direction,
    pub next_hop: &'a str,
    pub peer_ip: IpAddr,
    pub transport: Transport<'a>,
}

/// Content-free diagnostics only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Disabled,
    Downgraded,
    NotEnabled,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    RouteDenied,
    TlsRequired,
    WeakVersion,
    WeakCipher,
    InvalidCertificate,
    SanMismatch,
    PinMismatch,
}

// Project sealed principals only after observing the lifecycle feed.
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    permissions: &'a BTreeSet<String>,
    sod: Option<&'a BTreeSet<String>>,
}

impl Access<'_> {
    fn require_direct_user(
        &self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        // PERM_CLASSES assigns the exact mail.pipeline grant to system.
        let expected = "system";
        let [permission] = PIPELINE;
        if self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.sod.is_none()
            || self.sod.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || !self.permissions.contains(permission)
            || self.permissions.contains("users.impersonate")
            // Another unconfined assignment cannot widen an OU-only grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&PIPELINE))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn digest(bytes: [u8; 32]) -> CtOutput<Sha256> {
    CtOutput::new(bytes.into())
}

fn valid_dns(tenant: i64, host: &str) -> bool {
    // The shared rules validator bounds ASCII labels and excludes all numeric
    // endings before using the url::Host::parse special-host parser via authz.
    DomainPolicy::new(tenant, &[DomainRule::Exact(host)], &[], &[]).is_ok()
        && host.rsplit('.').next().is_some_and(|suffix| {
            !["localhost", "local", "internal", "localdomain"]
                .iter()
                .any(|reserved| suffix.eq_ignore_ascii_case(reserved))
        })
}

// Follow the certificate fetch guard for platform addresses and IPv6
// transition mechanisms that can reach IPv4 services indirectly.
fn public_peer(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if setjoin_authz::ssrf::blocked(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        IpAddr::V6(v6) => {
            let [first, second, third, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff, _)
                        | (0x2002, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

struct Approved<'a> {
    host: &'a str,
    pin: CtOutput<Sha256>,
}

pub struct Guard<'a> {
    binding: Binding<'a>,
    terminal: Option<Denial>,
    approved: Option<Approved<'a>>,
    held_floor: u16,
    last_now: Option<i64>,
}

impl<'a> Guard<'a> {
    pub fn new(binding: Binding<'a>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || binding.connector_id.len() > MAX_CONNECTOR_BYTES
            || !matches_scope(
                Direction::Outbound,
                ConnectorScope::All,
                Direction::Outbound,
                Some(binding.connector_id),
            )
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            approved: None,
            held_floor: TLS_1_2,
            last_now: None,
        })
    }

    /// Clockless, independent of approval. A different binding can neither
    /// install a fence nor discover an existing one.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.state == Some(State::Revoked), Denial::Revoked),
            (live.state == Some(State::Disabled), Denial::Disabled),
            (live.state == Some(State::Downgraded), Denial::Downgraded),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Approve the route using fresh principals from the same administrative
    /// request. A delivery worker cannot provision or replace the pin.
    pub fn approve(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'a>,
        now: i64,
    ) -> Result<(), Denial> {
        self.provision(live, now, |tenant| {
            Access {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                permissions: admin.permissions(),
                sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
            }
            .require_direct_user(tenant, |wanted| admin.global_any(wanted))
        })
    }

    fn provision(
        &mut self,
        live: &Snapshot<'a>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        self.check_clock(now)?;
        authorize(self.binding.tenant_id)?;
        let policy = self.validate_policy(live)?;
        self.approved = Some(Approved {
            host: policy.host,
            pin: digest(policy.spki_sha256),
        });
        self.record(policy, now);
        Ok(())
    }

    fn check_clock(&self, now: i64) -> Result<(), Denial> {
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }
        Ok(())
    }

    fn validate_policy<'p>(&self, live: &Snapshot<'p>) -> Result<Policy<'p>, Denial> {
        if live.state != Some(State::Enabled) {
            return Err(Denial::NotEnabled);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.binding
            || !policy.force_tls
            || !matches!(policy.minimum_version, TLS_1_2 | TLS_1_3)
            || !valid_dns(self.binding.tenant_id, policy.host)
            || digest(policy.spki_sha256) == digest([0; 32])
            || self.approved.as_ref().is_some_and(|approved| {
                !approved.host.eq_ignore_ascii_case(policy.host)
                    || approved.pin != digest(policy.spki_sha256)
            })
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(policy)
    }

    fn record(&mut self, policy: Policy<'_>, now: i64) {
        self.held_floor = self.held_floor.max(policy.minimum_version);
        self.last_now = Some(now);
    }

    /// Success admits only this connection. A valid tightening and the clock
    /// survive even a failed handshake, preventing rollback on retry.
    pub fn verify(
        &mut self,
        live: &Snapshot<'_>,
        attempt: Attempt<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let observation = self.observe(live);
        if attempt.binding != self.binding || attempt.direction != Direction::Outbound {
            return Err(Denial::InvalidBinding);
        }
        observation?;
        self.check_clock(now)?;
        if self.approved.is_none() {
            return Err(Denial::Forbidden);
        }
        let policy = self.validate_policy(live)?;
        self.record(policy, now);
        if !policy.host.eq_ignore_ascii_case(attempt.next_hop) || !public_peer(attempt.peer_ip) {
            return Err(Denial::RouteDenied);
        }
        let Transport::Forced(tls) = attempt.transport else {
            return Err(Denial::TlsRequired);
        };
        tls.verify(policy, self.held_floor, now)
    }
}

impl VerifiedTls<'_> {
    fn verify(self, policy: Policy<'_>, floor: u16, now: i64) -> Result<(), Denial> {
        if self.version < floor {
            return Err(Denial::WeakVersion);
        }
        // TLS 1.2 ECDHE (ECDSA or RSA) with AES-GCM or ChaCha20-Poly1305.
        // TLS 1.3 has a separate suite namespace. Never infer AEAD by name.
        let allowed = match self.version {
            TLS_1_2 => matches!(
                self.cipher_suite,
                0xc02b | 0xc02c | 0xc02f | 0xc030 | 0xcca8 | 0xcca9
            ),
            TLS_1_3 => matches!(self.cipher_suite, 0x1301..=0x1303),
            _ => return Err(Denial::WeakVersion),
        };
        if !allowed {
            return Err(Denial::WeakCipher);
        }
        if self.not_before < 0 || !(self.not_before..self.not_after).contains(&now) {
            return Err(Denial::InvalidCertificate);
        }
        let leaf = digest(self.spki_sha256);
        if (leaf == digest([0; 32])) | (leaf != digest(policy.spki_sha256)) {
            return Err(Denial::PinMismatch);
        }
        if !(1..=MAX_DNS_SANS).contains(&self.dns_sans.len()) {
            return Err(Denial::InvalidCertificate);
        }
        let mut matched = false;
        for &san in self.dns_sans {
            if !valid_dns(policy.binding.tenant_id, san) {
                return Err(Denial::InvalidCertificate);
            }
            matched |= policy.host.eq_ignore_ascii_case(san);
        }
        if !matched {
            return Err(Denial::SanMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding<'static> = Binding {
        tenant_id: 7,
        connector_id: "Edge-1",
        generation: Generation(3),
    };
    const POLICY: Policy<'static> = Policy {
        binding: BINDING,
        force_tls: true,
        minimum_version: TLS_1_2,
        host: "relay.example.test",
        spki_sha256: [47; 32],
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        state: Some(State::Enabled),
        legal_hold: false,
        immutable: false,
        locked: false,
        policy: Some(POLICY),
    };
    const TLS: VerifiedTls<'static> = VerifiedTls {
        version: TLS_1_2,
        cipher_suite: 0xc02f,
        dns_sans: &["other.test", "Relay.EXAMPLE.test"],
        spki_sha256: POLICY.spki_sha256,
        not_before: 0,
        not_after: 100,
    };

    fn attempt(tls: VerifiedTls<'_>) -> Attempt<'_> {
        Attempt {
            binding: BINDING,
            direction: Direction::Outbound,
            next_hop: "RELAY.example.test",
            peer_ip: IpAddr::from([8, 8, 8, 8]),
            transport: Transport::Forced(tls),
        }
    }

    fn approved() -> Result<Guard<'static>, Denial> {
        let mut guard = Guard::new(BINDING)?;
        guard.provision(&LIVE, 0, |_| Ok(()))?;
        Ok(guard)
    }

    #[test]
    fn only_version_specific_aead_suites_on_mandatory_tls() -> Result<(), Denial> {
        let mut guard = approved()?;
        for (version, suites) in [
            (
                TLS_1_2,
                &[0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9][..],
            ),
            (TLS_1_3, &[0x1301, 0x1302, 0x1303][..]),
        ] {
            for &cipher_suite in suites {
                guard.verify(
                    &LIVE,
                    attempt(VerifiedTls {
                        version,
                        cipher_suite,
                        ..TLS
                    }),
                    0,
                )?;
            }
        }
        for version in [0, 0x0301, 0x0302, 0x0305, u16::MAX] {
            assert_eq!(
                guard.verify(&LIVE, attempt(VerifiedTls { version, ..TLS }), 0),
                Err(Denial::WeakVersion)
            );
        }
        for (version, cipher_suite) in [
            (TLS_1_2, 0),
            (TLS_1_2, 0xc013),
            (TLS_1_2, 0x1301),
            (TLS_1_3, 0xc02f),
            (TLS_1_3, 0xffff),
        ] {
            assert_eq!(
                guard.verify(
                    &LIVE,
                    attempt(VerifiedTls {
                        version,
                        cipher_suite,
                        ..TLS
                    }),
                    0
                ),
                Err(Denial::WeakCipher)
            );
        }
        for transport in [
            Transport::Plaintext,
            Transport::Opportunistic,
            Transport::Unverified,
        ] {
            assert_eq!(
                guard.verify(
                    &LIVE,
                    Attempt {
                        transport,
                        ..attempt(TLS)
                    },
                    0
                ),
                Err(Denial::TlsRequired)
            );
        }
        guard.verify(&LIVE, attempt(TLS), 0)
    }

    #[test]
    fn refuses_forged_bindings_before_reading_or_setting_fences() -> Result<(), Denial> {
        for invalid in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                connector_id: "",
                ..BINDING
            },
            Binding {
                connector_id: "edge\u{115f}",
                ..BINDING
            },
            Binding {
                connector_id: &"a".repeat(MAX_CONNECTOR_BYTES + 1),
                ..BINDING
            },
        ] {
            assert_eq!(Guard::new(invalid).err(), Some(Denial::InvalidBinding));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
            Binding {
                connector_id: "edge-1",
                ..BINDING
            },
        ] {
            let mut guard = approved()?;
            let foreign = Snapshot {
                binding,
                state: Some(State::Disabled),
                ..LIVE
            };
            assert_eq!(guard.observe(&foreign), Err(Denial::InvalidBinding));
            guard.verify(&LIVE, attempt(TLS), 1)?;
            let revoked = Snapshot {
                state: Some(State::Revoked),
                ..LIVE
            };
            let wrong = Attempt {
                binding,
                ..attempt(TLS)
            };
            assert_eq!(
                guard.verify(&revoked, wrong, 2),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(guard.observe(&foreign), Err(Denial::InvalidBinding));
            assert_eq!(guard.verify(&LIVE, wrong, 2), Err(Denial::InvalidBinding));
            assert_eq!(guard.observe(&LIVE), Err(Denial::Revoked));
        }
        Ok(())
    }

    #[test]
    fn terminal_evidence_precedes_clock_policy_and_authorization() -> Result<(), Denial> {
        for (state, reason) in [
            (State::Revoked, Denial::Revoked),
            (State::Disabled, Denial::Disabled),
            (State::Downgraded, Denial::Downgraded),
        ] {
            let stop = Snapshot {
                state: Some(state),
                policy: None,
                ..LIVE
            };
            let mut guard = Guard::new(BINDING)?;
            assert_eq!(guard.provision(&stop, -1, |_| unreachable!()), Err(reason));
            assert_eq!(guard.provision(&LIVE, 0, |_| unreachable!()), Err(reason));
            let mut guard = approved()?;
            assert_eq!(guard.verify(&stop, attempt(TLS), i64::MAX), Err(reason));
            let unknown = Snapshot {
                state: None,
                ..LIVE
            };
            assert_eq!(guard.verify(&unknown, attempt(TLS), -1), Err(reason));
            assert_eq!(guard.observe(&LIVE), Err(reason));
            let mut guard = approved()?;
            assert_eq!(guard.observe(&stop), Err(reason));
            assert_eq!(guard.verify(&LIVE, attempt(TLS), 1), Err(reason));
        }
        let mut guard = approved()?;
        for state in [None, Some(State::Quarantined)] {
            assert_eq!(
                guard.verify(&Snapshot { state, ..LIVE }, attempt(TLS), 9),
                Err(Denial::NotEnabled)
            );
        }
        guard.verify(&LIVE, attempt(TLS), 0)?;
        let mut stop = Snapshot {
            state: Some(State::Revoked),
            locked: true,
            ..LIVE
        };
        assert_eq!(guard.observe(&stop), Err(Denial::Locked));
        stop.immutable = true;
        assert_eq!(guard.observe(&stop), Err(Denial::Immutable));
        stop.legal_hold = true;
        assert_eq!(guard.observe(&stop), Err(Denial::LegalHold));
        assert_eq!(guard.observe(&LIVE), Err(Denial::LegalHold));
        Ok(())
    }

    #[test]
    fn only_valid_policy_and_time_can_advance_the_clock_or_floor() -> Result<(), Denial> {
        let mut guard = approved()?;
        let strict = Policy {
            minimum_version: TLS_1_3,
            ..POLICY
        };
        let live = Snapshot {
            policy: Some(strict),
            ..LIVE
        };
        for now in [i64::MIN, -1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.verify(&live, attempt(TLS), now),
                Err(Denial::InvalidClock)
            );
        }
        for policy in [
            None,
            Some(Policy {
                force_tls: false,
                ..strict
            }),
            Some(Policy {
                minimum_version: 0x0302,
                ..strict
            }),
            Some(Policy {
                minimum_version: u16::MAX,
                ..strict
            }),
            Some(Policy {
                binding: Binding {
                    tenant_id: 8,
                    ..BINDING
                },
                ..strict
            }),
            Some(Policy {
                host: "other.test",
                ..strict
            }),
            Some(Policy {
                spki_sha256: [0; 32],
                ..strict
            }),
            Some(Policy {
                spki_sha256: [1; 32],
                ..strict
            }),
        ] {
            let invalid = Snapshot { policy, ..LIVE };
            assert_eq!(
                guard.verify(&invalid, attempt(TLS), 50),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(
                guard.provision(&invalid, 50, |_| Ok(())),
                Err(Denial::InvalidPolicy)
            );
        }
        guard.verify(&LIVE, attempt(TLS), 1)?;
        assert_eq!(
            guard.verify(&live, attempt(TLS), 2),
            Err(Denial::WeakVersion)
        );
        assert_eq!(
            guard.verify(&LIVE, attempt(TLS), 1),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            guard.verify(&LIVE, attempt(TLS), 2),
            Err(Denial::WeakVersion)
        );
        let tls = VerifiedTls {
            version: TLS_1_3,
            cipher_suite: 0x1301,
            ..TLS
        };
        guard.verify(&LIVE, attempt(tls), 2)
    }

    #[test]
    fn verifies_every_pin_byte_and_exclusive_leaf_expiry() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING)?;
        let zero = Snapshot {
            policy: Some(Policy {
                spki_sha256: [0; 32],
                ..POLICY
            }),
            ..LIVE
        };
        assert_eq!(
            guard.provision(&zero, 1, |_| Ok(())),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(guard.verify(&LIVE, attempt(TLS), 1), Err(Denial::Forbidden));
        guard.provision(&LIVE, 0, |_| Ok(()))?;
        for i in 0..32 {
            let mut tls = TLS;
            tls.spki_sha256[i] ^= 1;
            assert_eq!(
                guard.verify(&LIVE, attempt(tls), 0),
                Err(Denial::PinMismatch)
            );
        }
        let zero = VerifiedTls {
            spki_sha256: [0; 32],
            ..TLS
        };
        assert_eq!(
            format!("{:?}", guard.verify(&LIVE, attempt(zero), 0)),
            "Err(PinMismatch)"
        );
        for (not_before, not_after) in [(-1, 2), (1, 2), (0, 0)] {
            let tls = VerifiedTls {
                not_before,
                not_after,
                ..TLS
            };
            assert_eq!(
                guard.verify(&LIVE, attempt(tls), 0),
                Err(Denial::InvalidCertificate)
            );
        }
        guard.verify(&LIVE, attempt(TLS), 99)?;
        assert_eq!(
            guard.verify(&LIVE, attempt(TLS), 100),
            Err(Denial::InvalidCertificate)
        );
        assert_eq!(
            guard.verify(&LIVE, attempt(TLS), 99),
            Err(Denial::InvalidClock)
        );
        Ok(())
    }

    #[test]
    fn requires_an_exact_san_and_exact_outbound_next_hop() -> Result<(), Denial> {
        let mut guard = approved()?;
        for name in [
            "example.test",
            "notrelay.example.test",
            "sub.relay.example.test",
            "relay.example.test.evil",
            "other.test",
        ] {
            let tls = VerifiedTls {
                dns_sans: &[name],
                ..TLS
            };
            assert_eq!(
                guard.verify(&LIVE, attempt(tls), 0),
                Err(Denial::SanMismatch)
            );
            let route = Attempt {
                next_hop: name,
                ..attempt(TLS)
            };
            assert_eq!(
                format!("{:?}", guard.verify(&LIVE, route, 0)),
                "Err(RouteDenied)"
            );
        }
        for direction in [Direction::Inbound, Direction::Internal] {
            let route = Attempt {
                direction,
                ..attempt(TLS)
            };
            assert_eq!(guard.verify(&LIVE, route, 1), Err(Denial::InvalidBinding));
        }
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "::1",
            "fd00::1",
            "::ffff:169.254.169.254",
            "::ffff:168.63.129.16",
            "::169.254.169.254",
            "2002:a9fe:a9fe::1",
        ] {
            let peer_ip = ip.parse().map_err(|_| Denial::RouteDenied)?;
            let route = Attempt {
                peer_ip,
                ..attempt(TLS)
            };
            assert_eq!(guard.verify(&LIVE, route, 0), Err(Denial::RouteDenied));
        }
        let v6 = Attempt {
            peer_ip: "2606:4700:4700::1111"
                .parse()
                .map_err(|_| Denial::RouteDenied)?,
            ..attempt(TLS)
        };
        guard.verify(&LIVE, v6, 0)
    }

    #[test]
    fn rejects_malformed_dns_even_after_a_matching_san() -> Result<(), Denial> {
        let mut guard = approved()?;
        for host in [
            "",
            "localhost",
            "metadata.google.INTERNAL",
            "relay.localhost",
            "*.example.test",
            "relay.test.",
            "relay..test",
            "relay%2etest",
            "xn--a.test",
            "relay.test:25",
            "8.8.8.8",
            "127.1",
            "0177.0.0.1",
            "0x7f.1",
            "2130706433",
            "169.254.169.254",
            "[::1]",
            "mx.test\r\n",
            "m\x0cx.test",
            "m\u{85}x.test",
            "m\u{a0}x.test",
            "m\u{200b}x.test",
            "m\u{202e}x.test",
            "m\u{115f}x.test",
            "m\u{1160}x.test",
            "m\u{3164}x.test",
            "m\u{ffa0}x.test",
            "m\u{fe00}x.test",
            "m\u{fe0f}x.test",
            "m\u{e0100}x.test",
            "m\u{e01ef}x.test",
            &format!("{}.test", "a".repeat(64)),
            &"a".repeat(254),
        ] {
            let mut fresh = Guard::new(BINDING)?;
            let invalid = Snapshot {
                policy: Some(Policy { host, ..POLICY }),
                ..LIVE
            };
            assert_eq!(
                fresh.provision(&invalid, 0, |_| Ok(())),
                Err(Denial::InvalidPolicy)
            );
            let tls = VerifiedTls {
                dns_sans: &[POLICY.host, host],
                ..TLS
            };
            assert_eq!(
                guard.verify(&LIVE, attempt(tls), 0),
                Err(Denial::InvalidCertificate)
            );
        }
        for dns_sans in [&[][..], &[POLICY.host; MAX_DNS_SANS + 1]] {
            let tls = VerifiedTls { dns_sans, ..TLS };
            assert_eq!(
                guard.verify(&LIVE, attempt(tls), 0),
                Err(Denial::InvalidCertificate)
            );
        }
        let tls = VerifiedTls {
            dns_sans: &[POLICY.host; MAX_DNS_SANS],
            ..TLS
        };
        guard.verify(&LIVE, attempt(tls), 0)
    }

    #[test]
    fn approval_requires_the_direct_tenant_actor_and_exact_pipeline_grant() -> Result<(), Denial> {
        let actor = ActorId::new(1).map_err(|_| Denial::Forbidden)?;
        let permissions = BTreeSet::from(["mail.pipeline".to_owned()]);
        let classes = BTreeSet::from(["system".to_owned()]);
        let access = Access {
            user: (actor, Generation(2)),
            admin: (actor, Generation(2)),
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            permissions: &permissions,
            sod: Some(&classes),
        };
        let wrong = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["system".to_owned(), "security".to_owned()]);
        let prefix = BTreeSet::from(["mail.pipeline.write".to_owned()]);
        let unsafe_grant =
            BTreeSet::from(["mail.pipeline".to_owned(), "users.impersonate".to_owned()]);
        let zero = (actor, Generation(0));
        for invalid in [
            Access {
                domain: None,
                ..access
            },
            Access {
                domain: Some(8),
                ..access
            },
            Access {
                admin_scope: Some(8),
                ..access
            },
            Access {
                user: zero,
                admin: zero,
                ..access
            },
            Access {
                admin: (actor, Generation(1)),
                ..access
            },
            Access {
                guest: true,
                ..access
            },
            Access {
                impersonated: true,
                ..access
            },
            Access {
                agent: true,
                ..access
            },
            Access {
                unconfined: false,
                ..access
            },
            Access { roles: 0, ..access },
            Access {
                sod: None,
                ..access
            },
            Access {
                sod: Some(&wrong),
                ..access
            },
            Access {
                sod: Some(&mixed),
                ..access
            },
            Access {
                permissions: &prefix,
                ..access
            },
            Access {
                permissions: &unsafe_grant,
                ..access
            },
        ] {
            assert_eq!(
                invalid.require_direct_user(7, |_| true),
                Err(Denial::Forbidden)
            );
        }
        for scoped in [
            Access { roles: 2, ..access },
            Access {
                admin_scope: None,
                ..access
            },
        ] {
            assert_eq!(
                scoped.require_direct_user(7, |_| false),
                Err(Denial::Forbidden)
            );
            scoped.require_direct_user(7, |wanted| wanted == ["mail.pipeline"])?;
        }
        let mut guard = Guard::new(BINDING)?;
        assert_eq!(
            guard.provision(&LIVE, 9, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.verify(&LIVE, attempt(TLS), 9), Err(Denial::Forbidden));
        guard.provision(&LIVE, 0, |tenant| {
            access.require_direct_user(tenant, |_| false)
        })?;
        guard.verify(&LIVE, attempt(TLS), 0)
    }
}
