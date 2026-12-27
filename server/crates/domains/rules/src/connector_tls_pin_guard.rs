//! Additional TLS check for one authorized outbound send connector. Use the same
//! guard for every attempt, including retries and resumed sessions. A denial
//! must stop delivery without plaintext fallback. Times are UTC Unix seconds.
//!
//! The caller owns authorization, durable pin and clock state across restarts,
//! and verification of the TLS chain, peer identity, key usage and revocation.
//! Never provision pins from peer evidence or select a connector from headers.
#![forbid(unsafe_code)]

use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy, MAX_DOMAINS};
use crate::transport_actions::{matches_scope, ConnectorScope, Direction};
use sha2::{digest::CtOutput, Sha256};

pub const MAX_ACCEPTED_HOSTS: usize = MAX_DOMAINS;
pub const MAX_CONNECTOR_BYTES: usize = 128;

/// Independently resolved routing identity. Connector IDs are case sensitive.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope<'a> {
    pub tenant_id: i64,
    pub connector_id: &'a str,
    pub direction: Direction,
}

#[derive(Clone, Copy)]
pub struct Pin {
    /// SHA-256 of the complete DER SubjectPublicKeyInfo of the leaf.
    pub spki_sha256: [u8; 32],
    /// Exclusive trust deadline, independent of certificate renewal.
    pub expires_at: i64,
}

pub struct Policy<'a> {
    pub scope: Scope<'a>,
    /// Exact ASCII DNS names (including valid A-labels) sharing this pin set.
    pub accepted_hosts: &'a [&'a str],
    pub primary: Pin,
    /// Minimum remaining lifetime for both the leaf and its pin, at least one second.
    pub min_remaining_secs: u32,
    /// Both keys must be usable for this many seconds on every rotation.
    pub overlap_secs: u32,
}

/// Supply only for an authenticated TLS session with a verified leaf.
#[derive(Clone, Copy)]
pub struct VerifiedLeaf<'a> {
    /// Exact DNS reference identity verified by TLS, never the SAN pattern.
    pub verified_host: &'a str,
    pub spki_sha256: [u8; 32],
    pub not_before: i64,
    pub not_after: i64,
}

/// Fixed diagnostics. Never include a host, connector, certificate or pin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    InvalidPin,
    InvalidOverlap,
    RotationInProgress,
    HostDenied,
    TlsRequired,
    InvalidLeaf,
    PinDenied,
}

fn digest(bytes: [u8; 32]) -> CtOutput<Sha256> {
    CtOutput::new(bytes.into())
}

fn required_expiry(now: i64, floor: u32) -> Result<i64, Denial> {
    if now < 0 {
        return Err(Denial::InvalidClock);
    }
    now.checked_add(i64::from(floor))
        .ok_or(Denial::InvalidClock)
}

fn validate_hosts(tenant_id: i64, hosts: &[&str]) -> Result<(), Denial> {
    if !(1..=MAX_ACCEPTED_HOSTS).contains(&hosts.len()) {
        return Err(Denial::InvalidPolicy);
    }
    for (index, &host) in hosts.iter().enumerate() {
        // Reuse the rules DNS validator. It rejects numeric endings (including
        // hex IPv4) and runs the same special-host parser as url::Host::parse
        // via setjoin_authz::ssrf::valid_url for IDNA validation.
        DomainPolicy::new(tenant_id, &[DomainRule::Exact(host)], &[], &[])
            .map_err(|_| Denial::InvalidPolicy)?;
        if hosts
            .iter()
            .take(index)
            .any(|h| h.eq_ignore_ascii_case(host))
        {
            return Err(Denial::InvalidPolicy);
        }
    }
    Ok(())
}

struct Retiring {
    pin: Pin,
    cutoff: i64,
}

/// Bounded to two slots and one borrowed, immutable allowlist per connector.
pub struct Guard<'a> {
    policy: Policy<'a>,
    retiring: Option<Retiring>,
    last_now: i64,
}

impl<'a> Guard<'a> {
    /// Bootstrap from an authorized policy. Use rotate for subsequent key changes.
    pub fn new(policy: Policy<'a>, now: i64) -> Result<Self, Denial> {
        let scope = policy.scope;
        if scope.tenant_id <= 0
            || scope.connector_id.len() > MAX_CONNECTOR_BYTES
            || !matches_scope(
                Direction::Outbound,
                ConnectorScope::All,
                scope.direction,
                Some(scope.connector_id),
            )
        {
            return Err(Denial::InvalidScope);
        }
        if policy.min_remaining_secs == 0 || policy.overlap_secs == 0 {
            return Err(Denial::InvalidPolicy);
        }
        let required = required_expiry(now, policy.min_remaining_secs)?;
        validate_hosts(scope.tenant_id, policy.accepted_hosts)?;
        if digest(policy.primary.spki_sha256) == digest([0; 32])
            || policy.primary.expires_at < required
        {
            return Err(Denial::InvalidPin);
        }
        Ok(Self {
            policy,
            retiring: None,
            last_now: now,
        })
    }

    fn preflight(&self, scope: Scope<'_>, now: i64) -> Result<i64, Denial> {
        if scope != self.policy.scope {
            return Err(Denial::InvalidScope);
        }
        let required = required_expiry(now, self.policy.min_remaining_secs)?;
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        Ok(required)
    }

    /// Begin an authorized rotation to a distinct key with a later expiry.
    /// Both pins work on `[now, cutoff)`, then only the new one. An overlap
    /// cannot be truncated. The caller owns longer-term key revocation history.
    pub fn rotate(&mut self, scope: Scope<'_>, next: Pin, now: i64) -> Result<(), Denial> {
        self.preflight(scope, now)?;
        let cutoff = now
            .checked_add(i64::from(self.policy.overlap_secs))
            .ok_or(Denial::InvalidClock)?;
        let new_required = required_expiry(cutoff, self.policy.min_remaining_secs)?;
        let old_required = new_required.checked_sub(1).ok_or(Denial::InvalidClock)?;

        // Complete all clock arithmetic before recording even a denied attempt.
        self.last_now = now;
        if self.retiring.as_ref().is_some_and(|old| now < old.cutoff) {
            return Err(Denial::RotationInProgress);
        }
        let candidate = digest(next.spki_sha256);
        let current = self.policy.primary;
        let invalid_key = (candidate == digest([0; 32]))
            | (candidate == digest(current.spki_sha256))
            | self
                .retiring
                .as_ref()
                .is_some_and(|old| candidate == digest(old.pin.spki_sha256));
        if invalid_key || next.expires_at <= current.expires_at {
            return Err(Denial::InvalidPin);
        }
        // The last dual-pin second and first new-only second must both
        // satisfy the remaining-lifetime floor.
        if current.expires_at < old_required || next.expires_at < new_required {
            return Err(Denial::InvalidOverlap);
        }
        self.retiring = Some(Retiring {
            pin: current,
            cutoff,
        });
        self.policy.primary = next;
        Ok(())
    }

    /// Pass the actual next hop and evidence from this connection. Use None
    /// for absent or unverified TLS. A scoped denial still advances the clock
    /// so a rollback cannot resurrect an expired leaf or a retired key.
    pub fn verify(
        &mut self,
        scope: Scope<'_>,
        host: &str,
        leaf: Option<VerifiedLeaf<'_>>,
        now: i64,
    ) -> Result<(), Denial> {
        let required = self.preflight(scope, now)?;
        self.last_now = now;
        // Exact equality to a validated name also bounds the peer input.
        if !self
            .policy
            .accepted_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(host))
        {
            return Err(Denial::HostDenied);
        }
        let leaf = leaf.ok_or(Denial::TlsRequired)?;
        if !host.eq_ignore_ascii_case(leaf.verified_host)
            || leaf.not_before < 0
            || leaf.not_before > now
            || leaf.not_after < required
        {
            return Err(Denial::InvalidLeaf);
        }

        // CtOutput uses constant-time equality. Evaluate both slots regardless
        // of which one matches, without revealing the slot in a denial.
        let candidate = digest(leaf.spki_sha256);
        let primary = self.policy.primary;
        let active = (candidate == digest(primary.spki_sha256)) & (primary.expires_at >= required);
        let retiring = self
            .retiring
            .as_ref()
            .is_some_and(|old| (candidate == digest(old.pin.spki_sha256)) & (now < old.cutoff));
        if active | retiring {
            Ok(())
        } else {
            Err(Denial::PinDenied)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope<'static> = Scope {
        tenant_id: 7,
        connector_id: "Edge-Out.1",
        direction: Direction::Outbound,
    };
    const HOST: &str = "relay.example.test";
    const OLD: Pin = Pin {
        spki_sha256: [1; 32],
        expires_at: 34,
    };
    const NEW: Pin = Pin {
        spki_sha256: [2; 32],
        expires_at: 60,
    };
    const THIRD: Pin = Pin {
        spki_sha256: [3; 32],
        expires_at: 90,
    };

    fn policy() -> Policy<'static> {
        Policy {
            scope: SCOPE,
            accepted_hosts: &["RELAY.example.test", "xn--bcher-kva.test"],
            primary: OLD,
            min_remaining_secs: 5,
            overlap_secs: 10,
        }
    }

    fn leaf(pin: Pin) -> VerifiedLeaf<'static> {
        VerifiedLeaf {
            verified_host: HOST,
            spki_sha256: pin.spki_sha256,
            not_before: 0,
            not_after: 100,
        }
    }

    fn verify(guard: &mut Guard<'_>, pin: Pin, now: i64) -> Result<(), Denial> {
        guard.verify(SCOPE, HOST, Some(leaf(pin)), now)
    }

    #[test]
    fn requires_verified_tls_for_the_exact_allowed_next_hop() -> Result<(), Denial> {
        let mut guard = Guard::new(policy(), 0)?;
        verify(&mut guard, OLD, 0)?;
        assert_eq!(guard.verify(SCOPE, HOST, None, 0), Err(Denial::TlsRequired));
        let other = VerifiedLeaf {
            verified_host: "XN--BCHER-KVA.test",
            ..leaf(OLD)
        };
        guard.verify(SCOPE, "xn--bcher-kva.TEST", Some(other), 0)?;
        assert_eq!(
            guard.verify(SCOPE, HOST, Some(other), 0),
            Err(Denial::InvalidLeaf)
        );
        for host in [
            "sub.relay.example.test",
            "relay.example.test.evil",
            "example.test",
            "",
        ] {
            assert_eq!(
                guard.verify(SCOPE, host, Some(leaf(OLD)), 0),
                Err(Denial::HostDenied)
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_hosts_reject_the_whole_inventory_and_cannot_match() -> Result<(), Denial> {
        let mut guard = Guard::new(policy(), 0)?;
        for host in [
            "",
            "localhost",
            "8.8.8.8",
            "8.1",
            "010.010.010.010",
            "0x08080808",
            "0X08.0x8",
            "8.0x",
            "relay.0xff",
            "relay.123",
            "[2001:db8::1]",
            "2001:db8::1",
            "*.example.test",
            "xn--a.test",
            "xn--.test",
            "b\u{fc}cher.test",
            "relay.example.test.",
            ".test",
            "relay..test",
            "-relay.test",
            "relay-.test",
            "relay_test.test",
            "relay%2etest",
            "relay.test:25",
            "user@relay.test",
            "https://relay.test",
            "relay.test/path",
            " relay.test",
            "relay.test ",
            "relay.test\r\n",
            "relay.test\t",
            "relay.\0test",
            "relay.\u{202e}test",
            "relay.\u{200b}test",
            "relay.\u{feff}test",
            "relay.\u{ad}test",
            "relay.\u{34f}test",
            "relay.\u{180e}test",
            "relay.\u{2028}test",
            "relay.\u{2029}test",
            "relay.\u{e0061}test",
        ] {
            let hosts = [HOST, host];
            let p = Policy {
                accepted_hosts: &hosts,
                ..policy()
            };
            assert_eq!(Guard::new(p, 0).err(), Some(Denial::InvalidPolicy));
            assert_eq!(
                guard.verify(SCOPE, host, Some(leaf(OLD)), 0),
                Err(Denial::HostDenied)
            );
        }
        Ok(())
    }

    #[test]
    fn host_count_uniqueness_and_dns_lengths_are_bounded() {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        let overlong = format!("{longest}c");
        let long_label = format!("{label}a.test");
        let names: Vec<_> = (0..=MAX_ACCEPTED_HOSTS)
            .map(|n| format!("relay{n}.test"))
            .collect();
        let mut hosts: Vec<_> = names.iter().map(String::as_str).collect();
        for invalid in [
            &[][..],
            &[HOST, "RELAY.example.test"],
            &[overlong.as_str()],
            &[long_label.as_str()],
            &hosts,
        ] {
            let p = Policy {
                accepted_hosts: invalid,
                ..policy()
            };
            assert_eq!(Guard::new(p, 0).err(), Some(Denial::InvalidPolicy));
        }
        hosts.pop();
        for valid in [&hosts[..], &[longest.as_str()]] {
            let p = Policy {
                accepted_hosts: valid,
                ..policy()
            };
            assert!(Guard::new(p, 0).is_ok());
        }
    }

    #[test]
    fn scope_and_invalid_clocks_never_advance_or_rotate() -> Result<(), Denial> {
        let mut guard = Guard::new(policy(), 1)?;
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                connector_id: "edge-out.1",
                ..SCOPE
            },
            Scope {
                direction: Direction::Inbound,
                ..SCOPE
            },
        ] {
            assert_eq!(
                guard.verify(scope, HOST, Some(leaf(OLD)), 22),
                Err(Denial::InvalidScope)
            );
            assert_eq!(guard.rotate(scope, NEW, 22), Err(Denial::InvalidScope));
        }
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(verify(&mut guard, OLD, now), Err(Denial::InvalidClock));
            assert_eq!(guard.rotate(SCOPE, NEW, now), Err(Denial::InvalidClock));
        }
        // Overflow computing the cutoff and the expiry floor at cutoff.
        for now in [i64::MAX - 5, i64::MAX - 10] {
            assert_eq!(guard.rotate(SCOPE, NEW, now), Err(Denial::InvalidClock));
        }
        verify(&mut guard, OLD, 1)?;
        assert_eq!(verify(&mut guard, NEW, 1), Err(Denial::PinDenied));
        guard.rotate(SCOPE, NEW, 1)
    }

    #[test]
    fn rejects_invalid_initial_scope_policy_and_deadlines() {
        let too_long = "x".repeat(MAX_CONNECTOR_BYTES + 1);
        for connector_id in ["", "*", "a b", "a\r", "a\n", "a\t", "a\u{ad}", &too_long] {
            let scope = Scope {
                connector_id,
                ..SCOPE
            };
            assert_eq!(
                Guard::new(Policy { scope, ..policy() }, 0).err(),
                Some(Denial::InvalidScope)
            );
        }
        for scope in [
            Scope {
                tenant_id: -1,
                ..SCOPE
            },
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                direction: Direction::Inbound,
                ..SCOPE
            },
            Scope {
                direction: Direction::Internal,
                ..SCOPE
            },
        ] {
            assert_eq!(
                Guard::new(Policy { scope, ..policy() }, 0).err(),
                Some(Denial::InvalidScope)
            );
        }
        for p in [
            Policy {
                min_remaining_secs: 0,
                ..policy()
            },
            Policy {
                overlap_secs: 0,
                ..policy()
            },
        ] {
            assert_eq!(Guard::new(p, 0).err(), Some(Denial::InvalidPolicy));
        }
        for primary in [
            Pin {
                spki_sha256: [0; 32],
                ..OLD
            },
            Pin {
                expires_at: i64::MIN,
                ..OLD
            },
            Pin {
                expires_at: 4,
                ..OLD
            },
        ] {
            let p = Policy {
                primary,
                ..policy()
            };
            assert_eq!(Guard::new(p, 0).err(), Some(Denial::InvalidPin));
        }
        for now in [-1, i64::MAX] {
            assert_eq!(Guard::new(policy(), now).err(), Some(Denial::InvalidClock));
        }
    }

    #[test]
    fn verifies_all_digest_bytes_and_leaf_lifetime_independently() -> Result<(), Denial> {
        let mut guard = Guard::new(policy(), 10)?;
        for byte in 0..32 {
            let mut wrong = OLD;
            wrong.spki_sha256[byte] ^= 1;
            assert_eq!(verify(&mut guard, wrong, 10), Err(Denial::PinDenied));
        }
        for (not_before, not_after) in [(-1, 100), (11, 100), (5, -1), (10, 10), (0, 14)] {
            let invalid = VerifiedLeaf {
                not_before,
                not_after,
                ..leaf(OLD)
            };
            assert_eq!(
                guard.verify(SCOPE, HOST, Some(invalid), 10),
                Err(Denial::InvalidLeaf)
            );
        }
        let exact = VerifiedLeaf {
            not_before: 10,
            not_after: 15,
            ..leaf(OLD)
        };
        guard.verify(SCOPE, HOST, Some(exact), 10)?;
        assert_eq!(
            guard.verify(SCOPE, HOST, Some(exact), 11),
            Err(Denial::InvalidLeaf)
        );
        assert_eq!(verify(&mut guard, OLD, 10), Err(Denial::ClockRegression));
        Ok(())
    }

    #[test]
    fn one_second_overlap_at_the_last_representable_deadline() -> Result<(), Denial> {
        let primary = Pin {
            expires_at: i64::MAX - 1,
            ..OLD
        };
        let next = Pin {
            expires_at: i64::MAX,
            ..NEW
        };
        let start = i64::MAX - 2;
        let mut guard = Guard::new(
            Policy {
                primary,
                min_remaining_secs: 1,
                overlap_secs: 1,
                ..policy()
            },
            start,
        )?;
        guard.rotate(SCOPE, next, start)?;
        let old = VerifiedLeaf {
            not_after: i64::MAX,
            ..leaf(primary)
        };
        let new = VerifiedLeaf {
            not_after: i64::MAX,
            ..leaf(next)
        };
        guard.verify(SCOPE, HOST, Some(old), start)?;
        guard.verify(SCOPE, HOST, Some(new), start)?;
        let cutoff = i64::MAX - 1;
        assert_eq!(
            guard.verify(SCOPE, HOST, Some(old), cutoff),
            Err(Denial::PinDenied)
        );
        guard.verify(SCOPE, HOST, Some(new), cutoff)
    }

    #[test]
    fn denials_expose_only_fixed_codes() -> Result<(), Denial> {
        let mut guard = Guard::new(policy(), 0)?;
        let host = guard.verify(SCOPE, "private.example.test", Some(leaf(OLD)), 0);
        let key = verify(&mut guard, NEW, 0);
        assert_eq!(format!("{host:?}"), "Err(HostDenied)");
        assert_eq!(format!("{key:?}"), "Err(PinDenied)");
        Ok(())
    }

    #[test]
    fn rotation_enforces_full_overlap_and_irreversible_cutoff() -> Result<(), Denial> {
        let mut guard = Guard::new(policy(), 0)?;
        assert_eq!(verify(&mut guard, NEW, 19), Err(Denial::PinDenied));
        guard.rotate(SCOPE, NEW, 20)?;
        for now in [20, 29] {
            verify(&mut guard, OLD, now)?;
            verify(&mut guard, NEW, now)?;
            assert_eq!(
                guard.rotate(SCOPE, THIRD, now),
                Err(Denial::RotationInProgress)
            );
        }
        assert_eq!(verify(&mut guard, OLD, 30), Err(Denial::PinDenied));
        assert_eq!(verify(&mut guard, OLD, 29), Err(Denial::ClockRegression));
        assert_eq!(guard.rotate(SCOPE, THIRD, 29), Err(Denial::ClockRegression));
        verify(&mut guard, NEW, 30)?;
        let reuse = Pin {
            expires_at: 90,
            ..OLD
        };
        assert_eq!(guard.rotate(SCOPE, reuse, 30), Err(Denial::InvalidPin));
        guard.rotate(SCOPE, THIRD, 30)?;
        verify(&mut guard, THIRD, 30)?;
        verify(&mut guard, NEW, 39)?;
        assert_eq!(verify(&mut guard, NEW, 40), Err(Denial::PinDenied));
        verify(&mut guard, THIRD, 40)
    }

    #[test]
    fn invalid_rotations_cannot_replace_the_active_pin() -> Result<(), Denial> {
        let mut guard = Guard::new(policy(), 0)?;
        for next in [
            Pin {
                spki_sha256: [0; 32],
                ..NEW
            },
            Pin {
                spki_sha256: OLD.spki_sha256,
                ..NEW
            },
            Pin {
                expires_at: -1,
                ..NEW
            },
            Pin {
                expires_at: OLD.expires_at,
                ..NEW
            },
        ] {
            assert_eq!(guard.rotate(SCOPE, next, 20), Err(Denial::InvalidPin));
        }
        // Starting a second later would leave the old key short by one second.
        assert_eq!(guard.rotate(SCOPE, NEW, 21), Err(Denial::InvalidOverlap));
        assert_eq!(verify(&mut guard, NEW, 21), Err(Denial::PinDenied));
        verify(&mut guard, OLD, 29)?;
        assert_eq!(verify(&mut guard, OLD, 30), Err(Denial::PinDenied));
        assert_eq!(verify(&mut guard, OLD, 29), Err(Denial::ClockRegression));
        assert_eq!(guard.rotate(SCOPE, NEW, 30), Err(Denial::InvalidOverlap));
        Ok(())
    }
}
