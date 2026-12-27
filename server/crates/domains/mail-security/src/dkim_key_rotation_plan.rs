//! In-memory rotation of two selectors for one signing domain. The caller owns
//! domain scope, key validation and custody, DNS observations and signer changes.
//! Supply times from one monotonic clock. A report describes desired actions
//! and never grants permission to send unsigned mail.
#![forbid(unsafe_code)]

use std::{fmt, time::Duration};

/// DES-005 recommends seven days for mail already in transit.
pub const RECOMMENDED_GRACE_SECS: u32 = 604_800;

/// Public components from the key provider, after cryptographic validation.
/// For RSA the provider must verify the expected exponent before supplying
/// the unsigned big-endian modulus without DER sign padding.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum PublicKey<'a> {
    RsaModulus(&'a [u8]),
    Ed25519(&'a [u8]),
}

#[derive(Clone, Copy)]
pub struct Selector<'a> {
    name: &'a str,
    key: PublicKey<'a>,
}

impl<'a> Selector<'a> {
    /// Accept a single DNS label and RSA-2048 through RSA-8192 or a raw
    /// 32-byte Ed25519 public key. Check significant bits even at the minimum.
    pub fn new(name: &'a str, key: PublicKey<'a>) -> Result<Self, RotationError> {
        if !(1..=63).contains(&name.len())
            || name.starts_with('-')
            || name.ends_with('-')
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(RotationError::InvalidSelector);
        }
        let valid = match key {
            PublicKey::RsaModulus(n) => {
                (256..=1024).contains(&n.len())
                    && n.first()
                        .is_some_and(|&b| b != 0 && (n.len() > 256 || b >= 0x80))
            }
            PublicKey::Ed25519(bytes) => bytes.len() == 32 && bytes.iter().any(|&b| b != 0),
        };
        if !valid {
            return Err(RotationError::InvalidPublicKey);
        }
        Ok(Self { name, key })
    }

    fn matches(self, observed: Selector<'_>) -> bool {
        self.name.eq_ignore_ascii_case(observed.name) && self.key == observed.key
    }
}

/// A fresh observation in the plan's domain. Use Unconfirmed if either lookup
/// fails or yields a missing, ambiguous, revoked or malformed record.
#[derive(Clone, Copy)]
pub enum DnsObservation<'a> {
    Unconfirmed,
    Published {
        old: Selector<'a>,
        new: Selector<'a>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RotationError {
    InvalidSelector,
    InvalidPublicKey,
    ReusedSelector,
    ReusedKey,
    InvalidGrace,
    InvalidTtl,
    WrongState,
    DnsMismatch,
    TooEarly,
    ClockRegression,
    DeadlineOverflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Old,
    New,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RotationState {
    Draft,
    PublishDns,
    Propagating { activate_at: Duration },
    Active { since: Duration },
    Draining { retire_at: Duration },
    Retired,
    Revoked { selector: Role },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsAction {
    Unchanged,
    /// Ensure the record exists with the expected public key.
    Publish,
    Remove,
    /// Replace the key record with an empty DKIM p= value (RFC 6376).
    Revoke,
}

/// Only fixed fields and clock values may reach diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RotationReport {
    pub state: RotationState,
    /// None requires halting signing and holding delivery.
    pub sign_with: Option<Role>,
    pub old_dns: DnsAction,
    pub new_dns: DnsAction,
}

pub struct RotationPlan<'a> {
    old: Selector<'a>,
    new: Selector<'a>,
    grace: Duration,
    state: RotationState,
}

impl fmt::Debug for RotationPlan<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.report().fmt(f)
    }
}

impl<'a> RotationPlan<'a> {
    pub fn new(
        old: Selector<'a>,
        new: Selector<'a>,
        grace_secs: u32,
    ) -> Result<Self, RotationError> {
        if old.name.eq_ignore_ascii_case(new.name) {
            return Err(RotationError::ReusedSelector);
        }
        if old.key == new.key {
            return Err(RotationError::ReusedKey);
        }
        if grace_secs == 0 {
            return Err(RotationError::InvalidGrace);
        }
        Ok(Self {
            old,
            new,
            grace: Duration::from_secs(grace_secs.into()),
            state: RotationState::Draft,
        })
    }

    pub fn selector_name(&self, role: Role) -> &'a str {
        match role {
            Role::Old => self.old.name,
            Role::New => self.new.name,
        }
    }

    pub fn report(&self) -> RotationReport {
        use DnsAction::{Publish, Remove, Revoke, Unchanged};
        use RotationState::*;
        let (sign_with, old_dns, new_dns) = match self.state {
            Draft => (Some(Role::Old), Publish, Unchanged),
            PublishDns | Propagating { .. } => (Some(Role::Old), Publish, Publish),
            Active { .. } | Draining { .. } => (Some(Role::New), Publish, Publish),
            Retired => (Some(Role::New), Remove, Publish),
            Revoked {
                selector: Role::Old,
            } => (None, Revoke, Unchanged),
            Revoked {
                selector: Role::New,
            } => (None, Unchanged, Revoke),
        };
        RotationReport {
            state: self.state,
            sign_with,
            old_dns,
            new_dns,
        }
    }

    pub fn publish_dns(&mut self) -> Result<(), RotationError> {
        if self.state != RotationState::Draft {
            return Err(RotationError::WrongState);
        }
        self.state = RotationState::PublishDns;
        Ok(())
    }

    fn matches_dns(&self, dns: DnsObservation<'_>) -> bool {
        match dns {
            DnsObservation::Unconfirmed => false,
            DnsObservation::Published { old, new } => {
                self.old.matches(old) && self.new.matches(new)
            }
        }
    }

    /// Start the wait only after authoritative DNS confirms both records.
    /// Supply the full effective TTL, including any prior negative caching,
    /// within the RFC 2181 limit of 2^31 - 1. Never use a cache's residual TTL.
    pub fn confirm_dual_publish(
        &mut self,
        now: Duration,
        dns: DnsObservation<'_>,
        ttl_secs: u32,
    ) -> Result<(), RotationError> {
        if self.state != RotationState::PublishDns {
            return Err(RotationError::WrongState);
        }
        if !self.matches_dns(dns) {
            return Err(RotationError::DnsMismatch);
        }
        if !(1..=0x7fff_ffff).contains(&ttl_secs) {
            return Err(RotationError::InvalidTtl);
        }
        let activate_at = now
            .checked_add(Duration::from_secs(ttl_secs.into()))
            .ok_or(RotationError::DeadlineOverflow)?;
        self.state = RotationState::Propagating { activate_at };
        Ok(())
    }

    /// Recheck both records at cutover. A broken publication invalidates
    /// the wait, so the next confirmation must start a fresh TTL.
    pub fn activate(
        &mut self,
        now: Duration,
        dns: DnsObservation<'_>,
    ) -> Result<(), RotationError> {
        let RotationState::Propagating { activate_at } = self.state else {
            return Err(RotationError::WrongState);
        };
        if !self.matches_dns(dns) {
            self.state = RotationState::PublishDns;
            return Err(RotationError::DnsMismatch);
        }
        if now < activate_at {
            return Err(RotationError::TooEarly);
        }
        self.state = RotationState::Active { since: now };
        Ok(())
    }

    /// Call when all signers have stopped using the old selector. A slow
    /// rollout must never consume any of the grace period.
    pub fn begin_drain(&mut self, now: Duration) -> Result<(), RotationError> {
        let RotationState::Active { since } = self.state else {
            return Err(RotationError::WrongState);
        };
        if now < since {
            return Err(RotationError::ClockRegression);
        }
        let retire_at = now
            .checked_add(self.grace)
            .ok_or(RotationError::DeadlineOverflow)?;
        self.state = RotationState::Draining { retire_at };
        Ok(())
    }

    pub fn retire(&mut self, now: Duration) -> Result<(), RotationError> {
        let RotationState::Draining { retire_at } = self.state else {
            return Err(RotationError::WrongState);
        };
        if now < retire_at {
            return Err(RotationError::TooEarly);
        }
        self.state = RotationState::Retired;
        Ok(())
    }

    /// Stop signing immediately and revoke the compromised selector. DNS
    /// caches may still retain its prior record until expiry.
    pub fn revoke(&mut self, selector: Role) -> Result<(), RotationError> {
        if matches!(
            self.state,
            RotationState::Retired | RotationState::Revoked { .. }
        ) {
            return Err(RotationError::WrongState);
        }
        self.state = RotationState::Revoked { selector };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DnsAction::{Publish, Remove, Revoke, Unchanged};
    use RotationError::*;
    use RotationState::*;

    const RSA: PublicKey<'static> = PublicKey::RsaModulus(&[0x81; 256]);
    const ED: PublicKey<'static> = PublicKey::Ed25519(&[0x42; 32]);
    const GRACE: u32 = 60;

    fn old() -> Selector<'static> {
        Selector::new("old-1", RSA).unwrap()
    }

    fn new() -> Selector<'static> {
        Selector::new("new-2", ED).unwrap()
    }

    fn draft() -> RotationPlan<'static> {
        RotationPlan::new(old(), new(), GRACE).unwrap()
    }

    fn published() -> DnsObservation<'static> {
        DnsObservation::Published {
            old: old(),
            new: new(),
        }
    }

    #[test]
    fn exact_waits_preserve_signing_and_dual_publication() {
        let mut plan = draft();
        assert_eq!(plan.selector_name(Role::Old), "old-1");
        assert_eq!(plan.selector_name(Role::New), "new-2");
        assert_eq!(
            plan.report(),
            RotationReport {
                state: Draft,
                sign_with: Some(Role::Old),
                old_dns: Publish,
                new_dns: Unchanged,
            }
        );
        plan.publish_dns().unwrap();
        assert_eq!(
            plan.report(),
            RotationReport {
                state: PublishDns,
                sign_with: Some(Role::Old),
                old_dns: Publish,
                new_dns: Publish,
            }
        );
        let observed = Duration::new(500, 123);
        let cutover = Duration::new(800, 123);
        plan.confirm_dual_publish(observed, published(), 300)
            .unwrap();
        assert_eq!(
            plan.activate(Duration::new(800, 122), published()),
            Err(TooEarly)
        );
        assert_eq!(
            plan.report(),
            RotationReport {
                state: Propagating {
                    activate_at: cutover
                },
                sign_with: Some(Role::Old),
                old_dns: Publish,
                new_dns: Publish,
            }
        );
        plan.activate(cutover, published()).unwrap();
        assert_eq!(
            plan.report(),
            RotationReport {
                state: Active { since: cutover },
                sign_with: Some(Role::New),
                old_dns: Publish,
                new_dns: Publish,
            }
        );
        // The rollout takes longer than the grace period.
        plan.begin_drain(Duration::new(900, 123)).unwrap();
        let removal = Duration::new(960, 123);
        assert_eq!(plan.retire(Duration::new(960, 122)), Err(TooEarly));
        assert_eq!(
            plan.report(),
            RotationReport {
                state: Draining { retire_at: removal },
                sign_with: Some(Role::New),
                old_dns: Publish,
                new_dns: Publish,
            }
        );
        plan.retire(removal).unwrap();
        assert_eq!(
            plan.report(),
            RotationReport {
                state: Retired,
                sign_with: Some(Role::New),
                old_dns: Remove,
                new_dns: Publish,
            }
        );
        assert_terminal(&mut plan);
    }

    #[test]
    fn rejects_weak_noncanonical_and_oversized_public_components() {
        for key in [
            PublicKey::RsaModulus(&[]),
            PublicKey::RsaModulus(&[0xff; 255]),
            PublicKey::RsaModulus(&[0x7f; 256]),
            PublicKey::RsaModulus(&[0; 257]),
            PublicKey::RsaModulus(&[0xff; 1025]),
            PublicKey::Ed25519(&[0; 32]),
            PublicKey::Ed25519(&[1; 31]),
            PublicKey::Ed25519(&[1; 33]),
        ] {
            assert_eq!(Selector::new("s", key).err(), Some(InvalidPublicKey));
        }
        for size in [256, 384, 512, 1024] {
            let modulus = vec![0x80; size];
            assert!(Selector::new("s", PublicKey::RsaModulus(&modulus)).is_ok());
        }
    }

    #[test]
    fn requires_distinct_labels_distinct_keys_and_positive_grace() {
        for label in ["", "-a", "a-", "a.b", "_", "s\n", "é", &"s".repeat(64)] {
            assert_eq!(Selector::new(label, ED).err(), Some(InvalidSelector));
        }
        assert!(Selector::new(&"s".repeat(63), ED).is_ok());
        let same_name = Selector::new("OLD-1", ED).unwrap();
        let same_key = Selector::new("other", RSA).unwrap();
        assert_eq!(
            RotationPlan::new(old(), same_name, GRACE).err(),
            Some(ReusedSelector)
        );
        assert_eq!(
            RotationPlan::new(old(), same_key, GRACE).err(),
            Some(ReusedKey)
        );
        assert_eq!(RotationPlan::new(old(), new(), 0).err(), Some(InvalidGrace));
    }

    #[test]
    fn dns_mismatch_never_earns_propagation_time() {
        let mut plan = draft();
        let wrong = Selector::new("new-2", RSA).unwrap();
        let upper = Selector::new("OLD-1", RSA).unwrap();
        let swapped = DnsObservation::Published {
            old: new(),
            new: old(),
        };
        let replaced = DnsObservation::Published {
            old: old(),
            new: wrong,
        };
        let valid = DnsObservation::Published {
            old: upper,
            new: new(),
        };
        let start = Duration::ZERO;
        let later = Duration::from_secs(30);
        plan.publish_dns().unwrap();
        assert_eq!(
            plan.confirm_dual_publish(start, swapped, 30),
            Err(DnsMismatch)
        );
        assert_eq!(
            plan.confirm_dual_publish(start, replaced, 30),
            Err(DnsMismatch)
        );
        assert_eq!(plan.report().state, PublishDns);
        for invalid in [replaced, DnsObservation::Unconfirmed] {
            plan.confirm_dual_publish(start, valid, 30).unwrap();
            assert_eq!(plan.activate(later, invalid), Err(DnsMismatch));
            assert_eq!(plan.report().state, PublishDns);
        }
        plan.confirm_dual_publish(later, published(), 30).unwrap();
        assert_eq!(plan.activate(later, published()), Err(TooEarly));
        plan.activate(Duration::from_secs(61), valid).unwrap();
    }

    #[test]
    fn invalid_times_and_out_of_order_steps_cannot_skip_a_wait() {
        let mut plan = draft();
        let start = Duration::ZERO;
        let end = Duration::MAX;
        assert_eq!(
            plan.confirm_dual_publish(start, published(), 1),
            Err(WrongState)
        );
        plan.publish_dns().unwrap();
        assert_eq!(plan.publish_dns(), Err(WrongState));
        assert_eq!(plan.activate(end, published()), Err(WrongState));
        for ttl in [0, 0x8000_0000, u32::MAX] {
            assert_eq!(
                plan.confirm_dual_publish(start, published(), ttl),
                Err(InvalidTtl)
            );
        }
        assert_eq!(
            plan.confirm_dual_publish(end, published(), 1),
            Err(DeadlineOverflow)
        );
        plan.confirm_dual_publish(start, published(), 30).unwrap();
        assert_eq!(
            plan.confirm_dual_publish(start, published(), 1),
            Err(WrongState)
        );
        assert_eq!(plan.begin_drain(end), Err(WrongState));
        assert_eq!(
            plan.activate(Duration::from_secs(1), published()),
            Err(TooEarly)
        );
        plan.activate(Duration::from_secs(40), published()).unwrap();
        assert_eq!(plan.retire(end), Err(WrongState));
        assert_eq!(
            plan.begin_drain(Duration::from_secs(39)),
            Err(ClockRegression)
        );
        assert_eq!(plan.begin_drain(end), Err(DeadlineOverflow));
        plan.begin_drain(Duration::from_secs(41)).unwrap();
        assert_eq!(plan.begin_drain(start), Err(WrongState));
        assert_eq!(plan.retire(Duration::from_secs(100)), Err(TooEarly));
        plan.retire(Duration::from_secs(102)).unwrap();
    }

    fn assert_terminal(plan: &mut RotationPlan<'_>) {
        let report = plan.report();
        let now = Duration::MAX;
        assert_eq!(plan.publish_dns(), Err(WrongState));
        assert_eq!(
            plan.confirm_dual_publish(now, published(), 1),
            Err(WrongState)
        );
        assert_eq!(plan.activate(now, published()), Err(WrongState));
        assert_eq!(plan.begin_drain(now), Err(WrongState));
        assert_eq!(plan.retire(now), Err(WrongState));
        assert_eq!(plan.revoke(Role::Old), Err(WrongState));
        assert_eq!(plan.revoke(Role::New), Err(WrongState));
        assert_eq!(plan.report(), report);
    }

    #[test]
    fn emergency_revocation_needs_no_clock_or_wait_and_cannot_be_undone() {
        for selector in [Role::Old, Role::New] {
            for steps in 0..=4 {
                let mut plan = draft();
                let now = Duration::from_secs(1);
                if steps >= 1 {
                    plan.publish_dns().unwrap();
                }
                if steps >= 2 {
                    plan.confirm_dual_publish(Duration::ZERO, published(), 1)
                        .unwrap();
                }
                if steps >= 3 {
                    plan.activate(now, published()).unwrap();
                }
                if steps >= 4 {
                    plan.begin_drain(now).unwrap();
                }
                plan.revoke(selector).unwrap();
                let (old_dns, new_dns) = match selector {
                    Role::Old => (Revoke, Unchanged),
                    Role::New => (Unchanged, Revoke),
                };
                assert_eq!(
                    plan.report(),
                    RotationReport {
                        state: Revoked { selector },
                        sign_with: None,
                        old_dns,
                        new_dns,
                    }
                );
                assert_terminal(&mut plan);
            }
        }
    }

    #[test]
    fn diagnostics_exclude_all_caller_supplied_text_and_key_bytes() {
        let plan = draft();
        for output in [format!("{plan:?}"), format!("{:#?}", plan.report())] {
            for marker in ["old-1", "new-2", "129", "66", "RsaModulus", "Ed25519"] {
                assert!(!output.contains(marker));
            }
        }
        let error = Selector::new("sensitive input", ED).err();
        assert_eq!(format!("{error:?}"), "Some(InvalidSelector)");
    }
}
