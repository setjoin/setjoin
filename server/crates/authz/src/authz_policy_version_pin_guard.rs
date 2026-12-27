//! One fixed-size pin per server-provisioned policy generation. Serialize
//! checks, use and events for that binding. The host must bound bindings per
//! tenant and preserve the pin, time and terminal evidence across replicas
//! and restarts, or retire the generation. Never reset on a cache miss.
//!
//! Authenticate the bundle and its metadata before calling this guard. A
//! successful check permits evaluating that exact snapshot once. It grants
//! no actor permissions. Never fall back to another ACL on error.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};

pub const MAX_BUNDLE_AGE_SECS: i64 = 86_400;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub policy_id: i64,
    pub generation: Generation,
}

/// Provision the minimum acceptable version independently of the cache.
/// Within a generation the highest minimum version and shortest age win.
#[derive(Clone, Copy)]
pub struct Policy {
    pub min_version: u64,
    pub max_bundle_age_secs: i64,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if self.min_version < ceiling.min_version
            || !(1..=ceiling.max_bundle_age_secs).contains(&self.max_bundle_age_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Report all known authority signals together, even on a failed reload.
#[derive(Clone, Copy)]
pub struct Status {
    pub equivocated: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub quarantined: bool,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    pub policy: Policy,
}

/// Verified immutable metadata. Compute SHA-256 over the exact nonempty
/// canonical ACL bytes being evaluated. Use the original issuance time in
/// Unix seconds, never the cache load time.
#[derive(Clone, Copy)]
pub struct Bundle {
    pub binding: Binding,
    pub version: u64,
    pub issued_at: i64,
    pub sha256: [u8; 32],
}

/// Internal reason codes only. Give callers a uniform refusal on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    InvalidPolicy,
    InvalidClock,
    InvalidBundle,
    Rollback,
    Stale,
    Quarantined,
    Revoked,
    Compromised,
    Equivocated,
}

struct Pin {
    version: u64,
    issued_at: i64,
    digest: CtOutput<Sha256>,
}

pub struct AuthzPolicyVersionPinGuard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    // Keep the last authenticated pin even if the authority has raised
    // the floor and the replacement bundle is still missing.
    pin: Option<Pin>,
    last_now: i64,
    terminal: Option<Denial>,
}

impl AuthzPolicyVersionPinGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.policy_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy {
            min_version: 1,
            max_bundle_age_secs: MAX_BUNDLE_AGE_SECS,
        })?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            pin: None,
            last_now: 0,
            terminal: None,
        })
    }

    /// Clockless. A stronger finding supersedes a weaker terminal reason.
    /// Quarantine alone denies this observation without retiring the generation.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        let reason = if status.equivocated || self.terminal == Some(Denial::Equivocated) {
            Denial::Equivocated
        } else if status.compromised || self.terminal == Some(Denial::Compromised) {
            Denial::Compromised
        } else if status.revoked || self.terminal == Some(Denial::Revoked) {
            Denial::Revoked
        } else if status.quarantined {
            return Err(Denial::Quarantined);
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Reusing a version requires the same digest and issuance time. Only
    /// a strictly higher version can replace a pin. Expiry is exclusive.
    pub fn check(&mut self, live: Live, bundle: Bundle, now: i64) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        if bundle.binding != self.binding {
            // Record matching authority evidence without disclosing a
            // binding's terminal state to a foreign cache entry.
            let _ = self.observe(live.binding, live.status);
            return Err(Denial::WrongBinding);
        }

        let digest = CtOutput::<Sha256>::new(bundle.sha256.into());
        let valid_digest =
            digest != CtOutput::new([0; 32].into()) && digest != CtOutput::new(Sha256::digest([]));
        let pinned = self.pin.as_ref().filter(|p| p.version == bundle.version);
        let mut status = live.status;
        // A second authenticated hash is terminal evidence even if the
        // policy, issuance time or local clock cannot currently be used.
        if valid_digest && pinned.is_some_and(|p| p.digest != digest) {
            status.equivocated = true;
        }
        self.observe(live.binding, status)?;

        live.policy.validate(self.ceiling)?;
        if now < 0
            || now < self.last_now
            || now.checked_add(self.ceiling.max_bundle_age_secs).is_none()
        {
            return Err(Denial::InvalidClock);
        }
        // A malformed cache entry cannot undo independently authenticated
        // restrictions. Only the live authority contributes to this step.
        self.held_floor = Policy {
            min_version: self.held_floor.min_version.max(live.policy.min_version),
            max_bundle_age_secs: self
                .held_floor
                .max_bundle_age_secs
                .min(live.policy.max_bundle_age_secs),
        };
        let age = now
            .checked_sub(bundle.issued_at)
            .ok_or(Denial::InvalidBundle)?;
        if !valid_digest
            || bundle.version == 0
            || bundle.issued_at < 0
            || age < 0
            || self
                .pin
                .as_ref()
                .is_some_and(|p| p.version == bundle.version && p.issued_at != bundle.issued_at)
        {
            return Err(Denial::InvalidBundle);
        }
        self.last_now = now;
        if bundle.version < self.held_floor.min_version {
            return Err(Denial::Rollback);
        }
        // Even an expired authenticated successor rules out fallback.
        if self.pin.as_ref().is_none_or(|p| bundle.version > p.version) {
            self.held_floor.min_version = bundle.version;
            self.pin = Some(Pin {
                version: bundle.version,
                issued_at: bundle.issued_at,
                digest,
            });
        }
        if age >= self.held_floor.max_bundle_age_secs {
            return Err(Denial::Stale);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 11,
        policy_id: 23,
        generation: Generation(7),
    };
    const POLICY: Policy = Policy {
        min_version: 2,
        max_bundle_age_secs: 30,
    };
    const ACTIVE: Status = Status {
        equivocated: false,
        compromised: false,
        revoked: false,
        quarantined: false,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        status: ACTIVE,
        policy: POLICY,
    };
    const BUNDLE: Bundle = Bundle {
        binding: BINDING,
        version: 3,
        issued_at: 100,
        sha256: [1; 32],
    };
    const NEXT: Bundle = Bundle {
        version: 4,
        issued_at: 110,
        sha256: [2; 32],
        ..BUNDLE
    };

    fn guard() -> AuthzPolicyVersionPinGuard {
        AuthzPolicyVersionPinGuard::new(BINDING, POLICY).unwrap()
    }

    #[test]
    fn provisioning_checks_every_dimension() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                policy_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                AuthzPolicyVersionPinGuard::new(binding, POLICY).err(),
                Some(InvalidBinding)
            );
        }
        for policy in [
            Policy {
                min_version: 0,
                ..POLICY
            },
            Policy {
                max_bundle_age_secs: 0,
                ..POLICY
            },
            Policy {
                max_bundle_age_secs: MAX_BUNDLE_AGE_SECS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                AuthzPolicyVersionPinGuard::new(BINDING, policy).err(),
                Some(InvalidPolicy)
            );
        }
    }

    #[test]
    fn foreign_events_and_bundles_neither_probe_nor_change_the_pin() {
        for binding in [
            Binding {
                tenant_id: 12,
                ..BINDING
            },
            Binding {
                policy_id: 24,
                ..BINDING
            },
            Binding {
                generation: Generation(8),
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let stop = Status {
                compromised: true,
                ..ACTIVE
            };
            let live = Live {
                binding,
                status: stop,
                ..LIVE
            };
            let foreign = Bundle {
                binding,
                sha256: [2; 32],
                ..BUNDLE
            };
            assert_eq!(g.check(LIVE, BUNDLE, 100), Ok(()));
            assert_eq!(g.check(live, BUNDLE, -1), Err(WrongBinding));
            assert_eq!(g.check(LIVE, foreign, 100), Err(WrongBinding));
            assert_eq!(g.check(LIVE, BUNDLE, 100), Ok(()));
            assert_eq!(g.observe(BINDING, stop), Err(Compromised));
            assert_eq!(g.observe(binding, stop), Err(WrongBinding));
            assert_eq!(g.check(LIVE, foreign, -1), Err(WrongBinding));
            assert_eq!(g.check(live, BUNDLE, -1), Err(WrongBinding));
            assert_eq!(g.check(LIVE, BUNDLE, -1), Err(Compromised));
        }
    }

    #[test]
    fn only_strict_advances_replace_the_pin_and_versions_never_wrap() {
        let mut g = guard();
        assert_eq!(
            g.check(
                LIVE,
                Bundle {
                    version: 1,
                    ..BUNDLE
                },
                100
            ),
            Err(Rollback)
        );
        assert_eq!(g.check(LIVE, BUNDLE, 100), Ok(()));
        assert_eq!(g.check(LIVE, NEXT, 110), Ok(()));
        assert_eq!(g.check(LIVE, BUNDLE, 111), Err(Rollback));
        assert_eq!(g.check(LIVE, NEXT, 111), Ok(()));
        let last = Bundle {
            version: u64::MAX,
            ..NEXT
        };
        assert_eq!(g.check(LIVE, last, 112), Ok(()));
        assert_eq!(g.check(LIVE, NEXT, 112), Err(Rollback));
        assert_eq!(g.check(LIVE, last, 112), Ok(()));
    }

    #[test]
    fn failed_cache_lookup_still_holds_the_authority_floor() {
        let mut g = guard();
        let policy = Policy {
            min_version: 4,
            ..POLICY
        };
        assert_eq!(g.check(LIVE, BUNDLE, 100), Ok(()));
        assert_eq!(g.check(Live { policy, ..LIVE }, BUNDLE, 110), Err(Rollback));
        assert_eq!(g.check(LIVE, BUNDLE, 110), Err(Rollback));
        assert_eq!(g.check(LIVE, NEXT, 110), Ok(()));
    }

    #[test]
    fn malformed_cache_cannot_cancel_a_new_floor_or_erase_evidence() {
        let mut g = guard();
        let policy = Policy {
            min_version: 4,
            ..POLICY
        };
        let bad = Bundle {
            version: 99,
            sha256: [0; 32],
            ..NEXT
        };
        assert_eq!(g.check(LIVE, BUNDLE, 100), Ok(()));
        assert_eq!(
            g.check(Live { policy, ..LIVE }, bad, 110),
            Err(InvalidBundle)
        );
        assert_eq!(g.held_floor.min_version, 4);
        assert_eq!(g.check(LIVE, BUNDLE, 110), Err(Rollback));
        let conflict = Bundle {
            sha256: [3; 32],
            ..BUNDLE
        };
        assert_eq!(g.check(LIVE, conflict, 110), Err(Equivocated));
        assert_eq!(g.check(LIVE, NEXT, 110), Err(Equivocated));

        let mut g2 = guard();
        assert_eq!(g2.check(LIVE, BUNDLE, 100), Ok(()));
        let overflow_bundle = Bundle {
            version: 5,
            issued_at: i64::MIN,
            ..NEXT
        };
        assert_eq!(
            g2.check(Live { policy, ..LIVE }, overflow_bundle, 110),
            Err(InvalidBundle)
        );
        assert_eq!(g2.held_floor.min_version, 4);
        assert_eq!(g2.check(LIVE, BUNDLE, 110), Err(Rollback));
    }

    #[test]
    fn cache_hits_cannot_renew_age_or_reopen_expiry() {
        let mut g = guard();
        assert_eq!(g.check(LIVE, BUNDLE, 100), Ok(()));
        assert_eq!(
            g.check(
                LIVE,
                Bundle {
                    issued_at: 101,
                    ..BUNDLE
                },
                101
            ),
            Err(InvalidBundle)
        );
        assert_eq!(g.check(LIVE, BUNDLE, 129), Ok(()));
        assert_eq!(g.check(LIVE, BUNDLE, 130), Err(Stale));
        assert_eq!(g.check(LIVE, BUNDLE, 129), Err(InvalidClock));
        assert_eq!(g.check(LIVE, NEXT, 130), Ok(()));
    }

    #[test]
    fn stale_successor_blocks_fallback_and_a_looser_age_limit() {
        let mut g = guard();
        let policy = Policy {
            max_bundle_age_secs: 10,
            ..POLICY
        };
        assert_eq!(g.check(LIVE, BUNDLE, 100), Ok(()));
        let expired = Bundle {
            issued_at: 90,
            ..NEXT
        };
        assert_eq!(g.check(Live { policy, ..LIVE }, expired, 101), Err(Stale));
        assert_eq!(g.check(LIVE, BUNDLE, 101), Err(Rollback));
        assert_eq!(g.check(LIVE, expired, 101), Err(Stale));
        assert_eq!(g.check(LIVE, Bundle { version: 5, ..NEXT }, 110), Ok(()));
    }

    #[test]
    fn bad_policy_or_clock_cannot_tighten_either_limit_or_move_time() {
        let mut g = guard();
        assert_eq!(g.check(LIVE, BUNDLE, 100), Ok(()));
        for policy in [
            Policy {
                min_version: 1,
                max_bundle_age_secs: 1,
            },
            Policy {
                min_version: 9,
                max_bundle_age_secs: -1,
            },
            Policy {
                min_version: 9,
                max_bundle_age_secs: 0,
            },
            Policy {
                min_version: 9,
                max_bundle_age_secs: 31,
            },
            Policy {
                min_version: 9,
                max_bundle_age_secs: i64::MAX,
            },
        ] {
            assert_eq!(
                g.check(Live { policy, ..LIVE }, NEXT, 500),
                Err(InvalidPolicy)
            );
        }
        let policy = Policy {
            min_version: 9,
            max_bundle_age_secs: 1,
        };
        for now in [-1, 99, i64::MAX - 1, i64::MAX] {
            assert_eq!(
                g.check(Live { policy, ..LIVE }, NEXT, now),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.last_now, 100);
        assert_eq!(g.held_floor.min_version, 3);
        assert_eq!(g.held_floor.max_bundle_age_secs, 30);
        assert_eq!(g.check(LIVE, BUNDLE, 129), Ok(()));
    }

    #[test]
    fn malformed_evidence_never_establishes_a_pin_or_fakes_a_conflict() {
        let mut g = guard();
        for bundle in [
            Bundle {
                issued_at: i64::MIN,
                ..NEXT
            },
            Bundle {
                issued_at: -1,
                ..NEXT
            },
            Bundle {
                issued_at: 111,
                ..NEXT
            },
            Bundle {
                issued_at: i64::MAX,
                ..NEXT
            },
            Bundle { version: 0, ..NEXT },
            Bundle {
                sha256: [0; 32],
                ..NEXT
            },
            Bundle {
                sha256: Sha256::digest([]).into(),
                ..NEXT
            },
        ] {
            assert_eq!(g.check(LIVE, bundle, 110), Err(InvalidBundle));
        }
        let epoch = Bundle {
            issued_at: 0,
            ..BUNDLE
        };
        assert_eq!(g.check(LIVE, epoch, 0), Ok(()));
        assert_eq!(
            g.check(
                LIVE,
                Bundle {
                    sha256: [0; 32],
                    ..epoch
                },
                1
            ),
            Err(InvalidBundle)
        );
        assert_eq!(g.check(LIVE, epoch, 1), Ok(()));
    }

    #[test]
    fn clockless_events_escalate_and_never_downgrade() {
        let mut g = guard();
        let quarantine = Status {
            quarantined: true,
            ..ACTIVE
        };
        let revoke = Status {
            revoked: true,
            ..quarantine
        };
        let compromise = Status {
            compromised: true,
            ..revoke
        };
        let conflict = Status {
            equivocated: true,
            ..compromise
        };
        assert_eq!(g.observe(BINDING, quarantine), Err(Quarantined));
        assert_eq!(g.check(LIVE, BUNDLE, 100), Ok(()));
        assert_eq!(g.observe(BINDING, revoke), Err(Revoked));
        assert_eq!(g.observe(BINDING, quarantine), Err(Revoked));
        assert_eq!(g.observe(BINDING, compromise), Err(Compromised));
        assert_eq!(g.observe(BINDING, revoke), Err(Compromised));
        assert_eq!(g.observe(BINDING, conflict), Err(Equivocated));
        assert_eq!(g.observe(BINDING, compromise), Err(Equivocated));
        assert_eq!(g.check(LIVE, NEXT, -1), Err(Equivocated));
        assert_eq!(guard().observe(BINDING, conflict), Err(Equivocated));
    }

    #[test]
    fn conflicting_digest_beats_simultaneous_stops_invalid_policy_and_clock() {
        let mut g = guard();
        assert_eq!(g.check(LIVE, BUNDLE, 100), Ok(()));
        let live = Live {
            status: Status {
                compromised: true,
                revoked: true,
                ..ACTIVE
            },
            policy: Policy {
                max_bundle_age_secs: 0,
                ..POLICY
            },
            ..LIVE
        };
        let conflicting = Bundle {
            sha256: [3; 32],
            ..BUNDLE
        };
        assert_eq!(g.check(live, conflicting, i64::MAX), Err(Equivocated));
        assert_eq!(g.check(LIVE, BUNDLE, 101), Err(Equivocated));
        assert_eq!(g.check(LIVE, NEXT, 110), Err(Equivocated));
        assert_eq!(g.last_now, 100);
        assert_eq!(g.held_floor.min_version, 3);
    }

    #[test]
    fn a_matching_stop_survives_a_foreign_cache_hit() {
        let mut g = guard();
        let live = Live {
            status: Status {
                revoked: true,
                ..ACTIVE
            },
            ..LIVE
        };
        let foreign = Bundle {
            binding: Binding {
                tenant_id: 12,
                ..BINDING
            },
            ..BUNDLE
        };
        assert_eq!(g.check(live, foreign, -1), Err(WrongBinding));
        assert_eq!(g.check(LIVE, BUNDLE, 100), Err(Revoked));
    }
}
