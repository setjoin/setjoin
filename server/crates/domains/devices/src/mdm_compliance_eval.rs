//! In-memory MDM evaluation for one ActiveSync enrollment. Resolve policy,
//! revocation and the start of the current violation from authoritative state
//! on every check-in. Only a compliant snapshot satisfies the posture gate.
//! The caller owns persistence, session eviction and authorized wipe dispatch.
#![forbid(unsafe_code)]

use crate::client_version_policy::Version;
use crate::exchange_mobile_policy::{Enrollment, WipeLevel};

/// Effective policy for the enrolled platform. Select its OS floor separately
/// from the ActiveSync app version. Biometrics never replace the fallback PIN.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub min_os_version: &'a str,
    pub require_device_encryption: bool,
    pub min_passcode_length: u8,
    pub require_biometric: bool,
    pub grace_period_mins: u32,
    /// Explicitly authorized escalation. None means quarantine only.
    pub wipe_on_revocation: Option<WipeLevel>,
}

#[derive(Clone, Copy)]
pub enum Revocation {
    Unknown,
    Active,
    Revoked,
}

#[derive(Clone, Copy)]
pub struct EnrollmentState {
    pub enrollment: Enrollment,
    pub revocation: Revocation,
    /// Trusted Unix second of the first failure. Record once on detection,
    /// preserve across retries and changing violations, clear on compliance.
    /// A missing start cannot establish a grace window.
    pub noncompliant_since: Option<i64>,
}

/// Verified evidence for the authenticated target. Use None for stale or
/// unavailable facts. A known absent passcode has length zero.
#[derive(Clone, Copy, Default)]
pub struct Posture<'a> {
    pub os_version: Option<&'a str>,
    pub encryption_enabled: Option<bool>,
    pub passcode_length: Option<u8>,
    pub biometric_enabled: Option<bool>,
    pub jailbroken_or_rooted: Option<bool>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Violations {
    pub outdated_os: bool,
    pub unencrypted: bool,
    pub short_passcode: bool,
    pub missing_biometric: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuarantineReason {
    EnrollmentMismatch,
    RevocationUnknown,
    InvalidPolicy,
    InvalidClock,
    InvalidEvidence,
    JailbrokenOrRooted,
    Noncompliant(Violations),
}

/// The entire decision is safe to audit. It carries fixed codes and a
/// countdown only, without identifiers, raw posture or absolute timestamps.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditSnapshot {
    Compliant,
    Grace {
        violations: Violations,
        remaining_secs: u32,
    },
    Quarantined(QuarantineReason),
    /// Always deny immediately, including when a wipe is pending.
    Revoked {
        wipe: Option<WipeLevel>,
    },
}

impl AuditSnapshot {
    /// Projection for exchange_mobile_policy::CheckIn. Preserve revocation
    /// separately in the enrollment state, even after a wipe acknowledgement.
    pub fn compliance_status(self) -> &'static str {
        match self {
            Self::Compliant => "compliant",
            Self::Grace { .. } => "grace",
            Self::Quarantined(_) | Self::Revoked { .. } => "quarantined",
        }
    }
}

fn os_version(raw: &str) -> Option<Version> {
    let version = Version::parse(raw)?;
    (version >= Version::parse("1")?).then_some(version)
}

impl Policy<'_> {
    /// Evaluate at trusted Unix second `now`. Never direct an escalation at
    /// another owner, device or enrollment generation.
    pub fn evaluate(
        &self,
        target: Enrollment,
        state: EnrollmentState,
        posture: Posture<'_>,
        now: i64,
    ) -> AuditSnapshot {
        use AuditSnapshot::Quarantined;
        use QuarantineReason::*;

        if target != state.enrollment {
            return Quarantined(EnrollmentMismatch);
        }
        match state.revocation {
            Revocation::Unknown => Quarantined(RevocationUnknown),
            Revocation::Revoked => AuditSnapshot::Revoked {
                wipe: self.wipe_on_revocation,
            },
            Revocation::Active => {
                match self.evaluate_active(posture, state.noncompliant_since, now) {
                    Ok(snapshot) => snapshot,
                    Err(reason) => Quarantined(reason),
                }
            }
        }
    }

    fn evaluate_active(
        &self,
        posture: Posture<'_>,
        since: Option<i64>,
        now: i64,
    ) -> Result<AuditSnapshot, QuarantineReason> {
        use QuarantineReason::*;

        if posture.jailbroken_or_rooted.ok_or(InvalidEvidence)? {
            return Err(JailbrokenOrRooted);
        }
        if now < 0 || since.is_some_and(|t| t < 0 || t > now) {
            return Err(InvalidClock);
        }
        if self.min_passcode_length == 0 {
            return Err(InvalidPolicy);
        }
        let grace_secs = self
            .grace_period_mins
            .checked_mul(60)
            .ok_or(InvalidPolicy)?;
        let floor = os_version(self.min_os_version).ok_or(InvalidPolicy)?;
        let os = posture
            .os_version
            .and_then(os_version)
            .ok_or(InvalidEvidence)?;
        let violations = Violations {
            outdated_os: os < floor,
            unencrypted: self.require_device_encryption
                && !posture.encryption_enabled.ok_or(InvalidEvidence)?,
            short_passcode: posture.passcode_length.ok_or(InvalidEvidence)?
                < self.min_passcode_length,
            missing_biometric: self.require_biometric
                && !posture.biometric_enabled.ok_or(InvalidEvidence)?,
        };
        if violations == Violations::default() {
            return Ok(AuditSnapshot::Compliant);
        }
        let start = since.ok_or(Noncompliant(violations))?;
        let deadline = start
            .checked_add(i64::from(grace_secs))
            .ok_or(InvalidClock)?;
        if now >= deadline {
            return Err(Noncompliant(violations));
        }
        let remaining_secs = deadline.checked_sub(now).ok_or(InvalidClock)?;
        Ok(AuditSnapshot::Grace {
            violations,
            remaining_secs: u32::try_from(remaining_secs).map_err(|_| InvalidClock)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::ActorId;
    use AuditSnapshot::*;
    use QuarantineReason::*;

    const POLICY: Policy<'static> = Policy {
        min_os_version: "17.10",
        require_device_encryption: true,
        min_passcode_length: 6,
        require_biometric: true,
        grace_period_mins: 2,
        wipe_on_revocation: None,
    };
    const GOOD: Posture<'static> = Posture {
        os_version: Some("17.10.0"),
        encryption_enabled: Some(true),
        passcode_length: Some(6),
        biometric_enabled: Some(true),
        jailbroken_or_rooted: Some(false),
    };
    const SHORT: Posture<'static> = Posture {
        passcode_length: Some(5),
        ..GOOD
    };

    fn enrollment(owner: i64, device: i64, generation: u64) -> Enrollment {
        Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap()
    }

    fn state() -> EnrollmentState {
        EnrollmentState {
            enrollment: enrollment(7, 42, 1),
            revocation: Revocation::Active,
            noncompliant_since: Some(100),
        }
    }

    fn check(policy: Policy<'_>, posture: Posture<'_>, now: i64) -> AuditSnapshot {
        let state = state();
        policy.evaluate(state.enrollment, state, posture, now)
    }

    #[test]
    fn os_floor_is_numeric_and_inclusive() {
        for os in ["17.10", "17.10.0.0", "17.10.0.1", "18"] {
            let posture = Posture {
                os_version: Some(os),
                ..GOOD
            };
            assert_eq!(check(POLICY, posture, 100), Compliant);
        }
        let old = Posture {
            os_version: Some("17.9.99"),
            ..GOOD
        };
        assert_eq!(
            check(POLICY, old, 220),
            Quarantined(Noncompliant(Violations {
                outdated_os: true,
                ..Violations::default()
            }))
        );
    }

    #[test]
    fn malformed_versions_and_invalid_policy_never_get_grace() {
        let long = "1".repeat(44);
        for raw in [
            "",
            "0.0",
            "17..10",
            "17.10-beta",
            " 18",
            "18.0.0.0.1",
            "4294967296",
            &long,
        ] {
            let posture = Posture {
                os_version: Some(raw),
                ..GOOD
            };
            assert_eq!(check(POLICY, posture, 100), Quarantined(InvalidEvidence));
            let policy = Policy {
                min_os_version: raw,
                ..POLICY
            };
            assert_eq!(check(policy, GOOD, 100), Quarantined(InvalidPolicy));
        }
        for policy in [
            Policy {
                min_passcode_length: 0,
                ..POLICY
            },
            Policy {
                grace_period_mins: u32::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(check(policy, GOOD, 100), Quarantined(InvalidPolicy));
        }
    }

    #[test]
    fn every_required_fact_must_be_known() {
        for posture in [
            Posture {
                os_version: None,
                ..GOOD
            },
            Posture {
                encryption_enabled: None,
                ..GOOD
            },
            Posture {
                passcode_length: None,
                ..GOOD
            },
            Posture {
                biometric_enabled: None,
                ..GOOD
            },
            Posture {
                jailbroken_or_rooted: None,
                ..GOOD
            },
        ] {
            assert_eq!(check(POLICY, posture, 100), Quarantined(InvalidEvidence));
        }
        let policy = Policy {
            require_device_encryption: false,
            require_biometric: false,
            ..POLICY
        };
        let posture = Posture {
            encryption_enabled: None,
            biometric_enabled: None,
            ..GOOD
        };
        assert_eq!(check(policy, posture, 100), Compliant);
    }

    #[test]
    fn snapshot_retains_all_violations_without_identifying_data() {
        let posture = Posture {
            os_version: Some("16.3.2"),
            encryption_enabled: Some(false),
            passcode_length: Some(0),
            biometric_enabled: Some(false),
            ..GOOD
        };
        let expected = Grace {
            violations: Violations {
                outdated_os: true,
                unencrypted: true,
                short_passcode: true,
                missing_biometric: true,
            },
            remaining_secs: 120,
        };
        assert_eq!(check(POLICY, posture, 100), expected);
        let other = EnrollmentState {
            enrollment: enrollment(12, 19, 5),
            noncompliant_since: Some(900),
            ..state()
        };
        let different = Posture {
            os_version: Some("15"),
            passcode_length: Some(3),
            ..posture
        };
        assert_eq!(
            POLICY.evaluate(other.enrollment, other, different, 900),
            expected
        );
    }

    #[test]
    fn biometric_and_pin_are_independent_and_retries_do_not_reset_grace() {
        let short = Violations {
            short_passcode: true,
            ..Violations::default()
        };
        for (now, remaining_secs) in [(100, 120), (160, 60), (219, 1)] {
            let result = check(POLICY, SHORT, now);
            assert_eq!(
                result,
                Grace {
                    violations: short,
                    remaining_secs
                }
            );
            assert_eq!(result.compliance_status(), "grace");
        }
        let no_biometric = Posture {
            biometric_enabled: Some(false),
            ..GOOD
        };
        let missing = Violations {
            missing_biometric: true,
            ..Violations::default()
        };
        for now in [220, 221, i64::MAX] {
            assert_eq!(check(POLICY, SHORT, now), Quarantined(Noncompliant(short)));
            assert_eq!(
                check(POLICY, no_biometric, now),
                Quarantined(Noncompliant(missing))
            );
            assert_eq!(check(POLICY, GOOD, now).compliance_status(), "compliant");
        }
    }

    #[test]
    fn zero_grace_or_missing_start_quarantines_immediately() {
        let unencrypted = Posture {
            encryption_enabled: Some(false),
            ..GOOD
        };
        let expected = Quarantined(Noncompliant(Violations {
            unencrypted: true,
            ..Violations::default()
        }));
        let policy = Policy {
            grace_period_mins: 0,
            ..POLICY
        };
        assert_eq!(check(policy, unencrypted, 100), expected);
        let state = EnrollmentState {
            noncompliant_since: None,
            ..state()
        };
        assert_eq!(
            POLICY.evaluate(state.enrollment, state, unencrypted, 100),
            expected
        );
        assert_eq!(
            POLICY.evaluate(state.enrollment, state, GOOD, 100),
            Compliant
        );
    }

    #[test]
    fn invalid_clocks_and_overflow_cannot_extend_grace() {
        for (start, now) in [(0, -1), (-1, 100), (101, 100), (i64::MAX, i64::MAX)] {
            let state = EnrollmentState {
                noncompliant_since: Some(start),
                ..state()
            };
            assert_eq!(
                POLICY.evaluate(state.enrollment, state, SHORT, now),
                Quarantined(InvalidClock)
            );
        }
    }

    #[test]
    fn compromise_and_unknown_revocation_bypass_grace_without_wipe() {
        let policy = Policy {
            wipe_on_revocation: Some(WipeLevel::Device),
            ..POLICY
        };
        let compromised = Posture {
            jailbroken_or_rooted: Some(true),
            ..SHORT
        };
        assert_eq!(
            check(policy, compromised, 100),
            Quarantined(JailbrokenOrRooted)
        );
        let state = EnrollmentState {
            revocation: Revocation::Unknown,
            ..state()
        };
        assert_eq!(
            policy.evaluate(state.enrollment, state, GOOD, 100),
            Quarantined(RevocationUnknown)
        );
    }

    #[test]
    fn revocation_preempts_grace_clock_and_posture_only_for_the_same_binding() {
        let state = EnrollmentState {
            revocation: Revocation::Revoked,
            ..state()
        };
        for wipe in [None, Some(WipeLevel::Account), Some(WipeLevel::Device)] {
            let policy = Policy {
                wipe_on_revocation: wipe,
                ..POLICY
            };
            for (posture, now) in [(GOOD, 100), (SHORT, 101), (Posture::default(), -1)] {
                let result = policy.evaluate(state.enrollment, state, posture, now);
                assert_eq!(result, Revoked { wipe });
                assert_eq!(result.compliance_status(), "quarantined");
            }
            for target in [
                enrollment(8, 42, 1),
                enrollment(7, 43, 1),
                enrollment(7, 42, 2),
            ] {
                assert_eq!(
                    policy.evaluate(target, state, GOOD, 100),
                    Quarantined(EnrollmentMismatch)
                );
            }
        }
    }
}
