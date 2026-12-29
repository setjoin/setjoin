//! Conditional access for one device binding. Resolve the current target from
//! authenticated scope and supply authoritative device state and verified
//! attestation claims. Client reports alone cannot establish trust.
//!
//! Keep one guard per binding across requests. Before serving after a restart,
//! include the saved floor in the policy minimum and replay terminal evidence
//! from durable state.
#![forbid(unsafe_code)]

pub const MAX_ATTESTATION_TTL_SECS: i64 = 86_400;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: i64,
    pub device_id: i64,
}

/// Major, minor, patch and build in numeric order. Pad omitted trailing
/// components with zero. An all-zero version cannot establish a floor.
pub type OsVersion = [u32; 4];

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub min_os_version: OsVersion,
    pub require_disk_encryption: bool,
    pub require_screen_lock: bool,
    pub require_mdm: bool,
    /// From one second through MAX_ATTESTATION_TTL_SECS, inclusive.
    pub attestation_ttl_secs: i64,
}

#[derive(Clone, Copy)]
pub enum DeviceState {
    Active,
    Unknown,
    Wiped,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy)]
pub struct Attestation {
    /// Unix seconds from the verified proof.
    pub attested_at: i64,
    pub os_version: OsVersion,
    pub disk_encrypted: bool,
    pub screen_lock_enabled: bool,
    pub mdm_enrolled: bool,
}

#[derive(Clone, Copy)]
pub struct DeviceEvidence {
    pub binding: Binding,
    pub state: DeviceState,
    /// Use None for absent, incomplete or unverifiable proofs. Always
    /// report terminal state even when no usable proof exists.
    pub attestation: Option<Attestation>,
}

/// Fixed codes only. No identifiers, policy values or proof details.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Fenced,
    UnknownState,
    InvalidClock,
    InvalidPolicy,
    InvalidAttestation,
    BelowOsFloor,
    DiskEncryptionRequired,
    ScreenLockRequired,
    MdmRequired,
}

/// Fixed-size state for a single binding. There is no shared eviction pool
/// and no operation that clears a terminal fence.
pub struct DeviceTrustFloorGuard {
    binding: Binding,
    fenced: bool,
    floor: OsVersion,
}

impl DeviceTrustFloorGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.user_id <= 0 || binding.device_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            fenced: false,
            floor: [0; 4],
        })
    }

    /// Only Ok admits this request. The proof is valid on the half-open
    /// interval from attested_at to attested_at + TTL in Unix seconds.
    pub fn evaluate(
        &mut self,
        target: Binding,
        evidence: DeviceEvidence,
        policy: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        if target != self.binding || evidence.binding != target {
            return Err(Denial::BindingMismatch);
        }

        // A bad clock, foreign policy or missing proof must never suppress
        // a terminal event for this binding.
        match evidence.state {
            DeviceState::Wiped | DeviceState::Revoked | DeviceState::Compromised => {
                self.fenced = true;
            }
            DeviceState::Active | DeviceState::Unknown => {}
        }
        if self.fenced {
            return Err(Denial::Fenced);
        }
        if now < 0 {
            return Err(Denial::InvalidClock);
        }
        if policy.tenant_id != target.tenant_id
            || policy.min_os_version == [0; 4]
            || !(1..=MAX_ATTESTATION_TTL_SECS).contains(&policy.attestation_ttl_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        // Retain the validated policy even if the proof's expiry overflows.
        // Only an admitted proof can raise the floor beyond the policy minimum.
        self.floor = self.floor.max(policy.min_os_version);
        let fresh_proof = match evidence.attestation {
            Some(proof) => {
                let expires_at = proof
                    .attested_at
                    .checked_add(policy.attestation_ttl_secs)
                    .ok_or(Denial::InvalidAttestation)?;
                (proof.attested_at >= 0 && (proof.attested_at..expires_at).contains(&now))
                    .then_some(proof)
            }
            None => None,
        };

        if matches!(evidence.state, DeviceState::Unknown) {
            return Err(Denial::UnknownState);
        }
        let proof = fresh_proof.ok_or(Denial::InvalidAttestation)?;
        if proof.os_version < self.floor {
            return Err(Denial::BelowOsFloor);
        }
        if policy.require_disk_encryption && !proof.disk_encrypted {
            return Err(Denial::DiskEncryptionRequired);
        }
        if policy.require_screen_lock && !proof.screen_lock_enabled {
            return Err(Denial::ScreenLockRequired);
        }
        if policy.require_mdm && !proof.mdm_enrolled {
            return Err(Denial::MdmRequired);
        }
        self.floor = proof.os_version;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: Binding = Binding {
        tenant_id: 11,
        user_id: 22,
        device_id: 33,
    };
    const POLICY: Policy = Policy {
        tenant_id: TARGET.tenant_id,
        min_os_version: [15, 10, 2, 1],
        require_disk_encryption: true,
        require_screen_lock: true,
        require_mdm: true,
        attestation_ttl_secs: 60,
    };
    const PROOF: Attestation = Attestation {
        attested_at: 100,
        os_version: POLICY.min_os_version,
        disk_encrypted: true,
        screen_lock_enabled: true,
        mdm_enrolled: true,
    };

    fn active(proof: Attestation) -> DeviceEvidence {
        DeviceEvidence {
            binding: TARGET,
            state: DeviceState::Active,
            attestation: Some(proof),
        }
    }

    fn guard() -> DeviceTrustFloorGuard {
        DeviceTrustFloorGuard::new(TARGET).unwrap()
    }

    #[test]
    fn every_id_must_be_positive() {
        for id in [i64::MIN, -1, 0] {
            for binding in [
                Binding {
                    tenant_id: id,
                    ..TARGET
                },
                Binding {
                    user_id: id,
                    ..TARGET
                },
                Binding {
                    device_id: id,
                    ..TARGET
                },
            ] {
                assert!(matches!(
                    DeviceTrustFloorGuard::new(binding),
                    Err(Denial::BindingMismatch)
                ));
            }
        }
    }

    #[test]
    fn mismatches_cannot_set_or_probe_a_fence() {
        let mut guard = guard();
        for other in [
            Binding {
                tenant_id: 44,
                ..TARGET
            },
            Binding {
                user_id: 44,
                ..TARGET
            },
            Binding {
                device_id: 44,
                ..TARGET
            },
        ] {
            let wipe = DeviceEvidence {
                binding: other,
                state: DeviceState::Wiped,
                attestation: None,
            };
            for target in [TARGET, other] {
                assert_eq!(
                    guard.evaluate(target, wipe, POLICY, -1),
                    Err(Denial::BindingMismatch)
                );
            }
            assert_eq!(guard.evaluate(TARGET, active(PROOF), POLICY, 100), Ok(()));
            let mut fenced = DeviceTrustFloorGuard::new(other).unwrap();
            assert_eq!(
                fenced.evaluate(other, wipe, POLICY, 100),
                Err(Denial::Fenced)
            );
            assert_eq!(
                fenced.evaluate(TARGET, active(PROOF), POLICY, 100),
                Err(Denial::BindingMismatch)
            );
        }
    }

    #[test]
    fn terminal_evidence_latches_before_clock_policy_or_proof_checks() {
        let invalid = Policy {
            tenant_id: 99,
            attestation_ttl_secs: i64::MAX,
            ..POLICY
        };
        for state in [
            DeviceState::Wiped,
            DeviceState::Revoked,
            DeviceState::Compromised,
        ] {
            for (now, policy, attestation) in [
                (i64::MIN, invalid, None),
                (100, invalid, Some(PROOF)),
                (99, POLICY, Some(PROOF)),
                (i64::MAX, POLICY, Some(PROOF)),
            ] {
                let mut guard = guard();
                let event = DeviceEvidence {
                    binding: TARGET,
                    state,
                    attestation,
                };
                assert_eq!(
                    guard.evaluate(TARGET, event, policy, now),
                    Err(Denial::Fenced)
                );
                assert_eq!(
                    guard.evaluate(TARGET, active(PROOF), POLICY, 100),
                    Err(Denial::Fenced)
                );
            }
        }
    }

    #[test]
    fn rejects_invalid_policy_without_clamping_or_changing_the_floor() {
        let mut guard = guard();
        for ttl in [-1, 0, MAX_ATTESTATION_TTL_SECS + 1, i64::MAX] {
            let policy = Policy {
                min_os_version: [16, 0, 0, 0],
                attestation_ttl_secs: ttl,
                ..POLICY
            };
            assert_eq!(
                guard.evaluate(TARGET, active(PROOF), policy, 100),
                Err(Denial::InvalidPolicy)
            );
        }
        for policy in [
            Policy {
                tenant_id: 77,
                ..POLICY
            },
            Policy {
                min_os_version: [0; 4],
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.evaluate(TARGET, active(PROOF), policy, 100),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(guard.evaluate(TARGET, active(PROOF), POLICY, 100), Ok(()));
    }

    #[test]
    fn proof_window_includes_issue_time_and_excludes_expiry() {
        for ttl in [1, MAX_ATTESTATION_TTL_SECS] {
            let policy = Policy {
                attestation_ttl_secs: ttl,
                ..POLICY
            };
            let evidence = active(Attestation {
                attested_at: 0,
                ..PROOF
            });
            let mut guard = guard();
            assert_eq!(guard.evaluate(TARGET, evidence, policy, 0), Ok(()));
            assert_eq!(guard.evaluate(TARGET, evidence, policy, ttl - 1), Ok(()));
            assert_eq!(
                guard.evaluate(TARGET, evidence, policy, ttl),
                Err(Denial::InvalidAttestation)
            );
        }
    }

    #[test]
    fn invalid_time_and_missing_evidence_fail_closed_without_poisoning_state() {
        let mut guard = guard();
        let high = Attestation {
            os_version: [u32::MAX; 4],
            ..PROOF
        };
        assert_eq!(
            guard.evaluate(TARGET, active(high), POLICY, -1),
            Err(Denial::InvalidClock)
        );
        for (attested_at, now) in [(-1, 0), (101, 100), (100, 161), (i64::MAX, i64::MAX)] {
            let evidence = active(Attestation {
                attested_at,
                ..high
            });
            assert_eq!(
                guard.evaluate(TARGET, evidence, POLICY, now),
                Err(Denial::InvalidAttestation)
            );
        }
        let mut evidence = active(high);
        evidence.state = DeviceState::Unknown;
        assert_eq!(
            guard.evaluate(TARGET, evidence, POLICY, 100),
            Err(Denial::UnknownState)
        );
        evidence.state = DeviceState::Active;
        evidence.attestation = None;
        assert_eq!(
            guard.evaluate(TARGET, evidence, POLICY, 100),
            Err(Denial::InvalidAttestation)
        );
        assert_eq!(guard.evaluate(TARGET, active(PROOF), POLICY, 100), Ok(()));
    }

    #[test]
    fn a_stronger_policy_survives_missing_or_expired_proofs() {
        let raised = Policy {
            min_os_version: [16, 0, 0, 0],
            ..POLICY
        };
        let overflowing = Attestation {
            attested_at: i64::MAX,
            os_version: [u32::MAX; 4],
            ..PROOF
        };
        for attestation in [None, Some(PROOF), Some(overflowing)] {
            let mut guard = guard();
            let evidence = DeviceEvidence {
                attestation,
                ..active(PROOF)
            };
            assert_eq!(
                guard.evaluate(TARGET, evidence, raised, 160),
                Err(Denial::InvalidAttestation)
            );
            let renewed = active(Attestation {
                attested_at: 161,
                ..PROOF
            });
            assert_eq!(
                guard.evaluate(TARGET, renewed, POLICY, 161),
                Err(Denial::BelowOsFloor)
            );
            let compliant = active(Attestation {
                attested_at: 161,
                os_version: raised.min_os_version,
                ..PROOF
            });
            assert_eq!(guard.evaluate(TARGET, compliant, POLICY, 161), Ok(()));
        }
    }

    #[test]
    fn policy_and_admitted_versions_raise_the_numeric_floor() {
        let mut guard = guard();
        for os_version in [[15, 9, 99, 99], [15, 10, 1, 99], [15, 10, 2, 0]] {
            let proof = Attestation {
                os_version,
                ..PROOF
            };
            assert_eq!(
                guard.evaluate(TARGET, active(proof), POLICY, 100),
                Err(Denial::BelowOsFloor)
            );
        }
        assert_eq!(guard.evaluate(TARGET, active(PROOF), POLICY, 100), Ok(()));
        let raised = Policy {
            min_os_version: [16, 0, 0, 0],
            ..POLICY
        };
        for policy in [raised, POLICY] {
            assert_eq!(
                guard.evaluate(TARGET, active(PROOF), policy, 100),
                Err(Denial::BelowOsFloor)
            );
        }
        let upgrade = Attestation {
            os_version: [16, 1, 0, 0],
            ..PROOF
        };
        assert_eq!(guard.evaluate(TARGET, active(upgrade), POLICY, 100), Ok(()));
        let rollback = Attestation {
            os_version: raised.min_os_version,
            attested_at: 101,
            ..PROOF
        };
        assert_eq!(
            guard.evaluate(TARGET, active(rollback), POLICY, 101),
            Err(Denial::BelowOsFloor)
        );
    }

    #[test]
    fn posture_requirements_are_independent_and_failed_proofs_cannot_raise_the_floor() {
        let high = Attestation {
            os_version: [16, 0, 0, 0],
            ..PROOF
        };
        for (proof, relaxed, reason) in [
            (
                Attestation {
                    disk_encrypted: false,
                    ..high
                },
                Policy {
                    require_disk_encryption: false,
                    ..POLICY
                },
                Denial::DiskEncryptionRequired,
            ),
            (
                Attestation {
                    screen_lock_enabled: false,
                    ..high
                },
                Policy {
                    require_screen_lock: false,
                    ..POLICY
                },
                Denial::ScreenLockRequired,
            ),
            (
                Attestation {
                    mdm_enrolled: false,
                    ..high
                },
                Policy {
                    require_mdm: false,
                    ..POLICY
                },
                Denial::MdmRequired,
            ),
        ] {
            let mut guard = guard();
            assert_eq!(
                guard.evaluate(TARGET, active(proof), POLICY, 100),
                Err(reason)
            );
            assert_eq!(guard.evaluate(TARGET, active(PROOF), POLICY, 100), Ok(()));
            assert_eq!(guard.evaluate(TARGET, active(proof), relaxed, 100), Ok(()));
        }
    }
}
