//! In-process admission for recording normalization. Share one guard across
//! all queues and workers for a tenant. Keep the permit from enqueue through
//! completion or cancellation. Recheck the live grant, consent, holds and
//! media version at dispatch and fence them through processing.
#![forbid(unsafe_code)]

use crate::hls_segment_manifest::MAX_TOTAL_DURATION_US;
use crate::transcript_retention_plan::{Consent, LegalHold};
use setjoin_contracts::ids::RecordingId;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

pub const MAX_CONCURRENT_JOBS: usize = 64;
const PCM_BYTES_PER_SAMPLE: u64 = 4;

/// Trusted limits. Duration and decoded bytes apply to each job separately.
#[derive(Clone, Copy)]
pub struct TenantPolicy {
    pub tenant_id: i64,
    pub max_duration_us: u64,
    pub max_decoded_pcm_bytes: u64,
    pub max_concurrent_jobs: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub recording: RecordingId,
}

/// Current authorization for the exact media. Grant consent only when all
/// required participants consent to processing the entire recording.
pub struct RecordingAccess {
    pub scope: Scope,
    pub consent: Consent,
    pub hold: LegalHold,
    /// Trusted upper bound on decoded duration, rounded up to microseconds.
    pub duration_us: u64,
}

/// Requested decoder output and loudness target, never source measurements.
/// Admission clamps to 8–48 kHz, 1–8 channels and -36 to -10 LUFS.
/// Non-finite loudness targets are always rejected.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Settings {
    pub sample_rate_hz: u32,
    pub channels: u8,
    pub target_lufs: f64,
}

/// Payload-free diagnostics for the queue. Collapse missing access, scope
/// mismatch, consent failure and holds into the same denial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    InvalidPolicy,
    Unauthorized,
    InvalidTarget,
    InvalidDuration,
    PcmBudgetExceeded,
    QueueFull,
}

pub struct AudioNormBudgetGuard {
    policy: TenantPolicy,
    active: Arc<AtomicUsize>,
}

/// Configure the decoder to emit f32 PCM directly at these effective settings.
/// Stop before exceeding the byte limit, even if the source probe was wrong.
pub struct Job {
    pub scope: Scope,
    pub settings: Settings,
    pub duration_us: u64,
    pub decoded_pcm_bytes: u64,
}

#[must_use = "dropping the permit releases the tenant's queue slot"]
pub struct JobPermit {
    job: Job,
    active: Arc<AtomicUsize>,
}

impl JobPermit {
    pub fn job(&self) -> &Job {
        &self.job
    }
}

impl Drop for JobPermit {
    fn drop(&mut self) {
        // Each non-cloneable permit owns exactly one successful increment.
        let _ = self
            .active
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1));
    }
}

impl AudioNormBudgetGuard {
    pub fn new(policy: TenantPolicy) -> Result<Self, Denial> {
        if policy.tenant_id <= 0
            || !(1..=MAX_TOTAL_DURATION_US).contains(&policy.max_duration_us)
            || policy.max_decoded_pcm_bytes == 0
            || i64::try_from(policy.max_decoded_pcm_bytes).is_err()
            || !(1..=MAX_CONCURRENT_JOBS).contains(&policy.max_concurrent_jobs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            policy,
            active: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Resolve the authenticated principal's current normalization grant
    /// independently of the request. Return None on denial or lookup failure.
    pub fn admit(
        &self,
        scope: Scope,
        requested: Settings,
        authorize: impl FnOnce(Scope) -> Option<RecordingAccess>,
    ) -> Result<JobPermit, Denial> {
        if scope.tenant_id != self.policy.tenant_id {
            return Err(Denial::Unauthorized);
        }
        let access = authorize(scope).ok_or(Denial::Unauthorized)?;
        if access.scope != scope
            || access.consent != Consent::Granted
            || access.hold != LegalHold::Clear
        {
            return Err(Denial::Unauthorized);
        }
        if !(1..=self.policy.max_duration_us).contains(&access.duration_us) {
            return Err(Denial::InvalidDuration);
        }
        if !requested.target_lufs.is_finite() {
            return Err(Denial::InvalidTarget);
        }
        let settings = Settings {
            sample_rate_hz: requested.sample_rate_hz.clamp(8_000, 48_000),
            channels: requested.channels.clamp(1, 8),
            target_lufs: requested.target_lufs.clamp(-36.0, -10.0),
        };
        // A partial frame still costs one whole sample in every channel.
        let frames = access
            .duration_us
            .checked_mul(u64::from(settings.sample_rate_hz))
            .ok_or(Denial::PcmBudgetExceeded)?
            .div_ceil(1_000_000);
        let decoded_pcm_bytes = frames
            .checked_mul(u64::from(settings.channels))
            .and_then(|n| n.checked_mul(PCM_BYTES_PER_SAMPLE))
            .filter(|&n| n <= self.policy.max_decoded_pcm_bytes)
            .ok_or(Denial::PcmBudgetExceeded)?;

        // The counter only protects capacity. No job data is published here.
        self.active
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                n.checked_add(1)
                    .filter(|&next| next <= self.policy.max_concurrent_jobs)
            })
            .map_err(|_| Denial::QueueFull)?;
        Ok(JobPermit {
            job: Job {
                scope,
                settings,
                duration_us: access.duration_us,
                decoded_pcm_bytes,
            },
            active: Arc::clone(&self.active),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: TenantPolicy = TenantPolicy {
        tenant_id: 1,
        max_duration_us: 1_000_000,
        max_decoded_pcm_bytes: 1_536_000,
        max_concurrent_jobs: 1,
    };
    const STEREO: Settings = Settings {
        sample_rate_hz: 44_100,
        channels: 2,
        target_lufs: -23.0,
    };

    fn scope(tenant_id: i64, recording: i64) -> Scope {
        Scope {
            tenant_id,
            recording: RecordingId::new(recording).unwrap(),
        }
    }

    fn access(scope: Scope) -> RecordingAccess {
        RecordingAccess {
            scope,
            consent: Consent::Granted,
            hold: LegalHold::Clear,
            duration_us: POLICY.max_duration_us,
        }
    }

    #[test]
    fn rejects_invalid_tenant_or_limits() {
        for policy in [
            TenantPolicy {
                tenant_id: 0,
                ..POLICY
            },
            TenantPolicy {
                tenant_id: -1,
                ..POLICY
            },
            TenantPolicy {
                max_duration_us: 0,
                ..POLICY
            },
            TenantPolicy {
                max_duration_us: MAX_TOTAL_DURATION_US + 1,
                ..POLICY
            },
            TenantPolicy {
                max_decoded_pcm_bytes: 0,
                ..POLICY
            },
            TenantPolicy {
                max_decoded_pcm_bytes: u64::MAX,
                ..POLICY
            },
            TenantPolicy {
                max_concurrent_jobs: 0,
                ..POLICY
            },
            TenantPolicy {
                max_concurrent_jobs: MAX_CONCURRENT_JOBS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                AudioNormBudgetGuard::new(policy).err(),
                Some(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn only_exact_live_authorization_can_consume_a_slot() -> Result<(), Denial> {
        let guard = AudioNormBudgetGuard::new(POLICY)?;
        let key = scope(1, 7);
        for tenant in [-1, 0, 2] {
            assert_eq!(
                guard
                    .admit(scope(tenant, 7), STEREO, |_| unreachable!())
                    .err(),
                Some(Denial::Unauthorized)
            );
        }
        for evidence in [
            None,
            Some(access(scope(2, 7))),
            Some(access(scope(1, 8))),
            Some(RecordingAccess {
                consent: Consent::Unknown,
                ..access(key)
            }),
            Some(RecordingAccess {
                consent: Consent::Withdrawn,
                ..access(key)
            }),
            Some(RecordingAccess {
                hold: LegalHold::Unknown,
                ..access(key)
            }),
            Some(RecordingAccess {
                hold: LegalHold::Active,
                ..access(key)
            }),
        ] {
            let error = guard.admit(key, STEREO, |_| evidence).err();
            assert_eq!(error, Some(Denial::Unauthorized));
            assert_eq!(format!("{error:?}"), "Some(Unauthorized)");
        }
        let permit = guard.admit(key, STEREO, |s| Some(access(s)))?;
        assert!(permit.job().scope == key);
        assert_eq!(
            guard.admit(key, STEREO, |_| None).err(),
            Some(Denial::Unauthorized)
        );
        Ok(())
    }

    #[test]
    fn budgets_the_clamped_decoder_output_and_rejects_nonfinite_targets() -> Result<(), Denial> {
        let guard = AudioNormBudgetGuard::new(POLICY)?;
        let admit = |settings| guard.admit(scope(1, 7), settings, |s| Some(access(s)));
        for target_lufs in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(
                admit(Settings {
                    target_lufs,
                    ..STEREO
                })
                .err(),
                Some(Denial::InvalidTarget)
            );
        }
        let low = Settings {
            sample_rate_hz: 8_000,
            channels: 1,
            target_lufs: -36.0,
        };
        let high = Settings {
            sample_rate_hz: 48_000,
            channels: 8,
            target_lufs: -10.0,
        };
        for (requested, expected, bytes) in [
            (
                Settings {
                    sample_rate_hz: 0,
                    channels: 0,
                    target_lufs: f64::MIN,
                },
                low,
                32_000,
            ),
            (low, low, 32_000),
            (STEREO, STEREO, 352_800),
            (high, high, 1_536_000),
            (
                Settings {
                    sample_rate_hz: u32::MAX,
                    channels: u8::MAX,
                    target_lufs: f64::MAX,
                },
                high,
                1_536_000,
            ),
        ] {
            let permit = admit(requested)?;
            assert_eq!(permit.job().settings, expected);
            assert_eq!(permit.job().decoded_pcm_bytes, bytes);
        }
        Ok(())
    }

    #[test]
    fn duration_and_whole_frames_are_charged_before_reserving() -> Result<(), Denial> {
        let guard = AudioNormBudgetGuard::new(TenantPolicy {
            max_duration_us: 1_001,
            max_decoded_pcm_bytes: 359,
            ..POLICY
        })?;
        let admit = |duration_us| {
            guard.admit(scope(1, 7), STEREO, |s| {
                Some(RecordingAccess {
                    duration_us,
                    ..access(s)
                })
            })
        };
        for duration in [0, 1_002, u64::MAX] {
            assert_eq!(admit(duration).err(), Some(Denial::InvalidDuration));
        }
        // 44.1 stereo frames need 45 * 2 * 4 = 360 bytes.
        assert_eq!(admit(1_000).err(), Some(Denial::PcmBudgetExceeded));
        assert_eq!(admit(1)?.job().decoded_pcm_bytes, 8);
        assert_eq!(admit(997)?.job().decoded_pcm_bytes, 352);
        Ok(())
    }

    #[test]
    fn full_day_pcm_budget_does_not_truncate_to_32_bits() -> Result<(), Denial> {
        let settings = Settings {
            sample_rate_hz: 48_000,
            channels: 8,
            ..STEREO
        };
        let admit = |max_decoded_pcm_bytes| {
            let guard = AudioNormBudgetGuard::new(TenantPolicy {
                max_duration_us: MAX_TOTAL_DURATION_US,
                max_decoded_pcm_bytes,
                ..POLICY
            })?;
            guard.admit(scope(1, 7), settings, |s| {
                Some(RecordingAccess {
                    duration_us: MAX_TOTAL_DURATION_US,
                    ..access(s)
                })
            })
        };
        let bytes = 132_710_400_000;
        assert_eq!(admit(bytes - 1).err(), Some(Denial::PcmBudgetExceeded));
        assert_eq!(admit(bytes)?.job().decoded_pcm_bytes, bytes);
        Ok(())
    }

    #[test]
    fn simultaneous_jobs_share_only_their_tenants_slots() -> Result<(), Denial> {
        let first = AudioNormBudgetGuard::new(TenantPolicy {
            max_concurrent_jobs: 2,
            ..POLICY
        })?;
        let second = AudioNormBudgetGuard::new(TenantPolicy {
            tenant_id: 2,
            ..POLICY
        })?;
        let submit = |recording| first.admit(scope(1, recording), STEREO, |s| Some(access(s)));
        let start = std::sync::Barrier::new(4);
        let mut permits = std::thread::scope(|threads| {
            let handles = [1, 2, 3, 4].map(|recording| {
                let start = &start;
                threads.spawn(move || {
                    start.wait();
                    submit(recording)
                })
            });
            handles
                .map(|h| h.join().unwrap())
                .into_iter()
                .filter_map(|result| match result {
                    Ok(permit) => Some(permit),
                    Err(error) => {
                        assert_eq!(error, Denial::QueueFull);
                        None
                    }
                })
                .collect::<Vec<_>>()
        });
        assert_eq!(permits.len(), 2);
        assert_eq!(submit(5).err(), Some(Denial::QueueFull));
        let other = second.admit(scope(2, 1), STEREO, |s| Some(access(s)))?;
        drop(other);
        assert_eq!(submit(5).err(), Some(Denial::QueueFull));
        drop(permits.pop());
        let _replacement = submit(5)?;
        assert_eq!(submit(6).err(), Some(Denial::QueueFull));
        Ok(())
    }
}
