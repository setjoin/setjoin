//! Process-local clean verdicts for one authenticated tenant. Supply the
//! authorized attachment's server-computed digest, live quarantine state,
//! trusted scanner evidence and UTC Unix seconds. Never use upload metadata.
//! The caller enforces the scanner I/O deadline, persists quarantine decisions
//! and serializes scans for the same content. Only Ok(()) permits delivery.
//! Replace the guard on policy or scanner changes, discarding the old cache.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::Digest;
use sha2::{digest::CtOutput, Sha256};

pub const MAX_TENANT_ENTRIES: usize = 1_024;
pub const MAX_CLEAN_TTL_SECS: i64 = 3_600;
pub const MAX_SIGNATURE_AGE_SECS: i64 = 86_400;
pub const MAX_SCAN_SECS: i64 = 300;

/// Effective server policy, including any tenant-specific overrides.
#[derive(Clone, Copy)]
pub struct TenantPolicy {
    pub tenant_id: i64,
    pub capacity: usize,
    pub clean_ttl_secs: i64,
    pub max_signature_age_secs: i64,
    pub scan_timeout_secs: i64,
}

#[derive(Clone, Copy)]
pub struct Attachment<'a> {
    pub tenant_id: i64,
    pub sha256: &'a str,
    /// A clean scan cannot release an existing quarantine.
    pub quarantined: bool,
}

#[derive(Clone, Copy)]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
}

#[derive(Clone, Copy)]
pub enum Scan<'a> {
    /// Only before attempting a scan. Never substitute this for a failure.
    CacheOnly,
    Timeout,
    Error,
    Completed {
        tenant_id: i64,
        sha256: &'a str,
        /// Publication time of the signature database used for this scan.
        signatures_at: i64,
        started_at: i64,
        finished_at: i64,
        verdict: Verdict,
    },
}

/// Internal diagnostics only. Return an opaque refusal to untrusted callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Quarantine {
    InvalidScope,
    InvalidPolicy,
    InvalidClock,
    InvalidDigest,
    AlreadyQuarantined,
    InvalidSignatures,
    ScanRequired,
    Timeout,
    ScannerError,
    UnsafeContent,
    Capacity,
}

type Hash = CtOutput<Sha256>;

fn parse_digest(hex: &str) -> Result<Hash, Quarantine> {
    // The shared parser accepts exactly 64 lowercase ASCII hex digits.
    let Digest(bytes) = Digest::from_hex(hex).map_err(|_| Quarantine::InvalidDigest)?;
    let hash = Hash::new(bytes.into());
    if hash == Hash::new([0; 32].into()) {
        return Err(Quarantine::InvalidDigest);
    }
    Ok(hash)
}

struct Clean {
    hash: Hash,
    expires_at: i64,
}

/// Keep a separate bounded bucket per tenant. No global eviction or clock.
pub struct AttachmentHashFenceGuard {
    policy: TenantPolicy,
    clean: Vec<Clean>,
    last_now: i64,
    signatures_at: i64,
}

impl AttachmentHashFenceGuard {
    /// Pass the authenticated tenant ID separately from the policy's owner.
    pub fn new(tenant_id: i64, policy: TenantPolicy) -> Result<Self, Quarantine> {
        if tenant_id <= 0 || policy.tenant_id != tenant_id {
            return Err(Quarantine::InvalidScope);
        }
        if !(1..=MAX_TENANT_ENTRIES).contains(&policy.capacity)
            || !(1..=MAX_CLEAN_TTL_SECS).contains(&policy.clean_ttl_secs)
            || !(1..=MAX_SIGNATURE_AGE_SECS).contains(&policy.max_signature_age_secs)
            || !(1..=MAX_SCAN_SECS).contains(&policy.scan_timeout_secs)
        {
            return Err(Quarantine::InvalidPolicy);
        }
        let mut clean = Vec::new();
        clean
            .try_reserve_exact(policy.capacity)
            .map_err(|_| Quarantine::Capacity)?;
        Ok(Self {
            policy,
            clean,
            last_now: 0,
            signatures_at: 0,
        })
    }

    /// Supply the current database publication time even on a cache probe.
    /// It must increase on each database replacement. Deadlines are exclusive
    /// and cache probes never extend them. On a probe miss, hold for scanning.
    pub fn check(
        &mut self,
        attachment: Attachment<'_>,
        signatures_at: i64,
        scan: Scan<'_>,
        now: i64,
    ) -> Result<(), Quarantine> {
        if attachment.tenant_id != self.policy.tenant_id
            || matches!(scan, Scan::Completed { tenant_id, .. } if tenant_id != attachment.tenant_id)
        {
            return Err(Quarantine::InvalidScope);
        }
        if attachment.quarantined {
            return Err(Quarantine::AlreadyQuarantined);
        }
        if now < 0 || now < self.last_now {
            return Err(Quarantine::InvalidClock);
        }
        let hash = parse_digest(attachment.sha256)?;
        let policy = self.policy;
        let horizon = policy
            .clean_ttl_secs
            .max(policy.max_signature_age_secs)
            .max(policy.scan_timeout_secs);
        now.checked_add(horizon).ok_or(Quarantine::InvalidClock)?;
        if signatures_at < self.signatures_at || signatures_at > now {
            return Err(Quarantine::InvalidSignatures);
        }
        let db_expiry = signatures_at
            .checked_add(policy.max_signature_age_secs)
            .ok_or(Quarantine::InvalidClock)?;

        // Bind the report and compute every deadline before touching the cache.
        let result = match scan {
            Scan::CacheOnly => Ok(None),
            Scan::Timeout => Err(Quarantine::Timeout),
            Scan::Error => Err(Quarantine::ScannerError),
            Scan::Completed {
                sha256,
                signatures_at: scanned_with,
                started_at,
                finished_at,
                verdict,
                ..
            } => {
                if parse_digest(sha256)? != hash {
                    return Err(Quarantine::InvalidDigest);
                }
                if started_at < 0 || finished_at < started_at || finished_at > now {
                    return Err(Quarantine::InvalidClock);
                }
                let deadline = started_at
                    .checked_add(policy.scan_timeout_secs)
                    .ok_or(Quarantine::InvalidClock)?;
                let expires_at = finished_at
                    .checked_add(policy.clean_ttl_secs)
                    .ok_or(Quarantine::InvalidClock)?;
                if scanned_with != signatures_at || scanned_with > started_at {
                    Err(Quarantine::InvalidSignatures)
                } else if finished_at >= deadline {
                    Err(Quarantine::Timeout)
                } else if !matches!(verdict, Verdict::Clean) {
                    Err(Quarantine::UnsafeContent)
                } else if now >= expires_at {
                    Err(Quarantine::ScanRequired)
                } else {
                    Ok(Some(expires_at.min(db_expiry)))
                }
            }
        };

        self.last_now = now;
        if signatures_at != self.signatures_at {
            self.clean.clear();
            self.signatures_at = signatures_at;
        }
        if now >= db_expiry {
            self.clean.clear();
            return Err(Quarantine::InvalidSignatures);
        }

        // Compare every entry, including after a match. A bound rescan
        // supersedes the old clean verdict, including on timeout or failure.
        let probe = matches!(scan, Scan::CacheOnly);
        let mut hit = false;
        self.clean.retain(|entry| {
            let same = entry.hash == hash;
            let live = now < entry.expires_at;
            hit |= same & live;
            live && (!same || probe)
        });
        let Some(expires_at) = result? else {
            return if hit {
                Ok(())
            } else {
                Err(Quarantine::ScanRequired)
            };
        };
        if self.clean.len() >= policy.capacity {
            return Err(Quarantine::Capacity);
        }
        self.clean.push(Clean { hash, expires_at });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const B: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdee";
    const FILE: Attachment<'static> = Attachment {
        tenant_id: 1,
        sha256: A,
        quarantined: false,
    };
    const POLICY: TenantPolicy = TenantPolicy {
        tenant_id: 1,
        capacity: 1,
        clean_ttl_secs: 10,
        max_signature_age_secs: 30,
        scan_timeout_secs: 5,
    };

    fn clean(file: Attachment<'_>, at: i64) -> Scan<'_> {
        Scan::Completed {
            tenant_id: file.tenant_id,
            sha256: file.sha256,
            signatures_at: 0,
            started_at: at,
            finished_at: at,
            verdict: Verdict::Clean,
        }
    }

    fn guard() -> AttachmentHashFenceGuard {
        AttachmentHashFenceGuard::new(1, POLICY).unwrap()
    }

    #[test]
    fn canonical_digest_and_fixed_diagnostics() {
        let mut guard = guard();
        for bad in [
            String::new(),
            "a".repeat(63),
            "a".repeat(65),
            "0".repeat(64),
            A.to_uppercase(),
            format!("{}g", "a".repeat(63)),
            format!("{}\n", "a".repeat(63)),
            "é".repeat(32),
            "private-filename.pdf".to_owned(),
        ] {
            let file = Attachment {
                sha256: &bad,
                ..FILE
            };
            let denial = guard.check(file, 0, Scan::CacheOnly, 0).unwrap_err();
            assert_eq!(format!("{denial:?}"), "InvalidDigest");
            assert_eq!(
                guard.check(FILE, 0, clean(file, 0), 0),
                Err(Quarantine::InvalidDigest)
            );
        }
        let other = Attachment { sha256: B, ..FILE };
        assert_eq!(
            guard.check(FILE, 0, clean(other, 0), 0),
            Err(Quarantine::InvalidDigest)
        );
        assert_eq!(
            guard.check(FILE, 0, Scan::CacheOnly, 0),
            Err(Quarantine::ScanRequired)
        );
        assert_eq!(guard.check(FILE, 0, clean(FILE, 0), 0), Ok(()));
        assert_eq!(
            guard.check(other, 0, Scan::CacheOnly, 0),
            Err(Quarantine::ScanRequired)
        );
    }

    #[test]
    fn policy_limits_are_inclusive_and_never_clamped() {
        for bad in [
            TenantPolicy {
                capacity: 0,
                ..POLICY
            },
            TenantPolicy {
                capacity: MAX_TENANT_ENTRIES + 1,
                ..POLICY
            },
            TenantPolicy {
                clean_ttl_secs: 0,
                ..POLICY
            },
            TenantPolicy {
                clean_ttl_secs: MAX_CLEAN_TTL_SECS + 1,
                ..POLICY
            },
            TenantPolicy {
                max_signature_age_secs: -1,
                ..POLICY
            },
            TenantPolicy {
                max_signature_age_secs: MAX_SIGNATURE_AGE_SECS + 1,
                ..POLICY
            },
            TenantPolicy {
                scan_timeout_secs: 0,
                ..POLICY
            },
            TenantPolicy {
                scan_timeout_secs: MAX_SCAN_SECS + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(
                AttachmentHashFenceGuard::new(1, bad),
                Err(Quarantine::InvalidPolicy)
            ));
        }
        let max = TenantPolicy {
            capacity: MAX_TENANT_ENTRIES,
            clean_ttl_secs: MAX_CLEAN_TTL_SECS,
            max_signature_age_secs: MAX_SIGNATURE_AGE_SECS,
            scan_timeout_secs: MAX_SCAN_SECS,
            ..POLICY
        };
        assert!(AttachmentHashFenceGuard::new(1, max).is_ok());
    }

    #[test]
    fn tenant_overrides_cache_and_capacity_are_independent() {
        let foreign = Attachment {
            tenant_id: 2,
            ..FILE
        };
        let policy = TenantPolicy {
            tenant_id: 2,
            clean_ttl_secs: 1,
            ..POLICY
        };
        assert!(matches!(
            AttachmentHashFenceGuard::new(1, policy),
            Err(Quarantine::InvalidScope)
        ));
        assert!(matches!(
            AttachmentHashFenceGuard::new(
                0,
                TenantPolicy {
                    tenant_id: 0,
                    ..POLICY
                }
            ),
            Err(Quarantine::InvalidScope)
        ));
        let mut first = guard();
        let mut second = AttachmentHashFenceGuard::new(2, policy).unwrap();
        assert_eq!(first.check(FILE, 0, clean(FILE, 0), 0), Ok(()));
        assert_eq!(
            first.check(foreign, 0, Scan::CacheOnly, 20),
            Err(Quarantine::InvalidScope)
        );
        assert_eq!(
            first.check(FILE, 0, clean(foreign, 20), 20),
            Err(Quarantine::InvalidScope)
        );
        let other = Attachment { sha256: B, ..FILE };
        assert_eq!(
            first.check(other, 0, clean(other, 0), 0),
            Err(Quarantine::Capacity)
        );
        assert_eq!(
            second.check(foreign, 0, Scan::CacheOnly, 0),
            Err(Quarantine::ScanRequired)
        );
        assert_eq!(second.check(foreign, 0, clean(foreign, 0), 0), Ok(()));
        assert_eq!(
            second.check(foreign, 0, Scan::CacheOnly, 1),
            Err(Quarantine::ScanRequired)
        );
        assert_eq!(first.check(FILE, 0, Scan::CacheOnly, 1), Ok(()));
        assert_eq!(first.check(other, 0, clean(other, 10), 10), Ok(()));
    }

    #[test]
    fn ttl_runs_from_completion_and_never_slides_or_resurrects() {
        let mut guard = guard();
        assert_eq!(guard.check(FILE, 0, clean(FILE, 1), 5), Ok(()));
        assert_eq!(guard.check(FILE, 0, Scan::CacheOnly, 10), Ok(()));
        assert_eq!(
            guard.check(FILE, 0, Scan::CacheOnly, 11),
            Err(Quarantine::ScanRequired)
        );
        assert_eq!(
            guard.check(FILE, 0, Scan::CacheOnly, 10),
            Err(Quarantine::InvalidClock)
        );
        assert_eq!(
            guard.check(FILE, 0, clean(FILE, 1), 11),
            Err(Quarantine::ScanRequired)
        );
    }

    #[test]
    fn invalid_times_cannot_probe_or_poison_the_bucket() {
        let mut guard = guard();
        assert_eq!(guard.check(FILE, 0, clean(FILE, 0), 0), Ok(()));
        for now in [-1, i64::MAX, i64::MAX - POLICY.clean_ttl_secs + 1] {
            assert_eq!(
                guard.check(FILE, 0, Scan::CacheOnly, now),
                Err(Quarantine::InvalidClock)
            );
            assert_eq!(
                guard.check(FILE, 0, clean(FILE, now), now),
                Err(Quarantine::InvalidClock)
            );
        }
        for (started_at, finished_at) in [(-1, 0), (2, 1), (3, 4)] {
            let report = Scan::Completed {
                tenant_id: 1,
                sha256: A,
                signatures_at: 0,
                started_at,
                finished_at,
                verdict: Verdict::Clean,
            };
            assert_eq!(
                guard.check(FILE, 0, report, 3),
                Err(Quarantine::InvalidClock)
            );
        }
        assert_eq!(guard.check(FILE, 0, Scan::CacheOnly, 0), Ok(()));
    }

    #[test]
    fn signature_expiry_and_rotation_fence_cached_and_new_scans() {
        let mut guard = guard();
        assert_eq!(guard.check(FILE, 0, clean(FILE, 29), 29), Ok(()));
        assert_eq!(
            guard.check(FILE, 0, Scan::CacheOnly, 30),
            Err(Quarantine::InvalidSignatures)
        );
        assert_eq!(
            guard.check(FILE, 0, clean(FILE, 30), 30),
            Err(Quarantine::InvalidSignatures)
        );
        let mut fresh = AttachmentHashFenceGuard::new(1, POLICY).unwrap();
        assert_eq!(fresh.check(FILE, 0, clean(FILE, 1), 1), Ok(()));
        for invalid in [-1, 3] {
            assert_eq!(
                fresh.check(FILE, invalid, Scan::CacheOnly, 2),
                Err(Quarantine::InvalidSignatures)
            );
        }
        assert_eq!(
            fresh.check(FILE, 2, Scan::CacheOnly, 2),
            Err(Quarantine::ScanRequired)
        );
        assert_eq!(
            fresh.check(FILE, 0, Scan::CacheOnly, 2),
            Err(Quarantine::InvalidSignatures)
        );
        assert_eq!(
            fresh.check(FILE, 2, clean(FILE, 2), 2),
            Err(Quarantine::InvalidSignatures)
        );
    }

    #[test]
    fn failure_or_unsafe_rescan_supersedes_a_clean_hit() {
        let report = |finished_at, verdict| Scan::Completed {
            tenant_id: 1,
            sha256: A,
            signatures_at: 0,
            started_at: 0,
            finished_at,
            verdict,
        };
        for (scan, reason) in [
            (Scan::Timeout, Quarantine::Timeout),
            (Scan::Error, Quarantine::ScannerError),
            (report(5, Verdict::Clean), Quarantine::Timeout),
            (report(4, Verdict::Malicious), Quarantine::UnsafeContent),
            (report(4, Verdict::Suspicious), Quarantine::UnsafeContent),
        ] {
            let mut guard = guard();
            assert_eq!(guard.check(FILE, 0, report(4, Verdict::Clean), 4), Ok(()));
            assert_eq!(guard.check(FILE, 0, scan, 5), Err(reason));
            assert_eq!(
                guard.check(FILE, 0, Scan::CacheOnly, 5),
                Err(Quarantine::ScanRequired)
            );
        }
    }

    #[test]
    fn failed_rescan_is_local_but_new_signatures_require_rescanning_every_hash() {
        let policy = TenantPolicy {
            capacity: 2,
            ..POLICY
        };
        let mut guard = AttachmentHashFenceGuard::new(1, policy).unwrap();
        let other = Attachment { sha256: B, ..FILE };
        for file in [FILE, other] {
            assert_eq!(guard.check(file, 0, clean(file, 1), 1), Ok(()));
        }
        assert_eq!(
            guard.check(FILE, 0, Scan::Timeout, 2),
            Err(Quarantine::Timeout)
        );
        assert_eq!(guard.check(other, 0, Scan::CacheOnly, 2), Ok(()));
        assert_eq!(
            guard.check(FILE, 0, Scan::CacheOnly, 2),
            Err(Quarantine::ScanRequired)
        );
        let new_scan = Scan::Completed {
            tenant_id: 1,
            sha256: A,
            signatures_at: 3,
            started_at: 3,
            finished_at: 4,
            verdict: Verdict::Clean,
        };
        assert_eq!(guard.check(FILE, 3, new_scan, 4), Ok(()));
        assert_eq!(guard.check(FILE, 3, Scan::CacheOnly, 4), Ok(()));
        assert_eq!(
            guard.check(other, 3, Scan::CacheOnly, 4),
            Err(Quarantine::ScanRequired)
        );
    }

    #[test]
    fn quarantine_blocks_both_a_hit_and_a_new_clean_scan() {
        let mut guard = guard();
        let held = Attachment {
            quarantined: true,
            ..FILE
        };
        assert_eq!(guard.check(FILE, 0, clean(FILE, 0), 0), Ok(()));
        for scan in [Scan::CacheOnly, clean(held, 1)] {
            assert_eq!(
                guard.check(held, 0, scan, 1),
                Err(Quarantine::AlreadyQuarantined)
            );
        }
    }
}
