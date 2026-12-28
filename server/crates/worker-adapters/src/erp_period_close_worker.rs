//! Preflight leased fiscal closes and read-only intercompany elimination snapshots.
//! The host supplies independent live evidence for each job, including on retry.
//! Recheck under the fence at use and settlement. Run closes in CompanyTx and
//! snapshots in separate read-only consolidation transactions. The store owns
//! durable deduplication, the clock high-water mark and all accounting effects.
//! All times are UTC Unix seconds from the same trusted clock.
#![forbid(unsafe_code)]

use setjoin_contracts::{erp_contracts::CompanyTxScope, ids::Generation};
use setjoin_workqueue::outbox::MAX_LEASE_SECS;
use std::collections::BTreeSet;

pub const MAX_BATCH_ITEMS: usize = 500;

#[derive(Clone, Copy, Default)]
pub struct Config {
    pub enabled: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Operation {
    FiscalPeriodClose,
    IntercompanyEliminationSnapshot { group_id: i64 },
}

/// A tenant assigns a fresh job ID for each new intent, including a re-close
/// after reopening a period. Retries retain the entire original job.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Job {
    pub scope: CompanyTxScope,
    pub job_id: i64,
    pub period_id: i64,
    pub operation: Operation,
    pub enqueued_utc: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Lease {
    pub token: [u8; 16],
    pub generation: Generation,
    pub issued_utc: i64,
    pub expires_utc: i64,
}

#[derive(Clone, Copy)]
pub struct Claim<'a> {
    pub job: Job,
    pub lease: Lease,
    pub idempotency_key: &'a str,
}

#[derive(Clone, Copy)]
pub enum Access {
    ClosePeriod,
    ConsolidationReadOnly,
    Revoked,
}

/// Load the immutable job and current lease by trusted assignment. Resolve
/// access for this actor and operation at the current tick. Use None for any
/// missing or uncertain grant, including incomplete group membership checks.
#[derive(Clone, Copy)]
pub struct Assignment {
    pub job: Job,
    pub lease: Lease,
    pub access: Option<Access>,
    pub checked_utc: i64,
    /// Latest observation for this lease, initially its issue time.
    pub last_observed_utc: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Disabled,
    InvalidBatch,
    Denied,
    InvalidJob,
    InvalidTime,
    LeaseLost,
    InvalidKey,
}

impl Job {
    /// Canonical queue key. Bind the target and intent independently of
    /// lease rotation. Never trim, case-fold or parse a caller-supplied key.
    pub fn idempotency_key(self) -> Result<String, Error> {
        if self.job_id <= 0 || self.period_id <= 0 {
            return Err(Error::InvalidJob);
        }
        let tenant = self.scope.tenant_id.get();
        let company = self.scope.company_id.get();
        let period = self.period_id;
        let job = self.job_id;
        match self.operation {
            Operation::FiscalPeriodClose => Ok(format!(
                "erp.period_close:{tenant}:{company}:{period}:{job}"
            )),
            Operation::IntercompanyEliminationSnapshot { group_id } if group_id > 0 => Ok(format!(
                "erp.elimination_snapshot:{tenant}:{company}:{period}:{group_id}:{job}"
            )),
            Operation::IntercompanyEliminationSnapshot { .. } => Err(Error::InvalidJob),
        }
    }
}

impl Config {
    /// Review the complete ordered set before dispatching any job. A missing,
    /// extra or mismatched live row invalidates the whole batch.
    pub fn review_batch(
        self,
        claims: &[Claim<'_>],
        live: &[Assignment],
        now_utc: i64,
    ) -> Result<(), Error> {
        if !self.enabled {
            return Err(Error::Disabled);
        }
        if !(1..=MAX_BATCH_ITEMS).contains(&claims.len()) || claims.len() != live.len() {
            return Err(Error::InvalidBatch);
        }
        let mut seen = BTreeSet::new();
        for (claim, current) in claims.iter().zip(live) {
            if !seen.insert((claim.job.scope.tenant_id, claim.job.job_id)) {
                return Err(Error::InvalidBatch);
            }
            claim.review(current, now_utc)?;
        }
        Ok(())
    }
}

impl Claim<'_> {
    fn review(&self, current: &Assignment, now_utc: i64) -> Result<(), Error> {
        if self.job != current.job
            || !matches!(
                (self.job.operation, current.access),
                (Operation::FiscalPeriodClose, Some(Access::ClosePeriod))
                    | (
                        Operation::IntercompanyEliminationSnapshot { .. },
                        Some(Access::ConsolidationReadOnly)
                    )
            )
        {
            return Err(Error::Denied);
        }
        let lease = self.lease;
        if lease.token == [0; 16] || lease.generation.0 == 0 || lease != current.lease {
            return Err(Error::LeaseLost);
        }
        if self.job.enqueued_utc < 0
            || self.job.enqueued_utc > lease.issued_utc
            || lease.issued_utc > current.last_observed_utc
            || current.last_observed_utc > now_utc
            || current.checked_utc != now_utc
            || lease.expires_utc <= now_utc
            || lease
                .expires_utc
                .checked_sub(lease.issued_utc)
                .is_none_or(|ttl| ttl > MAX_LEASE_SECS)
        {
            return Err(Error::InvalidTime);
        }
        if self.idempotency_key != self.job.idempotency_key()? {
            return Err(Error::InvalidKey);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ON: Config = Config { enabled: true };
    const NOW: i64 = 100;
    const CLOSE: &str = "erp.period_close:1:2:4:5";
    const SNAPSHOT: &str = "erp.elimination_snapshot:1:2:4:7:6";

    fn close() -> (Claim<'static>, Assignment) {
        let job = Job {
            scope: CompanyTxScope::new(1, 2, 3).unwrap(),
            job_id: 5,
            period_id: 4,
            operation: Operation::FiscalPeriodClose,
            enqueued_utc: 0,
        };
        let lease = Lease {
            token: [8; 16],
            generation: Generation(9),
            issued_utc: NOW - 2,
            expires_utc: NOW + 1,
        };
        let claim = Claim {
            job,
            lease,
            idempotency_key: CLOSE,
        };
        let current = Assignment {
            job,
            lease,
            access: Some(Access::ClosePeriod),
            checked_utc: NOW,
            last_observed_utc: NOW - 1,
        };
        (claim, current)
    }

    fn snapshot() -> (Claim<'static>, Assignment) {
        let (mut claim, mut current) = close();
        claim.job.operation = Operation::IntercompanyEliminationSnapshot { group_id: 7 };
        claim.job.job_id = 6;
        claim.idempotency_key = SNAPSHOT;
        claim.lease.token = [10; 16];
        current.job = claim.job;
        current.lease = claim.lease;
        current.access = Some(Access::ConsolidationReadOnly);
        (claim, current)
    }

    #[test]
    fn disabled_by_default_even_with_live_grants() {
        let (a, first) = close();
        let (b, second) = snapshot();
        for config in [Config::default(), Config { enabled: false }] {
            assert_eq!(
                config.review_batch(&[a, b], &[first, second], NOW),
                Err(Error::Disabled)
            );
            assert_eq!(config.review_batch(&[], &[], -1), Err(Error::Disabled));
        }
        assert_eq!(ON.review_batch(&[a, b], &[first, second], NOW), Ok(()));
    }

    #[test]
    fn retry_keeps_the_key_but_requires_the_replacement_lease() {
        for (mut claim, mut live) in [close(), snapshot()] {
            assert_eq!(ON.review_batch(&[claim], &[live], NOW), Ok(()));
            live.lease.generation.0 += 1;
            live.lease.token[15] ^= 1;
            assert_eq!(
                ON.review_batch(&[claim], &[live], NOW),
                Err(Error::LeaseLost)
            );
            claim.lease = live.lease;
            assert_eq!(ON.review_batch(&[claim], &[live], NOW), Ok(()));
            live.access = Some(Access::Revoked);
            assert_eq!(ON.review_batch(&[claim], &[live], NOW), Err(Error::Denied));
        }
    }

    #[test]
    fn missing_revoked_or_wrong_access_blocks_the_entire_batch() {
        let (a, first) = close();
        let (b, second) = snapshot();
        for access in [None, Some(Access::Revoked), first.access] {
            let last = Assignment { access, ..second };
            assert_eq!(
                ON.review_batch(&[a, b], &[first, last], NOW),
                Err(Error::Denied)
            );
        }
        let read_only = Assignment {
            access: second.access,
            ..first
        };
        assert_eq!(ON.review_batch(&[a], &[read_only], NOW), Err(Error::Denied));
        assert_eq!(
            ON.review_batch(&[a, b], &[second, first], NOW),
            Err(Error::Denied)
        );
    }

    #[test]
    fn live_assignment_binds_every_job_field() {
        let (claim, live) = snapshot();
        for field in 0..8 {
            let mut other = live;
            match field {
                0 => other.job.scope = CompanyTxScope::new(9, 2, 3).unwrap(),
                1 => other.job.scope = CompanyTxScope::new(1, 9, 3).unwrap(),
                2 => other.job.scope = CompanyTxScope::new(1, 2, 9).unwrap(),
                3 => other.job.period_id += 1,
                4 => other.job.job_id += 1,
                5 => other.job.enqueued_utc += 1,
                6 => other.job.operation = Operation::FiscalPeriodClose,
                _ => {
                    other.job.operation = Operation::IntercompanyEliminationSnapshot { group_id: 8 }
                }
            }
            assert_eq!(ON.review_batch(&[claim], &[other], NOW), Err(Error::Denied));
        }
    }

    #[test]
    fn every_lease_field_matches_exactly_and_zero_fences_never_pass() {
        let (claim, live) = close();
        for field in 0..7 {
            let mut forged = claim;
            match field {
                0 => forged.lease.token[0] ^= 1,
                1 => forged.lease.token[15] ^= 1,
                2 => forged.lease.generation.0 -= 1,
                3 => forged.lease.generation.0 += 1,
                4 => forged.lease.generation = Generation(u64::MAX),
                5 => forged.lease.issued_utc -= 1,
                _ => forged.lease.expires_utc += 1,
            }
            assert_eq!(
                ON.review_batch(&[forged], &[live], NOW),
                Err(Error::LeaseLost)
            );
        }
        for lease in [
            Lease {
                token: [0; 16],
                ..claim.lease
            },
            Lease {
                generation: Generation(0),
                ..claim.lease
            },
        ] {
            assert_eq!(
                ON.review_batch(
                    &[Claim { lease, ..claim }],
                    &[Assignment { lease, ..live }],
                    NOW
                ),
                Err(Error::LeaseLost)
            );
        }
    }

    #[test]
    fn clock_order_freshness_and_exclusive_expiry_hold_at_integer_limits() {
        let check = |queued, issued, previous, checked, now, expires| {
            let (mut claim, mut live) = close();
            claim.job.enqueued_utc = queued;
            claim.lease.issued_utc = issued;
            claim.lease.expires_utc = expires;
            live.job = claim.job;
            live.lease = claim.lease;
            live.last_observed_utc = previous;
            live.checked_utc = checked;
            ON.review_batch(&[claim], &[live], now)
        };
        assert_eq!(check(0, 0, 0, 0, 0, MAX_LEASE_SECS), Ok(()));
        let end = i64::MAX;
        let last = end - 1;
        assert_eq!(check(0, last, last, last, last, end), Ok(()));
        for (queued, issued, previous, checked, now, expires) in [
            (-1, 0, 0, 0, 0, 1),
            (0, i64::MIN, 0, 0, 0, end),
            (0, 0, -1, 0, 0, 1),
            (0, 0, 0, -1, -1, 1),
            (2, 1, 2, 2, 2, 3),
            (0, 2, 1, 2, 2, 3),
            (0, 2, 2, 1, 1, 3),
            (0, 0, 2, 1, 1, 3),
            (0, 0, 0, 0, 1, 3),
            (0, 0, 0, 2, 1, 3),
            (0, 0, 0, 0, 0, 0),
            (0, 0, 0, 1, 1, 1),
            (0, 0, 0, 2, 2, 1),
            (0, 0, 0, 0, 0, MAX_LEASE_SECS + 1),
            (0, 0, 0, 0, 0, end),
            (0, last, last, last, last, i64::MIN),
        ] {
            assert_eq!(
                check(queued, issued, previous, checked, now, expires),
                Err(Error::InvalidTime)
            );
        }
    }

    #[test]
    fn only_exact_scoped_keys_are_accepted() {
        let (claim, live) = close();
        for idempotency_key in [
            "",
            " ",
            SNAPSHOT,
            "ERP.period_close:1:2:4:5",
            "erp.period_close:01:2:4:5",
            "erp.period_close:1:2:4:5 ",
            "erp.period_close:1:2:4:5\n",
            "erp.period_close:1:2:4:5\0",
            "erp.period_close:1:2:4:\u{ff15}",
            "erp.period_close:9:2:4:5",
            "erp.period_close:1:9:4:5",
            "erp.period_close:1:2:9:5",
            "erp.period_close:1:2:4:9",
        ] {
            let bad = Claim {
                idempotency_key,
                ..claim
            };
            assert_eq!(
                ON.review_batch(&[bad], &[live], NOW),
                Err(Error::InvalidKey)
            );
        }
        let (mut claim, live) = snapshot();
        claim.idempotency_key = "erp.elimination_snapshot:1:2:4:8:6";
        assert_eq!(
            ON.review_batch(&[claim], &[live], NOW),
            Err(Error::InvalidKey)
        );
    }

    #[test]
    fn even_matching_rows_require_positive_job_period_and_group_ids() {
        let (claim, live) = snapshot();
        for id in [i64::MIN, -1, 0] {
            for job in [
                Job {
                    job_id: id,
                    ..claim.job
                },
                Job {
                    period_id: id,
                    ..claim.job
                },
                Job {
                    operation: Operation::IntercompanyEliminationSnapshot { group_id: id },
                    ..claim.job
                },
            ] {
                assert_eq!(
                    ON.review_batch(
                        &[Claim { job, ..claim }],
                        &[Assignment { job, ..live }],
                        NOW
                    ),
                    Err(Error::InvalidJob)
                );
            }
        }
    }

    #[test]
    fn batch_limits_count_real_claims_and_require_one_live_row_per_job() {
        let (claim, live) = close();
        let keys: Vec<_> = (1..=501)
            .map(|id| format!("erp.period_close:1:2:4:{id}"))
            .collect();
        let mut claims = Vec::new();
        let mut rows = Vec::new();
        for (i, key) in keys.iter().enumerate() {
            let job = Job {
                job_id: i as i64 + 1,
                ..claim.job
            };
            let lease = Lease {
                token: (i as u128 + 1).to_be_bytes(),
                ..claim.lease
            };
            claims.push(Claim {
                job,
                lease,
                idempotency_key: key,
            });
            rows.push(Assignment { job, lease, ..live });
        }
        assert_eq!(ON.review_batch(&claims[..500], &rows[..500], NOW), Ok(()));
        for (count, evidence) in [(0, 0), (1, 0), (1, 2), (501, 501)] {
            assert_eq!(
                ON.review_batch(&claims[..count], &rows[..evidence], NOW),
                Err(Error::InvalidBatch)
            );
        }
        assert_eq!(
            ON.review_batch(&[claim, claim], &[live, live], NOW),
            Err(Error::InvalidBatch)
        );
    }
}
