//! #1938 / #1963. The worker reviews claims at each fence. Reopening is a
//! CompanyTx transition, after which the host queues a new close intent.

use setjoin_contracts::{erp_contracts::CompanyTxScope, ids::Generation};
use setjoin_worker_adapters::erp_period_close_worker::{
    Access, Assignment, Claim, Config, Error, Job, Lease, Operation, MAX_BATCH_ITEMS,
};
use setjoin_workqueue::outbox::MAX_LEASE_SECS;

const ON: Config = Config { enabled: true };
const ISSUED: i64 = 100;
const EXPIRES: i64 = ISSUED + 300;

fn close() -> (Claim<'static>, Assignment) {
    close_in(11, 22, 1, "erp.period_close:11:22:44:55")
}

fn close_in(tenant: i64, company: i64, token: u8, key: &str) -> (Claim<'_>, Assignment) {
    let job = Job {
        scope: CompanyTxScope::new(tenant, company, 33).unwrap(),
        job_id: 55,
        period_id: 44,
        operation: Operation::FiscalPeriodClose,
        enqueued_utc: ISSUED - 1,
    };
    let lease = Lease {
        token: [token; 16],
        generation: Generation(1),
        issued_utc: ISSUED,
        expires_utc: EXPIRES,
    };
    let claim = Claim {
        job,
        lease,
        idempotency_key: key,
    };
    let live = Assignment {
        job,
        lease,
        access: Some(Access::ClosePeriod),
        checked_utc: ISSUED,
        last_observed_utc: ISSUED,
    };
    (claim, live)
}

#[test]
fn retry_rotates_the_fence_but_only_reclose_changes_the_key() {
    let (first, mut live) = close();
    assert_eq!(ON.review_batch(&[first], &[live], ISSUED), Ok(()));

    let replacement = Lease {
        token: [2; 16],
        generation: Generation(2),
        issued_utc: EXPIRES,
        expires_utc: EXPIRES + 60,
    };
    live.lease = replacement;
    live.checked_utc = EXPIRES;
    live.last_observed_utc = EXPIRES;
    let retry = Claim {
        lease: replacement,
        ..first
    };
    assert_eq!(
        ON.review_batch(&[first], &[live], EXPIRES),
        Err(Error::LeaseLost)
    );
    // Both timestamps are current. Each part of the old fence must fail alone.
    for lease in [
        Lease {
            generation: first.lease.generation,
            ..replacement
        },
        Lease {
            token: first.lease.token,
            ..replacement
        },
    ] {
        let stale = Claim { lease, ..retry };
        assert_eq!(
            ON.review_batch(&[stale], &[live], EXPIRES),
            Err(Error::LeaseLost)
        );
    }
    assert_eq!(ON.review_batch(&[retry], &[live], EXPIRES), Ok(()));
    let revoked = Assignment {
        access: Some(Access::Revoked),
        ..live
    };
    assert_eq!(
        ON.review_batch(&[retry], &[revoked], EXPIRES),
        Err(Error::Denied)
    );

    // The admin has reopened the same period. A replacement lease alone
    // cannot turn the old close into this new job.
    let now = EXPIRES + 90;
    let job = Job {
        job_id: 56,
        enqueued_utc: now - 1,
        ..first.job
    };
    let lease = Lease {
        token: [3; 16],
        generation: Generation(1),
        issued_utc: now,
        expires_utc: now + 60,
    };
    let reopened = Assignment {
        job,
        lease,
        access: Some(Access::ClosePeriod),
        checked_utc: now,
        last_observed_utc: now,
    };
    let old_job = Claim { lease, ..retry };
    assert_eq!(
        ON.review_batch(&[old_job], &[reopened], now),
        Err(Error::Denied)
    );
    let old_key = Claim { job, ..old_job };
    assert_eq!(
        ON.review_batch(&[old_key], &[reopened], now),
        Err(Error::InvalidKey)
    );
    let key = job.idempotency_key().unwrap();
    assert_eq!(key, "erp.period_close:11:22:44:56");
    let reclose = Claim {
        job,
        lease,
        idempotency_key: &key,
    };
    assert_eq!(ON.review_batch(&[reclose], &[reopened], now), Ok(()));
}

#[test]
fn a_canonical_key_does_not_authorize_a_different_actor_or_enqueue_time() {
    let (claim, live) = close();
    for job in [
        Job {
            scope: CompanyTxScope::new(11, 22, 34).unwrap(),
            ..claim.job
        },
        Job {
            enqueued_utc: ISSUED,
            ..claim.job
        },
    ] {
        assert_eq!(job.idempotency_key().unwrap(), claim.idempotency_key);
        let substituted = Claim { job, ..claim };
        assert_eq!(
            ON.review_batch(&[substituted], &[live], ISSUED),
            Err(Error::Denied)
        );
    }
}

#[test]
fn review_preserves_assignment_order_and_rejects_tenant_wide_job_reuse() {
    let (a, first) = close();
    let (b, second) = close_in(12, 22, 2, "erp.period_close:12:22:44:55");
    let (c, third) = close_in(11, 23, 3, "erp.period_close:11:23:44:55");
    assert_eq!(ON.review_batch(&[a, b], &[first, second], ISSUED), Ok(()));
    assert_eq!(
        ON.review_batch(&[b, a], &[first, second], ISSUED),
        Err(Error::Denied)
    );
    assert_eq!(ON.review_batch(&[b, c], &[second, third], ISSUED), Ok(()));
    assert_eq!(
        ON.review_batch(&[a, b, c], &[first, second, third], ISSUED),
        Err(Error::InvalidBatch)
    );
}

#[test]
fn revocation_at_the_tail_blocks_even_a_full_previously_approved_batch() {
    let (claim, live) = close();
    let keys: Vec<_> = (1..=500)
        .map(|id| format!("erp.period_close:11:22:44:{id}"))
        .collect();
    let mut claims = Vec::new();
    let mut rows = Vec::new();
    for (job_id, key) in (1..).zip(&keys) {
        let job = Job {
            job_id,
            ..claim.job
        };
        let lease = Lease {
            token: i128::from(job.job_id).to_be_bytes(),
            ..claim.lease
        };
        claims.push(Claim {
            job,
            lease,
            idempotency_key: key,
        });
        rows.push(Assignment { job, lease, ..live });
    }
    assert_eq!(claims.len(), MAX_BATCH_ITEMS);
    assert_eq!(
        Config::default().review_batch(&claims, &rows, ISSUED),
        Err(Error::Disabled)
    );
    assert_eq!(ON.review_batch(&claims, &rows, ISSUED), Ok(()));

    let now = EXPIRES - 1;
    for row in &mut rows {
        row.checked_utc = now;
    }
    assert_eq!(ON.review_batch(&claims, &rows, now), Ok(()));
    for access in [
        Some(Access::Revoked),
        None,
        Some(Access::ConsolidationReadOnly),
    ] {
        rows.last_mut().unwrap().access = access;
        assert_eq!(ON.review_batch(&claims, &rows, now), Err(Error::Denied));
    }
}

#[test]
fn settlement_requires_current_evidence_before_exclusive_expiry() {
    let (claim, mut live) = close();
    assert_eq!(MAX_LEASE_SECS, EXPIRES - ISSUED);
    let now = EXPIRES - 1;
    live.checked_utc = now - 1;
    assert_eq!(
        ON.review_batch(&[claim], &[live], now),
        Err(Error::InvalidTime)
    );
    live.checked_utc = now;
    assert_eq!(ON.review_batch(&[claim], &[live], now), Ok(()));
    live.last_observed_utc = now;
    for tick in [now - 1, EXPIRES] {
        let evidence = Assignment {
            checked_utc: tick,
            ..live
        };
        assert_eq!(
            ON.review_batch(&[claim], &[evidence], tick),
            Err(Error::InvalidTime)
        );
    }
    // Extending both copies by one second cannot revive a maximum-length lease.
    live.checked_utc = EXPIRES;
    live.lease.expires_utc += 1;
    let extended = Claim {
        lease: live.lease,
        ..claim
    };
    assert_eq!(
        ON.review_batch(&[extended], &[live], EXPIRES),
        Err(Error::InvalidTime)
    );
}

// Structural check of the lock sites on both installation paths. The worker
// does not acquire SQL locks itself.
#[test]
fn fiscal_lock_order_fences_revocation_before_period_and_period_before_audit() {
    for source in [
        include_str!("../../../../sql/reducers/erp_m0_accounting_fiscal_parties.sql"),
        include_str!("../../../../sql/dbschema/V031__erp_m0_accounting_fiscal_parties.sql"),
    ] {
        let body = |name: &str| {
            let signature = format!("CREATE OR REPLACE FUNCTION public.{name}(");
            let (_, definition) = source.split_once(&signature).expect("V031 function");
            let sql = definition.split("$$").nth(1).expect("function body");
            sql.lines()
                .filter(|line| !line.trim_start().starts_with("--"))
                .flat_map(str::split_whitespace)
                .collect::<Vec<_>>()
                .join(" ")
        };
        let member = body("erp_accounting_member");
        assert!(member.contains("m.revoked_at IS NULL"));
        assert!(member.contains("FOR SHARE OF c,s,m,u"));

        let transition = body("erp_fiscal_period_transition");
        let position = |needle: &str| transition.find(needle).expect(needle);
        let authority =
            position("public.erp_accounting_member(p_tenant_id,p_company_id,p_state='open')");
        let period = position("period_id=p_period_id FOR UPDATE");
        let change = position("UPDATE public.erp_fiscal_periods SET state=p_state");
        let audit = position("PERFORM public.erp_accounting_event(");
        assert!(authority < period && period < change && change < audit);
        assert!(transition
            .contains("v_previous='closed' AND p_state='open' AND p_reason ~ '[^[:space:]]'"));

        // Number allocation writes to the same audit chain as a close.
        let posting = body("erp_book_entry");
        let lock = posting
            .find("period_id=p_period_id FOR SHARE")
            .expect("posting period lock");
        let number = posting
            .find("public.erp_sequence_next(")
            .expect("journal number");
        assert!(lock < number);
    }
}
